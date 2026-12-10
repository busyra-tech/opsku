use axum::body::Body;
use axum::http::{Request, StatusCode};
use http_body_util::BodyExt;
use opsku_agent::{enroll_with_core, load_or_create_identity, run_session_once};
use opsku_core::{AppState, build_router, init_db};
use opsku_protocol::{ErrorCode, RpcResponse};
use serde_json::json;
use sqlx::Row;
use std::time::Duration;
use tower::ServiceExt;
use uuid::Uuid;

const ADMIN_TOKEN: &str = "adm_9xP2mV7qR4tN8wK1zB6cF3yH";

#[tokio::test]
async fn full_enroll_ws_rpc_capability_and_prod_guard_e2e() {
    let db = init_db("sqlite::memory:").await.expect("init db");
    let state = AppState::new(db.clone(), ADMIN_TOKEN.into());
    let app = build_router(state);

    // 1. Create prod node via admin API
    let create_res = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/nodes")
                .header("authorization", format!("Bearer {ADMIN_TOKEN}"))
                .header("content-type", "application/json")
                .body(Body::from(r#"{"name":"nat-prod-1","env":"prod"}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(create_res.status(), StatusCode::CREATED);
    let created: serde_json::Value = serde_json::from_slice(
        &create_res.into_body().collect().await.unwrap().to_bytes(),
    )
    .unwrap();
    let node_id = Uuid::parse_str(created["node_id"].as_str().unwrap()).unwrap();
    let enroll_token = created["enrollment_token"].as_str().unwrap().to_string();

    // 2. Start live TCP Core server
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = listener.local_addr().expect("addr");
    let app_for_server = app.clone();
    let server = tokio::spawn(async move {
        let _ = axum::serve(listener, app_for_server).await;
    });

    // 3. Enroll real agent using HTTP helper (generates local 0600 Ed25519 identity)
    let state_dir = std::env::temp_dir().join(format!("opsku-e2e-{}", Uuid::new_v4()));
    let mut cfg = enroll_with_core(&format!("http://{addr}"), &enroll_token, &state_dir)
        .await
        .expect("enroll");
    cfg.metrics_interval_secs = 1;
    let sk = load_or_create_identity(&state_dir).expect("load key");

    // 4. Connect outbound WS
    let agent = tokio::spawn(async move {
        let _ = run_session_once(&cfg, &sk).await;
    });

    let mut online = false;
    for _ in 0..30 {
        let row = sqlx::query(
            "SELECT status, agent_version, last_metrics_json FROM nodes WHERE id = ?",
        )
        .bind(node_id.to_string())
        .fetch_one(&db)
        .await
        .unwrap();
        let status: String = row.get("status");
        let ver: Option<String> = row.get("agent_version");
        let metrics: Option<String> = row.get("last_metrics_json");
        if status == "online" && ver.as_deref() == Some("0.1.0") && metrics.is_some() {
            online = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(online, "agent did not come online with metrics");

    // 5. Call observe RPC (`sys.snapshot`) -> succeeds
    let snap_res = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("/api/v1/nodes/{node_id}/rpc"))
                .header("authorization", format!("Bearer {ADMIN_TOKEN}"))
                .header("content-type", "application/json")
                .body(Body::from(
                    json!({ "method": "sys.snapshot", "idempotency_key": "snap-1" }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(snap_res.status(), StatusCode::OK);
    let snap: RpcResponse = serde_json::from_slice(
        &snap_res.into_body().collect().await.unwrap().to_bytes(),
    )
    .unwrap();
    assert!(snap.ok);
    assert!(snap.data.unwrap()["metrics"]["mem_total_mb"].as_u64().unwrap() > 0);

    // 6. Destructive RPC on env=prod without approval_id -> blocked by Core (428 APPROVAL_REQUIRED)
    let guard_res = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("/api/v1/nodes/{node_id}/rpc"))
                .header("authorization", format!("Bearer {ADMIN_TOKEN}"))
                .header("content-type", "application/json")
                .body(Body::from(
                    json!({
                        "method": "svc.action",
                        "idempotency_key": "svc-no-approval",
                        "params": { "unit": "nginx.service", "action": "restart" }
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(guard_res.status(), StatusCode::PRECONDITION_REQUIRED);
    let guard_body: RpcResponse = serde_json::from_slice(
        &guard_res.into_body().collect().await.unwrap().to_bytes(),
    )
    .unwrap();
    assert_eq!(guard_body.error.unwrap().code, ErrorCode::ApprovalRequired);

    // 7. Destructive RPC on env=prod WITH approval_id -> reaches agent, STILL denied by agent's observe-only capability!
    let cap_res = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("/api/v1/nodes/{node_id}/rpc"))
                .header("authorization", format!("Bearer {ADMIN_TOKEN}"))
                .header("content-type", "application/json")
                .body(Body::from(
                    json!({
                        "method": "svc.action",
                        "idempotency_key": "svc-with-approval",
                        "approval_id": "apr_2026_001",
                        "params": { "unit": "nginx.service", "action": "restart" }
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(cap_res.status(), StatusCode::OK);
    let cap_body: RpcResponse = serde_json::from_slice(
        &cap_res.into_body().collect().await.unwrap().to_bytes(),
    )
    .unwrap();
    assert!(!cap_body.ok);
    assert_eq!(cap_body.error.unwrap().code, ErrorCode::CapabilityDenied);

    // 8. Verify audit_logs recorded operations
    let audit_count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM audit_logs WHERE node_id = ?")
        .bind(node_id.to_string())
        .fetch_one(&db)
        .await
        .unwrap();
    assert!(audit_count >= 3, "expected enrollment + 2 rpc audit entries, got {audit_count}");

    agent.abort();
    server.abort();
    let _ = std::fs::remove_dir_all(&state_dir);
}
