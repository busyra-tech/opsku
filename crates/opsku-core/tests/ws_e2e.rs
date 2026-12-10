use axum::body::Body;
use axum::http::{Request, StatusCode};
use http_body_util::BodyExt;
use opsku_agent::{enroll_with_core, load_or_create_identity, run_session_once};
use opsku_core::{AppState, build_router, init_db};
use opsku_protocol::{Capability, ErrorCode, RpcResponse};
use serde_json::json;
use sqlx::Row;
use std::path::PathBuf;
use std::time::Duration;
use tower::ServiceExt;
use uuid::Uuid;

const ADMIN_TOKEN: &str = "adm_9xP2mV7qR4tN8wK1zB6cF3yH";

#[tokio::test]
async fn full_enroll_ws_rpc_capability_prod_guard_and_backup_e2e() {
    let db = init_db("sqlite::memory:").await.expect("init db");
    let state = AppState::new(db.clone(), ADMIN_TOKEN.into());
    let app = build_router(state);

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
    let created: serde_json::Value =
        serde_json::from_slice(&create_res.into_body().collect().await.unwrap().to_bytes())
            .unwrap();
    let node_id = Uuid::parse_str(created["node_id"].as_str().unwrap()).unwrap();
    let enroll_token = created["enrollment_token"].as_str().unwrap().to_string();

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = listener.local_addr().expect("addr");
    let app_for_server = app.clone();
    let server = tokio::spawn(async move {
        let _ = axum::serve(listener, app_for_server).await;
    });

    let work_dir = std::env::temp_dir().join(format!("opsku-e2e-{}", Uuid::new_v4()));
    let state_dir = work_dir.join("state");
    let data_dir = work_dir.join("data");
    let backup_dir = work_dir.join("backups");
    std::fs::create_dir_all(&data_dir).unwrap();
    std::fs::write(data_dir.join("db.dump"), "prod-snapshot").unwrap();

    let mut cfg = enroll_with_core(&format!("http://{addr}"), &enroll_token, &state_dir)
        .await
        .expect("enroll");
    cfg.metrics_interval_secs = 1;
    cfg.capabilities = vec![Capability::Observe, Capability::Ops];
    cfg.allowed_roots = vec![work_dir.clone()];
    cfg.backup_root = backup_dir.clone();
    let sk = load_or_create_identity(&state_dir).expect("load key");

    let agent = tokio::spawn(async move {
        let _ = run_session_once(&cfg, &sk).await;
    });

    let mut online = false;
    for _ in 0..30 {
        let row =
            sqlx::query("SELECT status, agent_version, last_metrics_json FROM nodes WHERE id = ?")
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

    // 1. Observe RPC (`sys.snapshot`) succeeds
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
    let snap: RpcResponse =
        serde_json::from_slice(&snap_res.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert!(snap.ok);

    // 2. Destructive compose deploy on prod without approval_id -> blocked (428 APPROVAL_REQUIRED)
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
                        "method": "docker.compose_apply",
                        "idempotency_key": "dep-no-approval",
                        "params": { "project": "app", "compose_file": "/tmp/compose.yml" }
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(guard_res.status(), StatusCode::PRECONDITION_REQUIRED);
    let guard_body: RpcResponse =
        serde_json::from_slice(&guard_res.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(guard_body.error.unwrap().code, ErrorCode::ApprovalRequired);

    // 3. With approval_id -> reaches agent, still denied by missing Deploy capability!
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
                        "method": "docker.compose_apply",
                        "idempotency_key": "dep-with-approval",
                        "approval_id": "apr_2026_002",
                        "params": { "project": "app", "compose_file": "/tmp/compose.yml" }
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(cap_res.status(), StatusCode::OK);
    let cap_body: RpcResponse =
        serde_json::from_slice(&cap_res.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(cap_body.error.unwrap().code, ErrorCode::CapabilityDenied);

    // 4. Verified directory backup over WS RPC succeeds with gzip_verified + real archive
    let bak_res = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("/api/v1/nodes/{node_id}/rpc"))
                .header("authorization", format!("Bearer {ADMIN_TOKEN}"))
                .header("content-type", "application/json")
                .body(Body::from(
                    json!({
                        "method": "backup.run",
                        "idempotency_key": "bak-e2e-1",
                        "params": {
                            "engine": "directory",
                            "target": data_dir.to_string_lossy(),
                            "output_dir": backup_dir.to_string_lossy()
                        }
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(bak_res.status(), StatusCode::OK);
    let bak_body: RpcResponse =
        serde_json::from_slice(&bak_res.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert!(bak_body.ok, "backup e2e failed: {:?}", bak_body.error);
    let data = bak_body.data.unwrap();
    assert_eq!(data["gzip_verified"], true);
    assert!(PathBuf::from(data["archive_path"].as_str().unwrap()).exists());

    // 5. fw.allow_temp dry_run over WS renders nftables prerouting whitelist
    let fw_res = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("/api/v1/nodes/{node_id}/rpc"))
                .header("authorization", format!("Bearer {ADMIN_TOKEN}"))
                .header("content-type", "application/json")
                .body(Body::from(
                    json!({
                        "method": "fw.allow_temp",
                        "idempotency_key": "fw-dry-1",
                        "dry_run": true,
                        "params": {
                            "rule_name": "mysql_office",
                            "iface": "eth0",
                            "dest_ip": "146.190.102.140",
                            "port": 9999,
                            "source_ips": ["115.85.78.34", "203.153.107.146"],
                            "ttl_secs": 3600
                        }
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(fw_res.status(), StatusCode::OK);
    let fw_body: RpcResponse =
        serde_json::from_slice(&fw_res.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert!(fw_body.ok, "fw dry_run failed: {:?}", fw_body.error);
    assert!(
        fw_body.data.unwrap()["nft_rules"]
            .as_str()
            .unwrap()
            .contains("115.85.78.34, 203.153.107.146")
    );

    // 6. Prometheus /metrics requires auth and exports live node gauges
    let prom_unauth = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/metrics")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(prom_unauth.status(), StatusCode::UNAUTHORIZED);

    let prom_res = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/metrics")
                .header("authorization", format!("Bearer {ADMIN_TOKEN}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(prom_res.status(), StatusCode::OK);
    let prom_txt = String::from_utf8(
        prom_res
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .to_vec(),
    )
    .unwrap();
    assert!(prom_txt.contains("opsku_nodes_total{status=\"online\"} 1"));
    assert!(prom_txt.contains("opsku_node_memory_total_mb{node=\"nat-prod-1\",env=\"prod\"}"));

    // 7. Embedded single-binary UI serves 200 HTML
    let ui_res = app
        .clone()
        .oneshot(Request::builder().uri("/").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(ui_res.status(), StatusCode::OK);

    let audit_count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM audit_logs WHERE node_id = ?")
        .bind(node_id.to_string())
        .fetch_one(&db)
        .await
        .unwrap();
    assert!(audit_count >= 4);

    agent.abort();
    server.abort();
    let _ = std::fs::remove_dir_all(&work_dir);
}
