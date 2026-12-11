use axum::body::Body;
use axum::http::{Request, StatusCode};
use http_body_util::BodyExt;
use opsku_agent::{enroll_with_core, load_or_create_identity, run_session_once};
use opsku_core::{AppState, build_router, build_router_with_base, init_db};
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
        if status == "online" && ver.as_deref() == Some("0.1.4") && metrics.is_some() {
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

#[tokio::test]
async fn pty_terminal_denied_without_shell_and_executes_when_opted_in() {
    use base64::{Engine as _, engine::general_purpose::STANDARD as B64};
    use futures_util::{SinkExt, StreamExt};
    use opsku_protocol::{Envelope, FrameKind, TermData};
    use tokio_tungstenite::{connect_async, tungstenite::Message};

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
                .body(Body::from(r#"{"name":"pty-node","env":"dev"}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    let created: serde_json::Value =
        serde_json::from_slice(&create_res.into_body().collect().await.unwrap().to_bytes())
            .unwrap();
    let node_id = Uuid::parse_str(created["node_id"].as_str().unwrap()).unwrap();
    let enroll_token = created["enrollment_token"].as_str().unwrap().to_string();

    // Also verify backup schedule API CRUD
    let sched_res = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/backups/schedules")
                .header("authorization", format!("Bearer {ADMIN_TOKEN}"))
                .header("content-type", "application/json")
                .body(Body::from(
                    json!({
                        "node_id": node_id,
                        "name": "nightly-dir",
                        "interval_secs": 86400,
                        "params": { "engine": "directory", "target": "/opt/app", "output_dir": "/var/backups/opsku" }
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(sched_res.status(), StatusCode::CREATED);

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let state_dir = std::env::temp_dir().join(format!("opsku-pty-{}", Uuid::new_v4()));
    let mut cfg = enroll_with_core(&format!("http://{addr}"), &enroll_token, &state_dir)
        .await
        .unwrap();
    cfg.metrics_interval_secs = 60;
    let sk = load_or_create_identity(&state_dir).unwrap();

    // Case 1: Default observe-only agent MUST deny PTY terminal
    let cfg_no_shell = cfg.clone();
    let sk1 = sk.clone();
    let agent1 = tokio::spawn(async move {
        let _ = run_session_once(&cfg_no_shell, &sk1).await;
    });
    tokio::time::sleep(Duration::from_millis(250)).await;

    let term_url = format!("ws://{addr}/api/v1/nodes/{node_id}/terminal?token={ADMIN_TOKEN}");
    let (mut ws1, _) = connect_async(&term_url).await.expect("connect term ws");
    let first = tokio::time::timeout(Duration::from_secs(3), ws1.next())
        .await
        .expect("timeout")
        .expect("frame")
        .expect("ok");
    if let Message::Text(txt) = first {
        let env: Envelope = serde_json::from_str(&txt).unwrap();
        assert_eq!(env.msg_type, "term.close");
        assert!(
            env.payload["reason"]
                .as_str()
                .unwrap()
                .contains("CAPABILITY_DENIED")
        );
    } else {
        panic!("expected text term.close frame");
    }
    agent1.abort();
    tokio::time::sleep(Duration::from_millis(150)).await;

    // Case 2: Agent with explicit Capability::Shell runs real PTY command over WS
    let mut cfg_shell = cfg;
    cfg_shell.capabilities = vec![Capability::Observe, Capability::Shell];
    let agent2 = tokio::spawn(async move {
        let _ = run_session_once(&cfg_shell, &sk).await;
    });
    tokio::time::sleep(Duration::from_millis(250)).await;

    let (mut ws2, _) = connect_async(&term_url).await.expect("connect term ws 2");
    let send_cmd = Envelope::new(
        FrameKind::Stream,
        "term.data",
        serde_json::to_value(TermData {
            channel_id: Uuid::nil(),
            data_b64: B64.encode(b"echo opsku-pty-verified\nexit\n"),
        })
        .unwrap(),
    );
    ws2.send(Message::Text(
        serde_json::to_string(&send_cmd).unwrap().into(),
    ))
    .await
    .unwrap();

    let mut combined = String::new();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while tokio::time::Instant::now() < deadline {
        if let Ok(Some(Ok(Message::Text(txt)))) =
            tokio::time::timeout(Duration::from_millis(500), ws2.next()).await
            && let Ok(env) = serde_json::from_str::<Envelope>(&txt)
            && env.msg_type == "term.data"
            && let Some(b64) = env.payload["data_b64"].as_str()
            && let Ok(bytes) = B64.decode(b64)
        {
            combined.push_str(&String::from_utf8_lossy(&bytes));
            if combined.contains("opsku-pty-verified") {
                break;
            }
        }
    }
    assert!(
        combined.contains("opsku-pty-verified"),
        "expected PTY output to contain marker, got: {combined:?}"
    );

    agent2.abort();
    server.abort();
    let _ = std::fs::remove_dir_all(&state_dir);
}

#[tokio::test]
async fn compose_lint_endpoint_and_logs_ws_auth_guard() {
    let db = init_db("sqlite::memory:").await.expect("init db");
    let app = build_router(AppState::new(db, ADMIN_TOKEN.into()));

    let res = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/compose/lint")
                .header("authorization", format!("Bearer {ADMIN_TOKEN}"))
                .header("content-type", "application/json")
                .body(Body::from(
                    json!({ "yaml": "services:\n  db:\n    ports:\n      - \"3306:3306\"\n" })
                        .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let body: serde_json::Value =
        serde_json::from_slice(&res.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(body["passed"], false);
    assert_eq!(body["error_count"], 1);

    let unauth_logs = app
        .oneshot(
            Request::builder()
                .uri(format!(
                    "/api/v1/nodes/{}/logs/ws?source=docker&target=mysql",
                    Uuid::new_v4()
                ))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(unauth_logs.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn base_path_serves_ui_health_and_auth_under_prefix() {
    let db = init_db("sqlite::memory:").await.expect("init db");
    let app = build_router_with_base(AppState::new(db, ADMIN_TOKEN.into()), "/opsku");

    for path in [
        "/opsku",
        "/opsku/",
        "/opsku/api/v1/health",
        "/api/v1/health",
    ] {
        let res = app
            .clone()
            .oneshot(Request::builder().uri(path).body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(
            res.status(),
            StatusCode::OK,
            "path {path} should return 200"
        );
    }

    let nodes_res = app
        .oneshot(
            Request::builder()
                .uri("/opsku/api/v1/nodes")
                .header("authorization", format!("Bearer {ADMIN_TOKEN}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(nodes_res.status(), StatusCode::OK);
}
