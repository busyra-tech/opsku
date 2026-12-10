use base64::{Engine as _, engine::general_purpose::STANDARD as B64};
use chrono::Utc;
use ed25519_dalek::SigningKey;
use opsku_agent::{AgentConfig, run_session_once};
use opsku_core::{AppState, build_router, init_db};
use opsku_protocol::Capability;
use sqlx::Row;
use std::time::Duration;
use uuid::Uuid;

#[tokio::test]
async fn agent_outbound_ws_authenticates_and_streams_hello_and_metrics() {
    let db = init_db("sqlite::memory:").await.expect("init db");
    let node_id = Uuid::new_v4();
    let sk = SigningKey::generate(&mut rand::rngs::OsRng);
    let pk_b64 = B64.encode(sk.verifying_key().to_bytes());

    sqlx::query(
        "INSERT INTO nodes (id, name, env, public_key_ed25519, status, created_at) VALUES (?, 'nat-vps-1', 'prod', ?, 'enrolled', ?)",
    )
    .bind(node_id.to_string())
    .bind(&pk_b64)
    .bind(Utc::now().to_rfc3339())
    .execute(&db)
    .await
    .expect("seed node");

    let app = build_router(AppState { db: db.clone() });
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = listener.local_addr().expect("addr");
    let server = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let cfg = AgentConfig {
        core_ws_url: format!("ws://{addr}/api/v1/agent/ws"),
        node_id,
        capabilities: vec![Capability::Observe],
        state_dir: std::env::temp_dir(),
        metrics_interval_secs: 1,
    };

    let agent = tokio::spawn(async move {
        let _ = run_session_once(&cfg, &sk).await;
    });

    let mut verified = false;
    for _ in 0..30 {
        let row = sqlx::query(
            "SELECT status, agent_version, last_metrics_json FROM nodes WHERE id = ?",
        )
        .bind(node_id.to_string())
        .fetch_one(&db)
        .await
        .expect("fetch node");
        let status: String = row.get("status");
        let ver: Option<String> = row.get("agent_version");
        let metrics: Option<String> = row.get("last_metrics_json");
        if status == "online" && ver.as_deref() == Some("0.1.0") && metrics.is_some() {
            verified = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }

    agent.abort();
    server.abort();
    assert!(verified, "agent failed to authenticate and report hello+metrics");
}
