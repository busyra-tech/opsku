pub mod config;

use axum::{
    Json, Router,
    extract::{
        State,
        ws::{Message, WebSocket, WebSocketUpgrade},
    },
    http::StatusCode,
    response::IntoResponse,
    routing::{get, post},
};
use base64::{Engine as _, engine::general_purpose::STANDARD as B64};
use chrono::Utc;
use ed25519_dalek::VerifyingKey;
use opsku_protocol::{
    AgentHello, AuthChallenge, AuthProve, EnrollRequest, EnrollResponse, Envelope, FrameKind,
    MAX_FRAME_BYTES, MetricsTick, generate_nonce_b64, sha256_hex, verify_challenge,
};
use serde_json::json;
use sqlx::{Row, SqlitePool};
use uuid::Uuid;

#[derive(Clone)]
pub struct AppState {
    pub db: SqlitePool,
}

pub async fn init_db(database_url: &str) -> Result<SqlitePool, sqlx::Error> {
    let pool = SqlitePool::connect(database_url).await?;
    sqlx::migrate!("./migrations").run(&pool).await?;
    Ok(pool)
}

pub fn build_router(state: AppState) -> Router {
    Router::new()
        .route("/api/v1/health", get(health))
        .route("/api/v1/agent/enroll", post(enroll_agent))
        .route("/api/v1/agent/ws", get(agent_ws))
        .with_state(state)
}

async fn health() -> impl IntoResponse {
    Json(json!({ "ok": true, "service": "opsku-core" }))
}

async fn enroll_agent(
    State(state): State<AppState>,
    Json(req): Json<EnrollRequest>,
) -> impl IntoResponse {
    let pk_bytes = match B64.decode(&req.public_key_b64) {
        Ok(b) if b.len() == 32 => b,
        _ => {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({ "error": "invalid ed25519 public key" })),
            );
        }
    };
    let pk_arr: [u8; 32] = match pk_bytes.try_into() {
        Ok(a) => a,
        Err(_) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({ "error": "invalid ed25519 public key" })),
            );
        }
    };
    if VerifyingKey::from_bytes(&pk_arr).is_err() {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "invalid ed25519 public key" })),
        );
    }

    let token_hash = sha256_hex(req.enrollment_token.as_bytes());
    let now_str = Utc::now().to_rfc3339();

    let mut tx = match state.db.begin().await {
        Ok(t) => t,
        Err(_) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "error": "db transaction failed" })),
            );
        }
    };

    let row = match sqlx::query(
        "SELECT id, node_id, expires_at, used_at FROM enrollment_tokens WHERE token_hash = ?",
    )
    .bind(&token_hash)
    .fetch_optional(&mut *tx)
    .await
    {
        Ok(Some(r)) => r,
        Ok(None) => {
            return (
                StatusCode::UNAUTHORIZED,
                Json(json!({ "error": "invalid enrollment token" })),
            );
        }
        Err(_) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "error": "db lookup failed" })),
            );
        }
    };

    let used_at: Option<String> = row.get("used_at");
    let expires_at: String = row.get("expires_at");
    if used_at.is_some() || expires_at < now_str {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({ "error": "enrollment token expired or already used" })),
        );
    }

    let token_id: String = row.get("id");
    let node_id_str: String = row.get("node_id");
    let node_id = match Uuid::parse_str(&node_id_str) {
        Ok(id) => id,
        Err(_) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "error": "corrupt node_id" })),
            );
        }
    };

    if sqlx::query("UPDATE enrollment_tokens SET used_at = ? WHERE id = ?")
        .bind(&now_str)
        .bind(&token_id)
        .execute(&mut *tx)
        .await
        .is_err()
    {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": "failed to consume token" })),
        );
    }

    if sqlx::query(
        "UPDATE nodes SET public_key_ed25519 = ?, agent_version = ?, status = 'enrolled', last_seen_at = ? WHERE id = ?",
    )
    .bind(&req.public_key_b64)
    .bind(&req.agent_version)
    .bind(&now_str)
    .bind(&node_id_str)
    .execute(&mut *tx)
    .await
    .is_err()
    {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": "failed to update node" })),
        );
    }

    let _ = sqlx::query(
        "INSERT INTO audit_logs (id, actor, node_id, action, metadata_json, created_at) VALUES (?, 'agent', ?, 'agent.enrolled', ?, ?)",
    )
    .bind(Uuid::new_v4().to_string())
    .bind(&node_id_str)
    .bind(json!({ "hostname": req.hostname, "os": req.os, "arch": req.arch }).to_string())
    .bind(&now_str)
    .execute(&mut *tx)
    .await;

    if tx.commit().await.is_err() {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": "commit failed" })),
        );
    }

    (
        StatusCode::OK,
        Json(serde_json::to_value(EnrollResponse { node_id }).expect("serialize")),
    )
}

async fn agent_ws(ws: WebSocketUpgrade, State(state): State<AppState>) -> impl IntoResponse {
    ws.max_message_size(MAX_FRAME_BYTES)
        .on_upgrade(move |socket| handle_agent_socket(socket, state))
}

async fn handle_agent_socket(mut socket: WebSocket, state: AppState) {
    let nonce_b64 = generate_nonce_b64();
    let server_time_unix = Utc::now().timestamp();
    let challenge_env = Envelope::new(
        FrameKind::Req,
        "auth.challenge",
        serde_json::to_value(AuthChallenge {
            nonce_b64: nonce_b64.clone(),
            server_time_unix,
        })
        .expect("serialize challenge"),
    );

    if socket
        .send(Message::Text(
            serde_json::to_string(&challenge_env)
                .expect("serialize")
                .into(),
        ))
        .await
        .is_err()
    {
        return;
    }

    let prove_msg = match socket.recv().await {
        Some(Ok(Message::Text(txt))) => txt,
        _ => return,
    };

    let prove_env: Envelope = match serde_json::from_str::<Envelope>(&prove_msg) {
        Ok(e) if e.msg_type == "auth.prove" => e,
        _ => return,
    };
    let prove: AuthProve = match serde_json::from_value(prove_env.payload) {
        Ok(p) => p,
        Err(_) => return,
    };

    let node_id_str = prove.node_id.to_string();
    let pk_b64: String = match sqlx::query_scalar(
        "SELECT public_key_ed25519 FROM nodes WHERE id = ? AND public_key_ed25519 IS NOT NULL",
    )
    .bind(&node_id_str)
    .fetch_optional(&state.db)
    .await
    {
        Ok(Some(pk)) => pk,
        _ => return,
    };

    if verify_challenge(
        &pk_b64,
        &nonce_b64,
        prove.node_id,
        server_time_unix,
        Utc::now().timestamp(),
        &prove.signature_b64,
    )
    .is_err()
    {
        return;
    }

    let _ = sqlx::query("UPDATE nodes SET status = 'online', last_seen_at = ? WHERE id = ?")
        .bind(Utc::now().to_rfc3339())
        .bind(&node_id_str)
        .execute(&state.db)
        .await;

    let ok_env = Envelope::new(FrameKind::Res, "auth.ok", json!({ "ok": true }));
    if socket
        .send(Message::Text(
            serde_json::to_string(&ok_env).expect("serialize").into(),
        ))
        .await
        .is_err()
    {
        return;
    }

    while let Some(Ok(msg)) = socket.recv().await {
        let Message::Text(txt) = msg else { continue };
        let Ok(env) = serde_json::from_str::<Envelope>(&txt) else {
            continue;
        };
        let now = Utc::now().to_rfc3339();
        match env.msg_type.as_str() {
            "agent.hello" => {
                if let Ok(hello) = serde_json::from_value::<AgentHello>(env.payload) {
                    let _ = sqlx::query(
                        "UPDATE nodes SET agent_version = ?, capabilities_json = ?, detected_modules_json = ?, last_seen_at = ? WHERE id = ?",
                    )
                    .bind(&hello.agent_version)
                    .bind(serde_json::to_string(&hello.capabilities).unwrap_or_default())
                    .bind(serde_json::to_string(&hello.detected_modules).unwrap_or_default())
                    .bind(&now)
                    .bind(&node_id_str)
                    .execute(&state.db)
                    .await;
                }
            }
            "metrics.tick" => {
                if let Ok(tick) = serde_json::from_value::<MetricsTick>(env.payload) {
                    let _ = sqlx::query(
                        "UPDATE nodes SET last_metrics_json = ?, last_seen_at = ? WHERE id = ?",
                    )
                    .bind(serde_json::to_string(&tick).unwrap_or_default())
                    .bind(&now)
                    .bind(&node_id_str)
                    .execute(&state.db)
                    .await;
                }
            }
            _ => {}
        }
    }

    let _ = sqlx::query("UPDATE nodes SET status = 'offline', last_seen_at = ? WHERE id = ?")
        .bind(Utc::now().to_rfc3339())
        .bind(&node_id_str)
        .execute(&state.db)
        .await;
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use axum::http::Request;
    use chrono::Duration;
    use ed25519_dalek::SigningKey;
    use http_body_util::BodyExt;
    use tower::ServiceExt;

    #[tokio::test]
    async fn single_use_enrollment_binds_ed25519_key_and_rejects_reuse() {
        let db = init_db("sqlite::memory:").await.expect("init db");
        let node_id = Uuid::new_v4();
        let raw_token = "tok_live_test_9999";
        let now = Utc::now();

        sqlx::query("INSERT INTO nodes (id, name, env, created_at) VALUES (?, 'vps-1', 'prod', ?)")
            .bind(node_id.to_string())
            .bind(now.to_rfc3339())
            .execute(&db)
            .await
            .expect("insert node");

        sqlx::query(
            "INSERT INTO enrollment_tokens (id, node_id, token_hash, expires_at) VALUES (?, ?, ?, ?)",
        )
        .bind(Uuid::new_v4().to_string())
        .bind(node_id.to_string())
        .bind(sha256_hex(raw_token.as_bytes()))
        .bind((now + Duration::minutes(10)).to_rfc3339())
        .execute(&db)
        .await
        .expect("insert token");

        let app = build_router(AppState { db: db.clone() });
        let sk = SigningKey::generate(&mut rand::rngs::OsRng);
        let pk_b64 = B64.encode(sk.verifying_key().to_bytes());
        let body = serde_json::to_string(&EnrollRequest {
            enrollment_token: raw_token.to_string(),
            public_key_b64: pk_b64.clone(),
            hostname: "vps-1".into(),
            os: "linux".into(),
            arch: "x86_64".into(),
            agent_version: "0.1.0".into(),
        })
        .expect("body");

        // First enroll succeeds
        let res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/agent/enroll")
                    .header("content-type", "application/json")
                    .body(Body::from(body.clone()))
                    .unwrap(),
            )
            .await
            .expect("response");
        assert_eq!(res.status(), StatusCode::OK);
        let bytes = res.into_body().collect().await.unwrap().to_bytes();
        let parsed: EnrollResponse = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(parsed.node_id, node_id);

        // Second use of the same token must be rejected
        let res2 = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/agent/enroll")
                    .header("content-type", "application/json")
                    .body(Body::from(body))
                    .unwrap(),
            )
            .await
            .expect("response 2");
        assert_eq!(res2.status(), StatusCode::UNAUTHORIZED);
    }
}
