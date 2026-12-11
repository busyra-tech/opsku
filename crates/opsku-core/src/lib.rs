pub mod config;

use axum::{
    Json, Router,
    extract::{
        Path as AxumPath, Query, State,
        ws::{Message, WebSocket, WebSocketUpgrade},
    },
    http::{HeaderMap, StatusCode},
    response::{Html, IntoResponse},
    routing::{get, post},
};
use base64::{Engine as _, engine::general_purpose::STANDARD as B64};
use chrono::{Duration, Utc};
use ed25519_dalek::VerifyingKey;
use futures_util::{SinkExt, StreamExt};
use opsku_protocol::{
    AgentHello, AuthChallenge, AuthProve, EnrollRequest, EnrollResponse, Envelope, ErrorCode,
    FrameKind, LogsSubscribe, LogsUnsubscribe, MAX_FRAME_BYTES, MetricsTick, RpcRequest,
    RpcResponse, TermClose, TermOpen, generate_nonce_b64, is_destructive_rpc, is_valid_safe_name,
    lint_compose_yaml, sha256_hex, verify_challenge,
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sqlx::{Row, SqlitePool};
use std::{collections::HashMap, sync::Arc};
use subtle::ConstantTimeEq;
use tokio::sync::{RwLock, mpsc, oneshot};
use uuid::Uuid;

#[derive(Clone)]
pub struct AppState {
    pub db: SqlitePool,
    pub admin_token: String,
    pub hub: Arc<AgentHub>,
}

impl AppState {
    pub fn new(db: SqlitePool, admin_token: String) -> Self {
        Self {
            db,
            admin_token,
            hub: Arc::new(AgentHub::default()),
        }
    }
}

#[derive(Default)]
pub struct AgentHub {
    agents: RwLock<HashMap<Uuid, mpsc::Sender<Envelope>>>,
    pending: RwLock<HashMap<Uuid, oneshot::Sender<RpcResponse>>>,
    streams: RwLock<HashMap<Uuid, mpsc::Sender<Envelope>>>,
}

impl AgentHub {
    pub async fn register(&self, node_id: Uuid, tx: mpsc::Sender<Envelope>) {
        self.agents.write().await.insert(node_id, tx);
    }

    pub async fn unregister(&self, node_id: Uuid) {
        self.agents.write().await.remove(&node_id);
    }

    pub async fn resolve_rpc(&self, req_id: Uuid, resp: RpcResponse) {
        if let Some(tx) = self.pending.write().await.remove(&req_id) {
            let _ = tx.send(resp);
        }
    }

    pub async fn send_to_agent(&self, node_id: Uuid, env: Envelope) -> Result<(), &'static str> {
        let sender = self
            .agents
            .read()
            .await
            .get(&node_id)
            .cloned()
            .ok_or("agent offline")?;
        sender.send(env).await.map_err(|_| "agent channel closed")
    }

    pub async fn register_stream(&self, channel_id: Uuid, tx: mpsc::Sender<Envelope>) {
        self.streams.write().await.insert(channel_id, tx);
    }

    pub async fn unregister_stream(&self, channel_id: Uuid) {
        self.streams.write().await.remove(&channel_id);
    }

    pub async fn forward_stream_from_agent(&self, env: Envelope) {
        if let Some(ch_str) = env.payload.get("channel_id").and_then(|v| v.as_str())
            && let Ok(ch_id) = Uuid::parse_str(ch_str)
            && let Some(tx) = self.streams.read().await.get(&ch_id).cloned()
        {
            let _ = tx.send(env).await;
        }
    }

    pub async fn call_rpc(
        &self,
        node_id: Uuid,
        method: &str,
        req: RpcRequest,
    ) -> Result<RpcResponse, (StatusCode, RpcResponse)> {
        let sender = self
            .agents
            .read()
            .await
            .get(&node_id)
            .cloned()
            .ok_or_else(|| {
                (
                    StatusCode::SERVICE_UNAVAILABLE,
                    RpcResponse::failure(
                        ErrorCode::ModuleUnavailable,
                        "agent is currently offline",
                        true,
                    ),
                )
            })?;

        let timeout_ms = req.timeout_ms.clamp(1_000, 60_000);
        let env = Envelope::new(
            FrameKind::Req,
            method,
            serde_json::to_value(&req).expect("serialize rpc req"),
        );
        let req_id = env.id;
        let (tx, rx) = oneshot::channel();
        self.pending.write().await.insert(req_id, tx);

        if sender.send(env).await.is_err() {
            self.pending.write().await.remove(&req_id);
            return Err((
                StatusCode::SERVICE_UNAVAILABLE,
                RpcResponse::failure(ErrorCode::ModuleUnavailable, "agent channel closed", true),
            ));
        }

        match tokio::time::timeout(std::time::Duration::from_millis(timeout_ms), rx).await {
            Ok(Ok(resp)) => Ok(resp),
            Ok(Err(_)) => Err((
                StatusCode::BAD_GATEWAY,
                RpcResponse::failure(
                    ErrorCode::InternalError,
                    "agent disconnected mid-call",
                    true,
                ),
            )),
            Err(_) => {
                self.pending.write().await.remove(&req_id);
                Err((
                    StatusCode::GATEWAY_TIMEOUT,
                    RpcResponse::failure(
                        ErrorCode::ExecutionTimeout,
                        format!("rpc timed out after {timeout_ms}ms"),
                        true,
                    ),
                ))
            }
        }
    }
}

pub async fn init_db(database_url: &str) -> Result<SqlitePool, sqlx::Error> {
    let pool = SqlitePool::connect(database_url).await?;
    sqlx::migrate!("./migrations").run(&pool).await?;
    Ok(pool)
}

fn core_routes(state: AppState) -> Router {
    Router::new()
        .route("/", get(index_ui))
        .route("/metrics", get(prometheus_metrics))
        .route("/api/v1/health", get(health))
        .route("/api/v1/agent/enroll", post(enroll_agent))
        .route("/api/v1/agent/ws", get(agent_ws))
        .route("/api/v1/nodes", get(list_nodes).post(create_node))
        .route("/api/v1/nodes/{id}/rpc", post(dispatch_node_rpc))
        .route("/api/v1/nodes/{id}/terminal", get(node_terminal_ws))
        .route("/api/v1/nodes/{id}/logs/ws", get(node_logs_ws))
        .route("/api/v1/compose/lint", post(lint_compose_endpoint))
        .route(
            "/api/v1/backups/schedules",
            get(list_backup_schedules).post(create_backup_schedule),
        )
        .with_state(state)
}

pub fn build_router(state: AppState) -> Router {
    build_router_with_base(state, "")
}

pub fn build_router_with_base(state: AppState, base_path: &str) -> Router {
    let trimmed = base_path.trim().trim_matches('/');
    let root = core_routes(state.clone());
    if trimmed.is_empty() {
        return root;
    }
    let prefix = format!("/{trimmed}");
    let slash_prefix = format!("{prefix}/");
    root.nest(&prefix, core_routes(state))
        .route(&slash_prefix, get(index_ui))
}

fn check_admin_auth(headers: &HeaderMap, expected: &str) -> bool {
    let Some(val) = headers.get("authorization").and_then(|v| v.to_str().ok()) else {
        return false;
    };
    let Some(token) = val.strip_prefix("Bearer ") else {
        return false;
    };
    token.as_bytes().ct_eq(expected.as_bytes()).into()
}

async fn index_ui() -> Html<&'static str> {
    Html(include_str!("ui.html"))
}

fn prom_escape(s: &str) -> String {
    s.replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('\n', "")
}

async fn prometheus_metrics(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> impl IntoResponse {
    if !check_admin_auth(&headers, &state.admin_token) {
        return (
            StatusCode::UNAUTHORIZED,
            [("content-type", "text/plain; charset=utf-8")],
            "unauthorized\n".to_string(),
        );
    }

    let mut out = String::new();
    out.push_str("# HELP opsku_nodes_total Registered nodes by status\n");
    out.push_str("# TYPE opsku_nodes_total gauge\n");

    let node_rows =
        sqlx::query("SELECT name, env, status, last_metrics_json FROM nodes ORDER BY name ASC")
            .fetch_all(&state.db)
            .await
            .unwrap_or_default();

    let mut by_status: HashMap<String, usize> = HashMap::new();
    let mut node_gauges = String::new();
    for r in &node_rows {
        let status: String = r.get("status");
        *by_status.entry(status).or_default() += 1;
        let name = prom_escape(r.get("name"));
        let env = prom_escape(r.get("env"));
        if let Some(raw) = r.get::<Option<String>, _>("last_metrics_json")
            && let Ok(m) = serde_json::from_str::<MetricsTick>(&raw)
        {
            node_gauges.push_str(&format!(
                "opsku_node_cpu_percent{{node=\"{name}\",env=\"{env}\"}} {:.2}\n",
                m.cpu_pct
            ));
            node_gauges.push_str(&format!(
                "opsku_node_memory_used_mb{{node=\"{name}\",env=\"{env}\"}} {}\n",
                m.mem_used_mb
            ));
            node_gauges.push_str(&format!(
                "opsku_node_memory_total_mb{{node=\"{name}\",env=\"{env}\"}} {}\n",
                m.mem_total_mb
            ));
            node_gauges.push_str(&format!(
                "opsku_node_uptime_seconds{{node=\"{name}\",env=\"{env}\"}} {}\n",
                m.uptime_sec
            ));
        }
    }
    for (st, count) in by_status {
        out.push_str(&format!(
            "opsku_nodes_total{{status=\"{}\"}} {count}\n",
            prom_escape(&st)
        ));
    }
    if !node_gauges.is_empty() {
        out.push_str("# TYPE opsku_node_cpu_percent gauge\n");
        out.push_str("# TYPE opsku_node_memory_used_mb gauge\n");
        out.push_str("# TYPE opsku_node_memory_total_mb gauge\n");
        out.push_str("# TYPE opsku_node_uptime_seconds gauge\n");
        out.push_str(&node_gauges);
    }

    let op_rows = sqlx::query("SELECT status, COUNT(*) AS cnt FROM operations GROUP BY status")
        .fetch_all(&state.db)
        .await
        .unwrap_or_default();
    out.push_str("# TYPE opsku_operations_total counter\n");
    for r in op_rows {
        let st: String = r.get("status");
        let cnt: i64 = r.get("cnt");
        out.push_str(&format!(
            "opsku_operations_total{{status=\"{}\"}} {cnt}\n",
            prom_escape(&st)
        ));
    }

    (
        StatusCode::OK,
        [("content-type", "text/plain; version=0.0.4; charset=utf-8")],
        out,
    )
}

async fn health() -> impl IntoResponse {
    Json(json!({ "ok": true, "service": "opsku-core" }))
}

#[derive(Debug, Deserialize)]
struct CreateNodeRequest {
    name: String,
    #[serde(default = "default_env")]
    env: String,
}

fn default_env() -> String {
    "dev".to_string()
}

#[derive(Debug, Serialize)]
struct CreateNodeResponse {
    node_id: Uuid,
    enrollment_token: String,
    expires_at: String,
}

async fn create_node(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<CreateNodeRequest>,
) -> impl IntoResponse {
    if !check_admin_auth(&headers, &state.admin_token) {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({ "error": "unauthorized" })),
        );
    }
    if req.name.trim().is_empty() || !matches!(req.env.as_str(), "dev" | "staging" | "prod") {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "invalid name or env (dev|staging|prod)" })),
        );
    }

    let node_id = Uuid::new_v4();
    let now = Utc::now();
    let expires_at = (now + Duration::minutes(10)).to_rfc3339();
    let raw_token = format!(
        "opsku_enr_{}",
        generate_nonce_b64().replace(['+', '/', '='], "")
    );
    let token_hash = sha256_hex(raw_token.as_bytes());

    let mut tx = match state.db.begin().await {
        Ok(t) => t,
        Err(_) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "error": "db transaction failed" })),
            );
        }
    };

    if sqlx::query("INSERT INTO nodes (id, name, env, created_at) VALUES (?, ?, ?, ?)")
        .bind(node_id.to_string())
        .bind(req.name.trim())
        .bind(&req.env)
        .bind(now.to_rfc3339())
        .execute(&mut *tx)
        .await
        .is_err()
    {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": "failed to create node" })),
        );
    }

    if sqlx::query(
        "INSERT INTO enrollment_tokens (id, node_id, token_hash, expires_at) VALUES (?, ?, ?, ?)",
    )
    .bind(Uuid::new_v4().to_string())
    .bind(node_id.to_string())
    .bind(&token_hash)
    .bind(&expires_at)
    .execute(&mut *tx)
    .await
    .is_err()
    {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": "failed to issue token" })),
        );
    }

    if tx.commit().await.is_err() {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": "commit failed" })),
        );
    }

    (
        StatusCode::CREATED,
        Json(
            serde_json::to_value(CreateNodeResponse {
                node_id,
                enrollment_token: raw_token,
                expires_at,
            })
            .expect("serialize"),
        ),
    )
}

async fn list_nodes(State(state): State<AppState>, headers: HeaderMap) -> impl IntoResponse {
    if !check_admin_auth(&headers, &state.admin_token) {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({ "error": "unauthorized" })),
        );
    }

    let rows = match sqlx::query(
        "SELECT id, name, env, capabilities_json, detected_modules_json, agent_version, status, last_seen_at, last_metrics_json FROM nodes ORDER BY created_at DESC",
    )
    .fetch_all(&state.db)
    .await
    {
        Ok(r) => r,
        Err(_) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "error": "db query failed" })),
            );
        }
    };

    let items: Vec<serde_json::Value> = rows
        .into_iter()
        .map(|r| {
            let caps: serde_json::Value =
                serde_json::from_str(r.get("capabilities_json")).unwrap_or(json!([]));
            let mods: serde_json::Value =
                serde_json::from_str(r.get("detected_modules_json")).unwrap_or(json!([]));
            let metrics: Option<serde_json::Value> = r
                .get::<Option<String>, _>("last_metrics_json")
                .and_then(|s| serde_json::from_str(&s).ok());
            json!({
                "id": r.get::<String, _>("id"),
                "name": r.get::<String, _>("name"),
                "env": r.get::<String, _>("env"),
                "capabilities": caps,
                "detected_modules": mods,
                "agent_version": r.get::<Option<String>, _>("agent_version"),
                "status": r.get::<String, _>("status"),
                "last_seen_at": r.get::<Option<String>, _>("last_seen_at"),
                "last_metrics": metrics,
            })
        })
        .collect();

    (StatusCode::OK, Json(json!({ "nodes": items })))
}

#[derive(Debug, Deserialize)]
struct DispatchRpcBody {
    method: String,
    #[serde(default)]
    idempotency_key: Option<String>,
    #[serde(default = "default_actor")]
    actor: String,
    #[serde(default)]
    dry_run: bool,
    #[serde(default)]
    approval_id: Option<String>,
    #[serde(default = "default_timeout_ms")]
    timeout_ms: u64,
    #[serde(default)]
    params: serde_json::Value,
}

fn default_actor() -> String {
    "admin".to_string()
}

fn default_timeout_ms() -> u64 {
    15_000
}

async fn dispatch_node_rpc(
    State(state): State<AppState>,
    headers: HeaderMap,
    AxumPath(node_id): AxumPath<Uuid>,
    Json(body): Json<DispatchRpcBody>,
) -> impl IntoResponse {
    if !check_admin_auth(&headers, &state.admin_token) {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({ "error": "unauthorized" })),
        );
    }

    let node_id_str = node_id.to_string();
    let env: String = match sqlx::query_scalar("SELECT env FROM nodes WHERE id = ?")
        .bind(&node_id_str)
        .fetch_optional(&state.db)
        .await
    {
        Ok(Some(e)) => e,
        Ok(None) => {
            return (
                StatusCode::NOT_FOUND,
                Json(json!({ "error": "node not found" })),
            );
        }
        Err(_) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "error": "db lookup failed" })),
            );
        }
    };

    // Prod guardrail: destructive mutations on env=prod require explicit approval_id unless dry_run=true.
    if env == "prod"
        && !body.dry_run
        && is_destructive_rpc(&body.method, &body.params)
        && body
            .approval_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .is_none()
    {
        return (
            StatusCode::PRECONDITION_REQUIRED,
            Json(
                serde_json::to_value(RpcResponse::failure(
                    ErrorCode::ApprovalRequired,
                    "destructive RPC on prod node requires approval_id (or dry_run=true)",
                    false,
                ))
                .expect("serialize"),
            ),
        );
    }

    let idempotency_key = body
        .idempotency_key
        .unwrap_or_else(|| Uuid::new_v4().to_string());
    let op_id = Uuid::new_v4().to_string();
    let now = Utc::now().to_rfc3339();

    if sqlx::query(
        "INSERT INTO operations (id, node_id, actor, method, idempotency_key, dry_run, approval_id, status, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, 'running', ?)",
    )
    .bind(&op_id)
    .bind(&node_id_str)
    .bind(&body.actor)
    .bind(&body.method)
    .bind(&idempotency_key)
    .bind(if body.dry_run { 1i64 } else { 0i64 })
    .bind(&body.approval_id)
    .bind(&now)
    .execute(&state.db)
    .await
    .is_err()
    {
        return (
            StatusCode::CONFLICT,
            Json(json!({ "error": "duplicate idempotency_key or operation insert failed" })),
        );
    }

    let rpc_req = RpcRequest {
        idempotency_key: idempotency_key.clone(),
        actor: body.actor.clone(),
        timeout_ms: body.timeout_ms,
        dry_run: body.dry_run,
        approval_id: body.approval_id.clone(),
        params: body.params.clone(),
    };

    let (status, resp) = match state.hub.call_rpc(node_id, &body.method, rpc_req).await {
        Ok(r) => (StatusCode::OK, r),
        Err((code, r)) => (code, r),
    };

    let op_status = if resp.ok { "succeeded" } else { "failed" };
    let finished = Utc::now().to_rfc3339();
    let result_json = serde_json::to_string(&resp).unwrap_or_default();

    let _ = sqlx::query(
        "UPDATE operations SET status = ?, result_json = ?, finished_at = ? WHERE id = ?",
    )
    .bind(op_status)
    .bind(&result_json)
    .bind(&finished)
    .bind(&op_id)
    .execute(&state.db)
    .await;

    let _ = sqlx::query(
        "INSERT INTO audit_logs (id, actor, node_id, action, metadata_json, created_at) VALUES (?, ?, ?, ?, ?, ?)",
    )
    .bind(Uuid::new_v4().to_string())
    .bind(&body.actor)
    .bind(&node_id_str)
    .bind(format!("rpc.{}", body.method))
    .bind(
        json!({
            "op_id": op_id,
            "idempotency_key": idempotency_key,
            "dry_run": body.dry_run,
            "ok": resp.ok,
        })
        .to_string(),
    )
    .bind(&finished)
    .execute(&state.db)
    .await;

    (status, Json(serde_json::to_value(resp).expect("serialize")))
}

#[derive(Debug, Deserialize)]
struct TokenQuery {
    token: Option<String>,
}

async fn node_terminal_ws(
    State(state): State<AppState>,
    AxumPath(node_id): AxumPath<Uuid>,
    headers: HeaderMap,
    Query(q): Query<TokenQuery>,
    ws: Result<WebSocketUpgrade, axum::extract::ws::rejection::WebSocketUpgradeRejection>,
) -> impl IntoResponse {
    let authed = check_admin_auth(&headers, &state.admin_token)
        || q.token
            .as_deref()
            .is_some_and(|t| bool::from(t.as_bytes().ct_eq(state.admin_token.as_bytes())));
    if !authed {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    let Ok(ws) = ws else {
        return StatusCode::UPGRADE_REQUIRED.into_response();
    };
    ws.max_message_size(MAX_FRAME_BYTES)
        .on_upgrade(move |socket| handle_terminal_bridge(socket, state, node_id))
}

async fn handle_terminal_bridge(socket: WebSocket, state: AppState, node_id: Uuid) {
    let channel_id = Uuid::new_v4();
    let (mut client_tx, mut client_rx) = socket.split();
    let (agent_to_client_tx, mut agent_to_client_rx) = mpsc::channel::<Envelope>(128);
    state
        .hub
        .register_stream(channel_id, agent_to_client_tx)
        .await;

    let open_env = Envelope::new(
        FrameKind::Stream,
        "term.open",
        serde_json::to_value(TermOpen {
            channel_id,
            cols: 80,
            rows: 24,
        })
        .expect("serialize term.open"),
    );
    if state.hub.send_to_agent(node_id, open_env).await.is_err() {
        let _ = client_tx
            .send(Message::Text(
                serde_json::to_string(&Envelope::new(
                    FrameKind::Stream,
                    "term.close",
                    serde_json::to_value(TermClose {
                        channel_id,
                        reason: Some("agent offline".into()),
                    })
                    .unwrap_or_default(),
                ))
                .unwrap_or_default()
                .into(),
            ))
            .await;
        state.hub.unregister_stream(channel_id).await;
        return;
    }

    let writer = tokio::spawn(async move {
        while let Some(env) = agent_to_client_rx.recv().await {
            let txt = serde_json::to_string(&env).unwrap_or_default();
            if client_tx.send(Message::Text(txt.into())).await.is_err() {
                break;
            }
            if env.msg_type == "term.close" {
                break;
            }
        }
    });

    while let Some(Ok(msg)) = client_rx.next().await {
        let Message::Text(txt) = msg else { continue };
        let Ok(mut env) = serde_json::from_str::<Envelope>(&txt) else {
            continue;
        };
        if env.kind != FrameKind::Stream {
            continue;
        }
        // Always stamp server-assigned channel_id so client cannot hijack another stream.
        if let Some(obj) = env.payload.as_object_mut() {
            obj.insert("channel_id".into(), json!(channel_id));
        }
        if state.hub.send_to_agent(node_id, env).await.is_err() {
            break;
        }
    }

    let _ = state
        .hub
        .send_to_agent(
            node_id,
            Envelope::new(
                FrameKind::Stream,
                "term.close",
                serde_json::to_value(TermClose {
                    channel_id,
                    reason: Some("client disconnected".into()),
                })
                .unwrap_or_default(),
            ),
        )
        .await;
    writer.abort();
    state.hub.unregister_stream(channel_id).await;
}

#[derive(Debug, Deserialize)]
struct LintComposeBody {
    yaml: String,
}

async fn lint_compose_endpoint(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<LintComposeBody>,
) -> impl IntoResponse {
    if !check_admin_auth(&headers, &state.admin_token) {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({ "error": "unauthorized" })),
        );
    }
    let report = lint_compose_yaml(&body.yaml);
    (
        StatusCode::OK,
        Json(serde_json::to_value(report).unwrap_or_default()),
    )
}

#[derive(Debug, Deserialize)]
struct LogsWsQuery {
    token: Option<String>,
    source: String,
    target: String,
    #[serde(default = "default_ws_tail")]
    tail: u32,
}

fn default_ws_tail() -> u32 {
    100
}

async fn node_logs_ws(
    State(state): State<AppState>,
    AxumPath(node_id): AxumPath<Uuid>,
    headers: HeaderMap,
    Query(q): Query<LogsWsQuery>,
    ws: Result<WebSocketUpgrade, axum::extract::ws::rejection::WebSocketUpgradeRejection>,
) -> impl IntoResponse {
    let authed = check_admin_auth(&headers, &state.admin_token)
        || q.token
            .as_deref()
            .is_some_and(|t| bool::from(t.as_bytes().ct_eq(state.admin_token.as_bytes())));
    if !authed {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    if !matches!(q.source.as_str(), "docker" | "systemd") || !is_valid_safe_name(&q.target) {
        return StatusCode::BAD_REQUEST.into_response();
    }
    let Ok(ws) = ws else {
        return StatusCode::UPGRADE_REQUIRED.into_response();
    };
    ws.max_message_size(MAX_FRAME_BYTES)
        .on_upgrade(move |socket| {
            handle_logs_bridge(socket, state, node_id, q.source, q.target, q.tail)
        })
}

async fn handle_logs_bridge(
    socket: WebSocket,
    state: AppState,
    node_id: Uuid,
    source: String,
    target: String,
    tail: u32,
) {
    let channel_id = Uuid::new_v4();
    let (mut client_tx, mut client_rx) = socket.split();
    let (agent_to_client_tx, mut agent_to_client_rx) = mpsc::channel::<Envelope>(128);
    state
        .hub
        .register_stream(channel_id, agent_to_client_tx)
        .await;

    let sub_env = Envelope::new(
        FrameKind::Stream,
        "logs.subscribe",
        serde_json::to_value(LogsSubscribe {
            channel_id,
            source,
            target,
            tail,
        })
        .unwrap_or_default(),
    );
    if state.hub.send_to_agent(node_id, sub_env).await.is_err() {
        state.hub.unregister_stream(channel_id).await;
        return;
    }

    let writer = tokio::spawn(async move {
        while let Some(env) = agent_to_client_rx.recv().await {
            let txt = serde_json::to_string(&env).unwrap_or_default();
            if client_tx.send(Message::Text(txt.into())).await.is_err() {
                break;
            }
        }
    });

    while let Some(Ok(msg)) = client_rx.next().await {
        if matches!(msg, Message::Close(_)) {
            break;
        }
    }

    let _ = state
        .hub
        .send_to_agent(
            node_id,
            Envelope::new(
                FrameKind::Stream,
                "logs.unsubscribe",
                serde_json::to_value(LogsUnsubscribe { channel_id }).unwrap_or_default(),
            ),
        )
        .await;
    writer.abort();
    state.hub.unregister_stream(channel_id).await;
}

#[derive(Debug, Deserialize)]
struct CreateBackupScheduleBody {
    node_id: Uuid,
    name: String,
    interval_secs: i64,
    params: serde_json::Value,
}

async fn create_backup_schedule(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<CreateBackupScheduleBody>,
) -> impl IntoResponse {
    if !check_admin_auth(&headers, &state.admin_token) {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({ "error": "unauthorized" })),
        );
    }
    if body.name.trim().is_empty() || body.interval_secs < 300 {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "name required and interval_secs must be >= 300" })),
        );
    }
    let id = Uuid::new_v4().to_string();
    let now = Utc::now();
    let next_run = (now + Duration::seconds(body.interval_secs)).to_rfc3339();
    if sqlx::query(
        "INSERT INTO backup_schedules (id, node_id, name, interval_secs, params_json, enabled, next_run_at, created_at) VALUES (?, ?, ?, ?, ?, 1, ?, ?)",
    )
    .bind(&id)
    .bind(body.node_id.to_string())
    .bind(body.name.trim())
    .bind(body.interval_secs)
    .bind(body.params.to_string())
    .bind(&next_run)
    .bind(now.to_rfc3339())
    .execute(&state.db)
    .await
    .is_err()
    {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "failed creating backup schedule (verify node_id)" })),
        );
    }
    (
        StatusCode::CREATED,
        Json(json!({ "id": id, "next_run_at": next_run })),
    )
}

async fn list_backup_schedules(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> impl IntoResponse {
    if !check_admin_auth(&headers, &state.admin_token) {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({ "error": "unauthorized" })),
        );
    }
    let rows = sqlx::query(
        "SELECT id, node_id, name, interval_secs, params_json, enabled, last_run_at, last_status, next_run_at FROM backup_schedules ORDER BY created_at DESC",
    )
    .fetch_all(&state.db)
    .await
    .unwrap_or_default();
    let items: Vec<serde_json::Value> = rows
        .into_iter()
        .map(|r| {
            json!({
                "id": r.get::<String, _>("id"),
                "node_id": r.get::<String, _>("node_id"),
                "name": r.get::<String, _>("name"),
                "interval_secs": r.get::<i64, _>("interval_secs"),
                "params": serde_json::from_str::<serde_json::Value>(r.get("params_json")).unwrap_or(json!({})),
                "enabled": r.get::<i64, _>("enabled") == 1,
                "last_run_at": r.get::<Option<String>, _>("last_run_at"),
                "last_status": r.get::<Option<String>, _>("last_status"),
                "next_run_at": r.get::<String, _>("next_run_at"),
            })
        })
        .collect();
    (StatusCode::OK, Json(json!({ "schedules": items })))
}

pub fn spawn_backup_scheduler(state: AppState) {
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(std::time::Duration::from_secs(30));
        loop {
            tick.tick().await;
            let now_str = Utc::now().to_rfc3339();
            let due = sqlx::query(
                "SELECT id, node_id, interval_secs, params_json FROM backup_schedules WHERE enabled = 1 AND next_run_at <= ?",
            )
            .bind(&now_str)
            .fetch_all(&state.db)
            .await
            .unwrap_or_default();

            for r in due {
                let id: String = r.get("id");
                let node_str: String = r.get("node_id");
                let interval_secs: i64 = r.get("interval_secs");
                let params: serde_json::Value =
                    serde_json::from_str(r.get("params_json")).unwrap_or(json!({}));
                let Ok(node_id) = Uuid::parse_str(&node_str) else {
                    continue;
                };
                let req = RpcRequest {
                    idempotency_key: format!("sched-{id}-{}", Utc::now().timestamp()),
                    actor: "scheduler".into(),
                    timeout_ms: 55_000,
                    dry_run: false,
                    approval_id: None,
                    params,
                };
                let status = match state.hub.call_rpc(node_id, "backup.run", req).await {
                    Ok(resp) if resp.ok => "succeeded",
                    _ => "failed",
                };
                let next_run =
                    (Utc::now() + Duration::seconds(interval_secs.max(300))).to_rfc3339();
                let _ = sqlx::query(
                    "UPDATE backup_schedules SET last_run_at = ?, last_status = ?, next_run_at = ? WHERE id = ?",
                )
                .bind(Utc::now().to_rfc3339())
                .bind(status)
                .bind(&next_run)
                .bind(&id)
                .execute(&state.db)
                .await;
            }
        }
    });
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

async fn handle_agent_socket(socket: WebSocket, state: AppState) {
    let (mut ws_tx, mut ws_rx) = socket.split();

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

    if ws_tx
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

    let prove_msg = match ws_rx.next().await {
        Some(Ok(Message::Text(txt))) => txt,
        _ => return,
    };

    let prove_env = match serde_json::from_str::<Envelope>(&prove_msg) {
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
    if ws_tx
        .send(Message::Text(
            serde_json::to_string(&ok_env).expect("serialize").into(),
        ))
        .await
        .is_err()
    {
        return;
    }

    let (out_tx, mut out_rx) = mpsc::channel::<Envelope>(64);
    state.hub.register(prove.node_id, out_tx).await;

    let writer = tokio::spawn(async move {
        while let Some(env) = out_rx.recv().await {
            let txt = serde_json::to_string(&env).expect("serialize outbound");
            if ws_tx.send(Message::Text(txt.into())).await.is_err() {
                break;
            }
        }
    });

    while let Some(Ok(msg)) = ws_rx.next().await {
        let Message::Text(txt) = msg else { continue };
        let Ok(env) = serde_json::from_str::<Envelope>(&txt) else {
            continue;
        };
        let now = Utc::now().to_rfc3339();
        match env.kind {
            FrameKind::Event => match env.msg_type.as_str() {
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
            },
            FrameKind::Res => {
                if let Ok(resp) = serde_json::from_value::<RpcResponse>(env.payload) {
                    state.hub.resolve_rpc(env.id, resp).await;
                }
            }
            FrameKind::Stream => {
                state.hub.forward_stream_from_agent(env).await;
            }
            _ => {}
        }
    }

    writer.abort();
    state.hub.unregister(prove.node_id).await;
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
    use ed25519_dalek::SigningKey;
    use http_body_util::BodyExt;
    use tower::ServiceExt;

    #[tokio::test]
    async fn single_use_enrollment_binds_ed25519_key_and_rejects_reuse() {
        let db = init_db("sqlite::memory:").await.expect("init db");
        let app = build_router(AppState::new(db, "adm_9xP2mV7qR4tN8wK1zB6cF3yH".into()));

        // Create node via admin endpoint
        let create_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/nodes")
                    .header("authorization", "Bearer adm_9xP2mV7qR4tN8wK1zB6cF3yH")
                    .header("content-type", "application/json")
                    .body(Body::from(r#"{"name":"vps-1","env":"prod"}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(create_res.status(), StatusCode::CREATED);
        let created: serde_json::Value =
            serde_json::from_slice(&create_res.into_body().collect().await.unwrap().to_bytes())
                .unwrap();
        let node_id = Uuid::parse_str(created["node_id"].as_str().unwrap()).unwrap();
        let raw_token = created["enrollment_token"].as_str().unwrap().to_string();

        let sk = SigningKey::generate(&mut rand::rngs::OsRng);
        let pk_b64 = B64.encode(sk.verifying_key().to_bytes());
        let body = serde_json::to_string(&EnrollRequest {
            enrollment_token: raw_token,
            public_key_b64: pk_b64,
            hostname: "vps-1".into(),
            os: "linux".into(),
            arch: "x86_64".into(),
            agent_version: "0.1.0".into(),
        })
        .unwrap();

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
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let parsed: EnrollResponse =
            serde_json::from_slice(&res.into_body().collect().await.unwrap().to_bytes()).unwrap();
        assert_eq!(parsed.node_id, node_id);

        // Reuse rejected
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
            .unwrap();
        assert_eq!(res2.status(), StatusCode::UNAUTHORIZED);
    }
}
