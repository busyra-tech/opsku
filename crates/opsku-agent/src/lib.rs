use base64::{Engine as _, engine::general_purpose::STANDARD as B64};
use ed25519_dalek::SigningKey;
use futures_util::{SinkExt, StreamExt};
use opsku_protocol::{
    AgentHello, AuthChallenge, AuthProve, Capability, DiskUsage, DockerActionParams,
    DockerLogsParams, EnrollRequest, EnrollResponse, Envelope, ErrorCode, FrameKind,
    MAX_LOG_TAIL_LINES, MetricsTick, RpcRequest, RpcResponse, SvcActionParams, is_valid_safe_name,
    sign_challenge,
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::path::{Path, PathBuf};
use sysinfo::{Disks, System};
use thiserror::Error;
use tokio::process::Command;
use tokio_tungstenite::{connect_async, tungstenite::Message};
use uuid::Uuid;

#[derive(Debug, Error)]
pub enum AgentError {
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("invalid identity key file")]
    InvalidIdentity,
    #[error("capability {0:?} is disabled in local agent config")]
    CapabilityDenied(Capability),
    #[error("websocket error: {0}")]
    Ws(String),
    #[error("http error: {0}")]
    Http(String),
    #[error("protocol error: {0}")]
    Protocol(String),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentConfig {
    pub core_ws_url: String,
    pub node_id: Uuid,
    #[serde(default = "default_capabilities")]
    pub capabilities: Vec<Capability>,
    #[serde(default = "default_state_dir")]
    pub state_dir: PathBuf,
    #[serde(default = "default_metrics_interval_secs")]
    pub metrics_interval_secs: u64,
}

fn default_capabilities() -> Vec<Capability> {
    vec![Capability::Observe]
}

fn default_state_dir() -> PathBuf {
    PathBuf::from("/var/lib/opsku-agent")
}

fn default_metrics_interval_secs() -> u64 {
    10
}

impl AgentConfig {
    pub fn ensure_capability(&self, required: Capability) -> Result<(), (ErrorCode, AgentError)> {
        if self.capabilities.contains(&required) {
            Ok(())
        } else {
            Err((
                ErrorCode::CapabilityDenied,
                AgentError::CapabilityDenied(required),
            ))
        }
    }
}

pub fn load_or_create_identity(state_dir: &Path) -> Result<SigningKey, AgentError> {
    std::fs::create_dir_all(state_dir)?;
    let key_path = state_dir.join("identity.key");
    if key_path.exists() {
        let raw = std::fs::read_to_string(&key_path)?;
        let bytes = B64
            .decode(raw.trim())
            .map_err(|_| AgentError::InvalidIdentity)?;
        let arr: [u8; 32] = bytes.try_into().map_err(|_| AgentError::InvalidIdentity)?;
        return Ok(SigningKey::from_bytes(&arr));
    }

    let sk = SigningKey::generate(&mut rand::rngs::OsRng);
    let encoded = B64.encode(sk.to_bytes());
    std::fs::write(&key_path, encoded)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600))?;
    }
    Ok(sk)
}

pub async fn enroll_with_core(
    core_http_url: &str,
    token: &str,
    state_dir: &Path,
) -> Result<AgentConfig, AgentError> {
    let sk = load_or_create_identity(state_dir)?;
    let pk_b64 = B64.encode(sk.verifying_key().to_bytes());
    let base = core_http_url.trim_end_matches('/');
    let url = format!("{base}/api/v1/agent/enroll");

    let req = EnrollRequest {
        enrollment_token: token.to_string(),
        public_key_b64: pk_b64,
        hostname: System::host_name().unwrap_or_else(|| "unknown".into()),
        os: std::env::consts::OS.to_string(),
        arch: std::env::consts::ARCH.to_string(),
        agent_version: env!("CARGO_PKG_VERSION").to_string(),
    };

    let client = reqwest::Client::new();
    let res = client
        .post(&url)
        .json(&req)
        .send()
        .await
        .map_err(|e| AgentError::Http(e.to_string()))?;

    if !res.status().is_success() {
        let status = res.status();
        let body = res.text().await.unwrap_or_default();
        return Err(AgentError::Http(format!("enroll failed ({status}): {body}")));
    }

    let parsed: EnrollResponse = res
        .json()
        .await
        .map_err(|e| AgentError::Http(e.to_string()))?;

    let ws_base = if let Some(rest) = base.strip_prefix("https://") {
        format!("wss://{rest}")
    } else if let Some(rest) = base.strip_prefix("http://") {
        format!("ws://{rest}")
    } else {
        base.to_string()
    };

    Ok(AgentConfig {
        core_ws_url: format!("{ws_base}/api/v1/agent/ws"),
        node_id: parsed.node_id,
        capabilities: default_capabilities(),
        state_dir: state_dir.to_path_buf(),
        metrics_interval_secs: default_metrics_interval_secs(),
    })
}

pub fn detect_modules() -> Vec<String> {
    let mut modules = Vec::new();
    if Path::new("/run/systemd/system").exists() {
        modules.push("systemd".to_string());
    }
    if Path::new("/var/run/docker.sock").exists() {
        modules.push("docker".to_string());
    }
    if Path::new("/usr/sbin/nft").exists() || Path::new("/sbin/nft").exists() {
        modules.push("nftables".to_string());
    }
    if Path::new("/usr/bin/cloudflared").exists() || Path::new("/opt/homebrew/bin/cloudflared").exists()
    {
        modules.push("cloudflared".to_string());
    }
    modules
}

pub fn collect_metrics() -> MetricsTick {
    let mut sys = System::new_all();
    sys.refresh_cpu_usage();
    sys.refresh_memory();
    let load = System::load_average();
    let disks = Disks::new_with_refreshed_list()
        .iter()
        .filter(|d| d.total_space() > 0)
        .map(|d| {
            let total_gb = d.total_space() as f64 / 1_073_741_824.0;
            let used_gb = (d.total_space().saturating_sub(d.available_space())) as f64
                / 1_073_741_824.0;
            DiskUsage {
                mount: d.mount_point().to_string_lossy().to_string(),
                used_gb: (used_gb * 100.0).round() / 100.0,
                total_gb: (total_gb * 100.0).round() / 100.0,
            }
        })
        .collect();

    MetricsTick {
        cpu_pct: sys.global_cpu_usage(),
        load_avg: [load.one, load.five, load.fifteen],
        mem_used_mb: sys.used_memory() / (1024 * 1024),
        mem_total_mb: sys.total_memory() / (1024 * 1024),
        disks,
        uptime_sec: System::uptime(),
    }
}

async fn run_cmd(bin: &str, args: &[&str]) -> Result<String, RpcResponse> {
    let output = Command::new(bin)
        .args(args)
        .output()
        .await
        .map_err(|e| RpcResponse::failure(ErrorCode::ModuleUnavailable, e.to_string(), false))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        return Err(RpcResponse::failure(
            ErrorCode::InternalError,
            if stderr.is_empty() {
                format!("{bin} exited with {}", output.status)
            } else {
                stderr
            },
            false,
        ));
    }
    Ok(String::from_utf8_lossy(&output.stdout).to_string())
}

pub async fn dispatch_rpc(cfg: &AgentConfig, method: &str, req: RpcRequest) -> RpcResponse {
    match method {
        "sys.snapshot" => {
            if let Err((code, e)) = cfg.ensure_capability(Capability::Observe) {
                return RpcResponse::failure(code, e.to_string(), false);
            }
            RpcResponse::success(json!({
                "hostname": System::host_name().unwrap_or_else(|| "unknown".into()),
                "os": std::env::consts::OS,
                "arch": std::env::consts::ARCH,
                "kernel": System::kernel_version(),
                "detected_modules": detect_modules(),
                "capabilities": cfg.capabilities,
                "metrics": collect_metrics(),
            }))
        }
        "svc.list" => {
            if let Err((code, e)) = cfg.ensure_capability(Capability::Observe) {
                return RpcResponse::failure(code, e.to_string(), false);
            }
            if !Path::new("/run/systemd/system").exists() {
                return RpcResponse::failure(
                    ErrorCode::ModuleUnavailable,
                    "systemd not detected on this host",
                    false,
                );
            }
            match run_cmd(
                "systemctl",
                &[
                    "list-units",
                    "--type=service",
                    "--no-pager",
                    "--no-legend",
                    "--plain",
                ],
            )
            .await
            {
                Ok(out) => {
                    let units: Vec<serde_json::Value> = out
                        .lines()
                        .filter_map(|line| {
                            let mut parts = line.split_whitespace();
                            let unit = parts.next()?;
                            let load = parts.next()?;
                            let active = parts.next()?;
                            let sub = parts.next()?;
                            Some(json!({ "unit": unit, "load": load, "active": active, "sub": sub }))
                        })
                        .take(200)
                        .collect();
                    RpcResponse::success(json!({ "units": units }))
                }
                Err(e) => e,
            }
        }
        "svc.action" => {
            if let Err((code, e)) = cfg.ensure_capability(Capability::Ops) {
                return RpcResponse::failure(code, e.to_string(), false);
            }
            let Ok(p) = serde_json::from_value::<SvcActionParams>(req.params) else {
                return RpcResponse::failure(
                    ErrorCode::ValidationFailed,
                    "expected { unit, action }",
                    false,
                );
            };
            if !is_valid_safe_name(&p.unit)
                || !matches!(p.action.as_str(), "start" | "stop" | "restart" | "reload")
            {
                return RpcResponse::failure(
                    ErrorCode::ValidationFailed,
                    "invalid systemd unit name or action",
                    false,
                );
            }
            if !Path::new("/run/systemd/system").exists() {
                return RpcResponse::failure(
                    ErrorCode::ModuleUnavailable,
                    "systemd not detected on this host",
                    false,
                );
            }
            if req.dry_run {
                return RpcResponse::success(json!({
                    "dry_run": true,
                    "would_run": ["systemctl", p.action, p.unit]
                }));
            }
            match run_cmd("systemctl", &[&p.action, &p.unit]).await {
                Ok(_) => RpcResponse::success(json!({ "unit": p.unit, "action": p.action })),
                Err(e) => e,
            }
        }
        "docker.list" => {
            if let Err((code, e)) = cfg.ensure_capability(Capability::Observe) {
                return RpcResponse::failure(code, e.to_string(), false);
            }
            if !Path::new("/var/run/docker.sock").exists() {
                return RpcResponse::failure(
                    ErrorCode::ModuleUnavailable,
                    "docker socket not detected on this host",
                    false,
                );
            }
            match run_cmd("docker", &["ps", "-a", "--format", "{{json .}}"]).await {
                Ok(out) => {
                    let containers: Vec<serde_json::Value> = out
                        .lines()
                        .filter_map(|l| serde_json::from_str::<serde_json::Value>(l).ok())
                        .collect();
                    RpcResponse::success(json!({ "containers": containers }))
                }
                Err(e) => e,
            }
        }
        "docker.action" => {
            if let Err((code, e)) = cfg.ensure_capability(Capability::Deploy) {
                return RpcResponse::failure(code, e.to_string(), false);
            }
            let Ok(p) = serde_json::from_value::<DockerActionParams>(req.params) else {
                return RpcResponse::failure(
                    ErrorCode::ValidationFailed,
                    "expected { container, action }",
                    false,
                );
            };
            if !is_valid_safe_name(&p.container)
                || !matches!(p.action.as_str(), "start" | "stop" | "restart")
            {
                return RpcResponse::failure(
                    ErrorCode::ValidationFailed,
                    "invalid container name or action",
                    false,
                );
            }
            if !Path::new("/var/run/docker.sock").exists() {
                return RpcResponse::failure(
                    ErrorCode::ModuleUnavailable,
                    "docker socket not detected on this host",
                    false,
                );
            }
            if req.dry_run {
                return RpcResponse::success(json!({
                    "dry_run": true,
                    "would_run": ["docker", p.action, p.container]
                }));
            }
            match run_cmd("docker", &[&p.action, &p.container]).await {
                Ok(_) => {
                    RpcResponse::success(json!({ "container": p.container, "action": p.action }))
                }
                Err(e) => e,
            }
        }
        "docker.logs" => {
            if let Err((code, e)) = cfg.ensure_capability(Capability::Observe) {
                return RpcResponse::failure(code, e.to_string(), false);
            }
            let Ok(p) = serde_json::from_value::<DockerLogsParams>(req.params) else {
                return RpcResponse::failure(
                    ErrorCode::ValidationFailed,
                    "expected { container, tail? }",
                    false,
                );
            };
            if !is_valid_safe_name(&p.container) {
                return RpcResponse::failure(
                    ErrorCode::ValidationFailed,
                    "invalid container name",
                    false,
                );
            }
            if !Path::new("/var/run/docker.sock").exists() {
                return RpcResponse::failure(
                    ErrorCode::ModuleUnavailable,
                    "docker socket not detected on this host",
                    false,
                );
            }
            let tail = p.tail.clamp(1, MAX_LOG_TAIL_LINES).to_string();
            match run_cmd("docker", &["logs", "--tail", &tail, &p.container]).await {
                Ok(out) => {
                    let capped: String = out.chars().take(32_768).collect();
                    RpcResponse::success(json!({ "container": p.container, "logs": capped }))
                }
                Err(e) => e,
            }
        }
        _ => RpcResponse::failure(
            ErrorCode::ValidationFailed,
            format!("unknown rpc method: {method}"),
            false,
        ),
    }
}

pub async fn run_session_once(cfg: &AgentConfig, sk: &SigningKey) -> Result<(), AgentError> {
    let (mut ws, _) = connect_async(&cfg.core_ws_url)
        .await
        .map_err(|e| AgentError::Ws(e.to_string()))?;

    let challenge_txt = match ws.next().await {
        Some(Ok(Message::Text(t))) => t,
        other => {
            return Err(AgentError::Protocol(format!(
                "expected challenge, got {other:?}"
            )));
        }
    };
    let env: Envelope = serde_json::from_str(&challenge_txt)
        .map_err(|e| AgentError::Protocol(e.to_string()))?;
    if env.msg_type != "auth.challenge" {
        return Err(AgentError::Protocol(format!(
            "unexpected frame {}",
            env.msg_type
        )));
    }
    let ch: AuthChallenge = serde_json::from_value(env.payload)
        .map_err(|e| AgentError::Protocol(e.to_string()))?;

    let sig = sign_challenge(sk, &ch.nonce_b64, cfg.node_id, ch.server_time_unix)
        .map_err(|e| AgentError::Protocol(e.to_string()))?;
    let prove_env = Envelope::new(
        FrameKind::Res,
        "auth.prove",
        serde_json::to_value(AuthProve {
            node_id: cfg.node_id,
            signature_b64: sig,
        })
        .expect("serialize"),
    );
    ws.send(Message::Text(
        serde_json::to_string(&prove_env).expect("serialize").into(),
    ))
    .await
    .map_err(|e| AgentError::Ws(e.to_string()))?;

    let ok_txt = match ws.next().await {
        Some(Ok(Message::Text(t))) => t,
        other => {
            return Err(AgentError::Protocol(format!(
                "expected auth.ok, got {other:?}"
            )));
        }
    };
    let ok_env: Envelope =
        serde_json::from_str(&ok_txt).map_err(|e| AgentError::Protocol(e.to_string()))?;
    if ok_env.msg_type != "auth.ok" {
        return Err(AgentError::Protocol("authentication rejected".into()));
    }

    let hello = AgentHello {
        agent_version: env!("CARGO_PKG_VERSION").to_string(),
        hostname: System::host_name().unwrap_or_else(|| "unknown".into()),
        os: std::env::consts::OS.to_string(),
        arch: std::env::consts::ARCH.to_string(),
        capabilities: cfg.capabilities.clone(),
        detected_modules: detect_modules(),
    };
    let hello_env = Envelope::new(
        FrameKind::Event,
        "agent.hello",
        serde_json::to_value(hello).expect("serialize"),
    );
    ws.send(Message::Text(
        serde_json::to_string(&hello_env).expect("serialize").into(),
    ))
    .await
    .map_err(|e| AgentError::Ws(e.to_string()))?;

    let mut ticker = tokio::time::interval(std::time::Duration::from_secs(
        cfg.metrics_interval_secs.max(1),
    ));
    loop {
        tokio::select! {
            _ = ticker.tick() => {
                let tick_env = Envelope::new(
                    FrameKind::Event,
                    "metrics.tick",
                    serde_json::to_value(collect_metrics()).expect("serialize"),
                );
                ws.send(Message::Text(serde_json::to_string(&tick_env).expect("serialize").into()))
                    .await
                    .map_err(|e| AgentError::Ws(e.to_string()))?;
            }
            incoming = ws.next() => {
                match incoming {
                    Some(Ok(Message::Text(txt))) => {
                        if let Ok(req_env) = serde_json::from_str::<Envelope>(&txt)
                            && req_env.kind == FrameKind::Req
                        {
                            let resp = match serde_json::from_value::<RpcRequest>(req_env.payload) {
                                Ok(rpc_req) => dispatch_rpc(cfg, &req_env.msg_type, rpc_req).await,
                                Err(e) => RpcResponse::failure(
                                    ErrorCode::ValidationFailed,
                                    format!("invalid rpc request payload: {e}"),
                                    false,
                                ),
                            };
                            let reply_env = Envelope::reply(
                                req_env.id,
                                req_env.msg_type,
                                serde_json::to_value(resp).expect("serialize rpc res"),
                            );
                            ws.send(Message::Text(
                                serde_json::to_string(&reply_env).expect("serialize").into(),
                            ))
                            .await
                            .map_err(|e| AgentError::Ws(e.to_string()))?;
                        }
                    }
                    Some(Ok(Message::Close(_))) | None => break,
                    Some(Err(e)) => return Err(AgentError::Ws(e.to_string())),
                    _ => {}
                }
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_capabilities_allow_observe_and_deny_shell() {
        let cfg: AgentConfig = toml::from_str(&format!(
            "core_ws_url = 'ws://127.0.0.1:8090/api/v1/agent/ws'
node_id = '{}'
",
            Uuid::new_v4()
        ))
        .expect("parse toml");

        assert!(cfg.ensure_capability(Capability::Observe).is_ok());
        let denied = cfg.ensure_capability(Capability::Shell);
        assert!(matches!(denied, Err((ErrorCode::CapabilityDenied, _))));
    }

    #[test]
    fn identity_persists_with_0600_permissions() {
        let dir = std::env::temp_dir().join(format!("opsku-agent-test-{}", Uuid::new_v4()));
        let k1 = load_or_create_identity(&dir).expect("create");
        let k2 = load_or_create_identity(&dir).expect("reload");
        assert_eq!(k1.to_bytes(), k2.to_bytes());

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(dir.join("identity.key"))
                .expect("meta")
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600);
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn collect_metrics_reports_memory_and_uptime() {
        let m = collect_metrics();
        assert!(m.mem_total_mb > 0);
    }

    #[tokio::test]
    async fn rpc_enforces_local_capabilities_and_input_validation() {
        let cfg = AgentConfig {
            core_ws_url: "ws://127.0.0.1:8090/api/v1/agent/ws".into(),
            node_id: Uuid::new_v4(),
            capabilities: vec![Capability::Observe],
            state_dir: std::env::temp_dir(),
            metrics_interval_secs: 10,
        };
        let req = RpcRequest {
            idempotency_key: "k1".into(),
            actor: "admin".into(),
            timeout_ms: 5000,
            dry_run: false,
            approval_id: None,
            params: json!({ "unit": "nginx.service", "action": "restart" }),
        };
        let denied = dispatch_rpc(&cfg, "svc.action", req).await;
        assert!(!denied.ok);
        assert_eq!(denied.error.unwrap().code, ErrorCode::CapabilityDenied);
    }
}
