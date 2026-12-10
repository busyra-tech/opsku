use base64::{Engine as _, engine::general_purpose::STANDARD as B64};
use chrono::{DateTime, Utc};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;
use uuid::Uuid;

pub const PROTOCOL_VERSION: u8 = 1;
pub const MAX_AUTH_SKEW_SECS: i64 = 30;
pub const MAX_FRAME_BYTES: usize = 1024 * 1024;
pub const MAX_LOG_TAIL_LINES: u32 = 500;

#[derive(Debug, Error)]
pub enum ProtocolError {
    #[error("invalid base64 encoding: {0}")]
    InvalidBase64(#[from] base64::DecodeError),
    #[error("invalid ed25519 key or signature")]
    InvalidKeyOrSignature,
    #[error("challenge timestamp skew exceeds {MAX_AUTH_SKEW_SECS}s")]
    TimestampSkew,
    #[error("signature verification failed")]
    SignatureMismatch,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FrameKind {
    Req,
    Res,
    Event,
    Stream,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Capability {
    Observe,
    Ops,
    Deploy,
    Shell,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ErrorCode {
    Unauthorized,
    CapabilityDenied,
    ApprovalRequired,
    ConcurrencyBusy,
    ModuleUnavailable,
    ValidationFailed,
    ExecutionTimeout,
    RollbackTriggered,
    InternalError,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Envelope {
    pub v: u8,
    pub kind: FrameKind,
    pub id: Uuid,
    pub ts: DateTime<Utc>,
    #[serde(rename = "type")]
    pub msg_type: String,
    pub payload: serde_json::Value,
}

impl Envelope {
    pub fn new(kind: FrameKind, msg_type: impl Into<String>, payload: serde_json::Value) -> Self {
        Self {
            v: PROTOCOL_VERSION,
            kind,
            id: Uuid::new_v4(),
            ts: Utc::now(),
            msg_type: msg_type.into(),
            payload,
        }
    }

    pub fn reply(req_id: Uuid, msg_type: impl Into<String>, payload: serde_json::Value) -> Self {
        Self {
            v: PROTOCOL_VERSION,
            kind: FrameKind::Res,
            id: req_id,
            ts: Utc::now(),
            msg_type: msg_type.into(),
            payload,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EnrollRequest {
    pub enrollment_token: String,
    pub public_key_b64: String,
    pub hostname: String,
    pub os: String,
    pub arch: String,
    pub agent_version: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EnrollResponse {
    pub node_id: Uuid,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuthChallenge {
    pub nonce_b64: String,
    pub server_time_unix: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuthProve {
    pub node_id: Uuid,
    pub signature_b64: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentHello {
    pub agent_version: String,
    pub hostname: String,
    pub os: String,
    pub arch: String,
    pub capabilities: Vec<Capability>,
    pub detected_modules: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiskUsage {
    pub mount: String,
    pub used_gb: f64,
    pub total_gb: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MetricsTick {
    pub cpu_pct: f32,
    pub load_avg: [f64; 3],
    pub mem_used_mb: u64,
    pub mem_total_mb: u64,
    pub disks: Vec<DiskUsage>,
    pub uptime_sec: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RpcRequest {
    pub idempotency_key: String,
    pub actor: String,
    #[serde(default = "default_rpc_timeout_ms")]
    pub timeout_ms: u64,
    #[serde(default)]
    pub dry_run: bool,
    #[serde(default)]
    pub approval_id: Option<String>,
    #[serde(default)]
    pub params: serde_json::Value,
}

fn default_rpc_timeout_ms() -> u64 {
    15_000
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RpcError {
    pub code: ErrorCode,
    pub message: String,
    pub retryable: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RpcResponse {
    pub ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub data: Option<serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<RpcError>,
}

impl RpcResponse {
    pub fn success(data: serde_json::Value) -> Self {
        Self {
            ok: true,
            data: Some(data),
            error: None,
        }
    }

    pub fn failure(code: ErrorCode, message: impl Into<String>, retryable: bool) -> Self {
        Self {
            ok: false,
            data: None,
            error: Some(RpcError {
                code,
                message: message.into(),
                retryable,
            }),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SvcActionParams {
    pub unit: String,
    pub action: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DockerActionParams {
    pub container: String,
    pub action: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DockerLogsParams {
    pub container: String,
    #[serde(default = "default_log_tail")]
    pub tail: u32,
}

fn default_log_tail() -> u32 {
    100
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ComposeApplyParams {
    pub project: String,
    pub compose_file: String,
    #[serde(default)]
    pub service: Option<String>,
    #[serde(default)]
    pub healthcheck_url: Option<String>,
    #[serde(default = "default_hc_timeout")]
    pub healthcheck_timeout_secs: u64,
    #[serde(default)]
    pub rollback_compose_file: Option<String>,
}

fn default_hc_timeout() -> u64 {
    30
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BackupEngine {
    Directory,
    Postgres,
    Mysql,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BackupRunParams {
    pub engine: BackupEngine,
    pub target: String,
    #[serde(default)]
    pub database: Option<String>,
    #[serde(default)]
    pub user: Option<String>,
    pub output_dir: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SelfUpdateParams {
    pub download_url: String,
    pub expected_sha256: String,
}

pub fn is_valid_safe_name(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 128
        && !s.starts_with('-')
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'@'))
}

pub fn is_valid_sha256_hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

pub fn is_destructive_rpc(method: &str, params: &serde_json::Value) -> bool {
    match method {
        "svc.action" => matches!(
            params.get("action").and_then(|v| v.as_str()),
            Some("stop" | "restart")
        ),
        "docker.action" => matches!(
            params.get("action").and_then(|v| v.as_str()),
            Some("stop" | "restart" | "remove")
        ),
        "docker.compose_apply" | "docker.compose_down" | "agent.self_update" | "fw.apply" => true,
        _ => false,
    }
}

pub fn sha256_hex(input: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(input);
    hex::encode(h.finalize())
}

pub fn generate_nonce_b64() -> String {
    let mut bytes = [0u8; 32];
    rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut bytes);
    B64.encode(bytes)
}

pub fn challenge_signing_bytes(
    nonce_b64: &str,
    node_id: Uuid,
    server_time_unix: i64,
) -> Result<Vec<u8>, ProtocolError> {
    let nonce = B64.decode(nonce_b64)?;
    let mut out = Vec::with_capacity(nonce.len() + 16 + 8);
    out.extend_from_slice(&nonce);
    out.extend_from_slice(node_id.as_bytes());
    out.extend_from_slice(&server_time_unix.to_be_bytes());
    Ok(out)
}

pub fn sign_challenge(
    signing_key: &SigningKey,
    nonce_b64: &str,
    node_id: Uuid,
    server_time_unix: i64,
) -> Result<String, ProtocolError> {
    let msg = challenge_signing_bytes(nonce_b64, node_id, server_time_unix)?;
    let sig = signing_key.sign(&msg);
    Ok(B64.encode(sig.to_bytes()))
}

pub fn verify_challenge(
    public_key_b64: &str,
    nonce_b64: &str,
    node_id: Uuid,
    server_time_unix: i64,
    now_unix: i64,
    signature_b64: &str,
) -> Result<(), ProtocolError> {
    if (now_unix - server_time_unix).abs() > MAX_AUTH_SKEW_SECS {
        return Err(ProtocolError::TimestampSkew);
    }
    let pk_bytes = B64.decode(public_key_b64)?;
    let pk_arr: [u8; 32] = pk_bytes
        .try_into()
        .map_err(|_| ProtocolError::InvalidKeyOrSignature)?;
    let vk = VerifyingKey::from_bytes(&pk_arr).map_err(|_| ProtocolError::InvalidKeyOrSignature)?;

    let sig_bytes = B64.decode(signature_b64)?;
    let sig_arr: [u8; 64] = sig_bytes
        .try_into()
        .map_err(|_| ProtocolError::InvalidKeyOrSignature)?;
    let sig = Signature::from_bytes(&sig_arr);

    let msg = challenge_signing_bytes(nonce_b64, node_id, server_time_unix)?;
    vk.verify(&msg, &sig)
        .map_err(|_| ProtocolError::SignatureMismatch)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ed25519_challenge_roundtrip_and_tamper_rejection() {
        let sk = SigningKey::generate(&mut rand::rngs::OsRng);
        let pk_b64 = B64.encode(sk.verifying_key().to_bytes());
        let nonce = generate_nonce_b64();
        let node_id = Uuid::new_v4();
        let now = Utc::now().timestamp();

        let sig = sign_challenge(&sk, &nonce, node_id, now).expect("sign");
        verify_challenge(&pk_b64, &nonce, node_id, now, now + 5, &sig).expect("valid");

        let err = verify_challenge(&pk_b64, &nonce, Uuid::new_v4(), now, now, &sig);
        assert!(matches!(err, Err(ProtocolError::SignatureMismatch)));

        let err = verify_challenge(&pk_b64, &nonce, node_id, now - 60, now, &sig);
        assert!(matches!(err, Err(ProtocolError::TimestampSkew)));
    }

    #[test]
    fn safe_name_and_sha256_validation() {
        assert!(is_valid_safe_name("nginx.service"));
        assert!(is_valid_safe_name("opsku-agent@1.service"));
        assert!(!is_valid_safe_name("-rf"));
        assert!(!is_valid_safe_name("nginx;rm -rf /"));
        assert!(!is_valid_safe_name("../etc/passwd"));
        assert!(is_valid_sha256_hex(&sha256_hex(b"hello")));
        assert!(!is_valid_sha256_hex("short"));
    }

    #[test]
    fn envelope_serde_preserves_version_and_type() {
        let env = Envelope::new(
            FrameKind::Event,
            "agent.hello",
            serde_json::json!({"ok": true}),
        );
        let raw = serde_json::to_string(&env).expect("serialize");
        let parsed: Envelope = serde_json::from_str(&raw).expect("deserialize");
        assert_eq!(parsed.v, PROTOCOL_VERSION);
        assert_eq!(parsed.kind, FrameKind::Event);
        assert_eq!(parsed.msg_type, "agent.hello");
    }
}
