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
    #[serde(default)]
    pub allow_unsafe_compose: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ComposeLintParams {
    pub compose_file: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LintSeverity {
    Error,
    Warn,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ComposeLintFinding {
    pub line: usize,
    pub severity: LintSeverity,
    pub rule: String,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ComposeLintReport {
    pub passed: bool,
    pub error_count: usize,
    pub warn_count: usize,
    pub findings: Vec<ComposeLintFinding>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SafePullParams {
    pub image: String,
    #[serde(default = "default_cooldown_hours")]
    pub min_age_hours: u64,
    #[serde(default = "default_true")]
    pub require_trivy_scan: bool,
    #[serde(default = "default_fail_severity")]
    pub fail_on_severity: String,
}

fn default_cooldown_hours() -> u64 {
    24
}

fn default_true() -> bool {
    true
}

fn default_fail_severity() -> String {
    "CRITICAL".to_string()
}

pub fn is_valid_image_ref(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 256
        && !s.starts_with('-')
        && s.bytes().all(|b| {
            b.is_ascii_alphanumeric() || matches!(b, b'/' | b':' | b'.' | b'-' | b'_' | b'@')
        })
}

/// Deterministic security linter for Docker Compose YAML.
/// Flags public DB port exposure, privileged containers, default secrets, RW docker.sock, and :latest tags.
pub fn lint_compose_yaml(yaml: &str) -> ComposeLintReport {
    const SENSITIVE_PORTS: &[&str] = &["3306", "5432", "6379", "27017", "9200", "9999"];
    const WEAK_SECRETS: &[&str] = &["changeme", "password", "123456", "root", "secret", "admin"];

    let mut findings = Vec::new();
    let mut in_ports = false;
    let mut in_env = false;

    for (idx, raw_line) in yaml.lines().enumerate() {
        let line_no = idx + 1;
        let trimmed = raw_line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let lower = trimmed.to_ascii_lowercase();

        if lower == "ports:" {
            in_ports = true;
            in_env = false;
            continue;
        } else if lower == "environment:" {
            in_env = true;
            in_ports = false;
            continue;
        } else if !trimmed.starts_with('-') && trimmed.ends_with(':') {
            in_ports = false;
            in_env = false;
        }

        if lower.starts_with("privileged:") && lower.contains("true") {
            findings.push(ComposeLintFinding {
                line: line_no,
                severity: LintSeverity::Error,
                rule: "PRIVILEGED_CONTAINER".into(),
                message: "privileged: true grants full host root capabilities".into(),
            });
        }

        if lower.contains("/var/run/docker.sock") && !lower.contains(":ro") {
            findings.push(ComposeLintFinding {
                line: line_no,
                severity: LintSeverity::Warn,
                rule: "DOCKER_SOCK_RW".into(),
                message: "docker.sock mounted read-write; prefer :ro or dedicated socket proxy"
                    .into(),
            });
        }

        if lower.starts_with("image:") {
            let val = trimmed
                .split_once(':')
                .map(|(_, v)| v.trim().trim_matches('"').trim_matches('\''))
                .unwrap_or("");
            if val.ends_with(":latest") {
                findings.push(ComposeLintFinding {
                    line: line_no,
                    severity: LintSeverity::Warn,
                    rule: "MUTABLE_LATEST_TAG".into(),
                    message: format!(
                        "image '{val}' uses mutable :latest tag; pin a version or digest"
                    ),
                });
            }
        }

        if in_ports && trimmed.starts_with('-') {
            let spec = trimmed
                .trim_start_matches('-')
                .trim()
                .trim_matches('"')
                .trim_matches('\'')
                .split('/')
                .next()
                .unwrap_or("");
            let parts: Vec<&str> = spec.split(':').collect();
            let (bind_ip, host_or_container_ports): (Option<&str>, Vec<&str>) =
                match parts.as_slice() {
                    [p1, p2] => (None, vec![p1, p2]),
                    [ip, p1, p2] => (Some(*ip), vec![p1, p2]),
                    _ => (None, vec![]),
                };
            let is_public_bind = matches!(bind_ip, None | Some("0.0.0.0") | Some("::") | Some(""));
            if is_public_bind
                && host_or_container_ports
                    .iter()
                    .any(|p| SENSITIVE_PORTS.contains(p))
            {
                findings.push(ComposeLintFinding {
                    line: line_no,
                    severity: LintSeverity::Error,
                    rule: "PUBLIC_DB_PORT".into(),
                    message: format!(
                        "sensitive database/cache port '{spec}' exposed on 0.0.0.0; bind to 127.0.0.1 or private VPC IP"
                    ),
                });
            }
        }

        if in_env
            && (lower.contains("password") || lower.contains("secret") || lower.contains("token"))
            && let Some((_, val_raw)) = trimmed.split_once('=').or_else(|| trimmed.split_once(':'))
        {
            let val = val_raw
                .trim()
                .trim_matches('"')
                .trim_matches('\'')
                .to_ascii_lowercase();
            if !val.starts_with("${") && WEAK_SECRETS.contains(&val.as_str()) {
                findings.push(ComposeLintFinding {
                    line: line_no,
                    severity: LintSeverity::Error,
                    rule: "DEFAULT_SECRET".into(),
                    message: "weak or default credential literal detected in environment".into(),
                });
            }
        }
    }

    let error_count = findings
        .iter()
        .filter(|f| f.severity == LintSeverity::Error)
        .count();
    let warn_count = findings
        .iter()
        .filter(|f| f.severity == LintSeverity::Warn)
        .count();

    ComposeLintReport {
        passed: error_count == 0,
        error_count,
        warn_count,
        findings,
    }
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
pub struct S3UploadConfig {
    pub endpoint: String,
    pub bucket: String,
    #[serde(default = "default_s3_region")]
    pub region: String,
    #[serde(default)]
    pub prefix: Option<String>,
    pub access_key_id: String,
    pub secret_access_key: String,
}

fn default_s3_region() -> String {
    "auto".to_string()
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
    #[serde(default)]
    pub s3: Option<S3UploadConfig>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BackupRestoreParams {
    pub engine: BackupEngine,
    pub archive_path: String,
    pub expected_sha256: String,
    pub target: String,
    #[serde(default)]
    pub database: Option<String>,
    #[serde(default)]
    pub user: Option<String>,
    #[serde(default = "default_true")]
    pub pre_restore_snapshot: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TermOpen {
    pub channel_id: Uuid,
    #[serde(default = "default_cols")]
    pub cols: u16,
    #[serde(default = "default_rows")]
    pub rows: u16,
}

fn default_cols() -> u16 {
    80
}

fn default_rows() -> u16 {
    24
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TermData {
    pub channel_id: Uuid,
    pub data_b64: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TermResize {
    pub channel_id: Uuid,
    pub cols: u16,
    pub rows: u16,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TermClose {
    pub channel_id: Uuid,
    #[serde(default)]
    pub reason: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LogsSubscribe {
    pub channel_id: Uuid,
    pub source: String,
    pub target: String,
    #[serde(default = "default_log_tail")]
    pub tail: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LogsChunk {
    pub channel_id: Uuid,
    pub line: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LogsUnsubscribe {
    pub channel_id: Uuid,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SelfUpdateParams {
    pub download_url: String,
    pub expected_sha256: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FwAllowTempParams {
    pub rule_name: String,
    pub iface: String,
    pub dest_ip: String,
    pub port: u16,
    pub source_ips: Vec<String>,
    #[serde(default = "default_fw_ttl_secs")]
    pub ttl_secs: u64,
}

fn default_fw_ttl_secs() -> u64 {
    14_400
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FwRevokeParams {
    pub rule_name: String,
}

pub fn is_valid_ipv4_or_cidr(s: &str) -> bool {
    if let Some((ip, prefix)) = s.split_once('/') {
        ip.parse::<std::net::Ipv4Addr>().is_ok() && prefix.parse::<u8>().is_ok_and(|p| p <= 32)
    } else {
        s.parse::<std::net::Ipv4Addr>().is_ok()
    }
}

pub fn render_nft_whitelist_rules(p: &FwAllowTempParams) -> Result<String, String> {
    if !is_valid_safe_name(&p.rule_name) || p.rule_name.contains('.') || p.rule_name.contains('@') {
        return Err("invalid rule_name (alphanumeric, hyphen, underscore only)".into());
    }
    if !is_valid_safe_name(&p.iface) {
        return Err("invalid network interface name".into());
    }
    if p.dest_ip.parse::<std::net::Ipv4Addr>().is_err() {
        return Err("dest_ip must be a valid IPv4 address".into());
    }
    if p.port == 0 {
        return Err("port must be 1..=65535".into());
    }
    if p.source_ips.is_empty() || p.source_ips.len() > 16 {
        return Err("source_ips must contain 1..=16 valid IPv4/CIDR entries".into());
    }
    for src in &p.source_ips {
        if !is_valid_ipv4_or_cidr(src) {
            return Err(format!("invalid source IPv4/CIDR: {src}"));
        }
    }
    let table_suffix = p.rule_name.replace('-', "_");
    let sources = p.source_ips.join(", ");
    Ok([
        format!("table inet opsku_fw_{table_suffix} {{"),
        "    chain ingress {".to_string(),
        "        type filter hook prerouting priority -110; policy accept;".to_string(),
        format!(
            "        iifname \"{}\" ip daddr {} tcp dport {} ip saddr {{ {sources} }} counter accept comment \"opsku temp allow\"",
            p.iface, p.dest_ip, p.port
        ),
        format!(
            "        iifname \"{}\" ip daddr {} tcp dport {} counter drop comment \"opsku deny other ipv4\"",
            p.iface, p.dest_ip, p.port
        ),
        format!(
            "        iifname \"{}\" meta nfproto ipv6 tcp dport {} counter drop comment \"opsku deny public ipv6\"",
            p.iface, p.port
        ),
        "    }".to_string(),
        "}".to_string(),
        String::new(),
    ]
    .join("\n"))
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
        "docker.compose_apply"
        | "docker.compose_down"
        | "agent.self_update"
        | "fw.apply"
        | "fw.allow_temp"
        | "fw.revoke" => true,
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

    #[test]
    fn nft_whitelist_renderer_validates_and_generates_prerouting_rules() {
        let p = FwAllowTempParams {
            rule_name: "mysql_office".into(),
            iface: "eth0".into(),
            dest_ip: "146.190.102.140".into(),
            port: 9999,
            source_ips: vec!["115.85.78.34".into(), "203.153.107.146".into()],
            ttl_secs: 3600,
        };
        let rendered = render_nft_whitelist_rules(&p).expect("valid rules");
        assert!(rendered.contains("table inet opsku_fw_mysql_office"));
        assert!(rendered.contains("priority -110"));
        assert!(rendered.contains("115.85.78.34, 203.153.107.146"));
        assert!(rendered.contains("counter drop"));

        let bad = FwAllowTempParams {
            source_ips: vec!["not-an-ip; drop".into()],
            ..p
        };
        assert!(render_nft_whitelist_rules(&bad).is_err());
    }

    #[test]
    fn compose_linter_blocks_public_db_privileged_and_default_secrets() {
        let bad_yaml = r#"
services:
  db:
    image: postgres:latest
    privileged: true
    ports:
      - "5432:5432"
    environment:
      - POSTGRES_PASSWORD=changeme
    volumes:
      - /var/run/docker.sock:/var/run/docker.sock
"#;
        let report = lint_compose_yaml(bad_yaml);
        assert!(!report.passed);
        assert_eq!(report.error_count, 3);
        assert_eq!(report.warn_count, 2);

        let safe_yaml = r#"
services:
  db:
    image: postgres:17.2-alpine
    ports:
      - "127.0.0.1:5432:5432"
    environment:
      - POSTGRES_PASSWORD=${DB_PASS}
"#;
        let ok = lint_compose_yaml(safe_yaml);
        assert!(ok.passed);
        assert_eq!(ok.error_count, 0);
        assert_eq!(ok.warn_count, 0);
    }
}
