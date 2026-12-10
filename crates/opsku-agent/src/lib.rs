pub mod s3;
pub mod streams;

use base64::{Engine as _, engine::general_purpose::STANDARD as B64};
use chrono::Utc;
use ed25519_dalek::SigningKey;
use futures_util::{SinkExt, StreamExt};
use opsku_protocol::{
    AgentHello, AuthChallenge, AuthProve, BackupEngine, BackupRestoreParams, BackupRunParams,
    Capability, ComposeApplyParams, ComposeLintParams, DiskUsage, DockerActionParams,
    DockerLogsParams, EnrollRequest, EnrollResponse, Envelope, ErrorCode, FrameKind,
    FwAllowTempParams, FwRevokeParams, MAX_LOG_TAIL_LINES, MetricsTick, RpcRequest, RpcResponse,
    SafePullParams, SelfUpdateParams, SvcActionParams, is_valid_image_ref, is_valid_safe_name,
    is_valid_sha256_hex, lint_compose_yaml, render_nft_whitelist_rules, sha256_hex, sign_challenge,
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use sysinfo::{Disks, System};
use thiserror::Error;
use tokio::io::AsyncWriteExt;
use tokio::process::Command;
use tokio::sync::Semaphore;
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
    #[serde(default = "default_allowed_roots")]
    pub allowed_roots: Vec<PathBuf>,
    #[serde(default = "default_backup_root")]
    pub backup_root: PathBuf,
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

fn default_allowed_roots() -> Vec<PathBuf> {
    vec![
        PathBuf::from("/home"),
        PathBuf::from("/var/www"),
        PathBuf::from("/opt"),
    ]
}

fn default_backup_root() -> PathBuf {
    PathBuf::from("/var/backups/opsku")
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

/// Runtime state shared across RPC calls inside a single agent process.
/// `deploy_lock` enforces max concurrency = 1 deploy per node (closing Komodo #1672).
#[derive(Clone)]
pub struct AgentRuntime {
    pub deploy_lock: Arc<Semaphore>,
}

impl Default for AgentRuntime {
    fn default() -> Self {
        Self {
            deploy_lock: Arc::new(Semaphore::new(1)),
        }
    }
}

/// Canonicalizes `target` and guarantees it stays strictly under at least one allowed root.
/// Blocks `..` traversal and symlink escapes.
pub fn safe_resolve_under(target: &Path, allowed_roots: &[PathBuf]) -> Result<PathBuf, String> {
    let canon_target = std::fs::canonicalize(target)
        .map_err(|e| format!("path '{}' cannot be resolved: {e}", target.display()))?;
    for root in allowed_roots {
        if let Ok(canon_root) = std::fs::canonicalize(root)
            && canon_target.starts_with(&canon_root)
        {
            return Ok(canon_target);
        }
    }
    Err(format!(
        "path '{}' is outside configured allowed roots",
        target.display()
    ))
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
        return Err(AgentError::Http(format!(
            "enroll failed ({status}): {body}"
        )));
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
        allowed_roots: default_allowed_roots(),
        backup_root: default_backup_root(),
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
    if Path::new("/usr/bin/cloudflared").exists()
        || Path::new("/opt/homebrew/bin/cloudflared").exists()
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
        .filter(|d| {
            if d.total_space() == 0 {
                return false;
            }
            let m = d.mount_point().to_string_lossy();
            !(m.starts_with("/var/lib/docker/")
                || m.starts_with("/snap/")
                || m.starts_with("/run/")
                || m == "/tmp"
                || m == "/var/tmp")
        })
        .map(|d| {
            let total_gb = d.total_space() as f64 / 1_073_741_824.0;
            let used_gb =
                (d.total_space().saturating_sub(d.available_space())) as f64 / 1_073_741_824.0;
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
    let output =
        Command::new(bin).args(args).output().await.map_err(|e| {
            RpcResponse::failure(ErrorCode::ModuleUnavailable, e.to_string(), false)
        })?;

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

async fn poll_healthcheck(url: &str, timeout_secs: u64) -> bool {
    let client = match reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(4))
        .build()
    {
        Ok(c) => c,
        Err(_) => return false,
    };
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(timeout_secs);
    while tokio::time::Instant::now() < deadline {
        if let Ok(res) = client.get(url).send().await
            && res.status().is_success()
        {
            return true;
        }
        tokio::time::sleep(std::time::Duration::from_secs(1)).await;
    }
    false
}

async fn handle_compose_apply(
    cfg: &AgentConfig,
    rt: &AgentRuntime,
    req: RpcRequest,
) -> RpcResponse {
    if let Err((code, e)) = cfg.ensure_capability(Capability::Deploy) {
        return RpcResponse::failure(code, e.to_string(), false);
    }
    let Ok(_permit) = rt.deploy_lock.clone().try_acquire_owned() else {
        return RpcResponse::failure(
            ErrorCode::ConcurrencyBusy,
            "another deploy is already in progress on this node",
            true,
        );
    };
    let Ok(p) = serde_json::from_value::<ComposeApplyParams>(req.params) else {
        return RpcResponse::failure(
            ErrorCode::ValidationFailed,
            "expected ComposeApplyParams",
            false,
        );
    };
    if !is_valid_safe_name(&p.project) {
        return RpcResponse::failure(
            ErrorCode::ValidationFailed,
            "invalid compose project",
            false,
        );
    }
    if let Some(ref svc) = p.service
        && !is_valid_safe_name(svc)
    {
        return RpcResponse::failure(ErrorCode::ValidationFailed, "invalid service name", false);
    }
    if let Some(ref url) = p.healthcheck_url
        && !(url.starts_with("http://") || url.starts_with("https://"))
    {
        return RpcResponse::failure(
            ErrorCode::ValidationFailed,
            "healthcheck_url must start with http:// or https://",
            false,
        );
    }
    let compose_path = match safe_resolve_under(Path::new(&p.compose_file), &cfg.allowed_roots) {
        Ok(path) => path,
        Err(msg) => return RpcResponse::failure(ErrorCode::ValidationFailed, msg, false),
    };
    let compose_yaml = match std::fs::read_to_string(&compose_path) {
        Ok(y) => y,
        Err(e) => {
            return RpcResponse::failure(
                ErrorCode::ValidationFailed,
                format!("cannot read compose_file: {e}"),
                false,
            );
        }
    };
    let lint_report = lint_compose_yaml(&compose_yaml);
    if !lint_report.passed && !p.allow_unsafe_compose {
        return RpcResponse::failure(
            ErrorCode::ValidationFailed,
            format!(
                "compose security linter blocked deploy ({} error(s)): {}",
                lint_report.error_count,
                lint_report
                    .findings
                    .iter()
                    .map(|f| format!("L{}:{}:{}", f.line, f.rule, f.message))
                    .collect::<Vec<_>>()
                    .join("; ")
            ),
            false,
        );
    }
    let rollback_path = match p.rollback_compose_file {
        Some(ref rb) => match safe_resolve_under(Path::new(rb), &cfg.allowed_roots) {
            Ok(path) => Some(path),
            Err(msg) => return RpcResponse::failure(ErrorCode::ValidationFailed, msg, false),
        },
        None => None,
    };

    if !Path::new("/var/run/docker.sock").exists() {
        return RpcResponse::failure(
            ErrorCode::ModuleUnavailable,
            "docker socket not detected on this host",
            false,
        );
    }

    let compose_str = compose_path.to_string_lossy().to_string();
    // Pre-flight config validation
    if let Err(e) = run_cmd(
        "docker",
        &[
            "compose",
            "-p",
            &p.project,
            "-f",
            &compose_str,
            "config",
            "-q",
        ],
    )
    .await
    {
        return e;
    }

    let mut up_args = vec!["compose", "-p", &p.project, "-f", &compose_str, "up", "-d"];
    if let Some(ref svc) = p.service {
        up_args.push("--no-deps");
        up_args.push(svc);
    }

    if req.dry_run {
        return RpcResponse::success(json!({
            "dry_run": true,
            "validated_compose": compose_str,
            "would_run": up_args,
        }));
    }

    if let Err(e) = run_cmd("docker", &up_args).await {
        return e;
    }

    if let Some(ref hc_url) = p.healthcheck_url {
        let timeout = p.healthcheck_timeout_secs.clamp(5, 120);
        if !poll_healthcheck(hc_url, timeout).await {
            let mut rolled_back = false;
            if let Some(ref rb) = rollback_path {
                let rb_str = rb.to_string_lossy().to_string();
                let mut rb_args = vec!["compose", "-p", &p.project, "-f", &rb_str, "up", "-d"];
                if let Some(ref svc) = p.service {
                    rb_args.push("--no-deps");
                    rb_args.push(svc);
                }
                rolled_back = run_cmd("docker", &rb_args).await.is_ok();
            }
            return RpcResponse::failure(
                ErrorCode::RollbackTriggered,
                format!("healthcheck {hc_url} failed after {timeout}s (rolled_back={rolled_back})"),
                false,
            );
        }
    }

    RpcResponse::success(json!({
        "project": p.project,
        "service": p.service,
        "compose_file": compose_str,
        "healthy": true,
    }))
}

async fn handle_backup_run(cfg: &AgentConfig, req: RpcRequest) -> RpcResponse {
    if let Err((code, e)) = cfg.ensure_capability(Capability::Ops) {
        return RpcResponse::failure(code, e.to_string(), false);
    }
    let Ok(p) = serde_json::from_value::<BackupRunParams>(req.params) else {
        return RpcResponse::failure(
            ErrorCode::ValidationFailed,
            "expected BackupRunParams",
            false,
        );
    };

    if std::fs::create_dir_all(&cfg.backup_root).is_err() {
        return RpcResponse::failure(
            ErrorCode::InternalError,
            "failed to prepare backup_root",
            false,
        );
    }
    let out_dir = Path::new(&p.output_dir);
    if std::fs::create_dir_all(out_dir).is_err() {
        return RpcResponse::failure(
            ErrorCode::ValidationFailed,
            "failed to create output_dir",
            false,
        );
    }
    let safe_out_dir = match safe_resolve_under(out_dir, std::slice::from_ref(&cfg.backup_root)) {
        Ok(dir) => dir,
        Err(msg) => return RpcResponse::failure(ErrorCode::ValidationFailed, msg, false),
    };

    let stamp = Utc::now().format("%Y%m%dT%H%M%SZ");
    let archive_path = match p.engine {
        BackupEngine::Directory => safe_out_dir.join(format!("dir-{stamp}.tar.gz")),
        BackupEngine::Postgres => safe_out_dir.join(format!("pg-{stamp}.sql.gz")),
        BackupEngine::Mysql => safe_out_dir.join(format!("mysql-{stamp}.sql.gz")),
    };

    if req.dry_run {
        return RpcResponse::success(json!({
            "dry_run": true,
            "engine": p.engine,
            "planned_archive": archive_path.to_string_lossy(),
        }));
    }

    match p.engine {
        BackupEngine::Directory => {
            let safe_src = match safe_resolve_under(Path::new(&p.target), &cfg.allowed_roots) {
                Ok(s) => s,
                Err(msg) => return RpcResponse::failure(ErrorCode::ValidationFailed, msg, false),
            };
            let parent = safe_src.parent().unwrap_or(Path::new("/"));
            let leaf = match safe_src.file_name().and_then(|n| n.to_str()) {
                Some(l) => l,
                None => {
                    return RpcResponse::failure(
                        ErrorCode::ValidationFailed,
                        "invalid source directory",
                        false,
                    );
                }
            };
            let archive_s = archive_path.to_string_lossy().to_string();
            let parent_s = parent.to_string_lossy().to_string();
            if let Err(e) = run_cmd("tar", &["-czf", &archive_s, "-C", &parent_s, leaf]).await {
                return e;
            }
        }
        BackupEngine::Postgres | BackupEngine::Mysql => {
            let (Some(db), Some(user)) = (p.database.as_deref(), p.user.as_deref()) else {
                return RpcResponse::failure(
                    ErrorCode::ValidationFailed,
                    "database and user are required for SQL backups",
                    false,
                );
            };
            if !is_valid_safe_name(&p.target)
                || !is_valid_safe_name(db)
                || !is_valid_safe_name(user)
            {
                return RpcResponse::failure(
                    ErrorCode::ValidationFailed,
                    "invalid container, database, or user name",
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
            let dump_args: Vec<&str> = match p.engine {
                BackupEngine::Postgres => vec!["exec", &p.target, "pg_dump", "-U", user, db],
                BackupEngine::Mysql => vec!["exec", &p.target, "mysqldump", "-u", user, db],
                BackupEngine::Directory => unreachable!(),
            };
            let dump_out = match Command::new("docker").args(&dump_args).output().await {
                Ok(o) if o.status.success() => o.stdout,
                Ok(o) => {
                    return RpcResponse::failure(
                        ErrorCode::InternalError,
                        String::from_utf8_lossy(&o.stderr).trim().to_string(),
                        false,
                    );
                }
                Err(e) => {
                    return RpcResponse::failure(ErrorCode::InternalError, e.to_string(), false);
                }
            };
            let mut gzip = match Command::new("gzip")
                .arg("-c")
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .spawn()
            {
                Ok(c) => c,
                Err(e) => {
                    return RpcResponse::failure(ErrorCode::InternalError, e.to_string(), false);
                }
            };
            if let Some(mut stdin) = gzip.stdin.take()
                && stdin.write_all(&dump_out).await.is_err()
            {
                return RpcResponse::failure(
                    ErrorCode::InternalError,
                    "failed writing dump stream to gzip",
                    false,
                );
            }
            let gz_out = match gzip.wait_with_output().await {
                Ok(o) if o.status.success() => o.stdout,
                _ => {
                    return RpcResponse::failure(
                        ErrorCode::InternalError,
                        "gzip compression failed",
                        false,
                    );
                }
            };
            if std::fs::write(&archive_path, &gz_out).is_err() {
                return RpcResponse::failure(
                    ErrorCode::InternalError,
                    "failed writing backup archive",
                    false,
                );
            }
        }
    }

    // Mandatory integrity verification: gzip -t + non-empty + SHA-256
    let archive_s = archive_path.to_string_lossy().to_string();
    if let Err(e) = run_cmd("gzip", &["-t", &archive_s]).await {
        return RpcResponse::failure(
            ErrorCode::InternalError,
            format!("backup integrity check (gzip -t) failed: {:?}", e.error),
            false,
        );
    }
    let bytes = match std::fs::read(&archive_path) {
        Ok(b) if !b.is_empty() => b,
        _ => {
            return RpcResponse::failure(
                ErrorCode::InternalError,
                "backup archive is empty or unreadable",
                false,
            );
        }
    };
    let digest = sha256_hex(&bytes);
    let size = bytes.len();
    let mut s3_meta = serde_json::Value::Null;
    if let Some(ref s3_cfg) = p.s3 {
        let obj_name = archive_path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("backup.gz");
        match s3::upload_object(s3_cfg, obj_name, bytes).await {
            Ok((key, etag)) => {
                s3_meta = json!({ "bucket": s3_cfg.bucket, "key": key, "etag": etag });
            }
            Err(msg) => {
                return RpcResponse::failure(
                    ErrorCode::InternalError,
                    format!("backup created locally ({archive_s}) but S3 upload failed: {msg}"),
                    true,
                );
            }
        }
    }
    RpcResponse::success(json!({
        "archive_path": archive_s,
        "bytes": size,
        "sha256": digest,
        "gzip_verified": true,
        "s3": s3_meta,
    }))
}

async fn handle_backup_restore(cfg: &AgentConfig, req: RpcRequest) -> RpcResponse {
    if let Err((code, e)) = cfg.ensure_capability(Capability::Ops) {
        return RpcResponse::failure(code, e.to_string(), false);
    }
    let Ok(p) = serde_json::from_value::<BackupRestoreParams>(req.params) else {
        return RpcResponse::failure(
            ErrorCode::ValidationFailed,
            "expected BackupRestoreParams",
            false,
        );
    };
    if !is_valid_sha256_hex(&p.expected_sha256) {
        return RpcResponse::failure(
            ErrorCode::ValidationFailed,
            "expected_sha256 must be 64 hex characters",
            false,
        );
    }
    let safe_archive = match safe_resolve_under(
        Path::new(&p.archive_path),
        std::slice::from_ref(&cfg.backup_root),
    ) {
        Ok(a) => a,
        Err(msg) => return RpcResponse::failure(ErrorCode::ValidationFailed, msg, false),
    };
    let archive_s = safe_archive.to_string_lossy().to_string();

    // Verify integrity + SHA-256 BEFORE touching target
    if let Err(e) = run_cmd("gzip", &["-t", &archive_s]).await {
        return RpcResponse::failure(
            ErrorCode::ValidationFailed,
            format!("archive failed gzip -t: {:?}", e.error),
            false,
        );
    }
    let bytes = match std::fs::read(&safe_archive) {
        Ok(b) if !b.is_empty() => b,
        _ => {
            return RpcResponse::failure(
                ErrorCode::ValidationFailed,
                "archive is empty or unreadable",
                false,
            );
        }
    };
    let actual_sha = sha256_hex(&bytes);
    if !actual_sha.eq_ignore_ascii_case(&p.expected_sha256) {
        return RpcResponse::failure(
            ErrorCode::ValidationFailed,
            format!(
                "archive SHA-256 mismatch before restore: expected {}, got {actual_sha}",
                p.expected_sha256
            ),
            false,
        );
    }

    if req.dry_run {
        return RpcResponse::success(json!({
            "dry_run": true,
            "archive_verified": true,
            "sha256": actual_sha,
            "pre_restore_snapshot": p.pre_restore_snapshot,
        }));
    }

    let mut pre_snapshot_path: Option<String> = None;
    match p.engine {
        BackupEngine::Directory => {
            let safe_target = match safe_resolve_under(Path::new(&p.target), &cfg.allowed_roots) {
                Ok(t) => t,
                Err(msg) => return RpcResponse::failure(ErrorCode::ValidationFailed, msg, false),
            };
            let parent = safe_target.parent().unwrap_or(Path::new("/"));
            let leaf = match safe_target.file_name().and_then(|n| n.to_str()) {
                Some(l) => l,
                None => {
                    return RpcResponse::failure(
                        ErrorCode::ValidationFailed,
                        "invalid target directory",
                        false,
                    );
                }
            };
            if p.pre_restore_snapshot && safe_target.exists() {
                let stamp = Utc::now().format("%Y%m%dT%H%M%SZ");
                let snap = cfg.backup_root.join(format!("pre-restore-{stamp}.tar.gz"));
                let snap_s = snap.to_string_lossy().to_string();
                let parent_s = parent.to_string_lossy().to_string();
                if let Err(e) = run_cmd("tar", &["-czf", &snap_s, "-C", &parent_s, leaf]).await {
                    return e;
                }
                if let Err(e) = run_cmd("gzip", &["-t", &snap_s]).await {
                    return e;
                }
                pre_snapshot_path = Some(snap_s);
            }
            let parent_s = parent.to_string_lossy().to_string();
            if let Err(e) = run_cmd("tar", &["-xzf", &archive_s, "-C", &parent_s]).await {
                return e;
            }
        }
        BackupEngine::Postgres | BackupEngine::Mysql => {
            let (Some(db), Some(user)) = (p.database.as_deref(), p.user.as_deref()) else {
                return RpcResponse::failure(
                    ErrorCode::ValidationFailed,
                    "database and user required for SQL restore",
                    false,
                );
            };
            if !is_valid_safe_name(&p.target)
                || !is_valid_safe_name(db)
                || !is_valid_safe_name(user)
            {
                return RpcResponse::failure(
                    ErrorCode::ValidationFailed,
                    "invalid container, database, or user name",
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
            let sql_bytes = match Command::new("gzip")
                .args(["-dc", &archive_s])
                .output()
                .await
            {
                Ok(o) if o.status.success() => o.stdout,
                _ => {
                    return RpcResponse::failure(
                        ErrorCode::InternalError,
                        "gzip decompression failed",
                        false,
                    );
                }
            };
            let restore_args: Vec<&str> = match p.engine {
                BackupEngine::Postgres => vec!["exec", "-i", &p.target, "psql", "-U", user, db],
                BackupEngine::Mysql => vec!["exec", "-i", &p.target, "mysql", "-u", user, db],
                BackupEngine::Directory => unreachable!(),
            };
            let mut child = match Command::new("docker")
                .args(&restore_args)
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
            {
                Ok(c) => c,
                Err(e) => {
                    return RpcResponse::failure(ErrorCode::InternalError, e.to_string(), false);
                }
            };
            if let Some(mut stdin) = child.stdin.take()
                && stdin.write_all(&sql_bytes).await.is_err()
            {
                return RpcResponse::failure(
                    ErrorCode::InternalError,
                    "failed piping SQL dump to container",
                    false,
                );
            }
            match child.wait_with_output().await {
                Ok(o) if o.status.success() => {}
                Ok(o) => {
                    return RpcResponse::failure(
                        ErrorCode::InternalError,
                        String::from_utf8_lossy(&o.stderr).trim().to_string(),
                        false,
                    );
                }
                Err(e) => {
                    return RpcResponse::failure(ErrorCode::InternalError, e.to_string(), false);
                }
            }
        }
    }

    RpcResponse::success(json!({
        "restored": true,
        "archive_path": archive_s,
        "sha256": actual_sha,
        "pre_restore_snapshot": pre_snapshot_path,
    }))
}

async fn handle_self_update(cfg: &AgentConfig, req: RpcRequest) -> RpcResponse {
    if let Err((code, e)) = cfg.ensure_capability(Capability::Ops) {
        return RpcResponse::failure(code, e.to_string(), false);
    }
    let Ok(p) = serde_json::from_value::<SelfUpdateParams>(req.params) else {
        return RpcResponse::failure(
            ErrorCode::ValidationFailed,
            "expected SelfUpdateParams",
            false,
        );
    };
    if !p.download_url.starts_with("https://") {
        return RpcResponse::failure(
            ErrorCode::ValidationFailed,
            "self_update download_url must use https://",
            false,
        );
    }
    if !is_valid_sha256_hex(&p.expected_sha256) {
        return RpcResponse::failure(
            ErrorCode::ValidationFailed,
            "expected_sha256 must be 64 hex characters",
            false,
        );
    }
    if req.dry_run {
        return RpcResponse::success(json!({
            "dry_run": true,
            "download_url": p.download_url,
            "expected_sha256": p.expected_sha256,
        }));
    }

    let bytes = match reqwest::get(&p.download_url).await {
        Ok(r) if r.status().is_success() => match r.bytes().await {
            Ok(b) => b,
            Err(e) => return RpcResponse::failure(ErrorCode::InternalError, e.to_string(), true),
        },
        Ok(r) => {
            return RpcResponse::failure(
                ErrorCode::InternalError,
                format!("download returned HTTP {}", r.status()),
                true,
            );
        }
        Err(e) => return RpcResponse::failure(ErrorCode::InternalError, e.to_string(), true),
    };

    let actual_sha = sha256_hex(&bytes);
    if !actual_sha.eq_ignore_ascii_case(&p.expected_sha256) {
        return RpcResponse::failure(
            ErrorCode::ValidationFailed,
            format!(
                "SHA-256 mismatch: expected {}, got {actual_sha}",
                p.expected_sha256
            ),
            false,
        );
    }

    let staged = cfg.state_dir.join("opsku-agent.staged");
    if std::fs::create_dir_all(&cfg.state_dir).is_err() || std::fs::write(&staged, &bytes).is_err()
    {
        return RpcResponse::failure(
            ErrorCode::InternalError,
            "failed staging verified binary",
            false,
        );
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&staged, std::fs::Permissions::from_mode(0o755));
    }

    // ponytail: Phase 2 stages & verifies checksum atomically; systemd swap+healthcheck rollback helper will execute the staged binary in Phase 2B.
    RpcResponse::success(json!({
        "staged_path": staged.to_string_lossy(),
        "sha256": actual_sha,
        "verified": true,
    }))
}

async fn handle_fw_allow_temp(cfg: &AgentConfig, req: RpcRequest) -> RpcResponse {
    if let Err((code, e)) = cfg.ensure_capability(Capability::Ops) {
        return RpcResponse::failure(code, e.to_string(), false);
    }
    let Ok(p) = serde_json::from_value::<FwAllowTempParams>(req.params) else {
        return RpcResponse::failure(
            ErrorCode::ValidationFailed,
            "expected FwAllowTempParams",
            false,
        );
    };
    let rules = match render_nft_whitelist_rules(&p) {
        Ok(r) => r,
        Err(msg) => return RpcResponse::failure(ErrorCode::ValidationFailed, msg, false),
    };
    let ttl_secs = p.ttl_secs.clamp(60, 86_400);
    let expires_at = (Utc::now() + chrono::Duration::seconds(ttl_secs as i64)).to_rfc3339();
    let table_name = format!("opsku_fw_{}", p.rule_name.replace('-', "_"));

    if req.dry_run {
        return RpcResponse::success(json!({
            "dry_run": true,
            "table": table_name,
            "ttl_secs": ttl_secs,
            "expires_at": expires_at,
            "nft_rules": rules,
        }));
    }

    let nft_bin = if Path::new("/usr/sbin/nft").exists() {
        "/usr/sbin/nft"
    } else if Path::new("/sbin/nft").exists() {
        "/sbin/nft"
    } else {
        return RpcResponse::failure(
            ErrorCode::ModuleUnavailable,
            "nftables binary not detected on this host",
            false,
        );
    };

    if std::fs::create_dir_all(&cfg.state_dir).is_err() {
        return RpcResponse::failure(ErrorCode::InternalError, "cannot prepare state_dir", false);
    }
    let rule_file = cfg.state_dir.join(format!("{table_name}.nft"));
    if std::fs::write(&rule_file, &rules).is_err() {
        return RpcResponse::failure(ErrorCode::InternalError, "failed writing nft file", false);
    }
    let rule_s = rule_file.to_string_lossy().to_string();
    if let Err(e) = run_cmd(nft_bin, &["--check", "--file", &rule_s]).await {
        return e;
    }
    let _ = run_cmd(nft_bin, &["delete", "table", "inet", &table_name]).await;
    if let Err(e) = run_cmd(nft_bin, &["--file", &rule_s]).await {
        return e;
    }

    // Auto-revoke timer guarantees temporary firewall access never lingers past TTL.
    let bin_owned = nft_bin.to_string();
    let tbl_owned = table_name.clone();
    tokio::spawn(async move {
        tokio::time::sleep(std::time::Duration::from_secs(ttl_secs)).await;
        let _ = Command::new(&bin_owned)
            .args(["delete", "table", "inet", &tbl_owned])
            .output()
            .await;
    });

    RpcResponse::success(json!({
        "table": table_name,
        "ttl_secs": ttl_secs,
        "expires_at": expires_at,
        "applied": true,
    }))
}

async fn handle_fw_revoke(cfg: &AgentConfig, req: RpcRequest) -> RpcResponse {
    if let Err((code, e)) = cfg.ensure_capability(Capability::Ops) {
        return RpcResponse::failure(code, e.to_string(), false);
    }
    let Ok(p) = serde_json::from_value::<FwRevokeParams>(req.params) else {
        return RpcResponse::failure(
            ErrorCode::ValidationFailed,
            "expected FwRevokeParams",
            false,
        );
    };
    if !is_valid_safe_name(&p.rule_name) || p.rule_name.contains('.') || p.rule_name.contains('@') {
        return RpcResponse::failure(ErrorCode::ValidationFailed, "invalid rule_name", false);
    }
    let table_name = format!("opsku_fw_{}", p.rule_name.replace('-', "_"));
    if req.dry_run {
        return RpcResponse::success(json!({
            "dry_run": true,
            "would_delete_table": table_name,
        }));
    }
    let nft_bin = if Path::new("/usr/sbin/nft").exists() {
        "/usr/sbin/nft"
    } else if Path::new("/sbin/nft").exists() {
        "/sbin/nft"
    } else {
        return RpcResponse::failure(
            ErrorCode::ModuleUnavailable,
            "nftables binary not detected on this host",
            false,
        );
    };
    match run_cmd(nft_bin, &["delete", "table", "inet", &table_name]).await {
        Ok(_) => RpcResponse::success(json!({ "table": table_name, "revoked": true })),
        Err(e) => e,
    }
}

async fn handle_compose_lint(cfg: &AgentConfig, req: RpcRequest) -> RpcResponse {
    if let Err((code, e)) = cfg.ensure_capability(Capability::Observe) {
        return RpcResponse::failure(code, e.to_string(), false);
    }
    let Ok(p) = serde_json::from_value::<ComposeLintParams>(req.params) else {
        return RpcResponse::failure(
            ErrorCode::ValidationFailed,
            "expected { compose_file }",
            false,
        );
    };
    let compose_path = match safe_resolve_under(Path::new(&p.compose_file), &cfg.allowed_roots) {
        Ok(path) => path,
        Err(msg) => return RpcResponse::failure(ErrorCode::ValidationFailed, msg, false),
    };
    let yaml = match std::fs::read_to_string(&compose_path) {
        Ok(y) => y,
        Err(e) => return RpcResponse::failure(ErrorCode::ValidationFailed, e.to_string(), false),
    };
    let report = lint_compose_yaml(&yaml);
    RpcResponse::success(serde_json::to_value(report).unwrap_or_default())
}

async fn handle_safe_pull(cfg: &AgentConfig, req: RpcRequest) -> RpcResponse {
    if let Err((code, e)) = cfg.ensure_capability(Capability::Deploy) {
        return RpcResponse::failure(code, e.to_string(), false);
    }
    let Ok(p) = serde_json::from_value::<SafePullParams>(req.params) else {
        return RpcResponse::failure(
            ErrorCode::ValidationFailed,
            "expected SafePullParams",
            false,
        );
    };
    if !is_valid_image_ref(&p.image) {
        return RpcResponse::failure(
            ErrorCode::ValidationFailed,
            "invalid container image ref",
            false,
        );
    }
    let severity = p.fail_on_severity.to_ascii_uppercase();
    if !matches!(severity.as_str(), "CRITICAL" | "HIGH") {
        return RpcResponse::failure(
            ErrorCode::ValidationFailed,
            "fail_on_severity must be CRITICAL or HIGH",
            false,
        );
    }
    let min_age_hours = p.min_age_hours.min(720);
    if req.dry_run {
        return RpcResponse::success(json!({
            "dry_run": true,
            "image": p.image,
            "min_age_hours": min_age_hours,
            "require_trivy_scan": p.require_trivy_scan,
            "fail_on_severity": severity,
        }));
    }
    if !Path::new("/var/run/docker.sock").exists() {
        return RpcResponse::failure(
            ErrorCode::ModuleUnavailable,
            "docker socket not detected on this host",
            false,
        );
    }

    if let Err(e) = run_cmd("docker", &["pull", &p.image]).await {
        return e;
    }

    let created_raw = match run_cmd(
        "docker",
        &["image", "inspect", "--format", "{{.Created}}", &p.image],
    )
    .await
    {
        Ok(s) => s.trim().to_string(),
        Err(e) => return e,
    };
    if let Ok(created_dt) = chrono::DateTime::parse_from_rfc3339(&created_raw) {
        let age_hours = (Utc::now() - created_dt.with_timezone(&Utc)).num_hours();
        if age_hours < min_age_hours as i64 {
            return RpcResponse::failure(
                ErrorCode::ValidationFailed,
                format!(
                    "image cooldown not met: image is {age_hours}h old, minimum required is {min_age_hours}h"
                ),
                false,
            );
        }
    }

    let mut scanned_by = None;
    if p.require_trivy_scan {
        if Path::new("/usr/bin/trivy").exists() || Path::new("/usr/local/bin/trivy").exists() {
            if let Err(e) = run_cmd(
                "trivy",
                &[
                    "image",
                    "--exit-code",
                    "1",
                    "--severity",
                    &severity,
                    "--quiet",
                    &p.image,
                ],
            )
            .await
            {
                return RpcResponse::failure(
                    ErrorCode::ValidationFailed,
                    format!("trivy vulnerability gate blocked image: {:?}", e.error),
                    false,
                );
            }
            scanned_by = Some("trivy");
        } else {
            return RpcResponse::failure(
                ErrorCode::ModuleUnavailable,
                "require_trivy_scan=true but trivy binary is not installed (fail-closed)",
                false,
            );
        }
    }

    RpcResponse::success(json!({
        "image": p.image,
        "created_at": created_raw,
        "min_age_hours": min_age_hours,
        "scanned_by": scanned_by,
        "safe": true,
    }))
}

pub async fn dispatch_rpc(
    cfg: &AgentConfig,
    rt: &AgentRuntime,
    method: &str,
    req: RpcRequest,
) -> RpcResponse {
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
                            Some(
                                json!({ "unit": unit, "load": load, "active": active, "sub": sub }),
                            )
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
        "docker.ps" => {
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
                        .filter_map(|line| serde_json::from_str::<serde_json::Value>(line).ok())
                        .map(|v| {
                            json!({
                                "id": v.get("ID").and_then(|x| x.as_str()).unwrap_or(""),
                                "name": v.get("Names").and_then(|x| x.as_str()).unwrap_or(""),
                                "image": v.get("Image").and_then(|x| x.as_str()).unwrap_or(""),
                                "state": v.get("State").and_then(|x| x.as_str()).unwrap_or(""),
                                "status": v.get("Status").and_then(|x| x.as_str()).unwrap_or(""),
                                "ports": v.get("Ports").and_then(|x| x.as_str()).unwrap_or(""),
                            })
                        })
                        .take(200)
                        .collect();
                    RpcResponse::success(json!({ "containers": containers }))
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
        "docker.compose_apply" => handle_compose_apply(cfg, rt, req).await,
        "docker.compose_lint" => handle_compose_lint(cfg, req).await,
        "docker.safe_pull" => handle_safe_pull(cfg, req).await,
        "backup.run" => handle_backup_run(cfg, req).await,
        "backup.restore" => handle_backup_restore(cfg, req).await,
        "agent.self_update" => handle_self_update(cfg, req).await,
        "fw.allow_temp" => handle_fw_allow_temp(cfg, req).await,
        "fw.revoke" => handle_fw_revoke(cfg, req).await,
        _ => RpcResponse::failure(
            ErrorCode::ValidationFailed,
            format!("unknown rpc method: {method}"),
            false,
        ),
    }
}

pub async fn run_session_once(cfg: &AgentConfig, sk: &SigningKey) -> Result<(), AgentError> {
    let rt = AgentRuntime::default();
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
    let env: Envelope =
        serde_json::from_str(&challenge_txt).map_err(|e| AgentError::Protocol(e.to_string()))?;
    if env.msg_type != "auth.challenge" {
        return Err(AgentError::Protocol(format!(
            "unexpected frame {}",
            env.msg_type
        )));
    }
    let ch: AuthChallenge =
        serde_json::from_value(env.payload).map_err(|e| AgentError::Protocol(e.to_string()))?;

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

    let (out_tx, mut out_rx) = tokio::sync::mpsc::channel::<Envelope>(128);
    let mut stream_mgr = streams::StreamManager::default();
    let mut ticker = tokio::time::interval(std::time::Duration::from_secs(
        cfg.metrics_interval_secs.max(1),
    ));
    let session_res: Result<(), AgentError> = loop {
        tokio::select! {
            _ = ticker.tick() => {
                let tick_env = Envelope::new(
                    FrameKind::Event,
                    "metrics.tick",
                    serde_json::to_value(collect_metrics()).expect("serialize"),
                );
                if let Err(e) = ws.send(Message::Text(serde_json::to_string(&tick_env).expect("serialize").into())).await {
                    break Err(AgentError::Ws(e.to_string()));
                }
            }
            Some(out_env) = out_rx.recv() => {
                let txt = serde_json::to_string(&out_env).expect("serialize stream");
                if let Err(e) = ws.send(Message::Text(txt.into())).await {
                    break Err(AgentError::Ws(e.to_string()));
                }
            }
            incoming = ws.next() => {
                match incoming {
                    Some(Ok(Message::Text(txt))) => {
                        if let Ok(in_env) = serde_json::from_str::<Envelope>(&txt) {
                            match in_env.kind {
                                FrameKind::Req => {
                                    let resp = match serde_json::from_value::<RpcRequest>(in_env.payload) {
                                        Ok(rpc_req) => dispatch_rpc(cfg, &rt, &in_env.msg_type, rpc_req).await,
                                        Err(e) => RpcResponse::failure(
                                            ErrorCode::ValidationFailed,
                                            format!("invalid rpc request payload: {e}"),
                                            false,
                                        ),
                                    };
                                    let reply_env = Envelope::reply(
                                        in_env.id,
                                        in_env.msg_type,
                                        serde_json::to_value(resp).expect("serialize rpc res"),
                                    );
                                    if let Err(e) = ws.send(Message::Text(
                                        serde_json::to_string(&reply_env).expect("serialize").into(),
                                    )).await {
                                        break Err(AgentError::Ws(e.to_string()));
                                    }
                                }
                                FrameKind::Stream => {
                                    stream_mgr.handle_stream_frame(cfg, in_env, &out_tx).await;
                                }
                                _ => {}
                            }
                        }
                    }
                    Some(Ok(Message::Close(_))) | None => break Ok(()),
                    Some(Err(e)) => break Err(AgentError::Ws(e.to_string())),
                    _ => {}
                }
            }
        }
    };
    stream_mgr.shutdown_all();
    session_res
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_cfg(caps: Vec<Capability>, root: PathBuf, backup_root: PathBuf) -> AgentConfig {
        AgentConfig {
            core_ws_url: "ws://127.0.0.1:8090/api/v1/agent/ws".into(),
            node_id: Uuid::new_v4(),
            capabilities: caps,
            state_dir: root.join("state"),
            metrics_interval_secs: 10,
            allowed_roots: vec![root],
            backup_root,
        }
    }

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
    fn safe_resolve_under_blocks_traversal_and_escape() {
        let base = std::env::temp_dir().join(format!("opsku-path-{}", Uuid::new_v4()));
        let inside = base.join("app");
        std::fs::create_dir_all(&inside).unwrap();
        let file_inside = inside.join("compose.yml");
        std::fs::write(&file_inside, "services: {}").unwrap();

        assert!(safe_resolve_under(&file_inside, std::slice::from_ref(&base)).is_ok());
        assert!(safe_resolve_under(Path::new("/etc/hosts"), std::slice::from_ref(&base)).is_err());

        let _ = std::fs::remove_dir_all(&base);
    }

    #[tokio::test]
    async fn compose_deploy_enforces_single_concurrency_lock() {
        let base = std::env::temp_dir().join(format!("opsku-lock-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&base).unwrap();
        let cfg = test_cfg(
            vec![Capability::Observe, Capability::Deploy],
            base.clone(),
            base.join("backups"),
        );
        let rt = AgentRuntime::default();
        let _held = rt.deploy_lock.clone().acquire_owned().await.unwrap();

        let req = RpcRequest {
            idempotency_key: "dep-2".into(),
            actor: "admin".into(),
            timeout_ms: 5000,
            dry_run: true,
            approval_id: None,
            params: json!({
                "project": "demo",
                "compose_file": base.join("compose.yml").to_string_lossy()
            }),
        };
        let res = dispatch_rpc(&cfg, &rt, "docker.compose_apply", req).await;
        assert!(!res.ok);
        assert_eq!(res.error.unwrap().code, ErrorCode::ConcurrencyBusy);
        let _ = std::fs::remove_dir_all(&base);
    }

    #[tokio::test]
    async fn directory_backup_creates_gzip_verified_archive_with_sha256() {
        let base = std::env::temp_dir().join(format!("opsku-bak-{}", Uuid::new_v4()));
        let data_dir = base.join("app-data");
        let backup_root = base.join("backups");
        std::fs::create_dir_all(&data_dir).unwrap();
        std::fs::write(data_dir.join("sample.txt"), "opsku-verified-backup").unwrap();

        let cfg = test_cfg(
            vec![Capability::Observe, Capability::Ops],
            base.clone(),
            backup_root.clone(),
        );
        let rt = AgentRuntime::default();
        let req = RpcRequest {
            idempotency_key: "bak-1".into(),
            actor: "admin".into(),
            timeout_ms: 10_000,
            dry_run: false,
            approval_id: None,
            params: json!({
                "engine": "directory",
                "target": data_dir.to_string_lossy(),
                "output_dir": backup_root.to_string_lossy()
            }),
        };
        let res = dispatch_rpc(&cfg, &rt, "backup.run", req).await;
        assert!(res.ok, "backup failed: {:?}", res.error);
        let data = res.data.unwrap();
        assert_eq!(data["gzip_verified"], true);
        let archive = PathBuf::from(data["archive_path"].as_str().unwrap());
        let on_disk_sha = sha256_hex(&std::fs::read(&archive).unwrap());
        assert_eq!(data["sha256"].as_str().unwrap(), on_disk_sha);

        let _ = std::fs::remove_dir_all(&base);
    }

    #[tokio::test]
    async fn self_update_rejects_insecure_http_and_bad_sha256() {
        let base = std::env::temp_dir().join(format!("opsku-upd-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&base).unwrap();
        let cfg = test_cfg(vec![Capability::Ops], base.clone(), base.join("backups"));
        let rt = AgentRuntime::default();

        let bad_url = dispatch_rpc(
            &cfg,
            &rt,
            "agent.self_update",
            RpcRequest {
                idempotency_key: "u1".into(),
                actor: "admin".into(),
                timeout_ms: 5000,
                dry_run: true,
                approval_id: None,
                params: json!({
                    "download_url": "http://insecure.example/agent",
                    "expected_sha256": sha256_hex(b"bin")
                }),
            },
        )
        .await;
        assert_eq!(bad_url.error.unwrap().code, ErrorCode::ValidationFailed);

        let bad_sha = dispatch_rpc(
            &cfg,
            &rt,
            "agent.self_update",
            RpcRequest {
                idempotency_key: "u2".into(),
                actor: "admin".into(),
                timeout_ms: 5000,
                dry_run: true,
                approval_id: None,
                params: json!({
                    "download_url": "https://releases.example/agent",
                    "expected_sha256": "not-a-sha"
                }),
            },
        )
        .await;
        assert_eq!(bad_sha.error.unwrap().code, ErrorCode::ValidationFailed);

        let _ = std::fs::remove_dir_all(&base);
    }

    #[tokio::test]
    async fn compose_apply_blocked_by_security_linter_before_docker() {
        let base = std::env::temp_dir().join(format!("opsku-lint-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&base).unwrap();
        let compose = base.join("compose.yml");
        std::fs::write(
            &compose,
            "services:\n  mysql:\n    image: mysql:8.4\n    ports:\n      - \"3306:3306\"\n",
        )
        .unwrap();

        let cfg = test_cfg(
            vec![Capability::Observe, Capability::Deploy],
            base.clone(),
            base.join("backups"),
        );
        let rt = AgentRuntime::default();
        let res = dispatch_rpc(
            &cfg,
            &rt,
            "docker.compose_apply",
            RpcRequest {
                idempotency_key: "lint-block-1".into(),
                actor: "admin".into(),
                timeout_ms: 5000,
                dry_run: true,
                approval_id: None,
                params: json!({
                    "project": "db",
                    "compose_file": compose.to_string_lossy()
                }),
            },
        )
        .await;
        assert!(!res.ok);
        let err = res.error.unwrap();
        assert_eq!(err.code, ErrorCode::ValidationFailed);
        assert!(err.message.contains("PUBLIC_DB_PORT"));
        let _ = std::fs::remove_dir_all(&base);
    }

    #[tokio::test]
    async fn safe_pull_dry_run_validates_image_and_severity() {
        let base = std::env::temp_dir().join(format!("opsku-pull-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&base).unwrap();
        let cfg = test_cfg(vec![Capability::Deploy], base.clone(), base.join("backups"));
        let rt = AgentRuntime::default();

        let ok = dispatch_rpc(
            &cfg,
            &rt,
            "docker.safe_pull",
            RpcRequest {
                idempotency_key: "sp-1".into(),
                actor: "admin".into(),
                timeout_ms: 5000,
                dry_run: true,
                approval_id: None,
                params: json!({
                    "image": "ghcr.io/busyra-tech/vpsku:v3.0.0",
                    "min_age_hours": 48,
                    "require_trivy_scan": true,
                    "fail_on_severity": "CRITICAL"
                }),
            },
        )
        .await;
        assert!(ok.ok);

        let bad = dispatch_rpc(
            &cfg,
            &rt,
            "docker.safe_pull",
            RpcRequest {
                idempotency_key: "sp-2".into(),
                actor: "admin".into(),
                timeout_ms: 5000,
                dry_run: true,
                approval_id: None,
                params: json!({
                    "image": "nginx;rm -rf /",
                    "min_age_hours": 24
                }),
            },
        )
        .await;
        assert_eq!(bad.error.unwrap().code, ErrorCode::ValidationFailed);
        let _ = std::fs::remove_dir_all(&base);
    }

    #[tokio::test]
    async fn backup_restore_verifies_sha256_takes_pre_snapshot_and_restores_data() {
        let base = std::env::temp_dir().join(format!("opsku-restore-{}", Uuid::new_v4()));
        let data_dir = base.join("app-data");
        let backup_root = base.join("backups");
        std::fs::create_dir_all(&data_dir).unwrap();
        let file = data_dir.join("config.txt");
        std::fs::write(&file, "original-v1").unwrap();

        let cfg = test_cfg(
            vec![Capability::Observe, Capability::Ops],
            base.clone(),
            backup_root.clone(),
        );
        let rt = AgentRuntime::default();

        let bak = dispatch_rpc(
            &cfg,
            &rt,
            "backup.run",
            RpcRequest {
                idempotency_key: "r-bak-1".into(),
                actor: "admin".into(),
                timeout_ms: 10_000,
                dry_run: false,
                approval_id: None,
                params: json!({
                    "engine": "directory",
                    "target": data_dir.to_string_lossy(),
                    "output_dir": backup_root.to_string_lossy()
                }),
            },
        )
        .await;
        assert!(bak.ok);
        let bak_data = bak.data.unwrap();
        let archive = bak_data["archive_path"].as_str().unwrap().to_string();
        let sha = bak_data["sha256"].as_str().unwrap().to_string();

        // Corrupt/mutate live file
        std::fs::write(&file, "broken-v2").unwrap();

        // Wrong SHA-256 must fail BEFORE touching file
        let wrong_sha = dispatch_rpc(
            &cfg,
            &rt,
            "backup.restore",
            RpcRequest {
                idempotency_key: "r-bad-1".into(),
                actor: "admin".into(),
                timeout_ms: 10_000,
                dry_run: false,
                approval_id: Some("apr-1".into()),
                params: json!({
                    "engine": "directory",
                    "archive_path": archive,
                    "expected_sha256": sha256_hex(b"tampered"),
                    "target": data_dir.to_string_lossy(),
                    "pre_restore_snapshot": true
                }),
            },
        )
        .await;
        assert_eq!(wrong_sha.error.unwrap().code, ErrorCode::ValidationFailed);
        assert_eq!(std::fs::read_to_string(&file).unwrap(), "broken-v2");

        // Valid SHA-256 restores original-v1 and creates verified pre-restore snapshot
        let ok = dispatch_rpc(
            &cfg,
            &rt,
            "backup.restore",
            RpcRequest {
                idempotency_key: "r-ok-1".into(),
                actor: "admin".into(),
                timeout_ms: 10_000,
                dry_run: false,
                approval_id: Some("apr-1".into()),
                params: json!({
                    "engine": "directory",
                    "archive_path": archive,
                    "expected_sha256": sha,
                    "target": data_dir.to_string_lossy(),
                    "pre_restore_snapshot": true
                }),
            },
        )
        .await;
        assert!(ok.ok, "restore failed: {:?}", ok.error);
        let ok_data = ok.data.unwrap();
        assert_eq!(std::fs::read_to_string(&file).unwrap(), "original-v1");
        let snap = PathBuf::from(ok_data["pre_restore_snapshot"].as_str().unwrap());
        assert!(snap.exists());

        let _ = std::fs::remove_dir_all(&base);
    }
}
