use opsku_agent::{AgentConfig, enroll_with_core, load_or_create_identity, run_session_once};
use std::path::PathBuf;
use std::time::Duration;
use tracing_subscriber::EnvFilter;

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()))
        .init();

    let args: Vec<String> = std::env::args().collect();
    if args.get(1).map(String::as_str) == Some("enroll") {
        // Usage: opsku-agent enroll <core_http_url> <token> [config_path] [state_dir]
        let (Some(core_url), Some(token)) = (args.get(2), args.get(3)) else {
            eprintln!(
                "Usage: opsku-agent enroll <core_http_url> <token> [config_path] [state_dir]"
            );
            std::process::exit(2);
        };
        let cfg_path = PathBuf::from(
            args.get(4)
                .map(String::as_str)
                .unwrap_or("/etc/opsku-agent/agent.toml"),
        );
        let state_dir = PathBuf::from(
            args.get(5)
                .map(String::as_str)
                .unwrap_or("/var/lib/opsku-agent"),
        );
        match enroll_with_core(core_url, token, &state_dir).await {
            Ok(cfg) => {
                if let Some(parent) = cfg_path.parent() {
                    let _ = std::fs::create_dir_all(parent);
                }
                let toml_text = toml::to_string_pretty(&cfg).expect("serialize agent.toml");
                std::fs::write(&cfg_path, toml_text).expect("write agent.toml");
                tracing::info!(node_id = %cfg.node_id, path = %cfg_path.display(), "enrolled successfully");
                return;
            }
            Err(e) => {
                tracing::error!(error = %e, "enrollment failed");
                std::process::exit(1);
            }
        }
    }

    let cfg_path = args
        .get(1)
        .map(String::as_str)
        .unwrap_or("/etc/opsku-agent/agent.toml");
    let raw = std::fs::read_to_string(cfg_path).unwrap_or_else(|e| {
        tracing::error!(path = %cfg_path, error = %e, "failed to read agent config");
        std::process::exit(1);
    });
    let cfg: AgentConfig = toml::from_str(&raw).unwrap_or_else(|e| {
        tracing::error!(path = %cfg_path, error = %e, "invalid agent config");
        std::process::exit(1);
    });
    let sk = load_or_create_identity(&cfg.state_dir).unwrap_or_else(|e| {
        tracing::error!(error = %e, "failed to load/create Ed25519 identity");
        std::process::exit(1);
    });

    let mut backoff_secs = 1u64;
    loop {
        match run_session_once(&cfg, &sk).await {
            Ok(()) => {
                tracing::info!("agent session closed cleanly; reconnecting");
                backoff_secs = 1;
            }
            Err(e) => {
                tracing::warn!(error = %e, retry_in_secs = backoff_secs, "agent session failed");
                tokio::time::sleep(Duration::from_secs(backoff_secs)).await;
                backoff_secs = (backoff_secs * 2).min(30);
            }
        }
    }
}
