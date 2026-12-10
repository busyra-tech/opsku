use opsku_agent::{AgentConfig, load_or_create_identity, run_session_once};
use std::time::Duration;
use tracing_subscriber::EnvFilter;

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()))
        .init();

    let cfg_path = std::env::args()
        .nth(1)
        .unwrap_or_else(|| "/etc/opsku-agent/agent.toml".to_string());
    let raw = std::fs::read_to_string(&cfg_path).unwrap_or_else(|e| {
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
