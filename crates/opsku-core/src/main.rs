use opsku_core::{AppState, build_router, config::CoreConfig, init_db, spawn_backup_scheduler};
use tracing_subscriber::EnvFilter;

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()))
        .init();

    let cfg = match CoreConfig::from_env() {
        Ok(c) => c,
        Err(e) => {
            tracing::error!(error = %e, "opsku-core refused to start (fail-closed)");
            std::process::exit(1);
        }
    };

    let db = init_db(&cfg.database_url)
        .await
        .expect("failed to initialize opsku-core database");

    let state = AppState::new(db, cfg.admin_token);
    spawn_backup_scheduler(state.clone());
    let app = build_router(state);
    let listener = tokio::net::TcpListener::bind(cfg.bind_addr)
        .await
        .expect("failed to bind listener");

    tracing::info!(addr = %cfg.bind_addr, "opsku-core listening");
    axum::serve(listener, app)
        .await
        .expect("opsku-core server exited with error");
}
