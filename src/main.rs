mod config;
mod credential;
mod db;
mod html;
mod linkedin;
mod signing;
mod web;

use std::sync::Arc;

use anyhow::Context;
use tracing::{info, warn};

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "info,tower_http=info".into()),
        )
        .init();

    let cfg = config::Config::from_env()?;
    std::fs::create_dir_all(&cfg.data_dir)
        .with_context(|| format!("creating data dir {}", cfg.data_dir.display()))?;

    let db = db::Db::open(&cfg.data_dir.join("certify.db"))?;
    let keys = signing::Keys::load(&cfg)?;
    info!(kid = %keys.kid, "signing key loaded");

    if let Some(path) = &cfg.programs_file {
        let n = web::seed_programs(&db, path)?;
        info!(count = n, file = %path.display(), "programs loaded");
    }
    if cfg.admin_token.is_none() {
        warn!("ADMIN_TOKEN is not set: the admin API is disabled (read-only mode)");
    }

    let bind = cfg.bind;
    let public_url = cfg.public_url.clone();
    let app = web::router(Arc::new(web::AppState { cfg, db, keys }));

    let listener = tokio::net::TcpListener::bind(bind)
        .await
        .with_context(|| format!("binding {bind}"))?;
    info!(%bind, %public_url, "certify listening");
    axum::serve(listener, app)
        .with_graceful_shutdown(shutdown())
        .await?;
    Ok(())
}

async fn shutdown() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    #[cfg(unix)]
    let term = async {
        if let Ok(mut s) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            s.recv().await;
        }
    };
    #[cfg(not(unix))]
    let term = std::future::pending::<()>();
    tokio::select! {
        _ = ctrl_c => {},
        _ = term => {},
    }
    info!("shutting down");
}
