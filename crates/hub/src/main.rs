//! `arr-apprise-hub` entry point.

use std::net::SocketAddr;
use std::time::Duration;

use hub::auth::{session_valid, PasswordCfg};
use hub::config::Config;
use hub::models::{Session, SvixSeen};
use hub::repo::{self, Repo};
use hub::state::AppState;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info,hub=info".into()),
        )
        .init();

    let config = Config::from_env()?;
    let keys = objstore::Keyring::from_env()?;
    let store = objstore::Store::open(&config.data_dir, keys).await?;
    let repo = Repo::new(store);

    let bind = config.bind;
    let state = AppState::new(config, repo.clone(), PasswordCfg::PRODUCTION, None)?;

    if !repo.any_users().await? {
        let mut tok = state.setup_token.lock().map_err(|_| anyhow::anyhow!("setup token lock poisoned"))?;
        if tok.is_none() {
            let generated = hub::util::random_token();
            // Logged once so the operator can complete first-run setup.
            tracing::warn!(setup_token = %generated, "no users exist yet: open {}/setup and use this one-time setup token", state.origin());
            *tok = Some(generated);
        } else {
            tracing::info!("no users exist yet: open {}/setup with ARR_APPRISE_SETUP_TOKEN", state.origin());
        }
    }

    tokio::spawn(hub::delivery::run_worker(state.delivery.clone()));
    tokio::spawn(janitor(state.clone()));

    let app = hub::web::router(state);
    let listener = tokio::net::TcpListener::bind(bind).await?;
    tracing::info!(%bind, "hub listening");
    axum::serve(listener, app.into_make_service_with_connect_info::<SocketAddr>())
        .with_graceful_shutdown(shutdown())
        .await?;
    Ok(())
}

async fn shutdown() {
    let _ = tokio::signal::ctrl_c().await;
    tracing::info!("shutting down");
}

/// Periodic cleanup of expired sessions, replay markers and limiter state.
async fn janitor(state: AppState) {
    let mut tick = tokio::time::interval(Duration::from_secs(600));
    loop {
        tick.tick().await;
        state.limiters.cleanup();
        let now = hub::util::now();
        if let Ok(list) = state.repo.list::<Session>(repo::SESSIONS).await {
            for (id, _, s) in list {
                if !session_valid(&s, now) {
                    let _ = state.repo.delete(repo::SESSIONS, &id).await;
                }
            }
        }
        if let Ok(list) = state.repo.list::<SvixSeen>(repo::SVIX_SEEN).await {
            for (id, _, s) in list {
                if now - s.at > chrono::Duration::days(1) {
                    let _ = state.repo.delete(repo::SVIX_SEEN, &id).await;
                }
            }
        }
        if let Ok(mut m) = state.pending_logins.lock() {
            m.retain(|_, p| p.expires_at > now);
        }
        if let Ok(mut m) = state.oidc_pending.lock() {
            m.retain(|_, p| p.expires_at > now);
        }
    }
}
