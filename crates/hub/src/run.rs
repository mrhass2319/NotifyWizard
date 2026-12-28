//! Hub process startup (used by `arr-apprise hub` and `arr-apprise-hub`).

use std::net::SocketAddr;
use std::time::Duration;

use crate::auth::{session_valid, PasswordCfg};
use crate::config::Config;
use crate::models::{Session, SvixSeen};
use crate::repo::{self, Repo};
use crate::state::AppState;

/// Initialise logging (`RUST_LOG`).
pub fn init_tracing() {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info,hub=info".into()),
        )
        .init();
}

/// Run the hub (configured from the environment) until SIGINT/SIGTERM.
pub async fn run() -> anyhow::Result<()> {
    let config = Config::from_env()?;
    let keys = objstore::Keyring::from_env()?;
    let store = objstore::Store::open(&config.data_dir, keys).await?;
    let repo = Repo::new(store);

    let bind = config.bind;
    let state = AppState::new(config, repo.clone(), PasswordCfg::PRODUCTION, None)?;

    if !repo.any_users().await? {
        let mut tok = state.setup_token.lock().map_err(|_| anyhow::anyhow!("setup token lock poisoned"))?;
        if tok.is_none() {
            let generated = crate::util::random_token();
            // Logged once so the operator can complete first-run setup.
            tracing::warn!(setup_token = %generated, "no users exist yet: open {}/setup and use this one-time setup token", state.origin());
            *tok = Some(generated);
        } else {
            tracing::info!("no users exist yet: open {}/setup with ARR_APPRISE_SETUP_TOKEN", state.origin());
        }
    }

    tokio::spawn(crate::delivery::run_worker(state.delivery.clone()));
    tokio::spawn(janitor(state.clone()));

    let app = crate::web::router(state);
    let listener = tokio::net::TcpListener::bind(bind).await?;
    tracing::info!(%bind, "hub listening");
    axum::serve(listener, app.into_make_service_with_connect_info::<SocketAddr>())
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
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut s) => {
                s.recv().await;
            }
            Err(_) => std::future::pending::<()>().await,
        }
    };
    #[cfg(not(unix))]
    let term = std::future::pending::<()>();
    tokio::select! {
        _ = ctrl_c => {}
        _ = term => {}
    }
    tracing::info!("shutting down");
}

/// Periodic cleanup of expired sessions, replay markers and limiter state.
async fn janitor(state: AppState) {
    let mut tick = tokio::time::interval(Duration::from_secs(600));
    loop {
        tick.tick().await;
        state.limiters.cleanup();
        let now = crate::util::now();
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
