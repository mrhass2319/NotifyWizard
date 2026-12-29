//! Hub process startup (used by `notifywizard hub` and `notifywizard-hub`).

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
    tls_server::install_default_crypto_provider();
    let config = Config::from_env()?;
    let keys = objstore::Keyring::from_env()?;
    let store = objstore::Store::open(&config.data_dir, keys).await?;
    let repo = Repo::new(store.clone());

    let bind = config.bind;
    let tls_cfg = config.tls.clone();
    // Bind before obtaining certificates so ACME TLS-ALPN-01 validation can connect.
    let listener = tokio::net::TcpListener::bind(bind).await?;
    let tls = match &tls_cfg {
        Some(t) => Some(tls_server::Tls::start(t.mode.clone(), store.clone()).await?),
        None => None,
    };
    let state = AppState::new(config, repo.clone(), PasswordCfg::PRODUCTION, None)?;
    if let Some(ca) = tls.as_ref().and_then(|t| t.ca_pem()) {
        // The CA certificate is public; export it for import into browsers / connectors.
        let ca_path = state.config.data_dir.join("internal-ca.pem");
        if let Err(e) = std::fs::write(&ca_path, ca) {
            tracing::warn!(error = %e, "could not write {}", ca_path.display());
        }
        tracing::info!(fingerprint = %tls_server::pem_fingerprint(ca).unwrap_or_default(), path = %ca_path.display(), "internal HTTPS CA");
        let _ = state.tls_ca_pem.set(ca.to_owned());
    }

    if !repo.any_users().await? {
        let mut tok = state.setup_token.lock().map_err(|_| anyhow::anyhow!("setup token lock poisoned"))?;
        if tok.is_none() {
            let generated = crate::util::random_token();
            // Logged once so the operator can complete first-run setup.
            tracing::warn!(setup_token = %generated, "no users exist yet: open {}/setup and use this one-time setup token", state.origin());
            *tok = Some(generated);
        } else {
            tracing::info!("no users exist yet: open {}/setup with NOTIFYWIZARD_SETUP_TOKEN", state.origin());
        }
    }

    tokio::spawn(crate::delivery::run_worker(state.delivery.clone()));
    tokio::spawn(janitor(state.clone()));
    tokio::spawn(crate::newsletter::run_scheduler(state.delivery.clone()));
    tokio::spawn(crate::health::run_checker(state.delivery.clone(), state.origin()));

    let origin = state.origin();
    let app = crate::web::router(state);
    let Some(tls) = tls else {
        tracing::info!(%bind, "hub listening (plain HTTP: put a TLS proxy in front or set NOTIFYWIZARD_TLS)");
        axum::serve(listener, app.into_make_service_with_connect_info::<SocketAddr>())
            .with_graceful_shutdown(shutdown())
            .await?;
        return Ok(());
    };
    let (stop_tx, stop_rx) = tokio::sync::watch::channel(false);
    let redirect = match tls_cfg.and_then(|t| t.redirect_bind) {
        Some(rb) => {
            let l = tokio::net::TcpListener::bind(rb).await?;
            tracing::info!(bind = %rb, "HTTP->HTTPS redirect listening");
            let mut rx = stop_rx.clone();
            Some(tokio::spawn(tls_server::serve_redirect(l, origin, async move {
                let _ = rx.changed().await;
            })))
        }
        None => None,
    };
    tracing::info!(%bind, "hub listening (HTTPS, TLS 1.3)");
    let result = tls_server::serve_tls(listener, &tls, app, shutdown()).await;
    let _ = stop_tx.send(true);
    if let Some(r) = redirect {
        let _ = r.await;
    }
    drop(stop_rx);
    result?;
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
