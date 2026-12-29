//! Connector library (used by `notifywizard connector` and `notifywizard-connector`): LAN-side agent for the NotifyWizard hub.
//!
//! Receives webhooks / Apprise notifications from local apps, polls local app
//! APIs read-only, and forwards normalized events to the hub over an
//! outbound-only connection.

mod config;
mod health_tracker;
mod hub_client;
mod identity;
mod newsletter;
mod poller;
mod queue;
mod server;

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use anyhow::Context;
use shared_types::protocol::StatusReport;
use tokio::sync::watch;

use config::{ActiveSource, Config, Registry, SourceMap};
use hub_client::{HubClient, HubError};
use identity::LocalSecrets;
use queue::{EventSink, Outbox};

const CONFIG_REFRESH: Duration = Duration::from_secs(30);
const STATUS_INTERVAL: Duration = Duration::from_secs(60);

/// Initialise logging (`RUST_LOG`, `NOTIFYWIZARD_LOG_FORMAT=json`).
pub fn init_tracing() {
    let filter = tracing_subscriber::EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info"));
    let json = std::env::var("NOTIFYWIZARD_LOG_FORMAT").map(|v| v == "json").unwrap_or(false);
    let builder = tracing_subscriber::fmt().with_env_filter(filter).with_target(false);
    if json {
        builder.json().init();
    } else {
        builder.init();
    }
}

async fn shutdown_signal() {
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
}

/// Build the source map from hub config, reusing unchanged entries so secrets
/// are only unsealed when a source changes.
fn build_sources(
    cfg: &Config,
    identity: &identity::Identity,
    remote: shared_types::ConnectorConfig,
    previous: &SourceMap,
) -> SourceMap {
    let mut out = HashMap::new();
    for src in remote.sources {
        if !src.enabled {
            continue;
        }
        if let Some(prev) = previous.get(&src.id) {
            if prev.cfg == src {
                out.insert(src.id.clone(), prev.clone());
                continue;
            }
        }
        let secrets = match src.sealed_secrets.as_deref() {
            Some(sealed) => match identity::unseal_secrets(&identity.secret, sealed) {
                Ok(s) => s,
                Err(e) => {
                    tracing::warn!(source_id = %src.id, error = %e, "skipping source with unusable secrets");
                    continue;
                }
            },
            None => LocalSecrets::default(),
        };
        if src.webhook_enabled {
            tracing::info!(source_id = %src.id, app = ?src.app, url = %cfg.hook_hint(&src.id), "webhook endpoint ready");
        }
        out.insert(src.id.clone(), Arc::new(ActiveSource { cfg: src, secrets }));
    }
    out
}

async fn refresh_config(
    cfg: &Config,
    identity: &identity::Identity,
    hub: &HubClient,
    registry: &Registry,
    supervisor: &mut poller::Supervisor,
    newsletters: &Arc<newsletter::NewsletterRunner>,
) {
    match hub.fetch_config().await {
        Ok(mut remote) => {
            if remote.connector_id != identity.connector_id {
                tracing::warn!("hub returned config for a different connector id; ignoring");
                return;
            }
            let jobs = std::mem::take(&mut remote.newsletter_jobs);
            let previous = registry.snapshot();
            let next = build_sources(cfg, identity, remote, &previous);
            if next.len() != previous.len() || next.keys().any(|k| !previous.contains_key(k)) {
                tracing::info!(sources = next.len(), "source configuration updated");
            }
            registry.replace(next);
            supervisor.reconcile();
            if !jobs.is_empty() {
                newsletters.dispatch(jobs, &registry.snapshot());
            }
        }
        Err(HubError::Unauthorized) => {
            tracing::error!("hub rejected this connector's token (revoked?); re-enroll by deleting the local store and setting a new enrollment_token");
        }
        Err(e) => tracing::warn!(error = %e, "config refresh failed"),
    }
}

/// Run the connector until SIGINT/SIGTERM. `args` are the command-line
/// arguments after the program/subcommand name (e.g. `--config <path>`).
pub async fn run(args: Vec<String>) -> anyhow::Result<()> {
    tls_server::install_default_crypto_provider();
    let path = config::config_path(args, std::env::var(config::CONFIG_ENV).ok())
        .context("no config file: pass --config <path> or set NOTIFYWIZARD_CONNECTOR_CONFIG")?;
    let cfg = Config::load(&path)?;
    if cfg.hub_url.scheme() == "http" {
        tracing::warn!("hub_url uses plain http (allowed only for loopback development)");
    }

    let keys = objstore::Keyring::from_env().context("loading master keys")?;
    let store_dir = cfg.store_dir();
    tokio::fs::create_dir_all(&store_dir).await.with_context(|| format!("creating {}", store_dir.display()))?;
    let store = objstore::Store::open(&store_dir, keys).await.context("opening local store")?;

    let identity = identity::load_or_enroll(&store, &cfg).await?;
    tracing::info!(connector_id = %identity.connector_id, "connector identity loaded");
    let hub = Arc::new(HubClient::new(cfg.hub_url.clone(), identity.token.clone(), cfg.hub_ca_pem()?.as_deref())?);

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let registry = Arc::new(Registry::default());
    let outbox = Outbox::new(store.clone());
    let sink: Arc<dyn EventSink> = outbox.clone();
    let states: Arc<dyn poller::StateStore> = Arc::new(store.clone());
    let mut supervisor = poller::Supervisor::new(sink.clone(), states, registry.clone(), shutdown_rx.clone());

    let newsletters = newsletter::NewsletterRunner::new(Arc::new(store.clone()), hub.clone()).await;

    refresh_config(&cfg, &identity, &hub, &registry, &mut supervisor, &newsletters).await;

    let flusher = tokio::spawn(outbox.clone().run_flusher(hub.clone(), shutdown_rx.clone()));

    let status_task = {
        let hub = hub.clone();
        let registry = registry.clone();
        let mut shutdown = shutdown_rx.clone();
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(STATUS_INTERVAL);
            tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            loop {
                tokio::select! {
                    _ = shutdown.changed() => return,
                    _ = tick.tick() => {}
                }
                let report = StatusReport {
                    connector_version: env!("CARGO_PKG_VERSION").to_owned(),
                    sources: registry.statuses(),
                    unknown_key_rejections: registry.unknown_key_rejections(),
                };
                if let Err(e) = hub.post_status(&report).await {
                    tracing::warn!(error = %e, "status report failed");
                }
            }
        })
    };

    let app = server::router(server::AppState {
        registry: registry.clone(),
        sink,
        limiter: Arc::new(server::AuthFailureLimiter::default()),
    });
    let listener =
        tokio::net::TcpListener::bind(cfg.listen).await.with_context(|| format!("binding {}", cfg.listen))?;
    let tls = match cfg.listen_tls() {
        Some(mode) => Some(tls_server::Tls::start(mode, store.clone()).await.context("starting listener TLS")?),
        None => None,
    };
    if let Some(ca) = tls.as_ref().and_then(|t| t.ca_pem()) {
        let ca_path = cfg.data_dir.join("listener-ca.pem");
        if let Err(e) = std::fs::write(&ca_path, ca) {
            tracing::warn!(error = %e, "could not write {}", ca_path.display());
        }
        tracing::info!(fingerprint = %tls_server::pem_fingerprint(ca).unwrap_or_default(), path = %ca_path.display(), "listener internal CA (import into apps that validate certificates)");
    }
    tracing::info!(listen = %cfg.listen, https = tls.is_some(), "listening for webhooks and Apprise notifications");
    let mut server_shutdown = shutdown_rx.clone();
    let server = tokio::spawn(async move {
        let stop = async move {
            let _ = server_shutdown.changed().await;
        };
        match tls {
            Some(tls) => tls_server::serve_tls(listener, &tls, app, stop).await,
            None => {
                axum::serve(listener, app.into_make_service_with_connect_info::<SocketAddr>())
                    .with_graceful_shutdown(stop)
                    .await
            }
        }
    });

    let signal = shutdown_signal();
    tokio::pin!(signal);
    let mut tick = tokio::time::interval(CONFIG_REFRESH);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    tick.tick().await;
    loop {
        tokio::select! {
            _ = &mut signal => break,
            _ = tick.tick() => refresh_config(&cfg, &identity, &hub, &registry, &mut supervisor, &newsletters).await,
        }
    }

    tracing::info!("shutting down");
    let _ = shutdown_tx.send(true);
    supervisor.shutdown().await;
    let grace = Duration::from_secs(10);
    let _ = tokio::time::timeout(grace, server).await;
    let _ = tokio::time::timeout(grace, flusher).await;
    let _ = tokio::time::timeout(grace, status_task).await;
    Ok(())
}
