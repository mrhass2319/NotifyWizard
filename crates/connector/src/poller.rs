//! One polling task per poll-enabled source, reconciled whenever config changes.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use rand::Rng;
use sha2::{Digest, Sha256};
use shared_types::PollState;
use tokio::sync::watch;
use tokio::task::JoinHandle;

use crate::config::{ActiveSource, Registry};
use crate::queue::EventSink;

pub const POLL_STATE_COLLECTION: &str = "connector/poll_state";
pub const MIN_INTERVAL_SECS: u64 = 30;

/// Persistence for poll state (trait so tests can avoid the store).
#[async_trait::async_trait]
pub trait StateStore: Send + Sync {
    async fn load(&self, source_id: &str) -> anyhow::Result<Option<PollState>>;
    async fn save(&self, source_id: &str, state: &PollState) -> anyhow::Result<()>;
}

/// Object-store ids are restricted; hash anything that doesn't fit.
pub fn state_id(source_id: &str) -> String {
    let ok = !source_id.is_empty()
        && source_id.len() <= 120
        && source_id.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | ':' | '-'));
    if ok {
        source_id.to_owned()
    } else {
        format!("h{}", hex::encode(Sha256::digest(source_id.as_bytes())))
    }
}

#[async_trait::async_trait]
impl StateStore for objstore::Store {
    async fn load(&self, source_id: &str) -> anyhow::Result<Option<PollState>> {
        Ok(self.get::<PollState>(POLL_STATE_COLLECTION, &state_id(source_id)).await?.map(|v| v.value))
    }
    async fn save(&self, source_id: &str, state: &PollState) -> anyhow::Result<()> {
        self.put(POLL_STATE_COLLECTION, &state_id(source_id), state).await?;
        Ok(())
    }
}

pub fn interval_secs(configured: u64) -> u64 {
    configured.max(MIN_INTERVAL_SECS)
}

fn jittered(base: u64) -> Duration {
    let jitter = rand::thread_rng().gen_range(0..=(base / 10).max(1) * 1000);
    Duration::from_secs(base) + Duration::from_millis(jitter)
}

/// Upstream client: rustls, no redirects, 20s timeout; invalid certs only on explicit opt-in.
pub fn build_client(tls_insecure: bool) -> anyhow::Result<reqwest::Client> {
    Ok(reqwest::Client::builder()
        .use_rustls_tls()
        .danger_accept_invalid_certs(tls_insecure)
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(20))
        .connect_timeout(Duration::from_secs(10))
        .user_agent(concat!("notifywizard-connector/", env!("CARGO_PKG_VERSION")))
        .build()?)
}

pub fn spec_for(src: &ActiveSource) -> anyhow::Result<adapters::SourceSpec> {
    let base_url = url::Url::parse(src.cfg.base_url.trim_end_matches('/'))?;
    if !matches!(base_url.scheme(), "http" | "https") {
        anyhow::bail!("source base_url must be http(s)");
    }
    Ok(adapters::SourceSpec {
        id: src.cfg.id.clone(),
        app: src.cfg.app,
        base_url,
        api_key: src.secrets.api_key.clone(),
    })
}

/// Run one poll cycle: poll, queue new events, then persist state (only after
/// events are durably queued so a crash re-detects rather than loses them).
pub async fn poll_once(
    client: &reqwest::Client,
    spec: &adapters::SourceSpec,
    state: &mut PollState,
    sink: &dyn EventSink,
    states: &dyn StateStore,
    registry: &Registry,
) {
    let mut next = state.clone();
    match adapters::poll(client, spec, &mut next).await {
        Ok(result) => {
            let count = result.events.len();
            if let Err(e) = sink.enqueue(result.events).await {
                tracing::error!(source_id = %spec.id, error = %e, "failed to queue polled events; will retry next cycle");
                registry.record_poll_error(&spec.id, "connector queue unavailable".into());
                return;
            }
            *state = next;
            if let Err(e) = states.save(&spec.id, state).await {
                tracing::warn!(source_id = %spec.id, error = %e, "failed to persist poll state");
            }
            registry.record_poll_ok(result.status);
            if count > 0 {
                tracing::info!(source_id = %spec.id, events = count, "poll produced events");
            }
        }
        Err(e) => {
            tracing::warn!(source_id = %spec.id, error = %e, "poll failed");
            registry.record_poll_error(&spec.id, e.to_string());
        }
    }
}

async fn run_source(
    src: Arc<ActiveSource>,
    sink: Arc<dyn EventSink>,
    states: Arc<dyn StateStore>,
    registry: Arc<Registry>,
    mut shutdown: watch::Receiver<bool>,
) {
    let id = src.cfg.id.clone();
    let (client, spec) = match build_client(src.cfg.tls_insecure).and_then(|c| Ok((c, spec_for(&src)?))) {
        Ok(v) => v,
        Err(e) => {
            tracing::warn!(source_id = %id, error = %e, "cannot poll source");
            registry.record_poll_error(&id, format!("invalid source configuration: {e}"));
            return;
        }
    };
    if src.cfg.tls_insecure {
        tracing::warn!(source_id = %id, "TLS certificate verification disabled for this source");
    }
    let mut state = match states.load(&id).await {
        Ok(s) => s.unwrap_or_default(),
        Err(e) => {
            tracing::warn!(source_id = %id, error = %e, "could not load poll state; starting fresh");
            PollState::default()
        }
    };
    let base = interval_secs(src.cfg.poll_interval_secs);
    // Spread initial polls so many sources don't fire at once.
    let mut delay = Duration::from_millis(rand::thread_rng().gen_range(0..3000));
    loop {
        tokio::select! {
            _ = shutdown.changed() => return,
            _ = tokio::time::sleep(delay) => {}
        }
        if *shutdown.borrow() {
            return;
        }
        poll_once(&client, &spec, &mut state, sink.as_ref(), states.as_ref(), &registry).await;
        delay = jittered(base);
    }
}

/// Keeps exactly one task per enabled, poll-enabled source revision.
pub struct Supervisor {
    tasks: HashMap<String, (u64, JoinHandle<()>)>,
    sink: Arc<dyn EventSink>,
    states: Arc<dyn StateStore>,
    registry: Arc<Registry>,
    shutdown: watch::Receiver<bool>,
}

impl Supervisor {
    pub fn new(
        sink: Arc<dyn EventSink>,
        states: Arc<dyn StateStore>,
        registry: Arc<Registry>,
        shutdown: watch::Receiver<bool>,
    ) -> Self {
        Self { tasks: HashMap::new(), sink, states, registry, shutdown }
    }

    pub fn reconcile(&mut self) {
        let sources = self.registry.snapshot();
        let wanted: HashMap<&String, &Arc<ActiveSource>> =
            sources.iter().filter(|(_, s)| s.cfg.enabled && s.cfg.poll_enabled).collect();
        self.tasks.retain(|id, (rev, handle)| {
            let keep = wanted.get(id).is_some_and(|s| s.cfg.revision == *rev) && !handle.is_finished();
            if !keep {
                handle.abort();
            }
            keep
        });
        for (id, src) in wanted {
            if self.tasks.contains_key(id) {
                continue;
            }
            let handle = tokio::spawn(run_source(
                src.clone(),
                self.sink.clone(),
                self.states.clone(),
                self.registry.clone(),
                self.shutdown.clone(),
            ));
            self.tasks.insert(id.clone(), (src.cfg.revision, handle));
        }
    }

    pub async fn shutdown(self) {
        for (_, (_, handle)) in self.tasks {
            let _ = tokio::time::timeout(Duration::from_secs(5), handle).await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ids_and_interval() {
        assert_eq!(state_id("src-1_a.b:c"), "src-1_a.b:c");
        let h = state_id("../../etc");
        assert!(h.starts_with('h') && h.len() == 65);
        assert_eq!(interval_secs(5), 30);
        assert_eq!(interval_secs(300), 300);
        let d = jittered(30);
        assert!(d >= Duration::from_secs(30) && d <= Duration::from_secs(33));
    }
}
