//! One polling task per poll-enabled source, reconciled whenever config changes.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use rand::Rng;
use sha2::{Digest, Sha256};
use shared_types::{HealthCheck, PollState};
use tokio::sync::watch;
use tokio::task::JoinHandle;

use crate::config::{ActiveSource, Registry};
use crate::health_tracker::{self, Subject, Tracker};
use crate::queue::EventSink;

pub const POLL_STATE_COLLECTION: &str = "connector/poll_state";
pub const MIN_INTERVAL_SECS: u64 = 30;
/// Health endpoints are queried at most this often per source.
pub const HEALTH_INTERVAL: Duration = Duration::from_secs(300);
const HEALTH_TIMEOUT: Duration = Duration::from_secs(30);
/// Lookup metadata (tags, profiles, categories...) is refreshed at most this often.
pub const METADATA_INTERVAL: Duration = Duration::from_secs(30 * 60);
const METADATA_RETRY: Duration = Duration::from_secs(5 * 60);

/// Last health result per source; refreshed at most every [`HEALTH_INTERVAL`].
#[derive(Default)]
pub struct HealthCache {
    checked_at: Option<Instant>,
    checks: Vec<HealthCheck>,
}

impl HealthCache {
    fn due(&self) -> bool {
        self.checked_at.is_none_or(|t| t.elapsed() >= HEALTH_INTERVAL)
    }

    /// Refresh if due; on failure the previous checks are kept. The flag is true
    /// when fresh checks were fetched in this call.
    pub async fn refresh(&mut self, client: &reqwest::Client, spec: &adapters::SourceSpec) -> (bool, &[HealthCheck]) {
        let mut fresh = false;
        if self.due() {
            self.checked_at = Some(Instant::now());
            match tokio::time::timeout(HEALTH_TIMEOUT, adapters::health(client, spec)).await {
                Ok(Ok(checks)) => {
                    self.checks = checks;
                    fresh = true;
                }
                Ok(Err(e)) => tracing::debug!(source_id = %spec.id, error = %e, "health check failed"),
                Err(_) => tracing::debug!(source_id = %spec.id, "health check timed out"),
            }
        }
        (fresh, &self.checks)
    }
}

/// Lookup metadata (tags, profiles, categories...) refreshed at most every
/// [`METADATA_INTERVAL`]; failures retry after [`METADATA_RETRY`].
#[derive(Default)]
pub struct MetadataCache {
    next_at: Option<Instant>,
}

impl MetadataCache {
    /// Returns new metadata when a refresh was due and succeeded.
    pub async fn refresh(
        &mut self,
        client: &reqwest::Client,
        spec: &adapters::SourceSpec,
    ) -> Option<shared_types::SourceMetadata> {
        if self.next_at.is_some_and(|t| Instant::now() < t) {
            return None;
        }
        match tokio::time::timeout(HEALTH_TIMEOUT, adapters::metadata(client, spec)).await {
            Ok(Ok(m)) => {
                self.next_at = Some(Instant::now() + METADATA_INTERVAL);
                Some(m)
            }
            other => {
                if let Ok(Err(e)) = other {
                    tracing::debug!(source_id = %spec.id, error = %e, "metadata refresh failed");
                }
                self.next_at = Some(Instant::now() + METADATA_RETRY);
                None
            }
        }
    }
}

/// Per-source caches and identity kept across polls.
#[derive(Default)]
pub struct SourceRuntime {
    pub name: String,
    pub health: HealthCache,
    pub metadata: MetadataCache,
}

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
        username: src.secrets.username.clone(),
        password: src.secrets.password.clone(),
        webhook_enabled: src.cfg.webhook_enabled,
    })
}

/// Run one poll cycle: poll, queue new events, then persist state (only after
/// events are durably queued so a crash re-detects rather than loses them).
/// Health transitions (reachability, auth, app health, updates) are tracked
/// with hysteresis and queued as events too.
pub async fn poll_once(
    client: &reqwest::Client,
    spec: &adapters::SourceSpec,
    state: &mut PollState,
    sink: &dyn EventSink,
    states: &dyn StateStore,
    registry: &Registry,
    rt: &mut SourceRuntime,
) {
    let mut next = state.clone();
    let mut tracker = Tracker::load(state);
    let name = if rt.name.is_empty() { spec.app.display_name().to_owned() } else { rt.name.clone() };
    let sub = Subject { source_id: &spec.id, source_name: &name, app: spec.app };
    let now = chrono::Utc::now();
    match adapters::poll(client, spec, &mut next).await {
        Ok(mut result) => {
            result.status.reachable = true;
            let mut transitions = tracker.poll_ok(&sub, now);
            // Keep adapter poll warnings (e.g. missing permissions) alongside the health checks.
            let (fresh, checks) = rt.health.refresh(client, spec).await;
            result.status.health.extend_from_slice(checks);
            if fresh {
                transitions.extend(tracker.health_refreshed(&sub, &result.status.health, now));
            }
            if let Some(meta) = rt.metadata.refresh(client, spec).await {
                registry.set_metadata(&spec.id, meta);
            }
            if let Some(meta) = registry.metadata(&spec.id) {
                for e in &mut result.events {
                    adapters::enrich(e, &meta);
                }
            }
            result.events.extend(transitions);
            let count = result.events.len();
            if let Err(e) = sink.enqueue(result.events).await {
                tracing::error!(source_id = %spec.id, error = %e, "failed to queue polled events; will retry next cycle");
                registry.record_poll_error(&spec.id, "connector queue unavailable".into());
                return;
            }
            tracker.store(&mut next);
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
            let reason = crate::newsletter::sanitize_error(&e);
            registry.record_poll_error(&spec.id, reason.clone());
            let Some(class) = health_tracker::classify(&e) else { return };
            let events = tracker.poll_failed(&sub, class, &reason, now);
            if !events.is_empty() {
                if let Err(e) = sink.enqueue(events).await {
                    tracing::error!(source_id = %spec.id, error = %e, "failed to queue health event");
                    return;
                }
            }
            tracker.store(state);
            if let Err(e) = states.save(&spec.id, state).await {
                tracing::warn!(source_id = %spec.id, error = %e, "failed to persist poll state");
            }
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
            registry.record_poll_error(&id, "invalid source configuration".into());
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
    let mut rt = SourceRuntime { name: src.cfg.name.clone(), ..Default::default() };
    loop {
        tokio::select! {
            _ = shutdown.changed() => return,
            _ = tokio::time::sleep(delay) => {}
        }
        if *shutdown.borrow() {
            return;
        }
        poll_once(&client, &spec, &mut state, sink.as_ref(), states.as_ref(), &registry, &mut rt).await;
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
        let wanted: HashMap<&String, &Arc<ActiveSource>> = sources
            .iter()
            .filter(|(_, s)| s.cfg.enabled && s.cfg.poll_enabled && adapters::capabilities(s.cfg.app).poll)
            .collect();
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

    #[derive(Default)]
    struct MemStates(std::sync::Mutex<HashMap<String, PollState>>);

    #[async_trait::async_trait]
    impl StateStore for MemStates {
        async fn load(&self, id: &str) -> anyhow::Result<Option<PollState>> {
            Ok(self.0.lock().map_err(|_| anyhow::anyhow!("poisoned"))?.get(id).cloned())
        }
        async fn save(&self, id: &str, state: &PollState) -> anyhow::Result<()> {
            self.0.lock().map_err(|_| anyhow::anyhow!("poisoned"))?.insert(id.into(), state.clone());
            Ok(())
        }
    }

    #[tokio::test]
    async fn poll_failures_and_recovery_emit_transitions_and_metadata() {
        use shared_types::{health_category, EventKind, SourceConfig};
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let server = MockServer::start().await;
        let cfg = SourceConfig {
            id: "q1".into(),
            name: "Seedbox".into(),
            app: shared_types::AppKind::Qbittorrent,
            base_url: server.uri(),
            enabled: true,
            webhook_enabled: false,
            poll_enabled: true,
            apprise_ingest_enabled: false,
            poll_interval_secs: 60,
            tls_insecure: false,
            ntfy_ingest_enabled: false,
            sealed_secrets: None,
            revision: 1,
        };
        let src = Arc::new(ActiveSource { cfg, secrets: crate::identity::LocalSecrets::default() });
        let registry = Registry::default();
        registry.replace([("q1".to_owned(), src.clone())].into_iter().collect());
        let spec = spec_for(&src).unwrap_or_else(|e| panic!("{e}"));
        let client = build_client(false).unwrap_or_else(|e| panic!("{e}"));
        let sink = crate::queue::MemorySink::default();
        let states = MemStates::default();
        let mut state = PollState::default();
        let mut rt = SourceRuntime { name: "Seedbox".into(), ..Default::default() };

        Mock::given(method("GET"))
            .and(path("/api/v2/app/version"))
            .respond_with(ResponseTemplate::new(500))
            .up_to_n_times(2)
            .mount(&server)
            .await;
        for _ in 0..2 {
            poll_once(&client, &spec, &mut state, &sink, &states, &registry, &mut rt).await;
        }
        let ev = sink.taken();
        assert_eq!(ev.len(), 1, "one alert after two failures");
        assert_eq!(ev[0].kind, EventKind::HealthIssue);
        assert_eq!(ev[0].fields["health_category"], serde_json::json!(health_category::SOURCE_UNREACHABLE));
        assert_eq!(ev[0].fields["source_name"], serde_json::json!("Seedbox"));
        assert!(states.load("q1").await.ok().flatten().is_some(), "tracker persisted on failure");

        Mock::given(method("GET"))
            .and(path("/api/v2/app/version"))
            .respond_with(ResponseTemplate::new(200).set_body_string("v5.0.0"))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/api/v2/torrents/info"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!([])))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/api/v2/torrents/categories"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({"tv": {}})))
            .mount(&server)
            .await;
        poll_once(&client, &spec, &mut state, &sink, &states, &registry, &mut rt).await;
        let ev = sink.taken();
        assert_eq!(ev.len(), 2);
        assert_eq!(ev[1].kind, EventKind::HealthRestored);
        let st = registry.statuses();
        assert_eq!(st[0].metadata.as_ref().map(|m| m.categories.clone()), Some(vec!["tv".to_owned()]));
    }
}
