//! Durable outbox: events are persisted before a webhook is acknowledged and
//! flushed to the hub in batches with exponential backoff.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use shared_types::protocol::MAX_BATCH;
use shared_types::NormalizedEvent;
use tokio::sync::{watch, Mutex, Notify};

use crate::hub_client::{HubClient, HubError};

pub const OUTBOX_COLLECTION: &str = "connector/outbox";
/// Hard cap on queued events so a long hub outage cannot fill the disk.
pub const OUTBOX_MAX: usize = 20_000;
const BACKOFF_MIN: Duration = Duration::from_secs(1);
const BACKOFF_MAX: Duration = Duration::from_secs(300);

/// Where accepted events go. A trait so the HTTP layer can be tested without a store.
#[async_trait]
pub trait EventSink: Send + Sync {
    /// Durably accept events; returning `Ok` means they will eventually be delivered.
    async fn enqueue(&self, events: Vec<NormalizedEvent>) -> anyhow::Result<()>;
}

pub struct Outbox {
    store: objstore::Store,
    seq: AtomicU64,
    wake: Notify,
    /// Serializes id allocation/count checks with the flusher's deletes.
    guard: Mutex<()>,
}

impl Outbox {
    pub fn new(store: objstore::Store) -> Arc<Self> {
        Arc::new(Self { store, seq: AtomicU64::new(0), wake: Notify::new(), guard: Mutex::new(()) })
    }

    fn next_id(&self) -> String {
        let nanos = chrono::Utc::now().timestamp_nanos_opt().unwrap_or_default().max(0);
        let seq = self.seq.fetch_add(1, Ordering::Relaxed) % 1_000_000;
        format!("{nanos:020}-{seq:06}")
    }

    async fn sorted_ids(&self) -> anyhow::Result<Vec<String>> {
        let mut ids = self.store.list_ids(OUTBOX_COLLECTION).await?;
        ids.sort();
        Ok(ids)
    }

    async fn load_batch(&self) -> anyhow::Result<Vec<(String, NormalizedEvent)>> {
        let ids = self.sorted_ids().await?;
        let mut out = Vec::new();
        for id in ids.into_iter().take(MAX_BATCH) {
            match self.store.get::<NormalizedEvent>(OUTBOX_COLLECTION, &id).await {
                Ok(Some(v)) => out.push((id, v.value)),
                Ok(None) => {}
                Err(e) => {
                    // Undecryptable/corrupt entries would block the queue forever.
                    tracing::warn!(error = %e, "dropping unreadable outbox entry");
                    let _ = self.store.delete(OUTBOX_COLLECTION, &id).await;
                }
            }
        }
        Ok(out)
    }

    async fn remove(&self, ids: &[String]) {
        let _g = self.guard.lock().await;
        for id in ids {
            if let Err(e) = self.store.delete(OUTBOX_COLLECTION, id).await {
                tracing::warn!(error = %e, "failed to delete delivered outbox entry");
            }
        }
    }

    /// Deliver queued events until shutdown.
    pub async fn run_flusher(self: Arc<Self>, hub: Arc<HubClient>, mut shutdown: watch::Receiver<bool>) {
        let mut backoff = BACKOFF_MIN;
        loop {
            if *shutdown.borrow() {
                return;
            }
            let delay = match self.flush_once(&hub).await {
                Ok(true) => {
                    backoff = BACKOFF_MIN;
                    continue;
                }
                Ok(false) => {
                    backoff = BACKOFF_MIN;
                    None
                }
                Err(e) => {
                    tracing::warn!(error = %e, retry_in_secs = backoff.as_secs(), "event delivery failed");
                    let d = backoff;
                    backoff = (backoff * 2).min(BACKOFF_MAX);
                    Some(d)
                }
            };
            tokio::select! {
                _ = shutdown.changed() => return,
                _ = self.wake.notified(), if delay.is_none() => {}
                _ = tokio::time::sleep(delay.unwrap_or(Duration::from_secs(60))) => {}
            }
        }
    }

    /// Send one batch. `Ok(true)` if something was delivered (more may be pending).
    async fn flush_once(&self, hub: &HubClient) -> anyhow::Result<bool> {
        let batch = self.load_batch().await?;
        if batch.is_empty() {
            return Ok(false);
        }
        let (ids, events): (Vec<String>, Vec<NormalizedEvent>) = batch.into_iter().unzip();
        match hub.post_events(&events).await {
            Ok(r) => {
                tracing::debug!(
                    accepted = r.accepted,
                    duplicates = r.duplicates,
                    rejected = r.rejected,
                    "delivered events"
                );
                self.remove(&ids).await;
                Ok(true)
            }
            Err(HubError::Rejected(code)) if matches!(code, 400 | 413 | 422) => {
                tracing::warn!(status = code, count = ids.len(), "hub rejected event batch permanently; dropping it");
                self.remove(&ids).await;
                Ok(true)
            }
            Err(e) => Err(e.into()),
        }
    }
}

#[async_trait]
impl EventSink for Outbox {
    async fn enqueue(&self, events: Vec<NormalizedEvent>) -> anyhow::Result<()> {
        if events.is_empty() {
            return Ok(());
        }
        {
            let _g = self.guard.lock().await;
            let queued = self.store.list_ids(OUTBOX_COLLECTION).await?.len();
            if queued + events.len() > OUTBOX_MAX {
                anyhow::bail!("outbox full ({queued} events pending)");
            }
            for ev in &events {
                self.store.put(OUTBOX_COLLECTION, &self.next_id(), ev).await?;
            }
        }
        self.wake.notify_one();
        Ok(())
    }
}

/// In-memory sink for tests.
#[cfg(test)]
#[derive(Default)]
pub struct MemorySink {
    pub events: std::sync::Mutex<Vec<NormalizedEvent>>,
}

#[cfg(test)]
impl MemorySink {
    pub fn taken(&self) -> Vec<NormalizedEvent> {
        self.events.lock().map(|g| g.clone()).unwrap_or_default()
    }
}

#[cfg(test)]
#[async_trait]
impl EventSink for MemorySink {
    async fn enqueue(&self, events: Vec<NormalizedEvent>) -> anyhow::Result<()> {
        self.events.lock().map_err(|_| anyhow::anyhow!("poisoned"))?.extend(events);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use secrecy::SecretString;
    use shared_types::{AppKind, EventKind};
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    fn ev(key: &str) -> NormalizedEvent {
        NormalizedEvent {
            source_id: "s1".into(),
            app: AppKind::Sonarr,
            kind: EventKind::Test,
            severity: EventKind::Test.default_severity(),
            origin: shared_types::Origin::Webhook,
            occurred_at: chrono::Utc::now(),
            title: "t".into(),
            summary: String::new(),
            dedup_key: key.into(),
            fields: Default::default(),
            sensitive: false,
        }
    }

    #[test]
    fn ids_sort_in_insertion_order() {
        let a = format!("{:020}-{:06}", 5_i64, 999_999_u64);
        let b = format!("{:020}-{:06}", 10_i64, 0_u64);
        assert!(a < b);
    }

    #[tokio::test]
    async fn outbox_persists_and_flushes() {
        let dir = tempfile::tempdir().unwrap_or_else(|e| panic!("{e}"));
        let keys = objstore::Keyring::parse(&objstore::Keyring::generate_spec("k1")).unwrap_or_else(|e| panic!("{e}"));
        let store = objstore::Store::open(dir.path(), keys).await.unwrap_or_else(|e| panic!("{e}"));
        let outbox = Outbox::new(store.clone());
        outbox.enqueue(vec![ev("a"), ev("b")]).await.unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(store.list_ids(OUTBOX_COLLECTION).await.unwrap_or_default().len(), 2);

        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path(shared_types::protocol::EVENTS_PATH))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(serde_json::json!({"accepted": 2, "duplicates": 0, "rejected": 0})),
            )
            .expect(1)
            .mount(&server)
            .await;
        let hub = HubClient::new(
            url::Url::parse(&server.uri()).unwrap_or_else(|e| panic!("{e}")),
            SecretString::from("t".to_owned()),
            None,
        )
        .unwrap_or_else(|e| panic!("{e}"));
        assert!(outbox.flush_once(&hub).await.unwrap_or_else(|e| panic!("{e}")));
        assert!(!outbox.flush_once(&hub).await.unwrap_or_else(|e| panic!("{e}")));
        assert!(store.list_ids(OUTBOX_COLLECTION).await.unwrap_or_default().is_empty());
    }
}
