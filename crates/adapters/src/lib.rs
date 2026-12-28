//! Upstream application adapters: webhook parsing and read-only polling.

use secrecy::SecretString;
use shared_types::{AppKind, Capabilities, NormalizedEvent, PollState, SourceStatus};

#[derive(Debug, thiserror::Error)]
pub enum AdapterError {
    #[error("unsupported for this app: {0}")]
    Unsupported(&'static str),
    #[error("malformed payload: {0}")]
    Malformed(String),
    #[error("upstream authentication failed")]
    Unauthorized,
    #[error("upstream unreachable: {0}")]
    Unreachable(String),
    #[error("upstream returned status {0}")]
    Status(u16),
}

/// Everything needed to talk to one upstream instance.
pub struct SourceSpec {
    pub id: String,
    pub app: AppKind,
    /// Base URL including any URL base, without trailing slash.
    pub base_url: url::Url,
    pub api_key: Option<SecretString>,
}

/// What each app supports (webhook, poll, ingest, events).
pub fn capabilities(app: AppKind) -> Capabilities {
    let _ = app;
    todo!()
}

/// Parse a native webhook body. May return zero events (e.g. unsupported
/// type) or several. `Test` webhooks map to `EventKind::Test`.
pub fn parse_webhook(app: AppKind, source_id: &str, body: &[u8]) -> Result<Vec<NormalizedEvent>, AdapterError> {
    let _ = (app, source_id, body);
    todo!()
}

/// Map an Apprise-compatible ingest payload into an event (Audiobookshelf,
/// Shelfmark, Bazarr and any Apprise client).
pub fn from_apprise_ingest(app: AppKind, source_id: &str, payload: &apprise_rs::ingest::IngestPayload) -> NormalizedEvent {
    let _ = (app, source_id, payload);
    todo!()
}

pub struct PollResult {
    pub events: Vec<NormalizedEvent>,
    pub status: SourceStatus,
}

/// One read-only poll cycle. Must only issue GET requests (plus documented
/// read-safe POSTs, e.g. BookOrbit book queries). First run with
/// `state.primed == false` takes a quiet snapshot and emits no events.
pub async fn poll(client: &reqwest::Client, spec: &SourceSpec, state: &mut PollState) -> Result<PollResult, AdapterError> {
    let _ = (client, spec, state);
    todo!()
}
