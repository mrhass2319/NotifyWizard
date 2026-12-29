//! Upstream application adapters: webhook parsing and read-only polling.
//!
//! Every adapter only extracts fields that are safe to display (titles,
//! quality, sizes, versions, links to the app UI); paths, API keys, e-mail
//! addresses and download-client internals are dropped. Dedup keys have the
//! form `<source_id>:<app>:<suffix>` and are identical whether an event is
//! seen by webhook or by polling wherever the upstream data allows.

mod audiobookshelf;
mod bazarr;
mod bookorbit;
mod downloads;
mod event;
mod health;
pub mod http;
mod jdownloader;
mod metadata;
mod newsletter;
pub mod ntfy;
mod ombi;
mod qbittorrent;
mod questarr;
mod recyclarr;
mod requests;
mod seerr;
mod servarr;
mod shelfmark;
mod slskd;
mod unpackerr;

use chrono::Utc;
use secrecy::SecretString;
use shared_types::{AppKind, Capabilities, EventKind, NormalizedEvent, Origin, PollState, Severity, SourceStatus};

pub use event::RECENT_KEYS_MAX;
pub use health::SYNTH_PREFIX;
pub use metadata::enrich;
pub use ntfy::{from_ntfy, NtfyMessage};

#[derive(Debug, thiserror::Error)]
pub enum AdapterError {
    #[error("unsupported for this app: {0}")]
    Unsupported(&'static str),
    #[error("malformed payload: {0}")]
    Malformed(String),
    /// 401 or a rejected login.
    #[error("upstream authentication failed (check the API key / credentials)")]
    Unauthorized,
    /// 403: credentials were accepted but lack permission. Carries a short,
    /// sanitized upstream reason (see [`http::forbidden_reason`]).
    #[error("access denied by upstream{}", .0.as_deref().map(|r| format!(": {r}")).unwrap_or_default())]
    Forbidden(Option<String>),
    /// A recent login failed; logins are paused to avoid an upstream IP ban.
    #[error("login failed recently; waiting before retrying to avoid an IP ban (retry in about {} min)", .retry_in_secs.div_ceil(60).max(1))]
    LoginBackoff { retry_in_secs: u64 },
    #[error("upstream unreachable: {0}")]
    Unreachable(String),
    #[error("upstream returned status {0}")]
    Status(u16),
    /// The upstream API key is valid but past its expiry date (Questarr).
    #[error("upstream API key has expired; create a new key and update the source")]
    ApiKeyExpired,
}

/// Everything needed to talk to one upstream instance.
pub struct SourceSpec {
    pub id: String,
    pub app: AppKind,
    /// Base URL including any URL base, without trailing slash.
    pub base_url: url::Url,
    pub api_key: Option<SecretString>,
    /// Login name for apps using username/password auth (qBittorrent, JDownloader basic auth).
    pub username: Option<String>,
    pub password: Option<SecretString>,
    /// The source receives native webhooks; adapters may then skip poll
    /// events the webhook already delivers.
    pub webhook_enabled: bool,
}

fn has_webhook(app: AppKind) -> bool {
    app.is_core() || matches!(app, AppKind::Seerr | AppKind::Ombi | AppKind::Unpackerr | AppKind::Questarr)
}

fn has_ingest(app: AppKind) -> bool {
    matches!(
        app,
        AppKind::Audiobookshelf
            | AppKind::Shelfmark
            | AppKind::Bazarr
            | AppKind::Recyclarr
            | AppKind::Questarr
            | AppKind::Custom
    )
}

fn has_ntfy_ingest(app: AppKind) -> bool {
    has_ingest(app) || matches!(app, AppKind::Qbittorrent | AppKind::Slskd | AppKind::Jdownloader)
}

fn has_poll(app: AppKind) -> bool {
    app != AppKind::Custom
}

/// What each app supports (webhook, poll, ingest, events).
pub fn capabilities(app: AppKind) -> Capabilities {
    use EventKind::*;
    const HEALTH: [EventKind; 3] = [HealthIssue, HealthRestored, ApplicationUpdate];
    const REQUESTS: [EventKind; 5] =
        [RequestCreated, RequestApproved, RequestDeclined, RequestAvailable, RequestFailed];
    let mut events: Vec<EventKind> = match app {
        AppKind::Sonarr | AppKind::WhisparrV2 => vec![
            Test,
            Grab,
            Imported,
            Upgraded,
            ImportComplete,
            Renamed,
            MediaAdded,
            MediaDeleted,
            FileDeleted,
            ManualInteractionRequired,
            DownloadFailed,
            QueueStalled,
        ],
        AppKind::Radarr | AppKind::WhisparrEros => vec![
            Test,
            Grab,
            Imported,
            Upgraded,
            Renamed,
            MediaAdded,
            MediaDeleted,
            FileDeleted,
            ManualInteractionRequired,
            DownloadFailed,
            QueueStalled,
        ],
        AppKind::Lidarr => vec![
            Test,
            Grab,
            Imported,
            Upgraded,
            DownloadFailed,
            ImportFailed,
            Renamed,
            Retagged,
            MediaAdded,
            MediaDeleted,
            QueueStalled,
        ],
        AppKind::Prowlarr => vec![Test, Grab, IndexerDown, IndexerRecovered],
        AppKind::Seerr | AppKind::Ombi => {
            let mut v = vec![Test];
            v.extend(REQUESTS);
            v.extend([IssueReported, IssueResolved]);
            v
        }
        AppKind::BookOrbit | AppKind::Shelfmark => REQUESTS.to_vec(),
        AppKind::Bazarr => vec![SubtitleDownloaded, HealthIssue, HealthRestored],
        AppKind::Unpackerr => vec![ExtractionStarted, ExtractionComplete, ExtractionFailed],
        AppKind::Recyclarr => vec![SyncCompleted, SyncFailed],
        AppKind::Audiobookshelf => vec![BookAdded, PodcastEpisodeDownloaded, BackupCompleted, BackupFailed, FeedFailed],
        AppKind::Qbittorrent => vec![DownloadAdded, DownloadCompleted, DownloadFailed, QueueStalled],
        AppKind::Slskd | AppKind::Jdownloader => vec![DownloadAdded, DownloadCompleted, DownloadFailed],
        // `Generic` (delayed releases) comes from the ingest list below.
        AppKind::Questarr => vec![MediaAdded, Grab, Imported, DownloadFailed, ImportFailed, RequestAvailable, Test],
        AppKind::Custom => Vec::new(),
    };
    // Health transitions (reachability, auth, app health, updates) are tracked by the
    // connector for every polled app.
    if has_poll(app) {
        for k in HEALTH {
            if !events.contains(&k) {
                events.push(k);
            }
        }
    }
    if has_ntfy_ingest(app) {
        events.push(Generic);
    }
    Capabilities {
        webhook: has_webhook(app),
        poll: has_poll(app),
        apprise_ingest: has_ingest(app),
        ntfy_ingest: has_ntfy_ingest(app),
        newsletter: app.supports_newsletter(),
        events,
    }
}

/// Parse a native webhook body. May return zero events (e.g. unsupported
/// type) or several. `Test` webhooks map to `EventKind::Test`.
pub fn parse_webhook(app: AppKind, source_id: &str, body: &[u8]) -> Result<Vec<NormalizedEvent>, AdapterError> {
    if !has_webhook(app) {
        return Err(AdapterError::Unsupported("this app has no structured webhook; use the Apprise ingest or polling"));
    }
    let v: serde_json::Value =
        serde_json::from_slice(body).map_err(|e| AdapterError::Malformed(format!("invalid JSON: {e}")))?;
    if !v.is_object() {
        return Err(AdapterError::Malformed("expected a JSON object".into()));
    }
    if let Some(p) = servarr::profile(app) {
        return servarr::common::parse_webhook(&p, source_id, &v);
    }
    match app {
        AppKind::Seerr => seerr::parse_webhook(source_id, &v),
        AppKind::Ombi => ombi::parse_webhook(source_id, &v),
        AppKind::Unpackerr => unpackerr::parse_webhook(source_id, &v),
        AppKind::Questarr => questarr::parse_webhook(source_id, &v),
        _ => Err(AdapterError::Unsupported("no webhook parser")),
    }
}

/// Map an Apprise-compatible ingest payload into an event (Audiobookshelf,
/// Shelfmark, Bazarr and any Apprise client).
pub fn from_apprise_ingest(
    app: AppKind,
    source_id: &str,
    payload: &apprise_rs::ingest::IngestPayload,
) -> NormalizedEvent {
    use apprise_rs::NotifyType;
    let now = Utc::now();
    let title = payload.title.trim();
    let body = payload.body.trim();
    let detected = match app {
        AppKind::Audiobookshelf => audiobookshelf::classify(title),
        AppKind::Shelfmark => shelfmark::classify(title, body),
        AppKind::Recyclarr => recyclarr::classify(title, body),
        AppKind::Bazarr if payload.notify_type != NotifyType::Failure => Some(EventKind::SubtitleDownloaded),
        _ => None,
    };
    let kind = detected.unwrap_or(EventKind::Generic);
    let severity = match (detected, payload.notify_type) {
        (Some(k), _) => k.default_severity(),
        (None, NotifyType::Info) => Severity::Info,
        (None, NotifyType::Success) => Severity::Success,
        (None, NotifyType::Warning) => Severity::Warning,
        (None, NotifyType::Failure) => Severity::Failure,
    };
    let hash = event::short_hash(&format!("{title}\u{1f}{body}\u{1f}{}", event::minute_bucket(now)));
    let ctx = event::EventCtx { app, source_id, origin: Origin::AppriseIngest };
    let shown_title = if title.is_empty() { format!("{} notification", app.display_name()) } else { title.to_owned() };
    let mut fields = event::Fields::new();
    event::put(&mut fields, "body", Some(event::truncate(body, 4000)));
    event::put(&mut fields, "body_format", serde_json::to_value(payload.format).ok());
    let mut ev = ctx.event(kind, &format!("ingest:{hash}"), now, shown_title, event::truncate(body, 1000), fields);
    ev.severity = severity;
    ev
}

/// Collect newsletter data for one job (read-only GETs only).
pub async fn newsletter(
    client: &reqwest::Client,
    spec: &SourceSpec,
    job: &shared_types::NewsletterJob,
) -> Result<Vec<shared_types::NewsletterSectionReport>, AdapterError> {
    newsletter::collect(&http::Api { client, spec }, job).await
}

/// Query the upstream app's health endpoints (read-only).
pub async fn health(
    client: &reqwest::Client,
    spec: &SourceSpec,
) -> Result<Vec<shared_types::HealthCheck>, AdapterError> {
    health::collect(&http::Api { client, spec }).await
}

/// Collect cached lookup metadata (read-only; optional endpoints fall back to empty).
pub async fn metadata(
    client: &reqwest::Client,
    spec: &SourceSpec,
) -> Result<shared_types::SourceMetadata, AdapterError> {
    metadata::collect(&http::Api { client, spec }).await
}

/// True when the app's own health list is already turned into
/// `HealthIssue`/`HealthRestored` events by polling (Servarr family, Bazarr), so
/// a health tracker must not notify the same item again. Items NotifyWizard
/// derives itself (prefixed [`SYNTH_PREFIX`]) are never covered by polling.
pub fn health_evented_by_poll(app: AppKind, check_source: &str) -> bool {
    (servarr::profile(app).is_some() || app == AppKind::Bazarr) && !check_source.starts_with(SYNTH_PREFIX)
}

pub struct PollResult {
    pub events: Vec<NormalizedEvent>,
    pub status: SourceStatus,
}

/// One read-only poll cycle. Must only issue GET requests (plus documented
/// read-safe POSTs, e.g. BookOrbit book queries). First run with
/// `state.primed == false` takes a quiet snapshot and emits no events.
pub async fn poll(
    client: &reqwest::Client,
    spec: &SourceSpec,
    state: &mut PollState,
) -> Result<PollResult, AdapterError> {
    let api = http::Api { client, spec };
    let was_primed = state.primed;
    let out = if let Some(p) = servarr::profile(spec.app) {
        servarr::common::poll(&p, &api, state).await?
    } else {
        match spec.app {
            AppKind::Seerr => seerr::poll(&api, state).await?,
            AppKind::Ombi => ombi::poll(&api, state).await?,
            AppKind::Bazarr => bazarr::poll(&api, state).await?,
            AppKind::Unpackerr => unpackerr::poll(&api, state).await?,
            AppKind::Recyclarr => recyclarr::poll(&api, state).await?,
            AppKind::BookOrbit => bookorbit::poll(&api, state).await?,
            AppKind::Audiobookshelf => audiobookshelf::poll(&api, state).await?,
            AppKind::Shelfmark => shelfmark::poll(&api, state).await?,
            AppKind::Qbittorrent => qbittorrent::poll(&api, state).await?,
            AppKind::Slskd => slskd::poll(&api, state).await?,
            AppKind::Jdownloader => jdownloader::poll(&api, state).await?,
            AppKind::Questarr => questarr::poll(&api, state).await?,
            _ => return Err(AdapterError::Unsupported("polling")),
        }
    };
    let events = if was_primed { out.events } else { Vec::new() };
    for e in &events {
        event::remember(state, &e.dedup_key);
    }
    state.primed = true;
    let now = Utc::now();
    Ok(PollResult {
        events,
        status: SourceStatus {
            source_id: spec.id.clone(),
            reachable: true,
            app_version: out.version,
            last_ok_at: Some(now),
            last_poll_at: Some(now),
            last_webhook_at: None,
            last_error: None,
            capabilities: capabilities(spec.app),
            health: out.warnings,
            ..SourceStatus::default()
        },
    })
}
