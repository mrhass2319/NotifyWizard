//! Types shared by the hub, connector, adapters and renderers.
//!
//! Everything that crosses the connector <-> hub boundary lives here so both
//! sides agree on one wire format.

use std::collections::BTreeMap;
use std::fmt;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

/// Applications the hub can receive signals from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AppKind {
    Sonarr,
    Radarr,
    Lidarr,
    Prowlarr,
    WhisparrV2,
    WhisparrEros,
    BookOrbit,
    Audiobookshelf,
    Shelfmark,
    Seerr,
    Ombi,
    Bazarr,
    Unpackerr,
    Recyclarr,
}

impl AppKind {
    pub const ALL: [AppKind; 14] = [
        AppKind::Sonarr,
        AppKind::Radarr,
        AppKind::Lidarr,
        AppKind::Prowlarr,
        AppKind::WhisparrV2,
        AppKind::WhisparrEros,
        AppKind::BookOrbit,
        AppKind::Audiobookshelf,
        AppKind::Shelfmark,
        AppKind::Seerr,
        AppKind::Ombi,
        AppKind::Bazarr,
        AppKind::Unpackerr,
        AppKind::Recyclarr,
    ];

    pub fn slug(self) -> &'static str {
        match self {
            AppKind::Sonarr => "sonarr",
            AppKind::Radarr => "radarr",
            AppKind::Lidarr => "lidarr",
            AppKind::Prowlarr => "prowlarr",
            AppKind::WhisparrV2 => "whisparr_v2",
            AppKind::WhisparrEros => "whisparr_eros",
            AppKind::BookOrbit => "book_orbit",
            AppKind::Audiobookshelf => "audiobookshelf",
            AppKind::Shelfmark => "shelfmark",
            AppKind::Seerr => "seerr",
            AppKind::Ombi => "ombi",
            AppKind::Bazarr => "bazarr",
            AppKind::Unpackerr => "unpackerr",
            AppKind::Recyclarr => "recyclarr",
        }
    }

    pub fn from_slug(s: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|a| a.slug() == s)
    }

    pub fn display_name(self) -> &'static str {
        match self {
            AppKind::Sonarr => "Sonarr",
            AppKind::Radarr => "Radarr",
            AppKind::Lidarr => "Lidarr",
            AppKind::Prowlarr => "Prowlarr",
            AppKind::WhisparrV2 => "Whisparr v2",
            AppKind::WhisparrEros => "Whisparr Eros",
            AppKind::BookOrbit => "BookOrbit",
            AppKind::Audiobookshelf => "Audiobookshelf",
            AppKind::Shelfmark => "Shelfmark",
            AppKind::Seerr => "Seerr",
            AppKind::Ombi => "Ombi",
            AppKind::Bazarr => "Bazarr",
            AppKind::Unpackerr => "Unpackerr",
            AppKind::Recyclarr => "Recyclarr",
        }
    }

    /// Phase 1 apps are the core Servarr family.
    pub fn is_core(self) -> bool {
        matches!(
            self,
            AppKind::Sonarr
                | AppKind::Radarr
                | AppKind::Lidarr
                | AppKind::Prowlarr
                | AppKind::WhisparrV2
                | AppKind::WhisparrEros
        )
    }

    /// Adult-content sources default to redacted titles/artwork.
    pub fn sensitive_by_default(self) -> bool {
        matches!(self, AppKind::WhisparrV2 | AppKind::WhisparrEros)
    }
}

impl fmt::Display for AppKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.display_name())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    #[default]
    Info,
    Success,
    Warning,
    Failure,
}

impl Severity {
    pub fn slug(self) -> &'static str {
        match self {
            Severity::Info => "info",
            Severity::Success => "success",
            Severity::Warning => "warning",
            Severity::Failure => "failure",
        }
    }
    pub fn from_slug(s: &str) -> Option<Self> {
        [Severity::Info, Severity::Success, Severity::Warning, Severity::Failure].into_iter().find(|v| v.slug() == s)
    }
}

/// Normalized event kinds across all apps.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EventKind {
    Test,
    Grab,
    Imported,
    Upgraded,
    ImportComplete,
    Renamed,
    MediaAdded,
    MediaDeleted,
    FileDeleted,
    Retagged,
    ManualInteractionRequired,
    DownloadFailed,
    ImportFailed,
    HealthIssue,
    HealthRestored,
    ApplicationUpdate,
    IndexerDown,
    IndexerRecovered,
    QueueStalled,
    MissingDigest,
    RequestCreated,
    RequestApproved,
    RequestDeclined,
    RequestAvailable,
    RequestFailed,
    IssueReported,
    IssueResolved,
    SubtitleDownloaded,
    ExtractionStarted,
    ExtractionComplete,
    ExtractionFailed,
    SyncCompleted,
    SyncFailed,
    BookAdded,
    PodcastEpisodeDownloaded,
    BackupCompleted,
    BackupFailed,
    FeedFailed,
    /// Free-form notifications (e.g. received through the Apprise-compatible ingest).
    Generic,
}

impl EventKind {
    pub const ALL: [EventKind; 39] = [
        EventKind::Test,
        EventKind::Grab,
        EventKind::Imported,
        EventKind::Upgraded,
        EventKind::ImportComplete,
        EventKind::Renamed,
        EventKind::MediaAdded,
        EventKind::MediaDeleted,
        EventKind::FileDeleted,
        EventKind::Retagged,
        EventKind::ManualInteractionRequired,
        EventKind::DownloadFailed,
        EventKind::ImportFailed,
        EventKind::HealthIssue,
        EventKind::HealthRestored,
        EventKind::ApplicationUpdate,
        EventKind::IndexerDown,
        EventKind::IndexerRecovered,
        EventKind::QueueStalled,
        EventKind::MissingDigest,
        EventKind::RequestCreated,
        EventKind::RequestApproved,
        EventKind::RequestDeclined,
        EventKind::RequestAvailable,
        EventKind::RequestFailed,
        EventKind::IssueReported,
        EventKind::IssueResolved,
        EventKind::SubtitleDownloaded,
        EventKind::ExtractionStarted,
        EventKind::ExtractionComplete,
        EventKind::ExtractionFailed,
        EventKind::SyncCompleted,
        EventKind::SyncFailed,
        EventKind::BookAdded,
        EventKind::PodcastEpisodeDownloaded,
        EventKind::BackupCompleted,
        EventKind::BackupFailed,
        EventKind::FeedFailed,
        EventKind::Generic,
    ];

    pub fn slug(self) -> String {
        serde_json::to_value(self).ok().and_then(|v| v.as_str().map(str::to_owned)).unwrap_or_default()
    }

    pub fn from_slug(s: &str) -> Option<Self> {
        serde_json::from_value(serde_json::Value::String(s.to_owned())).ok()
    }

    pub fn label(self) -> String {
        let slug = self.slug();
        let mut out = String::with_capacity(slug.len());
        for (i, part) in slug.split('_').enumerate() {
            if i > 0 {
                out.push(' ');
            }
            let mut chars = part.chars();
            if let Some(c) = chars.next() {
                out.extend(c.to_uppercase());
                out.push_str(chars.as_str());
            }
        }
        out
    }

    pub fn default_severity(self) -> Severity {
        use EventKind::*;
        match self {
            Imported
            | Upgraded
            | ImportComplete
            | HealthRestored
            | IndexerRecovered
            | RequestApproved
            | RequestAvailable
            | SubtitleDownloaded
            | ExtractionComplete
            | SyncCompleted
            | BookAdded
            | PodcastEpisodeDownloaded
            | BackupCompleted
            | IssueResolved => Severity::Success,
            ManualInteractionRequired
            | HealthIssue
            | QueueStalled
            | MissingDigest
            | RequestDeclined
            | IssueReported
            | MediaDeleted
            | FileDeleted => Severity::Warning,
            DownloadFailed | ImportFailed | IndexerDown | RequestFailed | ExtractionFailed | SyncFailed
            | BackupFailed | FeedFailed => Severity::Failure,
            _ => Severity::Info,
        }
    }
}

/// How the event reached the system.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Origin {
    Webhook,
    Poll,
    AppriseIngest,
    Manual,
}

/// An application signal after adapter normalization.
///
/// `fields` must only contain values the adapter considers safe to show in a
/// notification (titles, quality, sizes, IDs, links to the app UI). Never
/// credentials, API keys, signed URLs or filesystem paths.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct NormalizedEvent {
    /// Stable identity used for deduplication across webhook/poll overlap,
    /// e.g. `sonarr:download:<downloadId>:<episodeFileId>`.
    pub dedup_key: String,
    pub source_id: String,
    pub app: AppKind,
    pub kind: EventKind,
    pub severity: Severity,
    pub origin: Origin,
    pub occurred_at: DateTime<Utc>,
    /// Short human title, e.g. "Severance S02E03".
    pub title: String,
    /// One-line summary, e.g. "Imported WEBDL-1080p".
    pub summary: String,
    /// Safe structured fields for templates (see type docs).
    #[serde(default)]
    pub fields: BTreeMap<String, serde_json::Value>,
    /// True when the content (title, artwork) should be redacted unless the
    /// destination explicitly opts into sensitive content.
    #[serde(default)]
    pub sensitive: bool,
}

/// Secrets for one upstream source. Sealed by the hub to the connector's
/// public key; only the connector can open them.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct SourceSecrets {
    /// Upstream API key/token used for read-only polling.
    pub api_key: Option<String>,
    /// Credentials the upstream app must present when calling the connector webhook.
    pub webhook_username: Option<String>,
    pub webhook_password: Option<String>,
    /// High-entropy key for the Apprise-compatible ingest (`/notify/{key}`).
    pub ingest_key: Option<String>,
}

/// Source configuration as delivered from hub to connector.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct SourceConfig {
    pub id: String,
    pub name: String,
    pub app: AppKind,
    /// Base URL of the upstream app as reachable from the connector (incl. URL base).
    pub base_url: String,
    pub enabled: bool,
    pub webhook_enabled: bool,
    pub poll_enabled: bool,
    pub apprise_ingest_enabled: bool,
    /// Seconds between polls; the connector enforces a minimum of 30.
    pub poll_interval_secs: u64,
    /// Accept invalid TLS (self-signed LAN apps). Off by default.
    #[serde(default)]
    pub tls_insecure: bool,
    /// Base64 sealed-box ciphertext of `SourceSecrets` JSON.
    pub sealed_secrets: Option<String>,
    /// Monotonic config revision; bumps when anything changes.
    pub revision: u64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct ConnectorConfig {
    pub connector_id: String,
    pub sources: Vec<SourceConfig>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct Capabilities {
    pub webhook: bool,
    pub poll: bool,
    pub apprise_ingest: bool,
    pub events: Vec<EventKind>,
}

/// Health of a single source as observed by the connector.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct SourceStatus {
    pub source_id: String,
    pub reachable: bool,
    pub app_version: Option<String>,
    pub last_ok_at: Option<DateTime<Utc>>,
    pub last_poll_at: Option<DateTime<Utc>>,
    pub last_webhook_at: Option<DateTime<Utc>>,
    pub last_error: Option<String>,
    pub capabilities: Capabilities,
}

/// Opaque per-source polling checkpoint. Persisted by the connector.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct PollState {
    /// True once the first (quiet) snapshot has been taken.
    pub primed: bool,
    /// Last history watermark (app specific: date or id).
    pub watermark: Option<String>,
    /// Recently emitted dedup keys (bounded by the adapter).
    #[serde(default)]
    pub recent_keys: Vec<String>,
    /// App-specific snapshot data (health ids, queue item states, ...).
    #[serde(default)]
    pub snapshot: BTreeMap<String, serde_json::Value>,
}

// ---- connector <-> hub protocol -------------------------------------------

pub mod protocol {
    use super::*;

    pub const ENROLL_PATH: &str = "/connector/v1/enroll";
    pub const CONFIG_PATH: &str = "/connector/v1/config";
    pub const EVENTS_PATH: &str = "/connector/v1/events";
    pub const STATUS_PATH: &str = "/connector/v1/status";

    #[derive(Debug, Clone, Serialize, Deserialize)]
    pub struct EnrollRequest {
        pub enrollment_token: String,
        /// Base64 X25519 public key of the connector.
        pub public_key: String,
        pub hostname: Option<String>,
        pub version: String,
    }

    #[derive(Debug, Clone, Serialize, Deserialize)]
    pub struct EnrollResponse {
        pub connector_id: String,
        /// Bearer token for all subsequent calls. Shown once.
        pub connector_token: String,
    }

    #[derive(Debug, Clone, Serialize, Deserialize)]
    pub struct EventBatch {
        pub events: Vec<NormalizedEvent>,
    }

    #[derive(Debug, Clone, Serialize, Deserialize)]
    pub struct EventBatchResponse {
        pub accepted: usize,
        pub duplicates: usize,
        pub rejected: usize,
    }

    #[derive(Debug, Clone, Serialize, Deserialize)]
    pub struct StatusReport {
        pub connector_version: String,
        pub sources: Vec<SourceStatus>,
    }

    /// Max events per batch accepted by the hub.
    pub const MAX_BATCH: usize = 500;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn slugs_round_trip() {
        for app in AppKind::ALL {
            assert_eq!(AppKind::from_slug(app.slug()), Some(app));
        }
        for kind in EventKind::ALL {
            assert_eq!(EventKind::from_slug(&kind.slug()), Some(kind));
        }
        assert_eq!(EventKind::ManualInteractionRequired.label(), "Manual Interaction Required");
    }
}
