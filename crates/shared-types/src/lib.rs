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
    Qbittorrent,
    /// Soulseek via the slskd daemon API.
    Slskd,
    /// JDownloader 2 via its local "Deprecated API" / My.JDownloader-compatible REST interface.
    Jdownloader,
    Questarr,
    /// Any other application that speaks Apprise or ntfy.
    Custom,
}

impl AppKind {
    pub const ALL: [AppKind; 19] = [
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
        AppKind::Qbittorrent,
        AppKind::Slskd,
        AppKind::Jdownloader,
        AppKind::Questarr,
        AppKind::Custom,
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
            AppKind::Qbittorrent => "qbittorrent",
            AppKind::Slskd => "slskd",
            AppKind::Jdownloader => "jdownloader",
            AppKind::Questarr => "questarr",
            AppKind::Custom => "custom",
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
            AppKind::Qbittorrent => "qBittorrent",
            AppKind::Slskd => "Soulseek (slskd)",
            AppKind::Jdownloader => "JDownloader",
            AppKind::Questarr => "Questarr",
            AppKind::Custom => "Other app (Apprise / ntfy)",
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

    /// Apps that can feed a scheduled newsletter.
    pub fn supports_newsletter(self) -> bool {
        matches!(
            self,
            AppKind::Sonarr
                | AppKind::Radarr
                | AppKind::Lidarr
                | AppKind::BookOrbit
                | AppKind::Audiobookshelf
                | AppKind::Shelfmark
                | AppKind::Questarr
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
    /// A download client accepted a new item (torrent, transfer, package).
    DownloadAdded,
    /// A download client finished an item.
    DownloadCompleted,
    /// Free-form notifications (e.g. received through the Apprise-compatible ingest).
    Generic,
}

impl EventKind {
    pub const ALL: [EventKind; 41] = [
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
        EventKind::DownloadAdded,
        EventKind::DownloadCompleted,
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
            | DownloadCompleted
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
    /// Received through the ntfy-compatible publish endpoint.
    NtfyIngest,
    Manual,
    /// Produced by the newsletter scheduler.
    Newsletter,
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
    /// Username for apps that use login instead of API keys (qBittorrent, JDownloader).
    #[serde(default)]
    pub username: Option<String>,
    /// Password for apps that use login instead of API keys (qBittorrent, JDownloader).
    #[serde(default)]
    pub password: Option<String>,
    /// Optional HMAC-SHA256 secret; when set, webhooks must carry a valid
    /// `X-NotifyWizard-Signature: sha256=<hex>` (or `X-Hub-Signature-256`) over the raw body.
    #[serde(default)]
    pub webhook_hmac_secret: Option<String>,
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
    /// Accept ntfy-style publishes at `/ntfy/<topic>` authenticated with the ingest key.
    #[serde(default)]
    pub ntfy_ingest_enabled: bool,
    /// Base64 sealed-box ciphertext of `SourceSecrets` JSON.
    pub sealed_secrets: Option<String>,
    /// Monotonic config revision; bumps when anything changes.
    pub revision: u64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct ConnectorConfig {
    pub connector_id: String,
    pub sources: Vec<SourceConfig>,
    /// Pending newsletter collection jobs for this connector's sources.
    #[serde(default)]
    pub newsletter_jobs: Vec<NewsletterJob>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct Capabilities {
    pub webhook: bool,
    pub poll: bool,
    pub apprise_ingest: bool,
    #[serde(default)]
    pub ntfy_ingest: bool,
    #[serde(default)]
    pub newsletter: bool,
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
    /// Health checks reported by the upstream app (e.g. Servarr `/api/v3/health`).
    #[serde(default)]
    pub health: Vec<HealthCheck>,
    /// Ingest/webhook requests accepted for this source since connector start.
    #[serde(default)]
    pub ingest_accepted: u64,
    /// Requests that matched this source but were refused (toggle off, bad payload, bad signature...).
    #[serde(default)]
    pub ingest_rejected: u64,
    #[serde(default)]
    pub last_rejected_at: Option<DateTime<Utc>>,
    /// Short, secret-free reason for the last refusal.
    #[serde(default)]
    pub last_rejected_reason: Option<String>,
    /// Cached, bounded app metadata (tags, profiles, genres...) used by the hub UI pickers.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub metadata: Option<SourceMetadata>,
}

/// Lookup values discovered from an upstream app's read APIs. Every list is
/// bounded by [`SourceMetadata::MAX_VALUES`] entries of at most
/// [`SourceMetadata::MAX_VALUE_LEN`] characters (see [`SourceMetadata::bounded`]).
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct SourceMetadata {
    /// Application name as reported by the app (e.g. `Sonarr`).
    #[serde(default)]
    pub app_name: Option<String>,
    #[serde(default)]
    pub version: Option<String>,
    /// User-chosen instance name (Servarr `instanceName`).
    #[serde(default)]
    pub instance_name: Option<String>,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default)]
    pub quality_profiles: Vec<String>,
    #[serde(default)]
    pub indexers: Vec<String>,
    #[serde(default)]
    pub download_clients: Vec<String>,
    #[serde(default)]
    pub categories: Vec<String>,
    #[serde(default)]
    pub genres: Vec<String>,
    #[serde(default)]
    pub libraries: Vec<String>,
    /// Applications linked to Prowlarr.
    #[serde(default)]
    pub applications: Vec<String>,
    /// Id → label maps used by the connector to resolve numeric ids; never sent to the hub UI.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub tag_ids: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub quality_profile_ids: BTreeMap<String, String>,
    #[serde(default)]
    pub refreshed_at: Option<DateTime<Utc>>,
}

impl SourceMetadata {
    pub const MAX_VALUES: usize = 200;
    pub const MAX_VALUE_LEN: usize = 100;

    /// Event field name → metadata list, for rule filters and pickers.
    pub const FILTER_FIELDS: &'static [(&'static str, &'static str)] = &[
        ("tags", "Tags"),
        ("quality_profile", "Quality profile"),
        ("indexer", "Indexer"),
        ("download_client", "Download client"),
        ("category", "Download category"),
        ("genres", "Genre"),
        ("library", "Library"),
    ];

    pub fn values_for(&self, field: &str) -> &[String] {
        match field {
            "tags" => &self.tags,
            "quality_profile" => &self.quality_profiles,
            "indexer" => &self.indexers,
            "download_client" => &self.download_clients,
            "category" => &self.categories,
            "genres" => &self.genres,
            "library" => &self.libraries,
            "application" => &self.applications,
            _ => &[],
        }
    }

    fn clip(v: &str) -> Option<String> {
        let t: String = v.trim().chars().filter(|c| !c.is_control()).take(Self::MAX_VALUE_LEN).collect();
        let t = t.trim().to_owned();
        (!t.is_empty()).then_some(t)
    }

    fn bound_list(list: &mut Vec<String>) {
        let mut seen = std::collections::BTreeSet::new();
        let mut out: Vec<String> = Vec::new();
        for v in list.iter().filter_map(|v| Self::clip(v)) {
            if seen.insert(v.to_lowercase()) {
                out.push(v);
            }
        }
        out.sort_by_key(|v| v.to_lowercase());
        out.truncate(Self::MAX_VALUES);
        *list = out;
    }

    fn bound_map(map: &mut BTreeMap<String, String>) {
        let m = std::mem::take(map);
        *map = m
            .into_iter()
            .filter_map(|(k, v)| Some((Self::clip(&k)?, Self::clip(&v)?)))
            .take(Self::MAX_VALUES * 2)
            .collect();
    }

    /// Trim, drop empty/control characters, dedupe (case-insensitive), sort and cap every list.
    pub fn bounded(mut self) -> Self {
        for list in [
            &mut self.tags,
            &mut self.quality_profiles,
            &mut self.indexers,
            &mut self.download_clients,
            &mut self.categories,
            &mut self.genres,
            &mut self.libraries,
            &mut self.applications,
        ] {
            Self::bound_list(list);
        }
        Self::bound_map(&mut self.tag_ids);
        Self::bound_map(&mut self.quality_profile_ids);
        self.app_name = self.app_name.as_deref().and_then(Self::clip);
        self.version = self.version.as_deref().and_then(Self::clip);
        self.instance_name = self.instance_name.as_deref().and_then(Self::clip);
        self
    }

    /// Copy for the hub: bounded lists without the connector-only id maps.
    pub fn for_hub(&self) -> Self {
        let mut m = self.clone().bounded();
        m.tag_ids.clear();
        m.quality_profile_ids.clear();
        m
    }

    pub fn is_empty(&self) -> bool {
        self.app_name.is_none()
            && self.version.is_none()
            && Self::FILTER_FIELDS.iter().all(|(f, _)| self.values_for(f).is_empty())
            && self.applications.is_empty()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum HealthLevel {
    #[default]
    Ok,
    Notice,
    Warning,
    Error,
}

/// One health item reported by an upstream application.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct HealthCheck {
    /// Check identifier, e.g. `IndexerStatusCheck` or `disk_space`.
    pub source: String,
    pub level: HealthLevel,
    /// Human message, truncated to 300 chars by the adapter.
    pub message: String,
    /// Optional https link to upstream docs (no credentials).
    pub wiki_url: Option<String>,
}

// ---- newsletters -----------------------------------------------------------

/// Content categories a newsletter can include.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NewsletterSection {
    /// Sonarr: series added to the library in the period.
    NewSeries,
    /// Sonarr: episodes imported in the period.
    NewEpisodes,
    /// Radarr: movies imported in the period.
    NewMovies,
    /// Lidarr: artists added.
    NewArtists,
    /// Lidarr: albums imported.
    NewAlbums,
    /// BookOrbit / Shelfmark / Audiobookshelf book libraries.
    NewBooks,
    /// Audiobookshelf audiobook libraries.
    NewAudiobooks,
    /// Audiobookshelf podcast episodes.
    NewPodcastEpisodes,
    /// Sonarr/Radarr/Lidarr calendar for the next period; Questarr games
    /// whose release date falls in the next period.
    ComingSoon,
    /// BookOrbit/Shelfmark requests completed in the period.
    RequestsFulfilled,
    /// Questarr: games added to the library in the period.
    NewGames,
    /// Questarr: games released in the period.
    GamesReleased,
}

impl NewsletterSection {
    pub const ALL: [NewsletterSection; 12] = [
        NewsletterSection::NewSeries,
        NewsletterSection::NewEpisodes,
        NewsletterSection::NewMovies,
        NewsletterSection::NewArtists,
        NewsletterSection::NewAlbums,
        NewsletterSection::NewBooks,
        NewsletterSection::NewAudiobooks,
        NewsletterSection::NewPodcastEpisodes,
        NewsletterSection::ComingSoon,
        NewsletterSection::RequestsFulfilled,
        NewsletterSection::NewGames,
        NewsletterSection::GamesReleased,
    ];

    pub fn slug(self) -> String {
        serde_json::to_value(self).ok().and_then(|v| v.as_str().map(str::to_owned)).unwrap_or_default()
    }

    pub fn from_slug(s: &str) -> Option<Self> {
        serde_json::from_value(serde_json::Value::String(s.to_owned())).ok()
    }

    pub fn label(self) -> &'static str {
        match self {
            NewsletterSection::NewSeries => "New series",
            NewsletterSection::NewEpisodes => "New episodes",
            NewsletterSection::NewMovies => "New movies",
            NewsletterSection::NewArtists => "New artists",
            NewsletterSection::NewAlbums => "New albums",
            NewsletterSection::NewBooks => "New books",
            NewsletterSection::NewAudiobooks => "New audiobooks",
            NewsletterSection::NewPodcastEpisodes => "New podcast episodes",
            NewsletterSection::ComingSoon => "Coming soon",
            NewsletterSection::RequestsFulfilled => "Requests fulfilled",
            NewsletterSection::NewGames => "New games",
            NewsletterSection::GamesReleased => "Games released",
        }
    }

    /// Sections an app can provide.
    pub fn for_app(app: AppKind) -> &'static [NewsletterSection] {
        use NewsletterSection::*;
        match app {
            AppKind::Sonarr => &[NewSeries, NewEpisodes, ComingSoon],
            AppKind::Radarr => &[NewMovies, ComingSoon],
            AppKind::Lidarr => &[NewArtists, NewAlbums, ComingSoon],
            AppKind::BookOrbit => &[NewBooks, RequestsFulfilled],
            AppKind::Audiobookshelf => &[NewBooks, NewAudiobooks, NewPodcastEpisodes],
            AppKind::Shelfmark => &[NewBooks, RequestsFulfilled],
            AppKind::Questarr => &[NewGames, GamesReleased, ComingSoon],
            _ => &[],
        }
    }
}

/// Optional per-item details a newsletter can show (truncation-aware).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NewsletterDetail {
    Poster,
    Overview,
    Genres,
    Rating,
    Year,
    Runtime,
    Network,
    Quality,
    Link,
}

impl NewsletterDetail {
    pub const ALL: [NewsletterDetail; 9] = [
        NewsletterDetail::Poster,
        NewsletterDetail::Overview,
        NewsletterDetail::Genres,
        NewsletterDetail::Rating,
        NewsletterDetail::Year,
        NewsletterDetail::Runtime,
        NewsletterDetail::Network,
        NewsletterDetail::Quality,
        NewsletterDetail::Link,
    ];
    pub fn slug(self) -> String {
        serde_json::to_value(self).ok().and_then(|v| v.as_str().map(str::to_owned)).unwrap_or_default()
    }
    pub fn from_slug(s: &str) -> Option<Self> {
        serde_json::from_value(serde_json::Value::String(s.to_owned())).ok()
    }
}

/// A newsletter data-collection job the hub hands to a connector.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct NewsletterJob {
    /// Unique per newsletter run, e.g. `<newsletter_id>:<period_key>`.
    pub job_id: String,
    pub source_id: String,
    pub sections: Vec<NewsletterSection>,
    pub details: Vec<NewsletterDetail>,
    /// Collect items added/imported in `[since, until)`.
    pub since: DateTime<Utc>,
    pub until: DateTime<Utc>,
    /// For `ComingSoon`: look ahead this many days from `until`.
    pub lookahead_days: u32,
    /// Max items per section (connector enforces <= 100).
    pub max_items: u32,
    /// Only include items whose genres/tags/library match one of these (case-insensitive). Empty = all.
    #[serde(default)]
    pub categories: Vec<String>,
}

/// One item of a newsletter section. Only safe, display-oriented data.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct NewsletterItem {
    pub title: String,
    /// e.g. "S02E03 · Who Is Alive?" or "Album · 12 tracks".
    pub subtitle: Option<String>,
    pub year: Option<i32>,
    /// Truncated by the adapter (<= 400 chars).
    pub overview: Option<String>,
    #[serde(default)]
    pub genres: Vec<String>,
    /// 0-10 scale.
    pub rating: Option<f32>,
    pub runtime_minutes: Option<u32>,
    pub network: Option<String>,
    pub quality: Option<String>,
    /// Public https artwork URL only (e.g. TMDB/TVDB/fanart remote URL); never the app's local mediacover path.
    pub poster_url: Option<String>,
    /// Public https link (IMDb/TMDB/TVDB/MusicBrainz/OpenLibrary); never the LAN app URL.
    pub link: Option<String>,
    /// When it was added/imported, or the air/release date for `ComingSoon` and `GamesReleased`.
    pub date: Option<DateTime<Utc>>,
    /// Number of grouped child items (e.g. episodes for one series).
    pub count: Option<u32>,
    /// Short library status, e.g. "Wanted" or "Owned" for a Questarr game.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct NewsletterSectionReport {
    pub section: Option<NewsletterSection>,
    pub items: Vec<NewsletterItem>,
    /// Total matching items before `max_items` truncation.
    pub total: u32,
}

/// Connector -> hub answer to a `NewsletterJob`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct NewsletterReport {
    pub job_id: String,
    pub source_id: String,
    pub app: AppKind,
    pub sections: Vec<NewsletterSectionReport>,
    /// Sanitized error if collection failed (no URLs/keys).
    pub error: Option<String>,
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

/// `health_category` field values on health-transition events
/// (`HealthIssue` / `HealthRestored` / `ApplicationUpdate`).
pub mod health_category {
    pub const SOURCE_UNREACHABLE: &str = "source_unreachable";
    pub const SOURCE_AUTH: &str = "source_auth";
    pub const APP_HEALTH: &str = "app_health";
    pub const APP_UPDATE: &str = "app_update";
    pub const CONNECTOR_OFFLINE: &str = "connector_offline";
    pub const DESTINATION_FAILING: &str = "destination_failing";
    pub const RESEND_ACCOUNT: &str = "resend_account";

    pub const ALL: &[(&str, &str)] = &[
        (CONNECTOR_OFFLINE, "Connector offline / back online"),
        (SOURCE_UNREACHABLE, "Source unreachable / reachable again"),
        (SOURCE_AUTH, "Source authentication failed / access denied"),
        (APP_HEALTH, "App health warnings (disk, queue, indexers...)"),
        (APP_UPDATE, "App update available"),
        (DESTINATION_FAILING, "Destination delivery failing / recovered"),
        (RESEND_ACCOUNT, "Resend account (domains, webhook, API key, bounce rate)"),
    ];
}

// ---- connector <-> hub protocol -------------------------------------------

pub mod protocol {
    use super::*;

    pub const ENROLL_PATH: &str = "/connector/v1/enroll";
    pub const CONFIG_PATH: &str = "/connector/v1/config";
    pub const EVENTS_PATH: &str = "/connector/v1/events";
    pub const STATUS_PATH: &str = "/connector/v1/status";
    pub const NEWSLETTER_PATH: &str = "/connector/v1/newsletter";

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
        /// Ingest requests with an unknown key/credentials since connector start
        /// (cannot be attributed to a source).
        #[serde(default)]
        pub unknown_key_rejections: u64,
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

    #[test]
    fn metadata_is_bounded() {
        let mut m = SourceMetadata {
            tags: (0..500).map(|i| format!("  tag{i:03} ")).collect(),
            genres: vec!["Drama".into(), "drama".into(), " ".into(), "x\u{7}y".into(), "a".repeat(500)],
            app_name: Some(" Sonarr ".into()),
            ..Default::default()
        };
        m.tag_ids.insert("1".into(), "4k".into());
        let b = m.for_hub();
        assert_eq!(b.tags.len(), SourceMetadata::MAX_VALUES);
        assert_eq!(b.tags[0], "tag000");
        assert_eq!(b.genres.len(), 3);
        assert!(b.genres.iter().all(|g| g.chars().count() <= SourceMetadata::MAX_VALUE_LEN));
        assert!(b.genres.contains(&"xy".to_owned()));
        assert_eq!(b.app_name.as_deref(), Some("Sonarr"));
        assert!(b.tag_ids.is_empty(), "id maps stay on the connector");
        assert!(!b.is_empty() && SourceMetadata::default().is_empty());
    }
}
