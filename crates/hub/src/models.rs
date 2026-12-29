//! Persistent record types (serialized into the encrypted object store).

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use shared_types::{AppKind, EventKind, NormalizedEvent, Severity, SourceStatus};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct User {
    pub id: String,
    pub email: String,
    pub display_name: String,
    #[serde(default)]
    pub password_hash: Option<String>,
    /// Base32 TOTP secret.
    #[serde(default)]
    pub totp_secret: Option<String>,
    #[serde(default)]
    pub oidc_subject: Option<String>,
    #[serde(default)]
    pub disabled: bool,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Workspace {
    pub id: String,
    pub name: String,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Role {
    Viewer,
    Operator,
    Admin,
}

impl Role {
    pub fn slug(self) -> &'static str {
        match self {
            Role::Viewer => "viewer",
            Role::Operator => "operator",
            Role::Admin => "admin",
        }
    }
    pub fn from_slug(s: &str) -> Option<Self> {
        match s {
            "viewer" => Some(Role::Viewer),
            "operator" => Some(Role::Operator),
            "admin" => Some(Role::Admin),
            _ => None,
        }
    }
    /// Role hierarchy: admin ⊇ operator ⊇ viewer.
    pub fn allows(self, required: Role) -> bool {
        self >= required
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Membership {
    pub user_id: String,
    pub workspace_id: String,
    pub role: Role,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Session {
    pub user_id: String,
    pub csrf_token: String,
    pub workspace_id: String,
    pub created_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
    pub last_seen: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Invite {
    pub workspace_id: String,
    pub email: String,
    pub role: Role,
    pub expires_at: DateTime<Utc>,
    pub used: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Enrollment {
    pub workspace_id: String,
    pub connector_name: String,
    pub expires_at: DateTime<Utc>,
    pub used: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConnectorToken {
    pub workspace_id: String,
    pub connector_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Connector {
    pub id: String,
    pub name: String,
    pub public_key_b64: String,
    #[serde(default)]
    pub hostname: Option<String>,
    pub version: String,
    pub created_at: DateTime<Utc>,
    #[serde(default)]
    pub last_seen: Option<DateTime<Utc>>,
    #[serde(default)]
    pub revoked: bool,
    /// sha256 of the bearer token (to revoke the token record).
    #[serde(default)]
    pub token_hash: String,
    /// Ingest requests with a key that matched no source (reported by the connector).
    #[serde(default)]
    pub unknown_key_rejections: u64,
}

#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct SecretFlags {
    pub api_key: bool,
    pub webhook: bool,
    pub ingest: bool,
    /// Login username/password (qBittorrent, JDownloader).
    #[serde(default)]
    pub login: bool,
    /// Optional webhook HMAC-SHA256 secret (`X-NotifyWizard-Signature`).
    #[serde(default)]
    pub hmac: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Source {
    pub id: String,
    pub connector_id: String,
    pub name: String,
    pub app: AppKind,
    pub base_url: String,
    pub enabled: bool,
    pub webhook_enabled: bool,
    pub poll_enabled: bool,
    pub apprise_ingest_enabled: bool,
    /// Accept ntfy-compatible publishes on the connector.
    #[serde(default)]
    pub ntfy_ingest_enabled: bool,
    pub poll_interval_secs: u64,
    #[serde(default)]
    pub tls_insecure: bool,
    #[serde(default)]
    pub sealed_secrets: Option<String>,
    #[serde(default)]
    pub secret_flags: SecretFlags,
    pub revision: u64,
    #[serde(default)]
    pub status: Option<SourceStatus>,
    #[serde(default)]
    pub status_at: Option<DateTime<Utc>>,
}

impl Source {
    pub fn to_config(&self) -> shared_types::SourceConfig {
        shared_types::SourceConfig {
            id: self.id.clone(),
            name: self.name.clone(),
            app: self.app,
            base_url: self.base_url.clone(),
            enabled: self.enabled,
            webhook_enabled: self.webhook_enabled,
            poll_enabled: self.poll_enabled,
            apprise_ingest_enabled: self.apprise_ingest_enabled,
            poll_interval_secs: self.poll_interval_secs,
            tls_insecure: self.tls_insecure,
            ntfy_ingest_enabled: self.ntfy_ingest_enabled,
            sealed_secrets: self.sealed_secrets.clone(),
            revision: self.revision,
        }
    }
}

/// Aggregated health of a source for badges (`level`: `ok` | `warn` | `error` | `unknown`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct HealthSummary {
    pub level: &'static str,
    /// Number of non-ok health checks (plus 1 if unreachable / last error).
    pub count: usize,
    /// Short human label, e.g. "2 warnings".
    pub label: String,
}

/// Summarize `Source.status` (reachability, last error and health checks).
pub fn source_health_summary(s: &Source) -> HealthSummary {
    use shared_types::HealthLevel;
    let Some(st) = s.status.as_ref() else {
        return HealthSummary { level: "unknown", count: 0, label: "no report yet".into() };
    };
    let errors = st.health.iter().filter(|h| h.level == HealthLevel::Error).count();
    let warnings = st.health.iter().filter(|h| h.level == HealthLevel::Warning).count();
    let notices = st.health.iter().filter(|h| h.level == HealthLevel::Notice).count();
    if !st.reachable {
        return HealthSummary { level: "error", count: errors + 1, label: "unreachable".into() };
    }
    let plural = |n: usize, w: &str| if n == 1 { format!("1 {w}") } else { format!("{n} {w}s") };
    if errors > 0 {
        return HealthSummary { level: "error", count: errors, label: plural(errors, "error") };
    }
    if warnings > 0 || st.last_error.is_some() {
        let n = warnings.max(1);
        let label = if warnings > 0 { plural(warnings, "warning") } else { "degraded".into() };
        return HealthSummary { level: "warn", count: n, label };
    }
    if notices > 0 {
        return HealthSummary { level: "ok", count: notices, label: plural(notices, "notice") };
    }
    HealthSummary { level: "ok", count: 0, label: "healthy".into() }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum DestinationKind {
    Apprise {
        url: String,
        redacted_url: String,
        service_id: String,
        hosts: Vec<String>,
    },
    Resend {
        from: String,
        /// Manual recipients (used when `recipients` is `Manual`).
        to: Vec<String>,
        #[serde(default)]
        reply_to: Option<String>,
        #[serde(default)]
        recipients: ResendRecipients,
    },
}

/// Who a Resend destination emails.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case")]
pub enum ResendRecipients {
    /// The destination's own `to` list (one email, all recipients visible).
    #[default]
    Manual,
    /// An app-defined [`RecipientList`]; one email per recipient (batch API).
    List { list_id: String },
    /// Subscribed contacts of a Resend segment (minus suppressions); one
    /// email per recipient (batch API), optionally scoped to a topic.
    Segment {
        segment_id: String,
        #[serde(default)]
        topic_id: Option<String>,
    },
}

pub const MAX_RECIPIENT_LIST_SIZE: usize = 1000;

/// App-defined email recipient list (stored encrypted like other records).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RecipientList {
    pub id: String,
    pub name: String,
    pub emails: Vec<String>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

impl DestinationKind {
    pub fn kind_slug(&self) -> &'static str {
        match self {
            DestinationKind::Apprise { .. } => "apprise",
            DestinationKind::Resend { .. } => "resend",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Destination {
    pub id: String,
    pub name: String,
    pub kind: DestinationKind,
    pub allow_sensitive: bool,
    pub allow_remote_images: bool,
    pub enabled: bool,
    pub created_at: DateTime<Utc>,
}

pub const DEFAULT_QUOTA: u32 = 500;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Settings {
    pub brand: String,
    #[serde(default)]
    pub resend_api_key: Option<String>,
    #[serde(default)]
    pub resend_webhook_secret: Option<String>,
    #[serde(default)]
    pub approved_hosts: Vec<String>,
    #[serde(default)]
    pub allow_private_targets: bool,
    #[serde(default = "default_quota")]
    pub send_quota_per_hour: u32,
    /// Opt-in status notifications (see `crate::health`).
    #[serde(default)]
    pub health_notify: HealthNotify,
}

/// "Send health notifications": a managed rule routing status transitions.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct HealthNotify {
    pub enabled: bool,
    /// `shared_types::health_category` slugs to notify about.
    pub categories: Vec<String>,
    pub destination_ids: Vec<String>,
}

impl Default for HealthNotify {
    fn default() -> Self {
        use shared_types::health_category as hc;
        Self {
            enabled: false,
            categories: vec![hc::CONNECTOR_OFFLINE.into(), hc::SOURCE_UNREACHABLE.into()],
            destination_ids: Vec::new(),
        }
    }
}

fn default_quota() -> u32 {
    DEFAULT_QUOTA
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            brand: "NotifyWizard".into(),
            resend_api_key: None,
            resend_webhook_secret: None,
            approved_hosts: Vec::new(),
            allow_private_targets: false,
            send_quota_per_hour: DEFAULT_QUOTA,
            health_notify: HealthNotify::default(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(tag = "type", content = "id", rename_all = "snake_case")]
pub enum TemplateRef {
    #[default]
    Builtin,
    Custom(String),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Rule {
    pub id: String,
    pub name: String,
    pub enabled: bool,
    #[serde(default)]
    pub source_ids: Vec<String>,
    #[serde(default)]
    pub apps: Vec<AppKind>,
    #[serde(default)]
    pub kinds: Vec<EventKind>,
    pub min_severity: Severity,
    pub destination_ids: Vec<String>,
    #[serde(default)]
    pub template: TemplateRef,
    #[serde(default)]
    pub ext: crate::routing::RuleExt,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CustomTemplate {
    pub id: String,
    pub name: String,
    pub based_on_key: String,
    pub set: templates::TemplateSet,
    #[serde(default)]
    pub history: Vec<(DateTime<Utc>, templates::TemplateSet)>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoredEvent {
    pub event: NormalizedEvent,
    pub received_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeliveryStatus {
    Pending,
    Sending,
    Accepted,
    Delivered,
    Failed,
    Dead,
    Unknown,
}

impl DeliveryStatus {
    pub const ALL: [DeliveryStatus; 7] = [
        DeliveryStatus::Pending,
        DeliveryStatus::Sending,
        DeliveryStatus::Accepted,
        DeliveryStatus::Delivered,
        DeliveryStatus::Failed,
        DeliveryStatus::Dead,
        DeliveryStatus::Unknown,
    ];
    pub fn slug(self) -> &'static str {
        match self {
            DeliveryStatus::Pending => "pending",
            DeliveryStatus::Sending => "sending",
            DeliveryStatus::Accepted => "accepted",
            DeliveryStatus::Delivered => "delivered",
            DeliveryStatus::Failed => "failed",
            DeliveryStatus::Dead => "dead",
            DeliveryStatus::Unknown => "unknown",
        }
    }
    pub fn from_slug(s: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|d| d.slug() == s)
    }
    pub fn replayable(self) -> bool {
        matches!(self, DeliveryStatus::Failed | DeliveryStatus::Dead | DeliveryStatus::Unknown)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EventRef {
    pub day: String,
    pub id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Delivery {
    pub id: String,
    pub event_ref: EventRef,
    pub destination_id: String,
    pub rule_id: String,
    #[serde(default)]
    pub template: TemplateRef,
    pub status: DeliveryStatus,
    pub attempts: u32,
    #[serde(default)]
    pub replays: u32,
    pub next_attempt_at: DateTime<Utc>,
    #[serde(default)]
    pub last_error: Option<String>,
    #[serde(default)]
    pub provider_id: Option<String>,
    #[serde(default)]
    pub provider_events: Vec<(DateTime<Utc>, String)>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

impl Delivery {
    pub fn day(&self) -> String {
        crate::util::day_of(self.created_at)
    }
    pub fn push_event(&mut self, msg: impl Into<String>) {
        self.provider_events.push((crate::util::now(), crate::util::truncate(&msg.into(), 500)));
        if self.provider_events.len() > 50 {
            let excess = self.provider_events.len() - 50;
            self.provider_events.drain(..excess);
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OutboxEntry {
    pub workspace_id: String,
    pub day: String,
    pub next_attempt_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProviderIndex {
    pub day: String,
    pub delivery_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SvixSeen {
    pub at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditEntry {
    pub at: DateTime<Utc>,
    pub actor_user_id: Option<String>,
    pub action: String,
    pub target: String,
    pub detail: String,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn role_hierarchy() {
        assert!(Role::Admin.allows(Role::Operator));
        assert!(Role::Operator.allows(Role::Viewer));
        assert!(!Role::Viewer.allows(Role::Operator));
        assert!(!Role::Operator.allows(Role::Admin));
    }
}
