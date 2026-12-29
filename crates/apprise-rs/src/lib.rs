//! Rust-native, Apprise URL compatible notification engine.
//!
//! Service behaviour is ported from Apprise (https://github.com/caronc/apprise,
//! BSD-2-Clause, Copyright (c) Chris Caron). See NOTICE.

use std::time::Duration;

use async_trait::async_trait;
use serde::{Deserialize, Serialize};

#[cfg_attr(not(feature = "tier1"), allow(dead_code))]
pub mod format;
#[cfg(feature = "tier1")]
mod services;
#[cfg_attr(not(feature = "tier1"), allow(dead_code))]
mod transport;
#[cfg_attr(not(feature = "tier1"), allow(dead_code))]
mod url;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum NotifyType {
    #[default]
    Info,
    Success,
    Warning,
    Failure,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum BodyFormat {
    #[default]
    Text,
    Markdown,
    Html,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct Message {
    pub title: String,
    pub body: String,
    pub format: BodyFormat,
    pub notify_type: NotifyType,
    /// Set only by callers that built `body` themselves as a complete,
    /// already-sanitized HTML email document (e.g. the hub's template
    /// renderer). Email services then send it verbatim instead of re-running
    /// the strict sanitizer, which would strip the layout and inline CSS.
    /// Never deserialized, so untrusted payloads cannot set it.
    #[serde(skip)]
    pub trusted_html: bool,
    /// Optional plain-text alternative for multipart email (otherwise derived
    /// from `body`).
    #[serde(skip)]
    pub alt_text: Option<String>,
}

/// Normalized provider outcome.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    /// Provider accepted the message (not proof of delivery).
    Accepted { provider_id: Option<String> },
    /// Permanent failure; do not retry (bad credentials, 4xx validation).
    Rejected { reason: String },
    /// Retry later (5xx, 429, timeouts before request was sent).
    Transient { reason: String, retry_after: Option<Duration> },
    /// Request may or may not have been processed (timeout after send).
    Unknown { reason: String },
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum ParseError {
    #[error("unsupported or disabled service schema `{0}`")]
    UnsupportedSchema(String),
    #[error("invalid URL: {0}")]
    InvalidUrl(String),
    #[error("missing required component: {0}")]
    Missing(&'static str),
    #[error("invalid value for {field}: {reason}")]
    InvalidValue { field: &'static str, reason: String },
}

/// Outbound network policy enforced by `Transport` for every request.
#[derive(Debug, Clone)]
pub struct EgressPolicy {
    /// Permit RFC1918 / loopback / link-local / ULA destinations (after DNS
    /// resolution). False for the cloud hub; true only for operator-approved
    /// self-hosted targets.
    pub allow_private: bool,
    /// Additional hosts explicitly approved for self-hosted services.
    /// If `Some`, hosts not listed and not the service's own fixed API host are refused.
    pub allowed_hosts: Option<Vec<String>>,
    pub timeout: Duration,
    pub max_response_bytes: usize,
}

impl Default for EgressPolicy {
    fn default() -> Self {
        Self {
            allow_private: false,
            allowed_hosts: None,
            timeout: Duration::from_secs(15),
            max_response_bytes: 256 * 1024,
        }
    }
}

pub use transport::Transport;

/// Metadata for the service catalog / compatibility table.
#[derive(Debug, Clone, Serialize)]
pub struct ServiceInfo {
    pub id: &'static str,
    pub name: &'static str,
    pub schemas: &'static [&'static str],
    pub docs_url: &'static str,
    pub tier: u8,
    pub supports_markdown: bool,
    pub supports_html: bool,
    pub max_body_len: Option<usize>,
    /// Example URL with placeholder values, for the UI.
    pub example: &'static str,
}

#[async_trait]
pub trait Notifier: Send + Sync {
    fn service(&self) -> &'static ServiceInfo;
    /// URL with secrets masked, safe for display/logs.
    fn redacted_url(&self) -> String;
    /// Hosts this notifier will connect to (for allowlist approval in the UI).
    fn target_hosts(&self) -> Vec<String>;
    async fn send(&self, transport: &Transport, message: &Message) -> Outcome;
}

/// Services whose HTML body is delivered as an email (SMTP or an email API).
/// These render a full HTML email document well; chat-style services do not.
pub const EMAIL_SERVICE_IDS: &[&str] = &[
    "email",
    "acs",
    "brevo",
    "groundmail",
    "mailersend",
    "mailgun",
    "office365",
    "pingram",
    "postmark",
    "resend",
    "sendgrid",
    "sendpulse",
    "sequenzy",
    "ses",
    "smtp2go",
    "sparkpost",
    "unlimitedmessaging",
];

impl ServiceInfo {
    /// True when the service delivers its HTML body as an email.
    pub fn is_email(&self) -> bool {
        self.supports_html && EMAIL_SERVICE_IDS.contains(&self.id)
    }
}

/// Maximum accepted notification URL length.
pub const MAX_URL_LEN: usize = 2048;

/// Parse an Apprise-style URL into a notifier.
pub fn parse(url: &str) -> Result<Box<dyn Notifier>, ParseError> {
    let url = url.trim();
    if url.is_empty() {
        return Err(ParseError::Missing("url"));
    }
    if url.len() > MAX_URL_LEN {
        return Err(ParseError::InvalidUrl(format!("URL exceeds {MAX_URL_LEN} characters")));
    }
    let (schema, _) = crate::url::split_schema(url)?;
    #[cfg(feature = "tier1")]
    {
        services::parse(&schema, url)
    }
    #[cfg(not(feature = "tier1"))]
    {
        Err(ParseError::UnsupportedSchema(schema))
    }
}

/// Services compiled into this build.
pub fn services() -> Vec<&'static ServiceInfo> {
    #[cfg(feature = "tier1")]
    {
        services::catalog()
    }
    #[cfg(not(feature = "tier1"))]
    {
        Vec::new()
    }
}

/// Apprise API compatible ingest payloads (stateless `/notify` subset).
pub mod ingest;

#[cfg(all(test, feature = "tier1"))]
mod tests;
