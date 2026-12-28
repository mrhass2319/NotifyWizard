//! Rust-native, Apprise URL compatible notification engine.
//!
//! Service behaviour is ported from Apprise (https://github.com/caronc/apprise,
//! BSD-2-Clause, Copyright (c) Chris Caron). See NOTICE.

use std::time::Duration;

use async_trait::async_trait;
use serde::{Deserialize, Serialize};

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

/// Hardened HTTP/SMTP transport shared by all services.
#[derive(Clone)]
pub struct Transport {
    _private: (),
}

impl Transport {
    pub fn new(policy: EgressPolicy) -> Result<Self, ParseError> {
        let _ = policy;
        todo!()
    }

    /// Transport for tests: allows plain http to loopback (wiremock).
    pub fn for_tests() -> Self {
        todo!()
    }
}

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

/// Parse an Apprise-style URL into a notifier.
pub fn parse(url: &str) -> Result<Box<dyn Notifier>, ParseError> {
    let _ = url;
    todo!()
}

/// Services compiled into this build.
pub fn services() -> Vec<&'static ServiceInfo> {
    todo!()
}

/// Apprise API compatible ingest payloads (stateless `/notify` subset).
pub mod ingest {
    use super::*;

    #[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize, Default)]
    pub struct IngestPayload {
        #[serde(default)]
        pub title: String,
        #[serde(default)]
        pub body: String,
        #[serde(default, rename = "type")]
        pub notify_type: NotifyType,
        #[serde(default)]
        pub format: BodyFormat,
        #[serde(default)]
        pub tag: Option<String>,
    }

    #[derive(Debug, thiserror::Error, PartialEq, Eq)]
    pub enum IngestError {
        #[error("payload too large")]
        TooLarge,
        #[error("unsupported content type")]
        ContentType,
        #[error("malformed payload: {0}")]
        Malformed(String),
        #[error("body is required")]
        EmptyBody,
    }

    /// Max accepted ingest payload size.
    pub const MAX_PAYLOAD: usize = 64 * 1024;

    /// Parse JSON (`application/json`) or form (`application/x-www-form-urlencoded`)
    /// bodies as sent by Apprise clients. Any `urls` field is ignored.
    pub fn parse_payload(content_type: &str, body: &[u8]) -> Result<IngestPayload, IngestError> {
        let _ = (content_type, body);
        todo!()
    }
}
