//! Minimal, security-focused Resend client: send email + verify webhooks.

use secrecy::SecretString;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct SendEmail {
    pub from: String,
    pub to: Vec<String>,
    pub subject: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub html: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub text: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reply_to: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct SendResult {
    pub id: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ErrorKind {
    /// 4xx validation/auth: do not retry.
    Rejected,
    /// 429 / 5xx / connect failure before send: retry.
    Transient,
    /// Timeout after the request was sent: outcome unknown (idempotency key makes retry safe within 24h).
    Unknown,
}

#[derive(Debug, Clone, thiserror::Error, PartialEq, Eq)]
#[error("resend {kind:?}: {message}")]
pub struct ResendError {
    pub kind: ErrorKind,
    pub status: Option<u16>,
    pub message: String,
    pub retry_after_secs: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct EmailStatus {
    pub id: String,
    pub last_event: Option<String>,
}

pub struct ResendClient {
    _private: (),
}

impl ResendClient {
    /// `base_url` defaults to `https://api.resend.com`; override for tests.
    pub fn new(api_key: SecretString, base_url: Option<&str>) -> Result<Self, ResendError> {
        let _ = (api_key, base_url);
        todo!()
    }

    /// Validates input (max 50 recipients, non-empty subject, html or text) and
    /// sends with the `Idempotency-Key` header (<= 256 chars).
    pub async fn send(&self, email: &SendEmail, idempotency_key: &str) -> Result<SendResult, ResendError> {
        let _ = (email, idempotency_key);
        todo!()
    }

    pub async fn get_email(&self, id: &str) -> Result<EmailStatus, ResendError> {
        let _ = id;
        todo!()
    }
}

/// Parsed, verified Resend webhook.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WebhookEvent {
    /// `svix-id`; dedupe on this.
    pub message_id: String,
    /// e.g. `email.delivered`.
    pub event_type: String,
    pub email_id: Option<String>,
    pub created_at: Option<String>,
}

#[derive(Debug, Clone, thiserror::Error, PartialEq, Eq)]
pub enum VerifyError {
    #[error("missing header {0}")]
    MissingHeader(&'static str),
    #[error("invalid secret")]
    InvalidSecret,
    #[error("timestamp outside tolerance")]
    Stale,
    #[error("signature mismatch")]
    BadSignature,
    #[error("malformed payload")]
    Malformed,
}

/// Verify a Svix-signed webhook (`whsec_<base64>` secret) over the raw body.
/// `now_unix` and `tolerance_secs` (recommended 300) guard against replay.
pub fn verify_webhook(
    secret: &str,
    svix_id: Option<&str>,
    svix_timestamp: Option<&str>,
    svix_signature: Option<&str>,
    body: &[u8],
    now_unix: i64,
    tolerance_secs: i64,
) -> Result<WebhookEvent, VerifyError> {
    let _ = (secret, svix_id, svix_timestamp, svix_signature, body, now_unix, tolerance_secs);
    todo!()
}
