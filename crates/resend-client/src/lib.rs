//! Security-focused Resend client: send (single and batch), broadcasts,
//! account listings (domains, inboxes, segments, topics, contacts, emails,
//! webhooks, suppressions) and webhook verification.

use std::time::Duration;

use base64::Engine;
use hmac::{Hmac, Mac};
use secrecy::{ExposeSecret, SecretString};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use subtle::ConstantTimeEq;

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
    /// Topic for unsubscribe preferences (contacts opted out of it are skipped by Resend).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub topic_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Audience {
    pub id: String,
    pub name: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct CreateBroadcast {
    /// Segment (formerly "audience") to send to.
    #[serde(alias = "audience_id")]
    pub segment_id: String,
    /// Optional topic: only contacts subscribed to it receive the broadcast.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub topic_id: Option<String>,
    pub from: String,
    pub subject: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reply_to: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub html: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub text: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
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

impl ResendError {
    /// 401/403 from Resend (invalid, missing or restricted key).
    pub fn is_auth_error(&self) -> bool {
        matches!(self.status, Some(401 | 403))
    }

    /// The key is a sending-only key (`restricted_api_key`): non-send endpoints are unavailable.
    pub fn is_restricted_key(&self) -> bool {
        self.is_auth_error() && self.message.contains("restricted_api_key")
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct EmailStatus {
    pub id: String,
    pub last_event: Option<String>,
}

const DEFAULT_BASE_URL: &str = "https://api.resend.com";
const USER_AGENT: &str = "notifywizard";
const TIMEOUT: Duration = Duration::from_secs(15);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_RECIPIENTS: usize = 50;
const MAX_SUBJECT_CHARS: usize = 998;
const MAX_ADDRESS_LEN: usize = 512;
const MAX_BODY_BYTES: usize = 4 * 1024 * 1024;
const MAX_IDEMPOTENCY_KEY: usize = 256;
const MAX_ERROR_BODY: usize = 64 * 1024;
const MAX_ERROR_MESSAGE_CHARS: usize = 300;
const MAX_RETRY_AFTER_SECS: u64 = 3600;
const MAX_AUDIENCES: usize = 1000;
const MAX_BROADCAST_NAME_CHARS: usize = 256;

fn err(kind: ErrorKind, status: Option<u16>, message: impl Into<String>) -> ResendError {
    ResendError { kind, status, message: message.into(), retry_after_secs: None }
}

fn invalid(message: impl Into<String>) -> ResendError {
    err(ErrorKind::Rejected, None, message)
}

/// Resend API client. The API key is only ever placed in the
/// `Authorization` header; it is never logged or included in errors.
pub struct ResendClient {
    http: reqwest::Client,
    base: url::Url,
    api_key: SecretString,
}

impl std::fmt::Debug for ResendClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ResendClient").field("base", &self.base.as_str()).finish_non_exhaustive()
    }
}

fn is_loopback_host(url: &url::Url) -> bool {
    match url.host() {
        Some(url::Host::Domain(d)) => d.eq_ignore_ascii_case("localhost"),
        Some(url::Host::Ipv4(ip)) => ip.is_loopback(),
        Some(url::Host::Ipv6(ip)) => ip.is_loopback(),
        None => false,
    }
}

impl ResendClient {
    /// `base_url` defaults to `https://api.resend.com`; override for tests.
    ///
    /// The base URL must be `https`, except plain `http` is allowed for
    /// loopback hosts (local mocks). Redirects are never followed.
    pub fn new(api_key: SecretString, base_url: Option<&str>) -> Result<Self, ResendError> {
        let key = api_key.expose_secret();
        if key.is_empty() || key.len() > 512 || !key.bytes().all(|b| (0x21..=0x7e).contains(&b)) {
            return Err(invalid("invalid API key format"));
        }
        let base = url::Url::parse(base_url.unwrap_or(DEFAULT_BASE_URL)).map_err(|_| invalid("invalid base URL"))?;
        let scheme_ok = base.scheme() == "https" || (base.scheme() == "http" && is_loopback_host(&base));
        if !scheme_ok || base.cannot_be_a_base() || !base.username().is_empty() || base.password().is_some() {
            return Err(invalid("base URL must be https (http only for loopback) without credentials"));
        }
        if base.query().is_some() || base.fragment().is_some() {
            return Err(invalid("base URL must not contain a query or fragment"));
        }
        let http = reqwest::Client::builder()
            .timeout(TIMEOUT)
            .connect_timeout(CONNECT_TIMEOUT)
            .user_agent(USER_AGENT)
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|_| invalid("failed to build HTTP client"))?;
        Ok(Self { http, base, api_key })
    }

    fn endpoint(&self, segments: &[&str]) -> Result<url::Url, ResendError> {
        let mut url = self.base.clone();
        url.path_segments_mut().map_err(|_| invalid("invalid base URL"))?.pop_if_empty().extend(segments);
        Ok(url)
    }

    /// Validates input (max 50 recipients, non-empty subject, html or text) and
    /// sends with the `Idempotency-Key` header (<= 256 chars).
    pub async fn send(&self, email: &SendEmail, idempotency_key: &str) -> Result<SendResult, ResendError> {
        validate_email(email)?;
        validate_idempotency_key(idempotency_key)?;
        let url = self.endpoint(&["emails"])?;
        let resp = self
            .http
            .post(url)
            .bearer_auth(self.api_key.expose_secret())
            .header("Idempotency-Key", idempotency_key)
            .json(email)
            .send()
            .await
            .map_err(map_transport_error)?;
        let result: SendResult = handle_response(resp).await?;
        tracing::debug!(email_id = %result.id, recipients = email.to.len(), "resend: email accepted");
        Ok(result)
    }

    /// List segments as audiences (`GET /segments`), falling back to the
    /// deprecated `GET /audiences` when `/segments` is not available (404).
    pub async fn list_audiences(&self) -> Result<Vec<Audience>, ResendError> {
        match self.list_segments().await {
            Ok(list) => return Ok(list.into_iter().map(|s| Audience { id: s.id, name: s.name }).collect()),
            Err(e) if e.status == Some(404) => {}
            Err(e) => return Err(e),
        }
        #[derive(Deserialize)]
        struct List {
            data: Vec<Audience>,
        }
        let url = self.endpoint(&["audiences"])?;
        let resp =
            self.http.get(url).bearer_auth(self.api_key.expose_secret()).send().await.map_err(map_transport_error)?;
        let list: List = handle_response(resp).await?;
        Ok(list.data.into_iter().filter(|a| valid_resource_id(&a.id)).take(MAX_AUDIENCES).collect())
    }

    /// Create a broadcast for an audience (`POST /broadcasts`); returns the broadcast id.
    pub async fn create_broadcast(&self, b: &CreateBroadcast) -> Result<String, ResendError> {
        validate_broadcast(b)?;
        let url = self.endpoint(&["broadcasts"])?;
        let resp = self
            .http
            .post(url)
            .bearer_auth(self.api_key.expose_secret())
            .json(b)
            .send()
            .await
            .map_err(map_transport_error)?;
        let result: SendResult = handle_response(resp).await?;
        if !valid_resource_id(&result.id) {
            return Err(err(ErrorKind::Unknown, None, "unexpected broadcast id"));
        }
        tracing::debug!(broadcast_id = %result.id, "resend: broadcast created");
        Ok(result.id)
    }

    /// Send a previously created broadcast now (`POST /broadcasts/{id}/send`).
    pub async fn send_broadcast(&self, broadcast_id: &str) -> Result<(), ResendError> {
        if !valid_resource_id(broadcast_id) {
            return Err(invalid("invalid broadcast id"));
        }
        let url = self.endpoint(&["broadcasts", broadcast_id, "send"])?;
        let resp = self
            .http
            .post(url)
            .bearer_auth(self.api_key.expose_secret())
            .json(&serde_json::json!({}))
            .send()
            .await
            .map_err(map_transport_error)?;
        let _: serde_json::Value = handle_response(resp).await?;
        tracing::debug!(broadcast_id, "resend: broadcast sent");
        Ok(())
    }

    pub async fn get_email(&self, id: &str) -> Result<EmailStatus, ResendError> {
        if !valid_email_id(id) {
            return Err(invalid("invalid email id"));
        }
        let url = self.endpoint(&["emails", id])?;
        let resp =
            self.http.get(url).bearer_auth(self.api_key.expose_secret()).send().await.map_err(map_transport_error)?;
        handle_response(resp).await
    }
}

/// Resend resource ids (segments, topics, broadcasts, domains, webhooks…):
/// `[A-Za-z0-9-]{1,64}`. Checked before any id is used in a URL path or query.
pub fn valid_resource_id(id: &str) -> bool {
    (1..=64).contains(&id.len()) && id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
}

fn valid_email_id(id: &str) -> bool {
    (1..=100).contains(&id.len()) && id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

fn map_transport_error(e: reqwest::Error) -> ResendError {
    // `without_url` keeps messages free of request details; the key is only in headers.
    let (connect, builder, timeout) = (e.is_connect(), e.is_builder(), e.is_timeout());
    let detail = e.without_url().to_string();
    if connect {
        err(ErrorKind::Transient, None, format!("connection failed: {detail}"))
    } else if builder {
        err(ErrorKind::Rejected, None, "failed to build request")
    } else if timeout {
        err(ErrorKind::Unknown, None, "timed out waiting for response")
    } else {
        err(ErrorKind::Unknown, None, format!("request failed after sending: {detail}"))
    }
}

fn parse_retry_after(resp: &reqwest::Response) -> Option<u64> {
    resp.headers()
        .get(reqwest::header::RETRY_AFTER)?
        .to_str()
        .ok()?
        .trim()
        .parse::<u64>()
        .ok()
        .map(|s| s.min(MAX_RETRY_AFTER_SECS))
}

async fn read_limited(mut resp: reqwest::Response, limit: usize) -> Result<Vec<u8>, reqwest::Error> {
    let mut out = Vec::new();
    while let Some(chunk) = resp.chunk().await? {
        let room = limit.saturating_sub(out.len());
        out.extend_from_slice(&chunk[..chunk.len().min(room)]);
        if out.len() >= limit {
            break;
        }
    }
    Ok(out)
}

fn error_message(status: u16, body: &[u8]) -> String {
    #[derive(Deserialize)]
    struct ApiError {
        message: Option<String>,
        name: Option<String>,
    }
    let parsed = serde_json::from_slice::<ApiError>(body).ok();
    let raw = parsed
        .and_then(|e| match (e.name, e.message) {
            (Some(n), Some(m)) => Some(format!("{n}: {m}")),
            (None, Some(m)) => Some(m),
            (Some(n), None) => Some(n),
            (None, None) => None,
        })
        .unwrap_or_else(|| format!("HTTP {status}"));
    raw.chars().filter(|c| !c.is_control()).take(MAX_ERROR_MESSAGE_CHARS).collect()
}

async fn handle_response<T: serde::de::DeserializeOwned>(resp: reqwest::Response) -> Result<T, ResendError> {
    let status = resp.status();
    let code = status.as_u16();
    if status.is_success() {
        let body = read_limited(resp, MAX_BODY_BYTES)
            .await
            .map_err(|_| err(ErrorKind::Unknown, Some(code), "failed to read response body"))?;
        return serde_json::from_slice(&body)
            .map_err(|_| err(ErrorKind::Unknown, Some(code), "unexpected response body"));
    }
    let retry_after_secs = parse_retry_after(&resp);
    let body = read_limited(resp, MAX_ERROR_BODY).await.unwrap_or_default();
    let message = error_message(code, &body);
    let kind = if code == 429 || status.is_server_error() {
        ErrorKind::Transient
    } else if status.is_client_error() {
        ErrorKind::Rejected
    } else {
        ErrorKind::Unknown
    };
    tracing::warn!(status = code, ?kind, "resend: request failed");
    Err(ResendError { kind, status: Some(code), message, retry_after_secs })
}

// ---- validation ----------------------------------------------------------------

fn valid_addr_spec(e: &str) -> bool {
    let Some((local, domain)) = e.rsplit_once('@') else { return false };
    let local_ok = (1..=64).contains(&local.len())
        && local.bytes().all(|b| b.is_ascii_graphic() && !b"<>()[]\\,;:\"@".contains(&b));
    let domain_ok = (3..=253).contains(&domain.len())
        && domain.contains('.')
        && !domain.starts_with(['.', '-'])
        && !domain.ends_with(['.', '-'])
        && !domain.contains("..")
        && domain.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-');
    local_ok && domain_ok
}

/// `user@example.com` or `Display Name <user@example.com>`; never CR/LF or other controls.
fn valid_address(s: &str) -> bool {
    if s.is_empty() || s.len() > MAX_ADDRESS_LEN || s.chars().any(char::is_control) {
        return false;
    }
    match s.find('<') {
        None => valid_addr_spec(s),
        Some(lt) => {
            let Some(inner) = s[lt + 1..].strip_suffix('>') else { return false };
            let name = &s[..lt];
            !name.contains(['<', '>']) && valid_addr_spec(inner)
        }
    }
}

fn validate_email(email: &SendEmail) -> Result<(), ResendError> {
    if !valid_address(&email.from) {
        return Err(invalid("invalid from address"));
    }
    if email.to.is_empty() || email.to.len() > MAX_RECIPIENTS {
        return Err(invalid(format!("between 1 and {MAX_RECIPIENTS} recipients required")));
    }
    if let Some(bad) = email.to.iter().position(|a| !valid_address(a)) {
        return Err(invalid(format!("invalid recipient address at index {bad}")));
    }
    if let Some(r) = &email.reply_to {
        if !valid_address(r) {
            return Err(invalid("invalid reply_to address"));
        }
    }
    if email.topic_id.as_deref().is_some_and(|t| !valid_resource_id(t)) {
        return Err(invalid("invalid topic id"));
    }
    validate_subject(&email.subject)?;
    validate_bodies(email.html.as_deref(), email.text.as_deref())
}

fn validate_subject(subject: &str) -> Result<(), ResendError> {
    if subject.trim().is_empty() || subject.contains(['\r', '\n']) || subject.chars().count() > MAX_SUBJECT_CHARS {
        return Err(invalid("subject must be 1..=998 chars without line breaks"));
    }
    Ok(())
}

fn validate_bodies(html: Option<&str>, text: Option<&str>) -> Result<(), ResendError> {
    let html = html.filter(|s| !s.is_empty());
    let text = text.filter(|s| !s.is_empty());
    if html.is_none() && text.is_none() {
        return Err(invalid("html or text body required"));
    }
    if html.map_or(0, str::len) + text.map_or(0, str::len) > MAX_BODY_BYTES {
        return Err(invalid("email body too large"));
    }
    Ok(())
}

fn validate_broadcast(b: &CreateBroadcast) -> Result<(), ResendError> {
    if !valid_resource_id(&b.segment_id) {
        return Err(invalid("invalid segment id"));
    }
    if b.topic_id.as_deref().is_some_and(|t| !valid_resource_id(t)) {
        return Err(invalid("invalid topic id"));
    }
    if !valid_address(&b.from) {
        return Err(invalid("invalid from address"));
    }
    if let Some(r) = &b.reply_to {
        if !valid_address(r) {
            return Err(invalid("invalid reply_to address"));
        }
    }
    if let Some(n) = &b.name {
        if n.trim().is_empty() || n.chars().count() > MAX_BROADCAST_NAME_CHARS || n.chars().any(char::is_control) {
            return Err(invalid("broadcast name must be 1..=256 chars without control characters"));
        }
    }
    validate_subject(&b.subject)?;
    validate_bodies(b.html.as_deref(), b.text.as_deref())
}

fn validate_idempotency_key(key: &str) -> Result<(), ResendError> {
    if key.is_empty() || key.len() > MAX_IDEMPOTENCY_KEY || !key.bytes().all(|b| (0x21..=0x7e).contains(&b)) {
        return Err(invalid("idempotency key must be 1..=256 printable ASCII chars"));
    }
    Ok(())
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
///
/// Signed content is `"{svix-id}.{svix-timestamp}.{body}"` (HMAC-SHA256); the
/// signature header may hold several space-separated `v1,<base64>` entries.
pub fn verify_webhook(
    secret: &str,
    svix_id: Option<&str>,
    svix_timestamp: Option<&str>,
    svix_signature: Option<&str>,
    body: &[u8],
    now_unix: i64,
    tolerance_secs: i64,
) -> Result<WebhookEvent, VerifyError> {
    let id = svix_id.ok_or(VerifyError::MissingHeader("svix-id"))?;
    let ts_raw = svix_timestamp.ok_or(VerifyError::MissingHeader("svix-timestamp"))?;
    let signatures = svix_signature.ok_or(VerifyError::MissingHeader("svix-signature"))?;

    let key_b64 = secret.trim().strip_prefix("whsec_").ok_or(VerifyError::InvalidSecret)?;
    let key = base64::engine::general_purpose::STANDARD.decode(key_b64).map_err(|_| VerifyError::InvalidSecret)?;
    if key.is_empty() {
        return Err(VerifyError::InvalidSecret);
    }

    if id.is_empty() || id.len() > 256 || !id.bytes().all(|b| b.is_ascii_graphic()) {
        return Err(VerifyError::Malformed);
    }
    let ts: i64 = ts_raw.trim().parse().map_err(|_| VerifyError::Malformed)?;
    if now_unix.abs_diff(ts) > tolerance_secs.max(0).unsigned_abs() {
        return Err(VerifyError::Stale);
    }

    let mut mac = <Hmac<Sha256> as hmac::KeyInit>::new_from_slice(&key).map_err(|_| VerifyError::InvalidSecret)?;
    mac.update(id.as_bytes());
    mac.update(b".");
    mac.update(ts_raw.trim().as_bytes());
    mac.update(b".");
    mac.update(body);
    let expected = mac.finalize().into_bytes();

    let mut matched = false;
    for entry in signatures.split_whitespace() {
        let Some(("v1", sig_b64)) = entry.split_once(',') else { continue };
        let Ok(sig) = base64::engine::general_purpose::STANDARD.decode(sig_b64) else { continue };
        // Evaluate every entry (no early exit) and compare in constant time.
        matched |= bool::from(sig.as_slice().ct_eq(expected.as_slice()));
    }
    if !matched {
        return Err(VerifyError::BadSignature);
    }

    #[derive(Deserialize)]
    struct Data {
        email_id: Option<String>,
    }
    #[derive(Deserialize)]
    struct Payload {
        #[serde(rename = "type")]
        event_type: String,
        created_at: Option<String>,
        data: Option<Data>,
    }
    let payload: Payload = serde_json::from_slice(body).map_err(|_| VerifyError::Malformed)?;
    if payload.event_type.is_empty() {
        return Err(VerifyError::Malformed);
    }
    Ok(WebhookEvent {
        message_id: id.to_owned(),
        event_type: payload.event_type,
        email_id: payload.data.and_then(|d| d.email_id),
        created_at: payload.created_at,
    })
}

mod account;
pub use account::*;

#[cfg(test)]
mod tests;
#[cfg(test)]
mod tests_account;
