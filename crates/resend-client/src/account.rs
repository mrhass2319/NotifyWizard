//! Account APIs: paginated listings (domains, inboxes, segments, topics,
//! contacts, broadcasts, emails, webhooks, suppressions), metrics, webhook
//! registration and batch sending.
//!
//! Every id taken from callers is checked with [`valid_resource_id`] before it
//! is placed in a URL path or query; ids returned by the API that fail the
//! check are dropped so they can never be echoed back into a path later.

use std::collections::BTreeMap;

use secrecy::{ExposeSecret, SecretString};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

use super::{
    err, handle_response, invalid, map_transport_error, valid_addr_spec, valid_resource_id, validate_email,
    validate_idempotency_key, ErrorKind, ResendClient, ResendError, SendEmail, SendResult,
};

/// Maximum emails per `POST /emails/batch` call.
pub const MAX_BATCH: usize = 100;
/// Hard cap on items collected by any listing (across pages).
pub const MAX_LIST_ITEMS: usize = 1000;
const PAGE_LIMIT: usize = 100;
const MAX_PAGES: usize = 20;
const MAX_WEBHOOK_EVENTS: usize = 32;
const MAX_ENDPOINT_LEN: usize = 2048;

trait HasId {
    fn id(&self) -> &str;
}

macro_rules! has_id {
    ($($t:ty),*) => {$(impl HasId for $t { fn id(&self) -> &str { &self.id } })*};
}

#[derive(Deserialize)]
struct Page<T> {
    #[serde(default = "Vec::new")]
    data: Vec<T>,
    #[serde(default)]
    has_more: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct DomainCapabilities {
    #[serde(default)]
    pub sending: Option<String>,
    #[serde(default)]
    pub receiving: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Domain {
    pub id: String,
    pub name: String,
    /// `verified`, `pending`, `not_started`, `failed`, `temporary_failure`…
    #[serde(default)]
    pub status: String,
    #[serde(default)]
    pub region: Option<String>,
    #[serde(default)]
    pub capabilities: Option<DomainCapabilities>,
    #[serde(default)]
    pub created_at: Option<String>,
}

impl Domain {
    pub fn is_verified(&self) -> bool {
        self.status == "verified"
    }

    /// Verified and sending not disabled.
    pub fn can_send(&self) -> bool {
        let sending = self.capabilities.as_ref().and_then(|c| c.sending.as_deref());
        self.is_verified() && sending.is_none_or(|s| s == "enabled")
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Inbox {
    pub id: String,
    #[serde(default)]
    pub name: Option<String>,
    pub email_address: String,
    #[serde(default)]
    pub from_name: Option<String>,
}

impl Inbox {
    /// `from_name <email_address>` (or just the address when no usable name).
    pub fn sender(&self) -> String {
        match self.from_name.as_deref().map(str::trim) {
            Some(n) if !n.is_empty() && !n.chars().any(|c| c.is_control() || "<>\"".contains(c)) => {
                format!("{n} <{}>", self.email_address)
            }
            _ => self.email_address.clone(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Segment {
    pub id: String,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub created_at: Option<String>,
}

/// Per-segment contact counts (`GET /segments/metrics`, private beta).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SegmentCount {
    pub id: String,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub all_contacts: Option<u64>,
    #[serde(default)]
    pub subscribers: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Topic {
    pub id: String,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub description: Option<String>,
    /// `opt_in` | `opt_out`.
    #[serde(default)]
    pub default_subscription: Option<String>,
    #[serde(default)]
    pub visibility: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Contact {
    pub id: String,
    pub email: String,
    #[serde(default)]
    pub first_name: Option<String>,
    #[serde(default)]
    pub last_name: Option<String>,
    #[serde(default)]
    pub unsubscribed: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Broadcast {
    pub id: String,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub segment_id: Option<String>,
    /// Deprecated alias of `segment_id` still returned by the API.
    #[serde(default)]
    pub audience_id: Option<String>,
    #[serde(default)]
    pub topic_id: Option<String>,
    #[serde(default)]
    pub status: Option<String>,
    #[serde(default)]
    pub from: Option<String>,
    #[serde(default)]
    pub subject: Option<String>,
    #[serde(default)]
    pub created_at: Option<String>,
    #[serde(default)]
    pub scheduled_at: Option<String>,
    #[serde(default)]
    pub sent_at: Option<String>,
}

impl Broadcast {
    pub fn segment(&self) -> Option<&str> {
        self.segment_id.as_deref().or(self.audience_id.as_deref())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EmailSummary {
    pub id: String,
    #[serde(default)]
    pub to: Vec<String>,
    #[serde(default)]
    pub from: Option<String>,
    #[serde(default)]
    pub subject: Option<String>,
    #[serde(default)]
    pub created_at: Option<String>,
    #[serde(default)]
    pub last_event: Option<String>,
}

/// Account-level email metrics (`GET /emails/metrics`, last 7 days by default).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
pub struct EmailMetrics {
    #[serde(default)]
    pub start_date: Option<String>,
    #[serde(default)]
    pub end_date: Option<String>,
    #[serde(default)]
    pub totals: BTreeMap<String, f64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Webhook {
    pub id: String,
    pub endpoint: String,
    /// `enabled` | `disabled`.
    #[serde(default)]
    pub status: Option<String>,
    #[serde(default)]
    pub events: Vec<String>,
    #[serde(default)]
    pub created_at: Option<String>,
}

/// Webhook id plus its Svix signing secret (`whsec_…`). The secret is wrapped
/// so it never appears in `Debug` output.
#[derive(Debug, Clone)]
pub struct WebhookSecret {
    pub id: String,
    pub signing_secret: SecretString,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Suppression {
    pub id: String,
    pub email: String,
    /// `manual`, `bounce`, `complaint`…
    #[serde(default)]
    pub origin: Option<String>,
    #[serde(default)]
    pub created_at: Option<String>,
}

has_id!(Domain, Inbox, Segment, SegmentCount, Topic, Contact, Broadcast, EmailSummary, Webhook, Suppression);

fn check_id(id: &str, what: &str) -> Result<(), ResendError> {
    if valid_resource_id(id) {
        Ok(())
    } else {
        Err(invalid(format!("invalid {what} id")))
    }
}

fn valid_domain_name(d: &str) -> bool {
    valid_addr_spec(&format!("x@{d}"))
}

fn valid_event_name(e: &str) -> bool {
    (1..=64).contains(&e.len()) && e.bytes().all(|b| b.is_ascii_lowercase() || b == b'.' || b == b'_')
}

fn valid_signing_secret(s: &str) -> bool {
    s.starts_with("whsec_") && (7..=256).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_graphic())
}

/// https endpoint without credentials, query-safe and bounded.
fn valid_webhook_endpoint(endpoint: &str) -> bool {
    if endpoint.len() > MAX_ENDPOINT_LEN || endpoint.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return false;
    }
    match url::Url::parse(endpoint) {
        Ok(u) => u.scheme() == "https" && u.host().is_some() && u.username().is_empty() && u.password().is_none(),
        Err(_) => false,
    }
}

impl ResendClient {
    async fn get_json<T: DeserializeOwned>(&self, path: &[&str], query: &[(&str, &str)]) -> Result<T, ResendError> {
        let mut url = self.endpoint(path)?;
        if !query.is_empty() {
            url.query_pairs_mut().extend_pairs(query);
        }
        let resp =
            self.http.get(url).bearer_auth(self.api_key.expose_secret()).send().await.map_err(map_transport_error)?;
        handle_response(resp).await
    }

    async fn post_json<B: Serialize + ?Sized, T: DeserializeOwned>(
        &self,
        path: &[&str],
        body: &B,
        idempotency_key: Option<&str>,
    ) -> Result<T, ResendError> {
        let url = self.endpoint(path)?;
        let mut req = self.http.post(url).bearer_auth(self.api_key.expose_secret()).json(body);
        if let Some(k) = idempotency_key {
            req = req.header("Idempotency-Key", k);
        }
        let resp = req.send().await.map_err(map_transport_error)?;
        handle_response(resp).await
    }

    /// Cursor pagination (`limit` / `after`), at most `max` (≤ [`MAX_LIST_ITEMS`]) items.
    async fn list_all<T: DeserializeOwned + HasId>(
        &self,
        path: &[&str],
        extra: &[(&str, &str)],
        max: usize,
    ) -> Result<Vec<T>, ResendError> {
        let max = max.clamp(1, MAX_LIST_ITEMS);
        let limit = PAGE_LIMIT.min(max).to_string();
        let mut out = Vec::new();
        let mut after: Option<String> = None;
        for _ in 0..MAX_PAGES {
            let mut q: Vec<(&str, &str)> = vec![("limit", limit.as_str())];
            q.extend_from_slice(extra);
            if let Some(a) = after.as_deref() {
                q.push(("after", a));
            }
            let page: Page<T> = self.get_json(path, &q).await?;
            let last = page.data.last().map(|x| x.id().to_owned());
            out.extend(page.data.into_iter().filter(|x| valid_resource_id(x.id())));
            if out.len() >= max {
                out.truncate(max);
                break;
            }
            match last {
                Some(l) if page.has_more && valid_resource_id(&l) && after.as_deref() != Some(l.as_str()) => {
                    after = Some(l)
                }
                _ => break,
            }
        }
        Ok(out)
    }

    /// `GET /domains`: sending domains with verification status and capabilities.
    pub async fn list_domains(&self) -> Result<Vec<Domain>, ResendError> {
        let list: Vec<Domain> = self.list_all(&["domains"], &[], MAX_LIST_ITEMS).await?;
        Ok(list.into_iter().filter(|d| valid_domain_name(&d.name)).collect())
    }

    /// `GET /inboxes`: addresses usable as sender / reply-to.
    pub async fn list_inboxes(&self) -> Result<Vec<Inbox>, ResendError> {
        let list: Vec<Inbox> = self.list_all(&["inboxes"], &[], MAX_LIST_ITEMS).await?;
        Ok(list.into_iter().filter(|i| valid_addr_spec(&i.email_address)).collect())
    }

    /// `GET /segments` (formerly audiences).
    pub async fn list_segments(&self) -> Result<Vec<Segment>, ResendError> {
        self.list_all(&["segments"], &[], MAX_LIST_ITEMS).await
    }

    /// `GET /segments/metrics?dimensions=segment`: contact counts per segment.
    pub async fn segment_metrics(&self) -> Result<Vec<SegmentCount>, ResendError> {
        let q = [("dimensions", "segment"), ("metrics", "all_contacts,subscribers")];
        let page: Page<SegmentCount> = self.get_json(&["segments", "metrics"], &q).await?;
        Ok(page.data.into_iter().filter(|s| valid_resource_id(&s.id)).take(MAX_LIST_ITEMS).collect())
    }

    /// `GET /segments/{id}/contacts`: all contacts of a segment (up to `max`),
    /// including unsubscribed ones (see [`Contact::unsubscribed`]).
    pub async fn list_segment_contacts(&self, segment_id: &str, max: usize) -> Result<Vec<Contact>, ResendError> {
        check_id(segment_id, "segment")?;
        let list: Vec<Contact> = self.list_all(&["segments", segment_id, "contacts"], &[], max).await?;
        Ok(list.into_iter().filter(|c| valid_addr_spec(&c.email)).collect())
    }

    /// Subscribed contacts' email addresses of a segment (unsubscribed removed).
    pub async fn subscribed_segment_emails(&self, segment_id: &str, max: usize) -> Result<Vec<String>, ResendError> {
        let contacts = self.list_segment_contacts(segment_id, max).await?;
        Ok(contacts.into_iter().filter(|c| !c.unsubscribed).map(|c| c.email).collect())
    }

    /// `GET /topics`.
    pub async fn list_topics(&self) -> Result<Vec<Topic>, ResendError> {
        self.list_all(&["topics"], &[], MAX_LIST_ITEMS).await
    }

    /// `GET /broadcasts` (most recent first, up to `max`).
    pub async fn list_broadcasts(&self, max: usize) -> Result<Vec<Broadcast>, ResendError> {
        self.list_all(&["broadcasts"], &[], max).await
    }

    /// `GET /broadcasts/{id}`.
    pub async fn get_broadcast(&self, id: &str) -> Result<Broadcast, ResendError> {
        check_id(id, "broadcast")?;
        let b: Broadcast = self.get_json(&["broadcasts", id], &[]).await?;
        if b.id != id {
            return Err(err(ErrorKind::Unknown, None, "unexpected broadcast id"));
        }
        Ok(b)
    }

    /// `GET /emails`: recently sent emails (one page of up to `limit` ≤ 100).
    pub async fn list_emails(&self, limit: usize) -> Result<Vec<EmailSummary>, ResendError> {
        let limit = limit.clamp(1, PAGE_LIMIT).to_string();
        let page: Page<EmailSummary> = self.get_json(&["emails"], &[("limit", limit.as_str())]).await?;
        Ok(page.data.into_iter().filter(|e| super::valid_email_id(&e.id)).collect())
    }

    /// `GET /emails/metrics`: delivery totals for the last 7 days.
    pub async fn email_metrics(&self) -> Result<EmailMetrics, ResendError> {
        let metrics = "sent,delivered,bounced,complained,failed,suppressed,delivery_rate,bounce_rate,complaint_rate";
        self.get_json(&["emails", "metrics"], &[("metrics", metrics)]).await
    }

    /// `GET /webhooks`.
    pub async fn list_webhooks(&self) -> Result<Vec<Webhook>, ResendError> {
        self.list_all(&["webhooks"], &[], MAX_LIST_ITEMS).await
    }

    /// `GET /webhooks/{id}` including its signing secret.
    pub async fn get_webhook_secret(&self, id: &str) -> Result<WebhookSecret, ResendError> {
        check_id(id, "webhook")?;
        #[derive(Deserialize)]
        struct Raw {
            id: String,
            signing_secret: Option<String>,
        }
        let raw: Raw = self.get_json(&["webhooks", id], &[]).await?;
        match raw.signing_secret {
            Some(s) if raw.id == id && valid_signing_secret(&s) => {
                Ok(WebhookSecret { id: raw.id, signing_secret: SecretString::from(s) })
            }
            _ => Err(err(ErrorKind::Unknown, None, "unexpected webhook response")),
        }
    }

    /// `POST /webhooks`: register `endpoint` (https) for `events`; returns the signing secret.
    pub async fn create_webhook(&self, endpoint: &str, events: &[&str]) -> Result<WebhookSecret, ResendError> {
        if !valid_webhook_endpoint(endpoint) {
            return Err(invalid("webhook endpoint must be an https URL without credentials"));
        }
        if events.is_empty() || events.len() > MAX_WEBHOOK_EVENTS || !events.iter().all(|e| valid_event_name(e)) {
            return Err(invalid("invalid webhook event list"));
        }
        #[derive(Deserialize)]
        struct Raw {
            id: String,
            signing_secret: String,
        }
        let body = serde_json::json!({ "endpoint": endpoint, "events": events });
        let raw: Raw = self.post_json(&["webhooks"], &body, None).await?;
        if !valid_resource_id(&raw.id) || !valid_signing_secret(&raw.signing_secret) {
            return Err(err(ErrorKind::Unknown, None, "unexpected webhook response"));
        }
        tracing::debug!(webhook_id = %raw.id, "resend: webhook created");
        Ok(WebhookSecret { id: raw.id, signing_secret: SecretString::from(raw.signing_secret) })
    }

    /// `GET /suppressions` (up to `max`).
    pub async fn list_suppressions(&self, max: usize) -> Result<Vec<Suppression>, ResendError> {
        self.list_all(&["suppressions"], &[], max).await
    }

    /// `POST /emails/batch`: 1..=100 emails in one call (strict mode: all or
    /// nothing). Returns the email ids in request order.
    pub async fn send_batch(&self, emails: &[SendEmail], idempotency_key: &str) -> Result<Vec<String>, ResendError> {
        if emails.is_empty() || emails.len() > MAX_BATCH {
            return Err(invalid(format!("between 1 and {MAX_BATCH} emails per batch")));
        }
        for (i, e) in emails.iter().enumerate() {
            validate_email(e).map_err(|x| invalid(format!("email {i}: {}", x.message)))?;
        }
        validate_idempotency_key(idempotency_key)?;
        #[derive(Deserialize)]
        struct Resp {
            data: Vec<SendResult>,
        }
        let resp: Resp = self.post_json(&["emails", "batch"], emails, Some(idempotency_key)).await?;
        if resp.data.len() != emails.len() {
            return Err(err(ErrorKind::Unknown, None, "batch response does not match request"));
        }
        tracing::debug!(emails = emails.len(), "resend: batch accepted");
        Ok(resp.data.into_iter().map(|r| r.id).collect())
    }
}
