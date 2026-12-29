//! Resend account data for the UI (pickers, overview), recipient expansion
//! for list / segment destinations, and Resend health items.
//!
//! Listings are cached in memory per workspace + API key (60 s; segment
//! contacts and suppressions 5 min) to stay well below Resend's rate limit
//! (10 req/s per team). Sending-only ("restricted") API keys cannot list
//! anything: callers get `restricted = true` and fall back to manual entry.

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use resend_client::{
    Broadcast, Domain, EmailMetrics, EmailSummary, ErrorKind, Inbox, ResendClient, ResendError, Segment, Topic, Webhook,
};
use secrecy::SecretString;
use shared_types::{HealthCheck, HealthLevel};

use crate::delivery::DeliveryCtx;
use crate::models::*;
use crate::repo::WorkspaceId;
use crate::util;

pub const ACCOUNT_TTL: Duration = Duration::from_secs(60);
pub const CONTACTS_TTL: Duration = Duration::from_secs(300);
/// Upper bound for recipients of one list / segment delivery.
pub const MAX_EXPANDED_RECIPIENTS: usize = 1000;
const FETCH_BUDGET: Duration = Duration::from_secs(20);
const MAX_CACHE_ENTRIES: usize = 512;
const HEALTH_SOURCE: &str = "resend";
const WEBHOOKS_DOCS: &str = "https://resend.com/docs/dashboard/webhooks/introduction";
const DOMAINS_DOCS: &str = "https://resend.com/docs/dashboard/domains/introduction";
const KEYS_DOCS: &str = "https://resend.com/docs/dashboard/api-keys/introduction";

/// Webhook events the hub consumes (see `web::resend_hook`).
pub const WEBHOOK_EVENTS: &[&str] = &[
    "email.sent",
    "email.delivered",
    "email.delivery_delayed",
    "email.bounced",
    "email.complained",
    "email.failed",
    "email.suppressed",
];

/// Resend account snapshot used by forms, the overview page and health.
/// `None` sections could not be loaded (the rest still works).
#[derive(Debug, Clone, Default)]
pub struct Account {
    /// The key is sending-only: listing endpoints are not allowed.
    pub restricted: bool,
    /// Why the API could not be used at all (invalid key, unreachable, rate limited).
    pub error: Option<String>,
    /// The API rejected the key itself (not restricted, but invalid / revoked).
    pub auth_failed: bool,
    pub domains: Option<Vec<Domain>>,
    pub inboxes: Option<Vec<Inbox>>,
    pub segments: Option<Vec<Segment>>,
    /// Segment id → (all contacts, subscribers), when the metrics API is enabled.
    pub segment_counts: HashMap<String, (Option<u64>, Option<u64>)>,
    pub topics: Option<Vec<Topic>>,
    pub webhooks: Option<Vec<Webhook>>,
    pub metrics: Option<EmailMetrics>,
}

impl Account {
    /// Listing works (key present, not restricted, API reachable).
    pub fn usable(&self) -> bool {
        !self.restricted && self.error.is_none()
    }
    pub fn verified_domains(&self) -> Vec<&Domain> {
        self.domains.iter().flatten().filter(|d| d.is_verified() && d.can_send()).collect()
    }
    pub fn has_segment(&self, id: &str) -> bool {
        self.segments.iter().flatten().any(|s| s.id == id)
    }
    pub fn has_topic(&self, id: &str) -> bool {
        self.topics.iter().flatten().any(|t| t.id == id)
    }
}

/// Activity data shown only on the overview page.
#[derive(Debug, Clone, Default)]
pub struct Activity {
    pub emails: Option<Vec<EmailSummary>>,
    pub broadcasts: Option<Vec<Broadcast>>,
    /// Number of suppressed addresses (capped at the listing limit).
    pub suppressions: Option<usize>,
}

type Entry<T> = (Instant, Arc<T>);

/// Short-lived in-memory cache of Resend listings.
#[derive(Default)]
pub struct ResendCache {
    accounts: Mutex<HashMap<String, Entry<Account>>>,
    activity: Mutex<HashMap<String, Entry<Activity>>>,
    contacts: Mutex<HashMap<String, Entry<Vec<String>>>>,
    suppressed: Mutex<HashMap<String, Entry<HashSet<String>>>>,
}

fn cache_get<T>(map: &Mutex<HashMap<String, Entry<T>>>, key: &str, ttl: Duration) -> Option<Arc<T>> {
    let map = map.lock().ok()?;
    map.get(key).filter(|(at, _)| at.elapsed() < ttl).map(|(_, v)| v.clone())
}

fn cache_put<T>(map: &Mutex<HashMap<String, Entry<T>>>, key: String, value: Arc<T>, ttl: Duration) {
    if let Ok(mut map) = map.lock() {
        if map.len() >= MAX_CACHE_ENTRIES {
            map.retain(|_, (at, _)| at.elapsed() < ttl);
            if map.len() >= MAX_CACHE_ENTRIES {
                map.clear();
            }
        }
        map.insert(key, (Instant::now(), value));
    }
}

impl ResendCache {
    /// Forget everything cached for a workspace (after settings / webhook changes).
    pub fn invalidate(&self, ws: &WorkspaceId) {
        let prefix = format!("{}|", ws.as_str());
        macro_rules! drop_ws {
            ($($m:ident),*) => {$(
                if let Ok(mut m) = self.$m.lock() {
                    m.retain(|k, _| !k.starts_with(&prefix));
                }
            )*};
        }
        drop_ws!(accounts, activity, contacts, suppressed);
    }
}

/// Cache key: workspace + a short hash of the API key (so a key change refetches).
fn cache_key(ws: &WorkspaceId, api_key: &str, extra: &str) -> String {
    let h = util::sha256_hex(api_key);
    format!("{}|{}|{extra}", ws.as_str(), &h[..16])
}

pub fn client(ctx: &DeliveryCtx, settings: &Settings) -> Option<ResendClient> {
    let key = settings.resend_api_key.clone()?;
    ResendClient::new(SecretString::from(key), ctx.resend_base_url.as_deref()).ok()
}

/// Human description of an API failure (never contains the key).
pub fn describe_error(e: &ResendError) -> String {
    if e.is_restricted_key() {
        "this API key is restricted to sending only".into()
    } else if e.is_auth_error() {
        format!("Resend rejected the API key ({})", util::truncate(&e.message, 160))
    } else if e.status == Some(429) {
        "Resend rate limit reached; try again in a moment".into()
    } else {
        match e.kind {
            ErrorKind::Rejected => format!("Resend rejected the request ({})", util::truncate(&e.message, 160)),
            _ => format!("Resend API unavailable ({})", util::truncate(&e.message, 160)),
        }
    }
}

async fn load_account(client: &ResendClient) -> Account {
    let mut a = Account::default();
    // The first call decides whether the key may list at all.
    match client.list_domains().await {
        Ok(d) => a.domains = Some(d),
        Err(e) => {
            a.restricted = e.is_restricted_key();
            a.auth_failed = e.is_auth_error() && !a.restricted;
            if !a.restricted {
                a.error = Some(describe_error(&e));
            }
            return a;
        }
    }
    // Later sections are optional; stop early when rate limited.
    macro_rules! section {
        ($call:expr) => {
            match $call.await {
                Ok(v) => Some(v),
                Err(e) if e.status == Some(429) => return a,
                Err(e) => {
                    tracing::debug!(status = ?e.status, "resend: optional listing failed");
                    None
                }
            }
        };
    }
    a.inboxes = section!(client.list_inboxes());
    a.segments = section!(client.list_segments());
    if a.segments.as_ref().is_some_and(|s| !s.is_empty()) {
        if let Some(counts) = section!(client.segment_metrics()) {
            a.segment_counts = counts.into_iter().map(|c| (c.id, (c.all_contacts, c.subscribers))).collect();
        }
    }
    a.topics = section!(client.list_topics());
    a.webhooks = section!(client.list_webhooks());
    a.metrics = section!(client.email_metrics());
    a
}

/// Account snapshot for `ws` (cached for [`ACCOUNT_TTL`]); `None` without an API key.
pub async fn account(ctx: &DeliveryCtx, ws: &WorkspaceId, settings: &Settings) -> Option<Arc<Account>> {
    let key = settings.resend_api_key.as_deref()?;
    let ck = cache_key(ws, key, "account");
    if let Some(a) = cache_get(&ctx.resend_cache.accounts, &ck, ACCOUNT_TTL) {
        return Some(a);
    }
    let client = client(ctx, settings)?;
    let a = match tokio::time::timeout(FETCH_BUDGET, load_account(&client)).await {
        Ok(a) => a,
        Err(_) => Account { error: Some("Resend API did not respond in time".into()), ..Default::default() },
    };
    let a = Arc::new(a);
    cache_put(&ctx.resend_cache.accounts, ck, a.clone(), ACCOUNT_TTL);
    Some(a)
}

/// Recent activity for the overview page (cached for [`ACCOUNT_TTL`]).
pub async fn activity(ctx: &DeliveryCtx, ws: &WorkspaceId, settings: &Settings) -> Option<Arc<Activity>> {
    let key = settings.resend_api_key.as_deref()?;
    let ck = cache_key(ws, key, "activity");
    if let Some(a) = cache_get(&ctx.resend_cache.activity, &ck, ACCOUNT_TTL) {
        return Some(a);
    }
    let client = client(ctx, settings)?;
    let load = async {
        Activity {
            emails: client.list_emails(10).await.ok(),
            broadcasts: client.list_broadcasts(10).await.ok(),
            suppressions: suppressed(ctx, ws, settings, &client).await.map(|s| s.len()),
        }
    };
    let a = Arc::new(tokio::time::timeout(FETCH_BUDGET, load).await.unwrap_or_default());
    cache_put(&ctx.resend_cache.activity, ck, a.clone(), ACCOUNT_TTL);
    Some(a)
}

/// Suppressed addresses (lowercased), cached for [`CONTACTS_TTL`].
async fn suppressed(
    ctx: &DeliveryCtx,
    ws: &WorkspaceId,
    settings: &Settings,
    client: &ResendClient,
) -> Option<Arc<HashSet<String>>> {
    let ck = cache_key(ws, settings.resend_api_key.as_deref()?, "suppressions");
    if let Some(s) = cache_get(&ctx.resend_cache.suppressed, &ck, CONTACTS_TTL) {
        return Some(s);
    }
    let list = client.list_suppressions(resend_client::MAX_LIST_ITEMS).await.ok()?;
    let set: Arc<HashSet<String>> = Arc::new(list.into_iter().map(|s| s.email.to_lowercase()).collect());
    cache_put(&ctx.resend_cache.suppressed, ck, set.clone(), CONTACTS_TTL);
    Some(set)
}

/// Why recipients could not be resolved.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExpandError {
    /// Permanent (deleted list, restricted key, too many recipients…).
    Rejected(String),
    /// Retry later (rate limit, network).
    Transient(String, Option<u64>),
}

/// Resolve the per-recipient addresses of a list / segment destination:
/// deduplicated, sorted (stable batching), unsubscribed and suppressed
/// contacts removed, at most [`MAX_EXPANDED_RECIPIENTS`].
pub async fn expand_recipients(
    ctx: &DeliveryCtx,
    ws: &WorkspaceId,
    settings: &Settings,
    recipients: &ResendRecipients,
) -> Result<Vec<String>, ExpandError> {
    let emails: Vec<String> = match recipients {
        ResendRecipients::Manual => return Err(ExpandError::Rejected("manual recipients are not expanded".into())),
        ResendRecipients::List { list_id } => match ctx.repo.ws_get::<RecipientList>(ws, list_id).await {
            Ok(Some(l)) => l.emails,
            Ok(None) => return Err(ExpandError::Rejected("the recipient list was deleted".into())),
            Err(e) => return Err(ExpandError::Transient(format!("could not load the recipient list: {e}"), None)),
        },
        ResendRecipients::Segment { segment_id, .. } => {
            let Some(key) = settings.resend_api_key.as_deref() else {
                return Err(ExpandError::Rejected("Resend API key is not configured in Settings".into()));
            };
            let Some(client) = client(ctx, settings) else {
                return Err(ExpandError::Rejected("invalid Resend configuration".into()));
            };
            let ck = cache_key(ws, key, &format!("segment:{segment_id}"));
            let contacts = match cache_get(&ctx.resend_cache.contacts, &ck, CONTACTS_TTL) {
                Some(c) => c,
                None => {
                    let list = client
                        .subscribed_segment_emails(segment_id, MAX_EXPANDED_RECIPIENTS + 1)
                        .await
                        .map_err(|e| expand_error(&e))?;
                    let list = Arc::new(list);
                    cache_put(&ctx.resend_cache.contacts, ck, list.clone(), CONTACTS_TTL);
                    list
                }
            };
            let suppressed = suppressed(ctx, ws, settings, &client).await.unwrap_or_default();
            contacts.iter().filter(|e| !suppressed.contains(&e.to_lowercase())).cloned().collect()
        }
    };
    let mut out: Vec<String> = emails.iter().filter_map(|e| util::normalize_email(e)).collect();
    out.sort();
    out.dedup();
    if out.is_empty() {
        return Err(ExpandError::Rejected("no (subscribed) recipients to send to".into()));
    }
    if out.len() > MAX_EXPANDED_RECIPIENTS {
        return Err(ExpandError::Rejected(format!(
            "more than {MAX_EXPANDED_RECIPIENTS} recipients; use a newsletter broadcast for large segments"
        )));
    }
    Ok(out)
}

fn expand_error(e: &ResendError) -> ExpandError {
    if e.is_restricted_key() {
        return ExpandError::Rejected(
            "segment delivery needs a Resend API key with full access (this key can only send)".into(),
        );
    }
    match e.kind {
        ErrorKind::Rejected => ExpandError::Rejected(format!("segment lookup failed: {}", describe_error(e))),
        _ => ExpandError::Transient(format!("segment lookup failed: {}", describe_error(e)), e.retry_after_secs),
    }
}

/// The hub's webhook URL for a workspace.
pub fn webhook_url(origin: &str, ws: &WorkspaceId) -> String {
    format!("{}/webhooks/resend/{}", origin.trim_end_matches('/'), ws.as_str())
}

/// The Resend webhook pointing at this hub, if any.
pub fn hub_webhook<'a>(account: &'a Account, origin: &str, ws: &WorkspaceId) -> Option<&'a Webhook> {
    let url = webhook_url(origin, ws);
    account.webhooks.iter().flatten().find(|w| w.endpoint.trim_end_matches('/') == url)
}

fn item(level: HealthLevel, message: impl Into<String>, wiki: Option<&str>) -> HealthCheck {
    HealthCheck {
        source: HEALTH_SOURCE.into(),
        level,
        message: util::truncate(&message.into(), 300),
        wiki_url: wiki.map(str::to_owned),
    }
}

fn sender_domain(from: &str) -> Option<String> {
    let addr = match (from.rfind('<'), from.rfind('>')) {
        (Some(a), Some(b)) if a < b => &from[a + 1..b],
        _ => from,
    };
    addr.rsplit_once('@').map(|(_, d)| d.trim().to_ascii_lowercase())
}

/// Pure health evaluation (see [`resend_health`]).
pub fn evaluate_health(
    settings: &Settings,
    account: Option<&Account>,
    destinations: &[Destination],
    origin: &str,
    ws: &WorkspaceId,
) -> Vec<HealthCheck> {
    let resend_dests: Vec<&Destination> =
        destinations.iter().filter(|d| d.enabled && matches!(d.kind, DestinationKind::Resend { .. })).collect();
    let mut out = Vec::new();
    let Some(account) = account else {
        if !resend_dests.is_empty() {
            out.push(item(
                HealthLevel::Error,
                "Email destinations exist but no Resend API key is set in Settings.",
                Some(KEYS_DOCS),
            ));
        }
        return out;
    };
    if account.restricted {
        let segment_dests = resend_dests
            .iter()
            .filter(|d| matches!(&d.kind, DestinationKind::Resend { recipients: ResendRecipients::Segment { .. }, .. }))
            .count();
        if segment_dests > 0 {
            out.push(item(
                HealthLevel::Error,
                format!("{segment_dests} destination(s) email a Resend segment, but the API key can only send. Use a full-access key."),
                Some(KEYS_DOCS),
            ));
        } else {
            out.push(item(
                HealthLevel::Notice,
                "The Resend API key is sending-only: account checks and pickers are unavailable (manual entry still works).",
                Some(KEYS_DOCS),
            ));
        }
        return out;
    }
    if let Some(e) = &account.error {
        let level = if account.auth_failed { HealthLevel::Error } else { HealthLevel::Warning };
        out.push(item(level, format!("Resend API: {e}."), Some(KEYS_DOCS)));
        return out;
    }
    if let Some(domains) = &account.domains {
        let verified: HashSet<String> =
            account.verified_domains().iter().map(|d| d.name.to_ascii_lowercase()).collect();
        if verified.is_empty() {
            out.push(item(HealthLevel::Error, "No verified sending domain in Resend.", Some(DOMAINS_DOCS)));
        }
        for d in domains.iter().filter(|d| !d.is_verified()).take(5) {
            out.push(item(
                HealthLevel::Warning,
                format!("Resend domain {} is not verified (status: {}).", d.name, d.status),
                Some(DOMAINS_DOCS),
            ));
        }
        if !verified.is_empty() {
            for d in &resend_dests {
                if let DestinationKind::Resend { from, .. } = &d.kind {
                    match sender_domain(from) {
                        Some(dom) if verified.contains(&dom) => {}
                        _ => out.push(item(
                            HealthLevel::Warning,
                            format!("Destination \"{}\" sends from a domain that is not verified in Resend.", d.name),
                            Some(DOMAINS_DOCS),
                        )),
                    }
                }
            }
        }
    }
    if account.webhooks.is_some() {
        match hub_webhook(account, origin, ws) {
            None => out.push(item(
                HealthLevel::Warning,
                "No Resend webhook points to this hub: delivery status (delivered, bounced…) will not update.",
                Some(WEBHOOKS_DOCS),
            )),
            Some(w) if w.status.as_deref().is_some_and(|s| s != "enabled") => out.push(item(
                HealthLevel::Warning,
                format!("The Resend webhook for this hub is {}.", w.status.as_deref().unwrap_or("disabled")),
                Some(WEBHOOKS_DOCS),
            )),
            Some(_) if settings.resend_webhook_secret.is_none() => out.push(item(
                HealthLevel::Warning,
                "The Resend webhook exists but its signing secret is not stored: events are rejected. Register it again.",
                Some(WEBHOOKS_DOCS),
            )),
            Some(_) => {}
        }
    }
    if let Some(m) = &account.metrics {
        let rate = |k: &str| m.totals.get(k).copied().unwrap_or(0.0);
        let sent = rate("sent");
        if sent >= 20.0 && rate("bounce_rate") >= 4.0 {
            out.push(item(
                HealthLevel::Warning,
                format!("High bounce rate in Resend over the last 7 days ({:.1}%).", rate("bounce_rate")),
                None,
            ));
        }
        if sent >= 20.0 && rate("complaint_rate") >= 0.08 {
            out.push(item(
                HealthLevel::Warning,
                format!("High spam complaint rate in Resend over the last 7 days ({:.2}%).", rate("complaint_rate")),
                None,
            ));
        }
    }
    out
}

/// Resend health items for a workspace (empty when Resend is unused and
/// healthy). Uses the cached account snapshot, so it is cheap to poll:
/// at most one round of Resend API calls per minute per workspace.
///
/// `origin` is the hub's public URL (`AppState::origin()`), used to find the
/// webhook pointing at this hub. Every item has `source == "resend"`.
pub async fn resend_health(ctx: &DeliveryCtx, ws: &WorkspaceId, origin: &str) -> Vec<HealthCheck> {
    let Ok(settings) = ctx.repo.settings(ws).await else { return Vec::new() };
    let dests: Vec<Destination> = ctx.repo.ws_list(ws).await.unwrap_or_default();
    let account = account(ctx, ws, &settings).await;
    evaluate_health(&settings, account.as_deref(), &dests, origin, ws)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    fn ws() -> WorkspaceId {
        WorkspaceId::authorized("w1")
    }

    fn domain(name: &str, status: &str) -> Domain {
        serde_json::from_value(serde_json::json!({"id": "d1", "name": name, "status": status})).unwrap()
    }

    fn dest(from: &str, recipients: ResendRecipients) -> Destination {
        Destination {
            id: "x".into(),
            name: "Mail".into(),
            kind: DestinationKind::Resend { from: from.into(), to: vec![], reply_to: None, recipients },
            allow_sensitive: false,
            allow_remote_images: false,
            enabled: true,
            created_at: util::now(),
        }
    }

    #[test]
    fn health_items() {
        let s = Settings::default();
        let w = ws();
        let d = [dest("A <a@ok.example>", ResendRecipients::Manual)];
        assert!(evaluate_health(&s, None, &[], "https://hub", &w).is_empty());
        assert_eq!(evaluate_health(&s, None, &d, "https://hub", &w)[0].level, HealthLevel::Error);

        let restricted = Account { restricted: true, ..Default::default() };
        assert_eq!(evaluate_health(&s, Some(&restricted), &d, "https://hub", &w)[0].level, HealthLevel::Notice);
        let seg = [dest("a@ok.example", ResendRecipients::Segment { segment_id: "s".into(), topic_id: None })];
        assert_eq!(evaluate_health(&s, Some(&restricted), &seg, "https://hub", &w)[0].level, HealthLevel::Error);

        let hook: Webhook = serde_json::from_value(serde_json::json!({
            "id": "w", "endpoint": "https://hub/webhooks/resend/w1", "status": "enabled"
        }))
        .unwrap();
        let mut acc = Account {
            domains: Some(vec![domain("ok.example", "verified"), domain("new.example", "pending")]),
            webhooks: Some(vec![]),
            ..Default::default()
        };
        let msgs: Vec<String> =
            evaluate_health(&s, Some(&acc), &d, "https://hub", &w).into_iter().map(|h| h.message).collect();
        assert!(msgs.iter().any(|m| m.contains("new.example is not verified")), "{msgs:?}");
        assert!(msgs.iter().any(|m| m.contains("No Resend webhook")), "{msgs:?}");
        acc.webhooks = Some(vec![hook]);
        let msgs: Vec<String> =
            evaluate_health(&s, Some(&acc), &d, "https://hub", &w).into_iter().map(|h| h.message).collect();
        assert!(msgs.iter().any(|m| m.contains("signing secret is not stored")), "{msgs:?}");
        let s2 = Settings { resend_webhook_secret: Some("whsec_x".into()), ..Default::default() };
        let bad = [dest("a@unverified.example", ResendRecipients::Manual)];
        let msgs: Vec<String> =
            evaluate_health(&s2, Some(&acc), &bad, "https://hub", &w).into_iter().map(|h| h.message).collect();
        assert_eq!(msgs.len(), 2, "{msgs:?}");
        assert!(msgs[1].contains("not verified in Resend"));

        acc.domains = Some(vec![domain("x.example", "failed")]);
        let h = evaluate_health(&s2, Some(&acc), &[], "https://hub", &w);
        assert_eq!(h[0].level, HealthLevel::Error);
    }

    #[test]
    fn sender_domains() {
        assert_eq!(sender_domain("A <a@Ex.com>").as_deref(), Some("ex.com"));
        assert_eq!(sender_domain("a@ex.com").as_deref(), Some("ex.com"));
        assert_eq!(sender_domain("nope"), None);
    }
}
