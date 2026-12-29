//! Rendering + sending deliveries, and the outbox worker.

use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use shared_types::{NormalizedEvent, Severity};
use templates::{RenderContext, Rendered, TemplateSet};
use tokio::sync::Semaphore;

use crate::models::*;
use crate::repo::{Repo, WorkspaceId};
use crate::util;

pub const MAX_ATTEMPTS: u32 = 8;
pub const BASE_BACKOFF_SECS: u64 = 30;
pub const MAX_BACKOFF_SECS: u64 = 3600;
pub const STALE_SENDING_SECS: i64 = 300;
pub const QUOTA_DEFER_SECS: i64 = 60;

/// Delay before the next attempt after `attempts` failed attempts (≥ 1):
/// 30s·2^(n-1), capped at 1h; a provider `retry_after` is honoured (also capped).
pub fn backoff(attempts: u32, retry_after: Option<Duration>) -> Duration {
    let exp = attempts.saturating_sub(1).min(16);
    let secs = BASE_BACKOFF_SECS.saturating_mul(1u64 << exp).min(MAX_BACKOFF_SECS);
    let base = Duration::from_secs(secs);
    match retry_after {
        Some(r) => base.max(r.min(Duration::from_secs(MAX_BACKOFF_SECS))),
        None => base,
    }
}

/// In-memory sliding one-hour window of sends per workspace.
#[derive(Default)]
pub struct SendQuota {
    windows: Mutex<HashMap<String, VecDeque<Instant>>>,
}

impl SendQuota {
    pub fn try_acquire(&self, ws: &str, limit: u32) -> bool {
        self.try_acquire_at(ws, limit, Instant::now())
    }

    pub fn try_acquire_at(&self, ws: &str, limit: u32, now: Instant) -> bool {
        let Ok(mut map) = self.windows.lock() else { return false };
        let q = map.entry(ws.to_owned()).or_default();
        while let Some(front) = q.front() {
            if now.saturating_duration_since(*front) >= Duration::from_secs(3600) {
                q.pop_front();
            } else {
                break;
            }
        }
        if q.len() as u64 >= u64::from(limit) {
            return false;
        }
        q.push_back(now);
        true
    }
}

/// Normalized result of a send attempt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SendResult {
    Accepted { provider_id: Option<String> },
    Rejected(String),
    Transient { reason: String, retry_after: Option<Duration> },
    Unknown(String),
}

impl SendResult {
    pub fn describe(&self) -> String {
        match self {
            SendResult::Accepted { provider_id: Some(id) } => format!("accepted (provider id {id})"),
            SendResult::Accepted { provider_id: None } => "accepted".into(),
            SendResult::Rejected(r) => format!("rejected: {r}"),
            SendResult::Transient { reason, .. } => format!("transient failure: {reason}"),
            SendResult::Unknown(r) => format!("outcome unknown: {r}"),
        }
    }
}

#[derive(Clone)]
pub struct DeliveryCtx {
    pub repo: Repo,
    pub quota: Arc<SendQuota>,
    /// Override the Resend API base URL (tests).
    pub resend_base_url: Option<String>,
    /// Short-lived cache of Resend listings (pickers, segment contacts).
    pub resend_cache: Arc<crate::resend_api::ResendCache>,
}

pub fn notify_type(sev: Severity) -> apprise_rs::NotifyType {
    match sev {
        Severity::Info => apprise_rs::NotifyType::Info,
        Severity::Success => apprise_rs::NotifyType::Success,
        Severity::Warning => apprise_rs::NotifyType::Warning,
        Severity::Failure => apprise_rs::NotifyType::Failure,
    }
}

/// Build the Apprise message for a service.
///
/// Email services get the complete HTML email document (the same one Resend
/// sends), marked trusted because the template renderer already sanitized it,
/// plus the rendered plain-text part. Chat-style services get the Markdown
/// part when they accept Markdown or HTML (the email layout makes no sense in
/// a chat message), else plain text.
pub fn apprise_message(
    rendered: &Rendered,
    service: &apprise_rs::ServiceInfo,
    severity: Severity,
) -> apprise_rs::Message {
    let base = apprise_rs::Message {
        title: rendered.subject.clone(),
        body: rendered.text.clone(),
        format: apprise_rs::BodyFormat::Text,
        notify_type: notify_type(severity),
        ..Default::default()
    };
    if service.is_email() {
        if let Some(h) = &rendered.html {
            return apprise_rs::Message {
                body: h.clone(),
                format: apprise_rs::BodyFormat::Html,
                trusted_html: true,
                alt_text: Some(rendered.text.clone()),
                ..base
            };
        }
    }
    if service.supports_markdown || service.supports_html {
        if let Some(m) = &rendered.markdown {
            return apprise_rs::Message { body: m.clone(), format: apprise_rs::BodyFormat::Markdown, ..base };
        }
    }
    base
}

pub fn egress_policy(settings: &Settings) -> apprise_rs::EgressPolicy {
    apprise_rs::EgressPolicy {
        allow_private: settings.allow_private_targets,
        allowed_hosts: if settings.allow_private_targets { Some(settings.approved_hosts.clone()) } else { None },
        ..Default::default()
    }
}

/// Resolve the template set for a delivery (custom falls back to builtin if deleted).
pub async fn template_set(repo: &Repo, ws: &WorkspaceId, tref: &TemplateRef, ev: &NormalizedEvent) -> TemplateSet {
    if let TemplateRef::Custom(id) = tref {
        if let Ok(Some(t)) = repo.ws_get::<CustomTemplate>(ws, id).await {
            return t.set;
        }
    }
    templates::builtin_for(ev.app, ev.kind).set
}

pub fn render_for(
    settings: &Settings,
    dest: &Destination,
    set: &TemplateSet,
    ev: &NormalizedEvent,
    source_name: &str,
) -> Result<Rendered, String> {
    let ctx = RenderContext {
        brand: settings.brand.clone(),
        allow_sensitive: dest.allow_sensitive,
        allow_remote_images: dest.allow_remote_images,
        source_name: source_name.to_owned(),
    };
    templates::render(set, ev, &ctx).map_err(|e| format!("template error: {e}"))
}

/// Send one rendered message to a destination.
pub async fn send_rendered(
    ctx: &DeliveryCtx,
    ws: &WorkspaceId,
    settings: &Settings,
    dest: &Destination,
    rendered: &Rendered,
    severity: Severity,
    idempotency_key: &str,
) -> SendResult {
    send_rendered_with_ids(ctx, ws, settings, dest, rendered, severity, idempotency_key).await.0
}

/// Like [`send_rendered`], also returning every Resend email id (one per
/// recipient for list / segment destinations).
pub async fn send_rendered_with_ids(
    ctx: &DeliveryCtx,
    ws: &WorkspaceId,
    settings: &Settings,
    dest: &Destination,
    rendered: &Rendered,
    severity: Severity,
    idempotency_key: &str,
) -> (SendResult, Vec<String>) {
    match &dest.kind {
        DestinationKind::Apprise { url, .. } => {
            let notifier = match apprise_rs::parse(url) {
                Ok(n) => n,
                Err(e) => return (SendResult::Rejected(format!("invalid Apprise URL: {e}")), Vec::new()),
            };
            let transport = match apprise_rs::Transport::new(egress_policy(settings)) {
                Ok(t) => t,
                Err(e) => return (SendResult::Rejected(format!("transport policy: {e}")), Vec::new()),
            };
            let msg = apprise_message(rendered, notifier.service(), severity);
            let r = match notifier.send(&transport, &msg).await {
                apprise_rs::Outcome::Accepted { provider_id } => SendResult::Accepted { provider_id },
                apprise_rs::Outcome::Rejected { reason } => SendResult::Rejected(reason),
                apprise_rs::Outcome::Transient { reason, retry_after } => SendResult::Transient { reason, retry_after },
                apprise_rs::Outcome::Unknown { reason } => SendResult::Unknown(reason),
            };
            (r, Vec::new())
        }
        DestinationKind::Resend { from, to, reply_to, recipients } => {
            let Some(client) = crate::resend_api::client(ctx, settings) else {
                let msg = if settings.resend_api_key.is_none() {
                    "Resend API key is not configured in Settings"
                } else {
                    "invalid Resend configuration"
                };
                return (SendResult::Rejected(msg.into()), Vec::new());
            };
            let email = |to: Vec<String>, topic_id: Option<String>| resend_client::SendEmail {
                from: from.clone(),
                to,
                subject: rendered.subject.clone(),
                html: rendered.html.clone(),
                text: Some(rendered.text.clone()),
                reply_to: reply_to.clone(),
                topic_id,
            };
            if *recipients == ResendRecipients::Manual {
                return match client.send(&email(to.clone(), None), idempotency_key).await {
                    Ok(r) => (SendResult::Accepted { provider_id: Some(r.id.clone()) }, vec![r.id]),
                    Err(e) => (resend_failure(e), Vec::new()),
                };
            }
            let list = match crate::resend_api::expand_recipients(ctx, ws, settings, recipients).await {
                Ok(l) => l,
                Err(crate::resend_api::ExpandError::Rejected(r)) => return (SendResult::Rejected(r), Vec::new()),
                Err(crate::resend_api::ExpandError::Transient(reason, after)) => {
                    let retry_after = after.map(Duration::from_secs);
                    return (SendResult::Transient { reason, retry_after }, Vec::new());
                }
            };
            let topic = match recipients {
                ResendRecipients::Segment { topic_id, .. } => topic_id.clone(),
                _ => None,
            };
            send_batches(&client, &list, |r| email(vec![r.to_owned()], topic.clone()), idempotency_key).await
        }
    }
}

/// One email per recipient through `POST /emails/batch` (≤ 100 per call), so
/// recipients never see each other. Each chunk has its own idempotency key
/// (`{key}-b{n}-{recipients hash}`); retries resend every chunk and Resend
/// replays the stored response for the ones already accepted. A 409 (key in
/// flight or reused with another payload) is retried, never assumed delivered.
async fn send_batches(
    client: &resend_client::ResendClient,
    recipients: &[String],
    build: impl Fn(&str) -> resend_client::SendEmail,
    idempotency_key: &str,
) -> (SendResult, Vec<String>) {
    let mut ids = Vec::new();
    for (n, chunk) in recipients.chunks(resend_client::MAX_BATCH).enumerate() {
        let emails: Vec<_> = chunk.iter().map(|r| build(r)).collect();
        match client.send_batch(&emails, &batch_key(idempotency_key, n, chunk)).await {
            Ok(mut chunk_ids) => ids.append(&mut chunk_ids),
            // 409 means the same key is in flight or was used with a different payload;
            // never assume the chunk was delivered. A retry with the same key replays the
            // original response once the first request has completed.
            Err(e) if e.status == Some(409) => {
                return (
                    SendResult::Transient {
                        reason: "Resend reported an idempotency conflict; retrying".into(),
                        retry_after: Some(Duration::from_secs(30)),
                    },
                    ids,
                );
            }
            Err(e) => {
                let mut r = resend_failure(e);
                if !ids.is_empty() {
                    if let SendResult::Rejected(m) = &r {
                        r = SendResult::Rejected(format!(
                            "{m} (after {} of {} emails were accepted)",
                            ids.len(),
                            recipients.len()
                        ));
                    }
                }
                return (r, ids);
            }
        }
    }
    let first = ids.first().cloned();
    (SendResult::Accepted { provider_id: first }, ids)
}

/// Idempotency key of one batch chunk, bound to its exact recipients so a changed
/// recipient set (e.g. a segment edited between retries) never reuses a key.
fn batch_key(base: &str, n: usize, chunk: &[String]) -> String {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    for r in chunk {
        h.update(r.as_bytes());
        h.update([0]);
    }
    format!("{base}-b{n}-{}", &hex::encode(h.finalize())[..16])
}

fn resend_failure(e: resend_client::ResendError) -> SendResult {
    match e.kind {
        resend_client::ErrorKind::Rejected => SendResult::Rejected(e.message),
        // Unknown is retried: the idempotency key makes this safe.
        resend_client::ErrorKind::Transient | resend_client::ErrorKind::Unknown => {
            SendResult::Transient { reason: e.message, retry_after: e.retry_after_secs.map(Duration::from_secs) }
        }
    }
}

/// Apply a send result to a delivery record (pure state transition).
pub fn apply_result(d: &mut Delivery, dest_is_resend: bool, result: &SendResult, now: chrono::DateTime<chrono::Utc>) {
    d.updated_at = now;
    d.push_event(result.describe());
    match result {
        SendResult::Accepted { provider_id } => {
            d.status = DeliveryStatus::Accepted;
            d.provider_id = provider_id.clone();
            d.last_error = None;
        }
        SendResult::Rejected(r) => {
            d.status = DeliveryStatus::Dead;
            d.last_error = Some(util::truncate(r, 500));
        }
        SendResult::Unknown(r) if !dest_is_resend => {
            d.status = DeliveryStatus::Unknown;
            d.last_error = Some(util::truncate(r, 500));
        }
        SendResult::Transient { reason, retry_after } => schedule_retry(d, reason, *retry_after, now),
        SendResult::Unknown(r) => schedule_retry(d, r, None, now),
    }
}

fn schedule_retry(d: &mut Delivery, reason: &str, retry_after: Option<Duration>, now: chrono::DateTime<chrono::Utc>) {
    d.last_error = Some(util::truncate(reason, 500));
    if d.attempts >= MAX_ATTEMPTS {
        d.status = DeliveryStatus::Dead;
        d.push_event(format!("giving up after {} attempts", d.attempts));
    } else {
        d.status = DeliveryStatus::Pending;
        let delay = backoff(d.attempts, retry_after);
        d.next_attempt_at = now + chrono::Duration::from_std(delay).unwrap_or_else(|_| chrono::Duration::hours(1));
    }
}

async fn finish(ctx: &DeliveryCtx, ws: &WorkspaceId, d: &Delivery) -> anyhow::Result<()> {
    ctx.repo.update_delivery(ws, &d.day(), &d.id, |_| Some(d.clone())).await?;
    if d.status == DeliveryStatus::Pending {
        ctx.repo.put_outbox(ws, d).await?;
    } else {
        ctx.repo.remove_outbox(&d.id).await?;
    }
    Ok(())
}

async fn dead(ctx: &DeliveryCtx, ws: &WorkspaceId, mut d: Delivery, msg: &str) -> anyhow::Result<()> {
    d.status = DeliveryStatus::Dead;
    d.last_error = Some(msg.to_owned());
    d.updated_at = util::now();
    d.push_event(msg.to_owned());
    finish(ctx, ws, &d).await
}

/// Process one outbox entry.
pub async fn process_entry(ctx: &DeliveryCtx, delivery_id: &str, entry: &OutboxEntry) -> anyhow::Result<()> {
    let ws = WorkspaceId::authorized(entry.workspace_id.clone());
    let repo = &ctx.repo;
    let Some((ver, d)) = repo.delivery(&ws, &entry.day, delivery_id).await? else {
        repo.remove_outbox(delivery_id).await?;
        return Ok(());
    };
    match d.status {
        DeliveryStatus::Pending => {}
        DeliveryStatus::Sending => return Ok(()),
        _ => {
            repo.remove_outbox(delivery_id).await?;
            return Ok(());
        }
    }
    let now = util::now();
    if d.next_attempt_at > now {
        return Ok(());
    }
    let dest = match repo.ws_get::<Destination>(&ws, &d.destination_id).await? {
        Some(dest) if dest.enabled => dest,
        Some(_) => return dead(ctx, &ws, d, "destination is disabled").await,
        None => return dead(ctx, &ws, d, "destination was deleted").await,
    };
    let settings = repo.settings(&ws).await?;
    if !ctx.quota.try_acquire(ws.as_str(), settings.send_quota_per_hour) {
        let mut deferred = d.clone();
        deferred.next_attempt_at = now + chrono::Duration::seconds(QUOTA_DEFER_SECS);
        if repo.put_delivery_if(&ws, &deferred, Some(ver)).await.is_ok() {
            repo.put_outbox(&ws, &deferred).await?;
        }
        return Ok(());
    }
    // Claim via CAS so concurrent workers cannot double-send.
    let mut claimed = d.clone();
    claimed.status = DeliveryStatus::Sending;
    claimed.attempts += 1;
    claimed.updated_at = now;
    if repo.put_delivery_if(&ws, &claimed, Some(ver)).await.is_err() {
        return Ok(());
    }
    let Some(stored) = repo.event(&ws, &claimed.event_ref).await? else {
        return dead(ctx, &ws, claimed, "event no longer exists").await;
    };
    let source_name = repo
        .ws_get::<Source>(&ws, &stored.event.source_id)
        .await?
        .map(|s| s.name)
        .unwrap_or_else(|| stored.event.app.display_name().to_owned());
    let rendered = if stored.event.origin == shared_types::Origin::Newsletter {
        crate::newsletter::rendered_for_event(repo, &ws, &stored.event, dest.allow_remote_images).await
    } else {
        let set = template_set(repo, &ws, &claimed.template, &stored.event).await;
        render_for(&settings, &dest, &set, &stored.event, &source_name)
    };
    let rendered = match rendered {
        Ok(r) => r,
        Err(e) => return dead(ctx, &ws, claimed, &e).await,
    };
    let idem = if claimed.replays == 0 { claimed.id.clone() } else { format!("{}-r{}", claimed.id, claimed.replays) };
    let (result, provider_ids) =
        send_rendered_with_ids(ctx, &ws, &settings, &dest, &rendered, stored.event.severity, &idem).await;
    let is_resend = matches!(dest.kind, DestinationKind::Resend { .. });
    apply_result(&mut claimed, is_resend, &result, util::now());
    let ok = matches!(result, SendResult::Accepted { .. });
    let reason = (!ok).then(|| result.describe());
    if let Err(e) = crate::health::record_delivery(repo, &ws, &dest, ok, reason.as_deref()).await {
        tracing::warn!(error = %format!("{e:#}"), "recording destination health failed");
    }
    if is_resend {
        // Webhook events of every per-recipient email map back to this delivery.
        for pid in &provider_ids {
            repo.put_provider_index(&ws, pid, &ProviderIndex { day: claimed.day(), delivery_id: claimed.id.clone() })
                .await?;
        }
    }
    finish(ctx, &ws, &claimed).await
}

/// Recover deliveries stuck in `sending` (crash mid-send).
pub async fn recover_stale(ctx: &DeliveryCtx, delivery_id: &str, entry: &OutboxEntry) -> anyhow::Result<()> {
    let ws = WorkspaceId::authorized(entry.workspace_id.clone());
    let Some((_, d)) = ctx.repo.delivery(&ws, &entry.day, delivery_id).await? else {
        return Ok(());
    };
    let now = util::now();
    if d.status != DeliveryStatus::Sending || now - d.updated_at < chrono::Duration::seconds(STALE_SENDING_SECS) {
        return Ok(());
    }
    let is_resend = matches!(
        ctx.repo.ws_get::<Destination>(&ws, &d.destination_id).await?.map(|x| x.kind),
        Some(DestinationKind::Resend { .. })
    );
    let mut d = d;
    d.updated_at = now;
    if is_resend {
        d.status = DeliveryStatus::Pending;
        d.next_attempt_at = now;
        d.push_event("recovered after interruption; retrying (idempotent)");
    } else {
        d.status = DeliveryStatus::Unknown;
        d.last_error = Some("interrupted while sending; outcome unknown".into());
        d.push_event("interrupted while sending; marked unknown (replay manually if needed)");
    }
    finish(ctx, &ws, &d).await
}

/// One worker pass.
pub async fn tick(ctx: &DeliveryCtx, sem: &Arc<Semaphore>) -> anyhow::Result<()> {
    let now = util::now();
    let mut due = Vec::new();
    for (id, entry) in ctx.repo.outbox().await? {
        if let Err(e) = recover_stale(ctx, &id, &entry).await {
            tracing::warn!(error = %e, delivery = %id, "recovery failed");
        }
        if entry.next_attempt_at <= now {
            due.push((id, entry));
        }
    }
    due.sort_by_key(|(_, e)| e.next_attempt_at);
    due.truncate(200);
    let mut set = tokio::task::JoinSet::new();
    for (id, entry) in due {
        let Ok(permit) = sem.clone().acquire_owned().await else { break };
        let ctx = ctx.clone();
        set.spawn(async move {
            if let Err(e) = process_entry(&ctx, &id, &entry).await {
                tracing::warn!(error = %e, delivery = %id, "delivery attempt failed");
            }
            drop(permit);
        });
    }
    while set.join_next().await.is_some() {}
    Ok(())
}

pub async fn run_worker(ctx: DeliveryCtx) {
    let sem = Arc::new(Semaphore::new(8));
    loop {
        if let Err(e) = tick(&ctx, &sem).await {
            tracing::error!(error = %e, "outbox worker pass failed");
        }
        tokio::time::sleep(Duration::from_secs(2)).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn backoff_schedule() {
        assert_eq!(backoff(1, None), Duration::from_secs(30));
        assert_eq!(backoff(2, None), Duration::from_secs(60));
        assert_eq!(backoff(4, None), Duration::from_secs(240));
        assert_eq!(backoff(20, None), Duration::from_secs(3600));
        assert_eq!(backoff(1, Some(Duration::from_secs(120))), Duration::from_secs(120));
        assert_eq!(backoff(1, Some(Duration::from_secs(99_999))), Duration::from_secs(3600));
    }

    #[test]
    fn quota_window() {
        let q = SendQuota::default();
        let t0 = Instant::now();
        assert!(q.try_acquire_at("w", 2, t0));
        assert!(q.try_acquire_at("w", 2, t0));
        assert!(!q.try_acquire_at("w", 2, t0));
        assert!(q.try_acquire_at("other", 2, t0));
        assert!(q.try_acquire_at("w", 2, t0 + Duration::from_secs(3601)));
    }

    fn delivery() -> Delivery {
        let now = util::now();
        Delivery {
            id: "d".into(),
            event_ref: EventRef { day: "20260101".into(), id: "e".into() },
            destination_id: "x".into(),
            rule_id: "r".into(),
            template: TemplateRef::Builtin,
            status: DeliveryStatus::Sending,
            attempts: 1,
            replays: 0,
            next_attempt_at: now,
            last_error: None,
            provider_id: None,
            provider_events: vec![],
            created_at: now,
            updated_at: now,
        }
    }

    #[test]
    fn outcome_transitions() {
        let now = util::now();
        let mut d = delivery();
        apply_result(&mut d, false, &SendResult::Transient { reason: "503".into(), retry_after: None }, now);
        assert_eq!(d.status, DeliveryStatus::Pending);
        assert_eq!(d.next_attempt_at, now + chrono::Duration::seconds(30));

        let mut d = delivery();
        d.attempts = MAX_ATTEMPTS;
        apply_result(&mut d, false, &SendResult::Transient { reason: "503".into(), retry_after: None }, now);
        assert_eq!(d.status, DeliveryStatus::Dead);

        let mut d = delivery();
        apply_result(&mut d, false, &SendResult::Unknown("timeout".into()), now);
        assert_eq!(d.status, DeliveryStatus::Unknown);

        let mut d = delivery();
        apply_result(&mut d, true, &SendResult::Unknown("timeout".into()), now);
        assert_eq!(d.status, DeliveryStatus::Pending);

        let mut d = delivery();
        apply_result(&mut d, false, &SendResult::Rejected("401".into()), now);
        assert_eq!(d.status, DeliveryStatus::Dead);

        let mut d = delivery();
        apply_result(&mut d, true, &SendResult::Accepted { provider_id: Some("p".into()) }, now);
        assert_eq!(d.status, DeliveryStatus::Accepted);
        assert_eq!(d.provider_id.as_deref(), Some("p"));
    }

    #[test]
    fn apprise_message_matches_resend_email_and_suits_chat() {
        use shared_types::{AppKind, EventKind};
        let ev = templates::sample_event(AppKind::Sonarr, EventKind::Imported);
        let set = templates::builtin_for(AppKind::Sonarr, EventKind::Imported).set;
        let ctx = RenderContext { brand: "NotifyWizard".into(), source_name: "Sonarr".into(), ..Default::default() };
        let r = templates::render(&set, &ev, &ctx).expect("render");
        let doc = r.html.clone().expect("html");
        assert!(doc.contains("<style") && doc.contains("style=\""), "layout keeps CSS");
        let info = |url: &str| apprise_rs::parse(url).expect("url").service();

        // Email gets the exact document Resend sends, trusted, with the text part.
        let m = apprise_message(&r, info("mailtos://me:pw@example.com?to=ops@example.com"), Severity::Info);
        assert_eq!((m.format, m.trusted_html, m.body.as_str()), (apprise_rs::BodyFormat::Html, true, doc.as_str()));
        assert_eq!(m.alt_text.as_deref(), Some(r.text.as_str()));
        assert_eq!(m.title, r.subject);
        let m = apprise_message(&r, info("sendgrid://abcd1234:me@example.com/ops@example.com"), Severity::Info);
        assert!(m.trusted_html && m.body == doc);

        // HTML-capable chat services get Markdown, never the email layout.
        let m =
            apprise_message(&r, info("tgram://123456789:AAbbCCddEEffGGhhIIjjKKllMMnnOOppQQr/12345"), Severity::Info);
        assert_eq!(m.format, apprise_rs::BodyFormat::Markdown);
        assert!(!m.trusted_html && !m.body.contains("<style"));

        // No Markdown part: plain text.
        let plain = Rendered { markdown: None, ..r.clone() };
        let m = apprise_message(
            &plain,
            info("tgram://123456789:AAbbCCddEEffGGhhIIjjKKllMMnnOOppQQr/12345"),
            Severity::Info,
        );
        assert_eq!((m.format, m.body.as_str(), m.trusted_html), (apprise_rs::BodyFormat::Text, r.text.as_str(), false));
    }
}
