//! `/destinations`: Apprise URLs and Resend email targets.

use std::collections::HashMap;

use axum::extract::{Path, Query, State};
use axum::http::HeaderMap;
use minijinja::context;
use minijinja::value::Serde;
use shared_types::{AppKind, EventKind};

use crate::auth::{AuthCtx, AuthForm};
use crate::delivery;
use crate::models::*;
use crate::resend_api;
use crate::state::AppState;
use crate::ui::{self, redirect_flash};
use crate::util;
use crate::web::resend as resend_ui;
use crate::web::{AppError, AppResult};

pub const MAX_RECIPIENTS: usize = 50;

fn dest_row(d: &Destination, lists: &[RecipientList]) -> minijinja::Value {
    let (summary, service) = match &d.kind {
        DestinationKind::Apprise { redacted_url, service_id, .. } => (redacted_url.clone(), service_id.clone()),
        DestinationKind::Resend { to, recipients, .. } => {
            (resend_ui::recipients_summary(to, recipients, lists), "resend".to_string())
        }
    };
    context! {
        id => &d.id, name => &d.name, kind => d.kind.kind_slug(), summary => summary, service => service,
        enabled => d.enabled, allow_sensitive => d.allow_sensitive, allow_remote_images => d.allow_remote_images,
    }
}

pub async fn list(State(state): State<AppState>, ctx: AuthCtx, headers: HeaderMap) -> AppResult {
    let mut dests: Vec<Destination> = state.repo.ws_list(&ctx.ws).await?;
    dests.sort_by(|a, b| a.name.cmp(&b.name));
    let lists: Vec<RecipientList> = state.repo.ws_list(&ctx.ws).await?;
    let rows: Vec<_> = dests.iter().map(|d| dest_row(d, &lists)).collect();
    let mut catalog = apprise_rs::services();
    catalog.sort_by_key(|s| s.name.to_ascii_lowercase());
    let services: Vec<_> = catalog
        .into_iter()
        .map(|s| {
            context! {
                id => s.id, name => s.name, schemas => s.schemas.join(", "), docs => s.docs_url,
                tier => s.tier, markdown => s.supports_markdown, html => s.supports_html, example => s.example,
            }
        })
        .collect();
    let settings = state.repo.settings(&ctx.ws).await?;
    let apps: Vec<_> = AppKind::ALL.iter().map(|a| context! { slug => a.slug(), name => a.display_name() }).collect();
    let health = if settings.resend_api_key.is_some() || dests.iter().any(|d| d.kind.kind_slug() == "resend") {
        let acc = resend_api::account(&state.delivery, &ctx.ws, &settings).await;
        resend_api::evaluate_health(&settings, acc.as_deref(), &dests, &state.origin(), &ctx.ws)
    } else {
        Vec::new()
    };
    ui::page(
        &state,
        &ctx,
        &headers,
        "destinations.html",
        "destinations",
        context! {
            destinations => rows, services => services, resend_configured => settings.resend_api_key.is_some(), apps => apps,
            resend_health => resend_ui::health_rows(&health), recipient_lists => lists.len(),
        },
    )
    .await
}

#[derive(Default, Clone, serde::Serialize)]
struct DestView {
    id: Option<String>,
    name: String,
    kind: String,
    redacted_url: Option<String>,
    hosts: Vec<String>,
    from: String,
    to: String,
    reply_to: String,
    enabled: bool,
    allow_sensitive: bool,
    allow_remote_images: bool,
    /// `inbox` | `domain` | `manual` (empty: choose from the account on render).
    sender_mode: String,
    from_name: String,
    from_local: String,
    from_domain: String,
    /// `manual` | `list` | `segment`.
    recipients_mode: String,
    list_id: String,
    segment_id: String,
    topic_id: String,
}

/// Split `Name <local@domain>` / `local@domain` into (name, local, domain).
fn split_sender(from: &str) -> (String, String, String) {
    let from = from.trim();
    let (name, addr) = match (from.rfind('<'), from.rfind('>')) {
        (Some(a), Some(b)) if a < b => (from[..a].trim().trim_matches('"').trim(), &from[a + 1..b]),
        _ => ("", from),
    };
    let (local, domain) = addr.rsplit_once('@').unwrap_or((addr, ""));
    (name.to_owned(), local.to_owned(), domain.to_ascii_lowercase())
}

fn valid_local_part(l: &str) -> bool {
    (1..=64).contains(&l.len())
        && l.bytes().all(|b| b.is_ascii_alphanumeric() || b"._+-".contains(&b))
        && !l.starts_with('.')
        && !l.ends_with('.')
}

fn valid_display_name(n: &str) -> bool {
    n.chars().count() <= 100 && !n.chars().any(|c| c.is_control() || "<>\"".contains(c))
}

impl From<&Destination> for DestView {
    fn from(d: &Destination) -> Self {
        let mut v = DestView {
            id: Some(d.id.clone()),
            name: d.name.clone(),
            kind: d.kind.kind_slug().into(),
            enabled: d.enabled,
            allow_sensitive: d.allow_sensitive,
            allow_remote_images: d.allow_remote_images,
            ..Default::default()
        };
        match &d.kind {
            DestinationKind::Apprise { redacted_url, hosts, .. } => {
                v.redacted_url = Some(redacted_url.clone());
                v.hosts = hosts.clone();
            }
            DestinationKind::Resend { from, to, reply_to, recipients } => {
                v.from = from.clone();
                (v.from_name, v.from_local, v.from_domain) = split_sender(from);
                v.to = to.join("\n");
                v.reply_to = reply_to.clone().unwrap_or_default();
                v.recipients_mode = match recipients {
                    ResendRecipients::Manual => "manual",
                    ResendRecipients::List { list_id } => {
                        v.list_id = list_id.clone();
                        "list"
                    }
                    ResendRecipients::Segment { segment_id, topic_id } => {
                        v.segment_id = segment_id.clone();
                        v.topic_id = topic_id.clone().unwrap_or_default();
                        "segment"
                    }
                }
                .into();
            }
        }
        v
    }
}

async fn form_page(
    state: &AppState,
    ctx: &AuthCtx,
    headers: &HeaderMap,
    mut view: DestView,
    error: Option<String>,
) -> AppResult {
    let settings = state.repo.settings(&ctx.ws).await?;
    let acc = if view.kind == "resend" { resend_api::account(&state.delivery, &ctx.ws, &settings).await } else { None };
    let usable = acc.as_deref().filter(|a| a.usable());
    if view.kind == "resend" {
        if view.sender_mode.is_empty() {
            let inbox_match =
                usable.and_then(|a| a.inboxes.as_ref()).is_some_and(|i| i.iter().any(|i| i.sender() == view.from));
            let domain_match = usable.is_some_and(|a| a.verified_domains().iter().any(|d| d.name == view.from_domain));
            let has_inboxes = usable.and_then(|a| a.inboxes.as_ref()).is_some_and(|i| !i.is_empty());
            let has_domains = usable.is_some_and(|a| !a.verified_domains().is_empty());
            view.sender_mode = if view.from.is_empty() {
                if has_inboxes {
                    "inbox"
                } else if has_domains {
                    "domain"
                } else {
                    "manual"
                }
            } else if inbox_match {
                "inbox"
            } else if domain_match {
                "domain"
            } else {
                "manual"
            }
            .into();
        }
        if view.recipients_mode.is_empty() {
            view.recipients_mode = "manual".into();
        }
    }
    let mut lists: Vec<RecipientList> = state.repo.ws_list(&ctx.ws).await?;
    lists.sort_by_key(|l| l.name.to_lowercase());
    let list_rows: Vec<_> =
        lists.iter().map(|l| context! { id => &l.id, name => &l.name, count => l.emails.len() }).collect();
    let picker = resend_ui::picker_context(acc.as_deref(), settings.resend_api_key.is_some());
    let mut res = ui::page(
        state,
        ctx,
        headers,
        "destination_form.html",
        "destinations",
        context! {
            dest => Serde(view), error => &error, resend_configured => settings.resend_api_key.is_some(),
            allow_private => settings.allow_private_targets, resend_api => picker, recipient_lists => list_rows,
            max_expanded => resend_api::MAX_EXPANDED_RECIPIENTS,
        },
    )
    .await?;
    if error.is_some() {
        *res.status_mut() = axum::http::StatusCode::UNPROCESSABLE_ENTITY;
    }
    Ok(res)
}

pub async fn new_form(
    State(state): State<AppState>,
    ctx: AuthCtx,
    headers: HeaderMap,
    Query(q): Query<HashMap<String, String>>,
) -> AppResult {
    ctx.require(Role::Operator)?;
    let kind = if q.get("kind").map(String::as_str) == Some("resend") { "resend" } else { "apprise" };
    let view = DestView { kind: kind.into(), enabled: true, ..Default::default() };
    form_page(&state, &ctx, &headers, view, None).await
}

pub async fn edit(
    State(state): State<AppState>,
    ctx: AuthCtx,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> AppResult {
    let d: Destination = state.repo.ws_get(&ctx.ws, &id).await?.ok_or(AppError::NotFound)?;
    form_page(&state, &ctx, &headers, DestView::from(&d), None).await
}

/// Accept `addr@example.com` or `Name <addr@example.com>`.
pub fn valid_sender(from: &str) -> bool {
    let from = from.trim();
    if from.len() > 320 || from.chars().any(|c| c.is_control()) {
        return false;
    }
    let addr = match (from.find('<'), from.rfind('>')) {
        (Some(a), Some(b)) if a < b && b == from.len() - 1 => &from[a + 1..b],
        (None, None) => from,
        _ => return false,
    };
    util::normalize_email(addr).is_some()
}

pub fn parse_recipients(raw: &str) -> Result<Vec<String>, String> {
    let mut out = Vec::new();
    for part in raw.split([',', '\n', ';']).map(str::trim).filter(|s| !s.is_empty()) {
        let e = util::normalize_email(part).ok_or_else(|| format!("\"{part}\" is not a valid email address."))?;
        if !out.contains(&e) {
            out.push(e);
        }
    }
    if out.is_empty() {
        return Err("Enter at least one recipient.".into());
    }
    if out.len() > MAX_RECIPIENTS {
        return Err(format!("At most {MAX_RECIPIENTS} recipients."));
    }
    Ok(out)
}

/// Parse the Resend part of the destination form (sender / recipients /
/// reply-to modes). Missing mode fields mean `manual` (pre-picker forms).
async fn parse_resend(state: &AppState, f: &AuthForm, view: &mut DestView) -> Result<DestinationKind, String> {
    let ctx = &f.ctx;
    let form = &f.form;
    let settings = state.repo.settings(&ctx.ws).await.map_err(|_| "Could not load settings.".to_owned())?;
    let mode = |k: &str, allowed: &[&str]| {
        let m = form.text_or(k);
        if allowed.contains(&m.as_str()) {
            m
        } else {
            "manual".to_owned()
        }
    };
    view.sender_mode = mode("sender_mode", &["inbox", "domain", "manual"]);
    view.recipients_mode = mode("recipients_mode", &["list", "segment", "manual"]);
    view.from_name = form.text_or("from_name");
    view.from_local = form.text_or("from_local");
    view.from_domain = form.text_or("from_domain").to_ascii_lowercase();
    view.list_id = form.text_or("list_id");
    let pick = |keys: &[&str]| keys.iter().find_map(|k| form.text(k)).unwrap_or_default();
    view.segment_id = pick(&["segment_manual", "segment_id"]);
    view.topic_id = pick(&["topic_manual", "topic_id"]);
    let needs_api =
        view.sender_mode != "manual" || view.recipients_mode == "segment" || form.text("reply_to_inbox").is_some();
    let acc = if needs_api { resend_api::account(&state.delivery, &ctx.ws, &settings).await } else { None };
    let usable = acc.as_deref().filter(|a| a.usable());

    let from = match view.sender_mode.as_str() {
        "inbox" => {
            let from = form.text_or("from_inbox");
            if let Some(a) = usable {
                if !a.inboxes.iter().flatten().any(|i| i.sender() == from) {
                    return Err("Choose one of your Resend inboxes as the sender.".into());
                }
            }
            from
        }
        "domain" => {
            let name = view.from_name.trim().to_owned();
            if !valid_local_part(&view.from_local) {
                return Err("Enter the part before @ for the sender (letters, digits, . _ + -).".into());
            }
            if !valid_display_name(&name) {
                return Err("The sender name must not contain < > or quotes.".into());
            }
            if let Some(a) = usable {
                if !a.verified_domains().iter().any(|d| d.name == view.from_domain) {
                    return Err("Choose one of your verified Resend domains.".into());
                }
            }
            let addr = format!("{}@{}", view.from_local, view.from_domain);
            if name.is_empty() {
                addr
            } else {
                format!("{name} <{addr}>")
            }
        }
        _ => form.text_or("from"),
    };
    view.from = from.clone();
    if !valid_sender(&from) {
        return Err("Enter a valid sender, e.g. Alerts <alerts@yourdomain.com> (domain verified in Resend).".into());
    }

    let (to, recipients) = match view.recipients_mode.as_str() {
        "list" => {
            let found: Option<RecipientList> = state
                .repo
                .ws_get(&ctx.ws, &view.list_id)
                .await
                .map_err(|_| "Could not load the recipient list.".to_owned())?;
            if found.is_none() {
                return Err("Choose a recipient list.".into());
            }
            (Vec::new(), ResendRecipients::List { list_id: view.list_id.clone() })
        }
        "segment" => {
            if !resend_client::valid_resource_id(&view.segment_id) {
                return Err("Choose a Resend segment (or enter a valid segment id).".into());
            }
            let topic = Some(view.topic_id.clone()).filter(|t| !t.is_empty());
            if topic.as_deref().is_some_and(|t| !resend_client::valid_resource_id(t)) {
                return Err("The Resend topic id looks invalid.".into());
            }
            match acc.as_deref() {
                Some(a) if a.restricted => {
                    return Err("Emailing a segment needs a full-access Resend API key (this key can only send). Use a manual address list or a recipient list instead.".into());
                }
                Some(a) if a.usable() => {
                    if a.segments.is_some() && !a.has_segment(&view.segment_id) {
                        return Err("That segment does not exist in your Resend account.".into());
                    }
                    if let Some(t) = &topic {
                        if a.topics.is_some() && !a.has_topic(t) {
                            return Err("That topic does not exist in your Resend account.".into());
                        }
                    }
                }
                _ => {}
            }
            (Vec::new(), ResendRecipients::Segment { segment_id: view.segment_id.clone(), topic_id: topic })
        }
        _ => (parse_recipients(&view.to)?, ResendRecipients::Manual),
    };

    let reply_to = match (form.text("reply_to"), form.text("reply_to_inbox")) {
        (Some(r), _) => Some(util::normalize_email(&r).ok_or("Reply-to must be a valid email address.")?),
        (None, Some(r)) => {
            if let Some(a) = usable {
                if !a.inboxes.iter().flatten().any(|i| i.email_address.eq_ignore_ascii_case(&r)) {
                    return Err("Choose one of your Resend inboxes as reply-to.".into());
                }
            }
            view.reply_to = r.clone();
            Some(util::normalize_email(&r).ok_or("Reply-to must be a valid email address.")?)
        }
        (None, None) => None,
    };
    Ok(DestinationKind::Resend { from, to, reply_to, recipients })
}

async fn save(state: &AppState, f: &AuthForm, existing: Option<Destination>) -> AppResult {
    let ctx = &f.ctx;
    let form = &f.form;
    let kind = existing.as_ref().map(|d| d.kind.kind_slug().to_owned()).unwrap_or_else(|| form.text_or("kind"));
    let mut view = DestView {
        id: existing.as_ref().map(|d| d.id.clone()),
        name: util::truncate(&form.text_or("name"), 100),
        kind: kind.clone(),
        from: form.text_or("from"),
        to: form.text_or("to"),
        reply_to: form.text_or("reply_to"),
        enabled: form.checked("enabled"),
        allow_sensitive: form.checked("allow_sensitive"),
        allow_remote_images: form.checked("allow_remote_images"),
        ..Default::default()
    };
    if let Some(DestinationKind::Apprise { redacted_url, hosts, .. }) = existing.as_ref().map(|d| &d.kind) {
        view.redacted_url = Some(redacted_url.clone());
        view.hosts = hosts.clone();
    }
    let empty = HeaderMap::new();
    macro_rules! fail {
        ($msg:expr) => {
            return form_page(state, ctx, &empty, view.clone(), Some($msg.to_string())).await
        };
    }
    if view.name.is_empty() {
        fail!("Name is required.");
    }
    let dkind = match kind.as_str() {
        "apprise" => match (form.text("url"), existing.as_ref().map(|d| &d.kind)) {
            (Some(url), _) => {
                if url.len() > 4096 {
                    fail!("URL is too long.");
                }
                match apprise_rs::parse(&url) {
                    Ok(n) => DestinationKind::Apprise {
                        redacted_url: n.redacted_url(),
                        service_id: n.service().id.to_owned(),
                        hosts: n.target_hosts(),
                        url,
                    },
                    Err(e) => fail!(format!("Invalid Apprise URL: {e}")),
                }
            }
            (None, Some(k @ DestinationKind::Apprise { .. })) => k.clone(),
            _ => fail!("Enter an Apprise URL."),
        },
        "resend" => match parse_resend(state, f, &mut view).await {
            Ok(k) => k,
            Err(e) => fail!(e),
        },
        _ => fail!("Choose a destination type."),
    };
    let url_changed = matches!(&dkind, DestinationKind::Apprise { .. }) && form.text("url").is_some();
    let d = Destination {
        id: existing.as_ref().map(|d| d.id.clone()).unwrap_or_else(util::new_id),
        name: view.name.clone(),
        kind: dkind,
        allow_sensitive: view.allow_sensitive,
        allow_remote_images: view.allow_remote_images,
        enabled: view.enabled,
        created_at: existing.as_ref().map(|d| d.created_at).unwrap_or_else(util::now),
    };
    state.repo.ws_put(&ctx.ws, &d.id, &d).await?;
    let action = if existing.is_some() { "destination.updated" } else { "destination.created" };
    state.repo.audit(&ctx.ws, ctx.uid(), action, &d.name, d.kind.kind_slug()).await;
    if url_changed && existing.is_some() {
        state.repo.audit(&ctx.ws, ctx.uid(), "destination.secret_changed", &d.name, "Apprise URL replaced").await;
    }
    Ok(redirect_flash(state, "/destinations", "success", &format!("Destination \"{}\" saved.", d.name)))
}

pub async fn create(State(state): State<AppState>, f: AuthForm) -> AppResult {
    f.ctx.require(Role::Operator)?;
    save(&state, &f, None).await
}

pub async fn update(State(state): State<AppState>, Path(id): Path<String>, f: AuthForm) -> AppResult {
    f.ctx.require(Role::Operator)?;
    let d: Destination = state.repo.ws_get(&f.ctx.ws, &id).await?.ok_or(AppError::NotFound)?;
    save(&state, &f, Some(d)).await
}

pub async fn delete(State(state): State<AppState>, Path(id): Path<String>, f: AuthForm) -> AppResult {
    let ctx = &f.ctx;
    ctx.require(Role::Operator)?;
    let d: Destination = state.repo.ws_get(&ctx.ws, &id).await?.ok_or(AppError::NotFound)?;
    state.repo.ws_delete::<Destination>(&ctx.ws, &id).await?;
    state.repo.audit(&ctx.ws, ctx.uid(), "destination.deleted", &d.name, &id).await;
    Ok(redirect_flash(&state, "/destinations", "success", &format!("Destination \"{}\" deleted.", d.name)))
}

pub async fn test_send(State(state): State<AppState>, Path(id): Path<String>, f: AuthForm) -> AppResult {
    let ctx = &f.ctx;
    ctx.require(Role::Operator)?;
    let d: Destination = state.repo.ws_get(&ctx.ws, &id).await?.ok_or(AppError::NotFound)?;
    let app = f.form.get("app").and_then(AppKind::from_slug).unwrap_or(AppKind::Sonarr);
    let settings = state.repo.settings(&ctx.ws).await?;
    if !state.delivery.quota.try_acquire(ctx.ws.as_str(), settings.send_quota_per_hour) {
        return Ok(redirect_flash(&state, "/destinations", "error", "Hourly send quota reached; try again later."));
    }
    let event = templates::sample_event(app, EventKind::Test);
    let set = templates::builtin_for(app, EventKind::Test).set;
    let result = match delivery::render_for(&settings, &d, &set, &event, app.display_name()) {
        Ok(r) => {
            delivery::send_rendered(
                &state.delivery,
                &ctx.ws,
                &settings,
                &d,
                &r,
                event.severity,
                &format!("test-{}", util::new_id()),
            )
            .await
        }
        Err(e) => delivery::SendResult::Rejected(e),
    };
    let msg = format!("Test to \"{}\": {}", d.name, result.describe());
    state.repo.audit(&ctx.ws, ctx.uid(), "destination.test", &d.name, &result.describe()).await;
    let kind = if matches!(result, delivery::SendResult::Accepted { .. }) { "success" } else { "error" };
    Ok(redirect_flash(&state, "/destinations", kind, &msg))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn senders_and_recipients() {
        assert!(valid_sender("alerts@example.com"));
        assert!(valid_sender("Alerts <alerts@example.com>"));
        assert!(!valid_sender("Alerts <alerts@example.com"));
        assert!(!valid_sender("nope"));
        assert_eq!(parse_recipients("a@x.io, B@x.io\na@x.io").unwrap(), vec!["a@x.io", "b@x.io"]);
        assert!(parse_recipients("").is_err());
        assert!(parse_recipients("bad").is_err());
    }
}
