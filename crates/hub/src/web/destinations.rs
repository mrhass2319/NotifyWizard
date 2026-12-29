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
use crate::state::AppState;
use crate::ui::{self, redirect_flash};
use crate::util;
use crate::web::{AppError, AppResult};

pub const MAX_RECIPIENTS: usize = 50;

fn dest_row(d: &Destination) -> minijinja::Value {
    let (summary, service) = match &d.kind {
        DestinationKind::Apprise { redacted_url, service_id, .. } => (redacted_url.clone(), service_id.clone()),
        DestinationKind::Resend { to, .. } => (to.join(", "), "resend".to_string()),
    };
    context! {
        id => &d.id, name => &d.name, kind => d.kind.kind_slug(), summary => summary, service => service,
        enabled => d.enabled, allow_sensitive => d.allow_sensitive, allow_remote_images => d.allow_remote_images,
    }
}

pub async fn list(State(state): State<AppState>, ctx: AuthCtx, headers: HeaderMap) -> AppResult {
    let mut dests: Vec<Destination> = state.repo.ws_list(&ctx.ws).await?;
    dests.sort_by(|a, b| a.name.cmp(&b.name));
    let rows: Vec<_> = dests.iter().map(dest_row).collect();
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
    ui::page(
        &state,
        &ctx,
        &headers,
        "destinations.html",
        "destinations",
        context! { destinations => rows, services => services, resend_configured => settings.resend_api_key.is_some(), apps => apps },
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
            DestinationKind::Resend { from, to, reply_to } => {
                v.from = from.clone();
                v.to = to.join("\n");
                v.reply_to = reply_to.clone().unwrap_or_default();
            }
        }
        v
    }
}

async fn form_page(
    state: &AppState,
    ctx: &AuthCtx,
    headers: &HeaderMap,
    view: DestView,
    error: Option<String>,
) -> AppResult {
    let settings = state.repo.settings(&ctx.ws).await?;
    let mut res = ui::page(
        state,
        ctx,
        headers,
        "destination_form.html",
        "destinations",
        context! { dest => Serde(view), error => &error, resend_configured => settings.resend_api_key.is_some(), allow_private => settings.allow_private_targets },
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
        "resend" => {
            if !valid_sender(&view.from) {
                fail!("Enter a valid sender, e.g. Alerts <alerts@yourdomain.com> (domain verified in Resend).");
            }
            let to = match parse_recipients(&view.to) {
                Ok(t) => t,
                Err(e) => fail!(e),
            };
            let reply_to = match form.text("reply_to") {
                Some(r) => match util::normalize_email(&r) {
                    Some(r) => Some(r),
                    None => fail!("Reply-to must be a valid email address."),
                },
                None => None,
            };
            DestinationKind::Resend { from: view.from.clone(), to, reply_to }
        }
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
