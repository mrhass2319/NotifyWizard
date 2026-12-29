//! Server-rendered UI: embedded MiniJinja templates, page helpers, flash messages.

use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Redirect, Response};
use base64::Engine;
use hmac::{Hmac, KeyInit as _, Mac};
use minijinja::{context, Environment, Value};
use sha2::Sha256;

use crate::auth::AuthCtx;
use crate::state::AppState;
use crate::web::AppError;

pub const FLASH_COOKIE: &str = "nw_flash";

const TEMPLATES: &[(&str, &str)] = &[
    ("base.html", include_str!("../ui/base.html")),
    ("public_base.html", include_str!("../ui/public_base.html")),
    ("macros.html", include_str!("../ui/macros.html")),
    ("login.html", include_str!("../ui/login.html")),
    ("totp.html", include_str!("../ui/totp.html")),
    ("setup.html", include_str!("../ui/setup.html")),
    ("invite.html", include_str!("../ui/invite.html")),
    ("message.html", include_str!("../ui/message.html")),
    ("redirect.html", include_str!("../ui/redirect.html")),
    ("dashboard.html", include_str!("../ui/dashboard.html")),
    ("connections.html", include_str!("../ui/connections.html")),
    ("source_form.html", include_str!("../ui/source_form.html")),
    ("secret_once.html", include_str!("../ui/secret_once.html")),
    ("destinations.html", include_str!("../ui/destinations.html")),
    ("destination_form.html", include_str!("../ui/destination_form.html")),
    ("resend.html", include_str!("../ui/resend.html")),
    ("recipient_lists.html", include_str!("../ui/recipient_lists.html")),
    ("recipient_list_form.html", include_str!("../ui/recipient_list_form.html")),
    ("rules.html", include_str!("../ui/rules.html")),
    ("rule_form.html", include_str!("../ui/rule_form.html")),
    ("templates.html", include_str!("../ui/templates.html")),
    ("template_edit.html", include_str!("../ui/template_edit.html")),
    ("deliveries.html", include_str!("../ui/deliveries.html")),
    ("delivery.html", include_str!("../ui/delivery.html")),
    ("audit.html", include_str!("../ui/audit.html")),
    ("members.html", include_str!("../ui/members.html")),
    ("settings.html", include_str!("../ui/settings.html")),
    ("newsletters.html", include_str!("../ui/newsletters.html")),
    ("newsletter_form.html", include_str!("../ui/newsletter_form.html")),
    ("newsletter_run.html", include_str!("../ui/newsletter_run.html")),
    ("url_builder.html", include_str!("../ui/url_builder.html")),
    ("url_builder_service.html", include_str!("../ui/url_builder_service.html")),
];

pub const APP_CSS: &str = include_str!("../ui/app.css");

pub struct Ui {
    env: Environment<'static>,
}

fn fmt_dt(v: Value) -> String {
    let Some(s) = v.as_str() else { return String::new() };
    match chrono::DateTime::parse_from_rfc3339(s) {
        Ok(dt) => dt.with_timezone(&chrono::Utc).format("%Y-%m-%d %H:%M UTC").to_string(),
        Err(_) => s.to_owned(),
    }
}

fn fmt_day(v: Value) -> String {
    let s = v.to_string();
    if s.len() == 8 {
        format!("{}-{}-{}", &s[..4], &s[4..6], &s[6..])
    } else {
        s
    }
}

impl Ui {
    pub fn new() -> anyhow::Result<Self> {
        let mut env = Environment::new();
        env.set_auto_escape_callback(|_| minijinja::AutoEscape::Html);
        env.set_undefined_behavior(minijinja::UndefinedBehavior::Chainable);
        env.add_filter("dt", fmt_dt);
        env.add_filter("day", fmt_day);
        env.add_global("asset_version", env!("CARGO_PKG_VERSION"));
        for (name, src) in TEMPLATES {
            env.add_template(name, src)?;
        }
        Ok(Self { env })
    }

    pub fn render(&self, name: &str, ctx: Value) -> Result<String, AppError> {
        let t = self.env.get_template(name)?;
        Ok(t.render(ctx)?)
    }
}

pub fn html(body: String) -> Response {
    html_status(StatusCode::OK, body)
}

pub fn html_status(status: StatusCode, body: String) -> Response {
    let mut res = (status, body).into_response();
    res.headers_mut().insert(header::CONTENT_TYPE, HeaderValue::from_static("text/html; charset=utf-8"));
    res
}

// ---- flash -----------------------------------------------------------------

#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct Flash {
    pub kind: String,
    pub msg: String,
}

impl From<Flash> for Value {
    fn from(f: Flash) -> Self {
        context! { kind => f.kind, msg => f.msg }
    }
}

fn flash_sig(key: &[u8; 32], payload: &str) -> String {
    let Ok(mut mac) = Hmac::<Sha256>::new_from_slice(key) else { return String::new() };
    mac.update(payload.as_bytes());
    hex::encode(mac.finalize().into_bytes())
}

pub fn flash_value(key: &[u8; 32], kind: &str, msg: &str) -> String {
    let json =
        serde_json::to_vec(&Flash { kind: kind.into(), msg: crate::util::truncate(msg, 300) }).unwrap_or_default();
    let payload = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(json);
    let sig = flash_sig(key, &payload);
    format!("{payload}.{sig}")
}

pub fn read_flash(state: &AppState, headers: &HeaderMap) -> Option<Flash> {
    let raw = state.cookies.read(headers, FLASH_COOKIE)?;
    let (payload, sig) = raw.split_once('.')?;
    if !crate::util::ct_eq(&flash_sig(&state.flash_key, payload), sig) {
        return None;
    }
    let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(payload).ok()?;
    serde_json::from_slice(&bytes).ok()
}

/// 303 redirect carrying a flash message.
pub fn redirect_flash(state: &AppState, to: &str, kind: &str, msg: &str) -> Response {
    let mut res = Redirect::to(to).into_response();
    let cookie = state.cookies.build(
        FLASH_COOKIE,
        &flash_value(&state.flash_key, kind, msg),
        Some(60),
        crate::security::SameSite::Strict,
    );
    if let Ok(v) = HeaderValue::from_str(&cookie) {
        res.headers_mut().append(header::SET_COOKIE, v);
    }
    res
}

/// Render an authenticated page with the common layout context.
pub async fn page(
    state: &AppState,
    ctx: &AuthCtx,
    headers: &HeaderMap,
    template: &str,
    section: &str,
    extra: Value,
) -> Result<Response, AppError> {
    let flash = read_flash(state, headers);
    let mut workspaces = Vec::new();
    for m in state.repo.memberships_for_user(&ctx.user.id).await? {
        if let Some(w) = state.repo.workspace(&m.workspace_id).await? {
            workspaces.push(context! { id => w.id, name => w.name, role => m.role.slug() });
        }
    }
    let ws_name = state.repo.workspace(ctx.ws.as_str()).await?.map(|w| w.name).unwrap_or_default();
    let base = context! {
        section => section,
        csrf => ctx.csrf.clone(),
        user => context! { id => ctx.user.id.clone(), email => ctx.user.email.clone(), name => ctx.user.display_name.clone() },
        ws => context! { id => ctx.ws.as_str(), name => ws_name },
        role => ctx.role.slug(),
        can_operate => ctx.role.allows(crate::models::Role::Operator),
        is_admin => ctx.role.allows(crate::models::Role::Admin),
        workspaces => workspaces,
        flash => flash.clone(),
    };
    let body = state.ui.render(template, context! { ..extra, ..base })?;
    let mut res = html(body);
    if flash.is_some() {
        if let Ok(v) = HeaderValue::from_str(&state.cookies.clear(FLASH_COOKIE)) {
            res.headers_mut().append(header::SET_COOKIE, v);
        }
    }
    Ok(res)
}

/// Render a public (unauthenticated) page.
pub fn public_page(state: &AppState, template: &str, extra: Value) -> Result<Response, AppError> {
    let body = state.ui.render(
        template,
        context! { ..extra, ..context! { oidc_enabled => state.oidc.is_some(), local_login => state.config.allow_local_login } },
    )?;
    Ok(html(body))
}

pub fn with_cookie(mut res: Response, cookie: Option<String>) -> Response {
    if let Some(c) = cookie {
        if let Ok(v) = HeaderValue::from_str(&c) {
            res.headers_mut().append(header::SET_COOKIE, v);
        }
    }
    res
}
