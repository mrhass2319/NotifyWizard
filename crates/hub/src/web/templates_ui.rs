//! `/templates`: built-in catalog, custom templates, scriptless previews.

use std::collections::HashMap;

use axum::extract::{Path, Query, State};
use axum::http::{header, HeaderMap, HeaderValue};
use axum::response::Response;
use minijinja::{context, Value};
use shared_types::{AppKind, EventKind};
use templates::{RenderContext, TemplateSet};

use crate::auth::{AuthCtx, AuthForm};
use crate::models::*;
use crate::security::PREVIEW_CSP;
use crate::state::AppState;
use crate::ui::{self, redirect_flash};
use crate::util;
use crate::web::{AppError, AppResult};

pub const HISTORY_LEN: usize = 10;

fn preview_params(q: &HashMap<String, String>, default_app: AppKind, default_kind: EventKind) -> (AppKind, EventKind) {
    let app = q.get("app").and_then(|a| AppKind::from_slug(a)).unwrap_or(default_app);
    let kind = q.get("kind").and_then(|k| EventKind::from_slug(k)).unwrap_or(default_kind);
    (app, kind)
}

fn render_ctx(settings: &Settings) -> RenderContext {
    RenderContext {
        brand: settings.brand.clone(),
        allow_sensitive: false,
        allow_remote_images: false,
        source_name: "Preview source".into(),
    }
}

/// Render the text parts for the preview panel (HTML goes through the iframe).
fn preview_value(set: &TemplateSet, settings: &Settings, app: AppKind, kind: EventKind) -> Value {
    let ev = templates::sample_event(app, kind);
    match templates::render(set, &ev, &render_ctx(settings)) {
        Ok(r) => {
            context! { subject => r.subject, text => r.text, markdown => r.markdown, has_html => r.html.is_some() }
        }
        Err(e) => context! { error => e.to_string() },
    }
}

fn selectors(app: AppKind, kind: EventKind) -> Value {
    context! {
        app => app.slug(), kind => kind.slug(),
        apps => AppKind::ALL.iter().map(|a| context! { slug => a.slug(), name => a.display_name() }).collect::<Vec<_>>(),
        kinds => EventKind::ALL.iter().map(|k| context! { slug => k.slug(), name => k.label() }).collect::<Vec<_>>(),
    }
}

pub async fn list(State(state): State<AppState>, ctx: AuthCtx, headers: HeaderMap) -> AppResult {
    let builtins: Vec<_> = templates::builtin_catalog()
        .into_iter()
        .map(|b| {
            context! {
                key => b.key, name => b.name, app => b.app.map(|a| a.display_name()).unwrap_or("All apps"),
                kinds => b.kinds.iter().map(|k| k.label()).collect::<Vec<_>>(),
            }
        })
        .collect();
    let mut custom: Vec<CustomTemplate> = state.repo.ws_list(&ctx.ws).await?;
    custom.sort_by(|a, b| a.name.cmp(&b.name));
    let custom: Vec<_> = custom
        .iter()
        .map(|t| context! { id => t.id, name => t.name, based_on => t.based_on_key, updated_at => t.updated_at })
        .collect();
    ui::page(&state, &ctx, &headers, "templates.html", "templates", context! { builtins => builtins, custom => custom })
        .await
}

fn find_builtin(key: &str) -> Option<templates::BuiltinTemplate> {
    templates::builtin_catalog().into_iter().find(|b| b.key == key)
}

pub async fn view_builtin(
    State(state): State<AppState>,
    ctx: AuthCtx,
    headers: HeaderMap,
    Path(key): Path<String>,
    Query(q): Query<HashMap<String, String>>,
) -> AppResult {
    let b = find_builtin(&key).ok_or(AppError::NotFound)?;
    let (app, kind) =
        preview_params(&q, b.app.unwrap_or(AppKind::Sonarr), b.kinds.first().copied().unwrap_or(EventKind::Test));
    let settings = state.repo.settings(&ctx.ws).await?;
    let preview = preview_value(&b.set, &settings, app, kind);
    ui::page(
        &state,
        &ctx,
        &headers,
        "template_edit.html",
        "templates",
        context! {
            builtin => true, key => b.key.clone(), name => b.name, set => b.set, preview => preview,
            sel => selectors(app, kind),
            preview_src => format!("/templates/builtin/{}/preview.html?app={}&kind={}", b.key, app.slug(), kind.slug()),
            self_url => format!("/templates/builtin/{}", b.key),
        },
    )
    .await
}

pub async fn customize(State(state): State<AppState>, f: AuthForm) -> AppResult {
    let ctx = &f.ctx;
    ctx.require(Role::Operator)?;
    let key = f.form.text_or("key");
    let b = find_builtin(&key).ok_or(AppError::NotFound)?;
    let name = f.form.text("name").map(|n| util::truncate(&n, 100)).unwrap_or_else(|| format!("{} (custom)", b.name));
    let t = CustomTemplate {
        id: util::new_id(),
        name,
        based_on_key: b.key,
        set: b.set,
        history: Vec::new(),
        updated_at: util::now(),
    };
    state.repo.ws_put(&ctx.ws, &t.id, &t).await?;
    state.repo.audit(&ctx.ws, ctx.uid(), "template.created", &t.name, &t.based_on_key).await;
    Ok(redirect_flash(
        &state,
        &format!("/templates/{}", t.id),
        "success",
        "Template copied. Edit and save to use it in rules.",
    ))
}

async fn edit_page(
    state: &AppState,
    ctx: &AuthCtx,
    headers: &HeaderMap,
    t: &CustomTemplate,
    q: &HashMap<String, String>,
    error: Option<String>,
    draft: Option<&TemplateSet>,
) -> AppResult {
    let base = find_builtin(&t.based_on_key);
    let (app, kind) = preview_params(
        q,
        base.as_ref().and_then(|b| b.app).unwrap_or(AppKind::Sonarr),
        base.as_ref().and_then(|b| b.kinds.first().copied()).unwrap_or(EventKind::Test),
    );
    let settings = state.repo.settings(&ctx.ws).await?;
    let preview = preview_value(&t.set, &settings, app, kind);
    let history: Vec<_> = t
        .history
        .iter()
        .enumerate()
        .rev()
        .map(|(i, (at, s))| context! { idx => i, at => at, subject => s.subject })
        .collect();
    let mut res = ui::page(
        state,
        ctx,
        headers,
        "template_edit.html",
        "templates",
        context! {
            builtin => false, id => t.id, name => t.name, based_on => t.based_on_key,
            set => draft.unwrap_or(&t.set), preview => preview, error => error, history => history,
            sel => selectors(app, kind),
            preview_src => format!("/templates/{}/preview.html?app={}&kind={}", t.id, app.slug(), kind.slug()),
            self_url => format!("/templates/{}", t.id),
        },
    )
    .await?;
    if error.is_some() {
        *res.status_mut() = axum::http::StatusCode::UNPROCESSABLE_ENTITY;
    }
    Ok(res)
}

pub async fn edit(
    State(state): State<AppState>,
    ctx: AuthCtx,
    headers: HeaderMap,
    Path(id): Path<String>,
    Query(q): Query<HashMap<String, String>>,
) -> AppResult {
    let t: CustomTemplate = state.repo.ws_get(&ctx.ws, &id).await?.ok_or(AppError::NotFound)?;
    edit_page(&state, &ctx, &headers, &t, &q, None, None).await
}

fn opt_part(s: Option<String>) -> Option<String> {
    s.filter(|v| !v.trim().is_empty())
}

pub async fn save(State(state): State<AppState>, Path(id): Path<String>, f: AuthForm) -> AppResult {
    let ctx = &f.ctx;
    ctx.require(Role::Operator)?;
    let t: CustomTemplate = state.repo.ws_get(&ctx.ws, &id).await?.ok_or(AppError::NotFound)?;
    let form = &f.form;
    let set = TemplateSet {
        subject: form.get("subject").unwrap_or_default().to_owned(),
        text: form.get("text").unwrap_or_default().to_owned(),
        markdown: opt_part(form.get("markdown").map(str::to_owned)),
        html: opt_part(form.get("html").map(str::to_owned)),
    };
    let name = util::truncate(&form.text_or("name"), 100);
    let q = HashMap::new();
    let empty = HeaderMap::new();
    if name.is_empty() || set.subject.trim().is_empty() || set.text.trim().is_empty() {
        return edit_page(&state, ctx, &empty, &t, &q, Some("Name, subject and text are required.".into()), Some(&set))
            .await;
    }
    if let Err(e) = templates::validate(&set) {
        return edit_page(&state, ctx, &empty, &t, &q, Some(e.to_string()), Some(&set)).await;
    }
    let updated = state
        .repo
        .ws_update::<CustomTemplate, _>(&ctx.ws, &id, |cur| {
            cur.map(|mut c| {
                if c.set != set {
                    c.history.push((c.updated_at, c.set.clone()));
                    if c.history.len() > HISTORY_LEN {
                        let excess = c.history.len() - HISTORY_LEN;
                        c.history.drain(..excess);
                    }
                    c.set = set.clone();
                }
                c.name = name.clone();
                c.updated_at = util::now();
                c
            })
        })
        .await?
        .ok_or(AppError::NotFound)?;
    state.repo.audit(&ctx.ws, ctx.uid(), "template.updated", &updated.name, &id).await;
    Ok(redirect_flash(&state, &format!("/templates/{id}"), "success", "Template saved."))
}

pub async fn restore(State(state): State<AppState>, Path(id): Path<String>, f: AuthForm) -> AppResult {
    let ctx = &f.ctx;
    ctx.require(Role::Operator)?;
    let idx: usize =
        f.form.text("idx").and_then(|v| v.parse().ok()).ok_or_else(|| AppError::BadRequest("Bad version.".into()))?;
    let mut found = false;
    let updated = state
        .repo
        .ws_update::<CustomTemplate, _>(&ctx.ws, &id, |cur| {
            let mut c = cur?;
            let (_, old) = c.history.get(idx)?.clone();
            found = true;
            c.history.push((c.updated_at, c.set.clone()));
            if c.history.len() > HISTORY_LEN {
                let excess = c.history.len() - HISTORY_LEN;
                c.history.drain(..excess);
            }
            c.set = old;
            c.updated_at = util::now();
            Some(c)
        })
        .await?;
    let Some(t) = updated.filter(|_| found) else { return Err(AppError::NotFound) };
    state.repo.audit(&ctx.ws, ctx.uid(), "template.restored", &t.name, &format!("version {idx}")).await;
    Ok(redirect_flash(&state, &format!("/templates/{id}"), "success", "Previous version restored."))
}

pub async fn delete(State(state): State<AppState>, Path(id): Path<String>, f: AuthForm) -> AppResult {
    let ctx = &f.ctx;
    ctx.require(Role::Operator)?;
    let t: CustomTemplate = state.repo.ws_get(&ctx.ws, &id).await?.ok_or(AppError::NotFound)?;
    let rules: Vec<Rule> = state.repo.ws_list(&ctx.ws).await?;
    if rules.iter().any(|r| r.template == TemplateRef::Custom(id.clone())) {
        return Ok(redirect_flash(
            &state,
            &format!("/templates/{id}"),
            "error",
            "This template is used by a rule; change the rule first.",
        ));
    }
    state.repo.ws_delete::<CustomTemplate>(&ctx.ws, &id).await?;
    state.repo.audit(&ctx.ws, ctx.uid(), "template.deleted", &t.name, &id).await;
    Ok(redirect_flash(&state, "/templates", "success", "Template deleted."))
}

/// Rendered HTML for the sandboxed preview iframe, with its own strict CSP.
fn preview_response(html: String) -> Response {
    let mut res = ui::html(html);
    let h = res.headers_mut();
    h.insert(header::CONTENT_SECURITY_POLICY, HeaderValue::from_static(PREVIEW_CSP));
    h.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("SAMEORIGIN"));
    res
}

fn preview_html(set: &TemplateSet, settings: &Settings, app: AppKind, kind: EventKind) -> String {
    let ev = templates::sample_event(app, kind);
    match templates::render(set, &ev, &render_ctx(settings)) {
        Ok(r) => r.html.unwrap_or_else(|| "<p>This template has no HTML part; email uses the text version.</p>".into()),
        Err(e) => format!("<p>Render error: {}</p>", templates::sanitize_html(&e.to_string(), false)),
    }
}

pub async fn preview_builtin(
    State(state): State<AppState>,
    ctx: AuthCtx,
    Path(key): Path<String>,
    Query(q): Query<HashMap<String, String>>,
) -> AppResult {
    let b = find_builtin(&key).ok_or(AppError::NotFound)?;
    let (app, kind) =
        preview_params(&q, b.app.unwrap_or(AppKind::Sonarr), b.kinds.first().copied().unwrap_or(EventKind::Test));
    let settings = state.repo.settings(&ctx.ws).await?;
    Ok(preview_response(preview_html(&b.set, &settings, app, kind)))
}

pub async fn preview_custom(
    State(state): State<AppState>,
    ctx: AuthCtx,
    Path(id): Path<String>,
    Query(q): Query<HashMap<String, String>>,
) -> AppResult {
    let t: CustomTemplate = state.repo.ws_get(&ctx.ws, &id).await?.ok_or(AppError::NotFound)?;
    let (app, kind) = preview_params(&q, AppKind::Sonarr, EventKind::Test);
    let settings = state.repo.settings(&ctx.ws).await?;
    Ok(preview_response(preview_html(&t.set, &settings, app, kind)))
}
