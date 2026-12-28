//! `/rules`: routing rules.

use axum::extract::{Path, State};
use axum::http::HeaderMap;
use minijinja::context;
use shared_types::{AppKind, EventKind, Severity};

use crate::auth::{AuthCtx, AuthForm};
use crate::models::*;
use crate::state::AppState;
use crate::ui::{self, redirect_flash};
use crate::util;
use crate::web::{AppError, AppResult};

const SEVERITIES: [Severity; 4] = [Severity::Info, Severity::Success, Severity::Warning, Severity::Failure];

pub async fn list(State(state): State<AppState>, ctx: AuthCtx, headers: HeaderMap) -> AppResult {
    let mut rules: Vec<Rule> = state.repo.ws_list(&ctx.ws).await?;
    rules.sort_by(|a, b| a.name.cmp(&b.name).then_with(|| a.id.cmp(&b.id)));
    let dests: Vec<Destination> = state.repo.ws_list(&ctx.ws).await?;
    let sources: Vec<Source> = state.repo.ws_list(&ctx.ws).await?;
    let templates: Vec<CustomTemplate> = state.repo.ws_list(&ctx.ws).await?;
    let name_of = |id: &str, list: &[(String, String)]| {
        list.iter().find(|(i, _)| i == id).map(|(_, n)| n.clone()).unwrap_or_else(|| "(deleted)".into())
    };
    let dn: Vec<(String, String)> = dests.iter().map(|d| (d.id.clone(), d.name.clone())).collect();
    let sn: Vec<(String, String)> = sources.iter().map(|d| (d.id.clone(), d.name.clone())).collect();
    let tn: Vec<(String, String)> = templates.iter().map(|d| (d.id.clone(), d.name.clone())).collect();
    let rows: Vec<_> = rules
        .iter()
        .map(|r| {
            context! {
                id => r.id, name => r.name, enabled => r.enabled, min_severity => r.min_severity.slug(),
                sources => r.source_ids.iter().map(|s| name_of(s, &sn)).collect::<Vec<_>>(),
                apps => r.apps.iter().map(|a| a.display_name()).collect::<Vec<_>>(),
                kinds => r.kinds.iter().map(|k| k.label()).collect::<Vec<_>>(),
                destinations => r.destination_ids.iter().map(|d| name_of(d, &dn)).collect::<Vec<_>>(),
                template => match &r.template { TemplateRef::Builtin => "Built-in".to_string(), TemplateRef::Custom(id) => name_of(id, &tn) },
            }
        })
        .collect();
    ui::page(&state, &ctx, &headers, "rules.html", "rules", context! { rules => rows }).await
}

#[derive(Default, Clone, serde::Serialize)]
struct RuleView {
    id: Option<String>,
    name: String,
    enabled: bool,
    source_ids: Vec<String>,
    apps: Vec<String>,
    kinds: Vec<String>,
    min_severity: String,
    destination_ids: Vec<String>,
    template: String,
}

impl From<&Rule> for RuleView {
    fn from(r: &Rule) -> Self {
        Self {
            id: Some(r.id.clone()),
            name: r.name.clone(),
            enabled: r.enabled,
            source_ids: r.source_ids.clone(),
            apps: r.apps.iter().map(|a| a.slug().to_owned()).collect(),
            kinds: r.kinds.iter().map(|k| k.slug()).collect(),
            min_severity: r.min_severity.slug().into(),
            destination_ids: r.destination_ids.clone(),
            template: match &r.template {
                TemplateRef::Builtin => "builtin".into(),
                TemplateRef::Custom(id) => id.clone(),
            },
        }
    }
}

async fn form_page(
    state: &AppState,
    ctx: &AuthCtx,
    headers: &HeaderMap,
    view: RuleView,
    error: Option<String>,
) -> AppResult {
    let dests: Vec<Destination> = state.repo.ws_list(&ctx.ws).await?;
    let sources: Vec<Source> = state.repo.ws_list(&ctx.ws).await?;
    let templates: Vec<CustomTemplate> = state.repo.ws_list(&ctx.ws).await?;
    let mut res = ui::page(
        state,
        ctx,
        headers,
        "rule_form.html",
        "rules",
        context! {
            rule => view, error => error,
            destinations => dests.iter().map(|d| context! { id => d.id, name => d.name, kind => d.kind.kind_slug(), enabled => d.enabled }).collect::<Vec<_>>(),
            sources => sources.iter().map(|s| context! { id => s.id, name => s.name, app => s.app.display_name() }).collect::<Vec<_>>(),
            apps => AppKind::ALL.iter().map(|a| context! { slug => a.slug(), name => a.display_name() }).collect::<Vec<_>>(),
            kinds => EventKind::ALL.iter().map(|k| context! { slug => k.slug(), name => k.label() }).collect::<Vec<_>>(),
            severities => SEVERITIES.iter().map(|s| s.slug()).collect::<Vec<_>>(),
            templates => templates.iter().map(|t| context! { id => t.id, name => t.name }).collect::<Vec<_>>(),
        },
    )
    .await?;
    if error.is_some() {
        *res.status_mut() = axum::http::StatusCode::UNPROCESSABLE_ENTITY;
    }
    Ok(res)
}

pub async fn new_form(State(state): State<AppState>, ctx: AuthCtx, headers: HeaderMap) -> AppResult {
    ctx.require(Role::Operator)?;
    let view =
        RuleView { enabled: true, min_severity: "info".into(), template: "builtin".into(), ..Default::default() };
    form_page(&state, &ctx, &headers, view, None).await
}

pub async fn edit(
    State(state): State<AppState>,
    ctx: AuthCtx,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> AppResult {
    let r: Rule = state.repo.ws_get(&ctx.ws, &id).await?.ok_or(AppError::NotFound)?;
    form_page(&state, &ctx, &headers, RuleView::from(&r), None).await
}

async fn save(state: &AppState, f: &AuthForm, existing: Option<Rule>) -> AppResult {
    let ctx = &f.ctx;
    let form = &f.form;
    let view = RuleView {
        id: existing.as_ref().map(|r| r.id.clone()),
        name: util::truncate(&form.text_or("name"), 100),
        enabled: form.checked("enabled"),
        source_ids: form.all("source_ids"),
        apps: form.all("apps"),
        kinds: form.all("kinds"),
        min_severity: form.text_or("min_severity"),
        destination_ids: form.all("destination_ids"),
        template: form.text("template").unwrap_or_else(|| "builtin".into()),
    };
    let empty = HeaderMap::new();
    macro_rules! fail {
        ($msg:expr) => {
            return form_page(state, ctx, &empty, view.clone(), Some($msg.to_string())).await
        };
    }
    if view.name.is_empty() {
        fail!("Name is required.");
    }
    let Some(min_severity) = Severity::from_slug(&view.min_severity) else { fail!("Choose a minimum severity.") };
    let mut apps = Vec::new();
    for a in &view.apps {
        match AppKind::from_slug(a) {
            Some(a) => apps.push(a),
            None => fail!("Unknown application."),
        }
    }
    let mut kinds = Vec::new();
    for k in &view.kinds {
        match EventKind::from_slug(k) {
            Some(k) => kinds.push(k),
            None => fail!("Unknown event kind."),
        }
    }
    // Only ids that exist in this workspace may be referenced.
    let dests: Vec<Destination> = state.repo.ws_list(&ctx.ws).await?;
    let sources: Vec<Source> = state.repo.ws_list(&ctx.ws).await?;
    if view.destination_ids.is_empty() {
        fail!("Choose at least one destination.");
    }
    if !view.destination_ids.iter().all(|id| dests.iter().any(|d| &d.id == id)) {
        fail!("Unknown destination.");
    }
    if !view.source_ids.iter().all(|id| sources.iter().any(|s| &s.id == id)) {
        fail!("Unknown source.");
    }
    let template = if view.template == "builtin" {
        TemplateRef::Builtin
    } else {
        match state.repo.ws_get::<CustomTemplate>(&ctx.ws, &view.template).await? {
            Some(t) => TemplateRef::Custom(t.id),
            None => fail!("Unknown template."),
        }
    };
    let rule = Rule {
        id: existing.as_ref().map(|r| r.id.clone()).unwrap_or_else(util::new_id),
        name: view.name.clone(),
        enabled: view.enabled,
        source_ids: view.source_ids.clone(),
        apps,
        kinds,
        min_severity,
        destination_ids: view.destination_ids.clone(),
        template,
    };
    state.repo.ws_put(&ctx.ws, &rule.id, &rule).await?;
    let action = if existing.is_some() { "rule.updated" } else { "rule.created" };
    state.repo.audit(&ctx.ws, ctx.uid(), action, &rule.name, &rule.id).await;
    Ok(redirect_flash(state, "/rules", "success", &format!("Rule \"{}\" saved.", rule.name)))
}

pub async fn create(State(state): State<AppState>, f: AuthForm) -> AppResult {
    f.ctx.require(Role::Operator)?;
    save(&state, &f, None).await
}

pub async fn update(State(state): State<AppState>, Path(id): Path<String>, f: AuthForm) -> AppResult {
    f.ctx.require(Role::Operator)?;
    let r: Rule = state.repo.ws_get(&f.ctx.ws, &id).await?.ok_or(AppError::NotFound)?;
    save(&state, &f, Some(r)).await
}

pub async fn delete(State(state): State<AppState>, Path(id): Path<String>, f: AuthForm) -> AppResult {
    let ctx = &f.ctx;
    ctx.require(Role::Operator)?;
    let r: Rule = state.repo.ws_get(&ctx.ws, &id).await?.ok_or(AppError::NotFound)?;
    state.repo.ws_delete::<Rule>(&ctx.ws, &id).await?;
    state.repo.audit(&ctx.ws, ctx.uid(), "rule.deleted", &r.name, &id).await;
    Ok(redirect_flash(&state, "/rules", "success", &format!("Rule \"{}\" deleted.", r.name)))
}
