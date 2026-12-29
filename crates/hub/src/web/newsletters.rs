//! `/newsletters`: scheduled digests built from connector reports.

use axum::extract::{Path, State};
use axum::http::{header, HeaderMap, HeaderValue};
use axum::response::Response;
use minijinja::value::Serde;
use minijinja::{context, Value};
use shared_types::{AppKind, NewsletterDetail, NewsletterSection};
use templates::{NewsletterContext, RenderContext};

use crate::auth::{AuthCtx, AuthForm, FormData};
use crate::models::*;
use crate::newsletter::{
    self as nl, Frequency, Newsletter, NewsletterRun, NewsletterSource, NewsletterTemplate, Schedule,
};
use crate::repo::WorkspaceId;
use crate::security::PREVIEW_CSP;
use crate::state::AppState;
use crate::ui::{self, redirect_flash};
use crate::util;
use crate::web::{AppError, AppResult};

const MAX_FIELD: usize = 512;

fn preview_response(html: String) -> Response {
    let mut res = ui::html(html);
    let h = res.headers_mut();
    h.insert(header::CONTENT_SECURITY_POLICY, HeaderValue::from_static(PREVIEW_CSP));
    h.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("SAMEORIGIN"));
    res
}

fn esc(s: &str) -> String {
    s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;")
}

fn message_html(msg: &str) -> String {
    format!("<!doctype html><html><body><p>{}</p></body></html>", esc(msg))
}

fn local_time(n: &Newsletter, at: chrono::DateTime<chrono::Utc>) -> String {
    match nl::parse_tz(&n.schedule.timezone) {
        Some(tz) => format!("{} {}", tz.local(at).format("%a %d %b %Y %H:%M"), tz.abbreviation(at)),
        None => at.format("%a %d %b %Y %H:%M UTC").to_string(),
    }
}

// ---- list ----------------------------------------------------------------------

pub async fn list(State(state): State<AppState>, ctx: AuthCtx, headers: HeaderMap) -> AppResult {
    let mut items: Vec<Newsletter> = state.repo.ws_list(&ctx.ws).await?;
    items.sort_by_key(|a| a.name.to_lowercase());
    let sources: Vec<Source> = state.repo.ws_list(&ctx.ws).await?;
    let now = util::now();
    let mut cards = Vec::new();
    for n in &items {
        let last = nl::list_runs(&state.repo, &ctx.ws, &n.id).await?.into_iter().next();
        let apps: Vec<_> = n
            .sources
            .iter()
            .filter(|s| s.enabled)
            .filter_map(|s| sources.iter().find(|x| x.id == s.source_id))
            .map(|s| context! { name => &s.name, slug => s.app.slug() })
            .collect();
        cards.push(context! {
            id => &n.id, name => &n.name, enabled => n.enabled, title => &n.title,
            schedule => n.schedule.describe(),
            next_run => n.enabled.then(|| nl::next_run(n, now).map(|t| local_time(n, t))).flatten(),
            last_status => last.as_ref().map(|r| r.status.slug()),
            last_level => last.as_ref().map(|r| r.status.level()),
            last_at => last.as_ref().map(|r| Serde(r.created_at)),
            last_key => last.as_ref().map(|r| r.period_key.clone()),
            apps => apps,
            destinations => n.destination_ids.len() + usize::from(n.resend_audience.is_some()),
        });
    }
    let eligible = sources.iter().filter(|s| s.app.supports_newsletter()).count();
    ui::page(
        &state,
        &ctx,
        &headers,
        "newsletters.html",
        "newsletters",
        context! { newsletters => cards, eligible => eligible, supported_apps => newsletter_apps() },
    )
    .await
}

// ---- form ----------------------------------------------------------------------

fn default_newsletter() -> Newsletter {
    let now = util::now();
    Newsletter {
        id: String::new(),
        name: String::new(),
        enabled: true,
        title: "What's new".into(),
        intro: String::new(),
        footer: String::new(),
        schedule: Schedule::default(),
        sources: Vec::new(),
        details: vec![NewsletterDetail::Poster, NewsletterDetail::Overview, NewsletterDetail::Year],
        lookahead_days: 7,
        template: NewsletterTemplate::default(),
        destination_ids: Vec::new(),
        resend_audience: None,
        skip_if_empty: true,
        last_period_key: None,
        created_at: now,
        updated_at: now,
    }
}

fn field(form: &FormData, key: &str, max: usize) -> Result<String, String> {
    let v = form.get(key).unwrap_or_default().trim().to_owned();
    if v.chars().count() > max {
        return Err(format!("\"{key}\" is too long (max {max} characters)."));
    }
    Ok(v)
}

fn num<T: std::str::FromStr>(form: &FormData, key: &str, default: T) -> Result<T, String> {
    match form.text(key) {
        None => Ok(default),
        Some(v) => v.parse().map_err(|_| format!("\"{key}\" must be a number.")),
    }
}

/// Build a newsletter from the submitted form. Always returns the parsed
/// values (for re-rendering) plus the first syntax error, if any.
fn parse_form(form: &FormData, base: &Newsletter, sources: &[Source]) -> (Newsletter, Option<String>) {
    let mut n = base.clone();
    let mut err: Option<String> = None;
    let mut note = |r: Result<(), String>| {
        if let Err(e) = r {
            err.get_or_insert(e);
        }
    };
    note(field(form, "name", 100).map(|v| n.name = v));
    note(field(form, "title", nl::MAX_TITLE).map(|v| n.title = v));
    note(field(form, "intro", nl::MAX_INTRO).map(|v| n.intro = v));
    note(field(form, "footer", nl::MAX_FOOTER).map(|v| n.footer = v));
    n.enabled = form.checked("enabled");
    n.skip_if_empty = form.checked("skip_if_empty");
    match Frequency::from_slug(&form.text_or("frequency")) {
        Some(f) => n.schedule.frequency = f,
        None => note(Err("Choose a frequency.".into())),
    }
    note(num(form, "weekday", 0u8).map(|v| n.schedule.weekday = v));
    note(num(form, "day_of_month", 1u8).map(|v| n.schedule.day_of_month = v));
    note(num(form, "hour", 18u8).map(|v| n.schedule.hour = v));
    note(num(form, "minute", 0u8).map(|v| n.schedule.minute = v));
    note(num(form, "lookahead_days", 7u32).map(|v| n.lookahead_days = v));
    note(field(form, "timezone", 64).map(|v| n.schedule.timezone = if v.is_empty() { "UTC".into() } else { v }));
    n.details =
        NewsletterDetail::ALL.into_iter().filter(|d| form.all("detail").iter().any(|v| *v == d.slug())).collect();
    match NewsletterTemplate::from_form_value(&form.text_or("template")) {
        Some(t) => n.template = t,
        None => note(Err("Choose a template.".into())),
    }
    n.destination_ids = form.all("destination").iter().filter(|v| !v.is_empty()).map(|v| v.to_string()).collect();
    n.destination_ids.sort();
    n.destination_ids.dedup();
    let aud_dest = form.text_or("audience_destination");
    // Manual id wins over the API picker; `audience_id` is the pre-segment field name.
    let pick = |keys: &[&str]| keys.iter().find_map(|k| form.text(k)).map(|v| util::truncate(&v, 120));
    let segment = pick(&["segment_manual", "segment_id", "audience_id"]);
    let topic = pick(&["topic_manual", "topic_id"]);
    n.resend_audience = match (aud_dest.is_empty(), segment) {
        (true, None) => None,
        (false, Some(segment_id)) => Some(nl::ResendAudience { destination_id: aud_dest, segment_id, topic_id: topic }),
        _ => {
            note(Err("For a Resend broadcast choose the sending destination and a segment.".into()));
            None
        }
    };
    let mut out = Vec::new();
    for s in sources.iter().filter(|s| s.app.supports_newsletter()) {
        let p = |k: &str| format!("src_{}_{k}", s.id);
        let enabled = form.checked(&p("enabled"));
        let wanted = form.all(&p("section"));
        let sections: Vec<NewsletterSection> = NewsletterSection::for_app(s.app)
            .iter()
            .copied()
            .filter(|x| wanted.iter().any(|w| *w == x.slug()))
            .collect();
        let mut raw_cats = form.get(&p("categories")).unwrap_or_default().to_owned();
        for pick in form.all(&p("category_pick")) {
            raw_cats.push_str(", ");
            raw_cats.push_str(&pick.replace(',', " "));
        }
        let categories = if raw_cats.len() > 4 * MAX_FIELD {
            note(Err(format!("Categories for {} are too long.", s.name)));
            Vec::new()
        } else {
            match nl::parse_categories(&raw_cats) {
                Ok(c) => c,
                Err(e) => {
                    note(Err(format!("{}: {e}", s.name)));
                    Vec::new()
                }
            }
        };
        let max_items = match num(form, &p("max_items"), 10u32) {
            Ok(v) => v,
            Err(e) => {
                note(Err(e));
                10
            }
        };
        if enabled || !sections.is_empty() || !categories.is_empty() {
            out.push(NewsletterSource { source_id: s.id.clone(), enabled, sections, categories, max_items });
        }
    }
    n.sources = out;
    (n, err)
}

/// Genres, libraries, tags and download categories the connector discovered for `s`.
fn category_suggestions(s: &Source) -> Vec<String> {
    let Some(m) = s.status.as_ref().and_then(|st| st.metadata.as_ref()) else { return Vec::new() };
    let mut out: Vec<String> = Vec::new();
    for v in m.genres.iter().chain(&m.libraries).chain(&m.categories).chain(&m.tags) {
        if !v.contains(',') && !out.iter().any(|o| o.eq_ignore_ascii_case(v)) {
            out.push(v.clone());
        }
    }
    out.sort_by_key(|v| v.to_lowercase());
    out.truncate(shared_types::SourceMetadata::MAX_VALUES);
    out
}

async fn form_page(
    state: &AppState,
    ctx: &AuthCtx,
    headers: &HeaderMap,
    n: &Newsletter,
    error: Option<String>,
) -> AppResult {
    let mut sources: Vec<Source> = state.repo.ws_list(&ctx.ws).await?;
    sources.retain(|s| s.app.supports_newsletter());
    sources.sort_by_key(|a| a.name.to_lowercase());
    let groups: Vec<_> = sources
        .iter()
        .map(|s| {
            let cfg = n.sources.iter().find(|x| x.source_id == s.id);
            let sections: Vec<_> = NewsletterSection::for_app(s.app)
                .iter()
                .enumerate()
                .map(|(i, sec)| {
                    // Unconfigured apps start with their primary ("recently added") section ticked.
                    let checked = cfg.map_or(i == 0, |c| c.sections.contains(sec));
                    context! { slug => sec.slug(), label => sec.label(), checked => checked }
                })
                .collect();
            let chosen: Vec<String> = cfg.map(|c| c.categories.clone()).unwrap_or_default();
            let known = category_suggestions(s);
            let picks: Vec<_> = known
                .iter()
                .map(|v| context! { value => v, checked => chosen.iter().any(|c| c.eq_ignore_ascii_case(v)) })
                .collect();
            let other: Vec<&String> =
                chosen.iter().filter(|c| !known.iter().any(|k| k.eq_ignore_ascii_case(c))).collect();
            context! {
                id => &s.id, name => &s.name, app => s.app.display_name(), slug => s.app.slug(),
                source_enabled => s.enabled,
                enabled => cfg.map(|c| c.enabled).unwrap_or(false),
                sections => sections,
                category_picks => picks,
                categories => other.iter().map(|c| c.as_str()).collect::<Vec<_>>().join(", "),
                max_items => cfg.map(|c| c.max_items).unwrap_or(10),
            }
        })
        .collect();
    let details: Vec<_> = NewsletterDetail::ALL
        .iter()
        .map(|d| {
            let slug = d.slug();
            let label = {
                let mut c = slug.replace('_', " ");
                if let Some(f) = c.get(0..1) {
                    c = f.to_uppercase() + c.get(1..).unwrap_or_default();
                }
                c
            };
            context! { slug => slug, label => label, checked => n.details.contains(d) }
        })
        .collect();
    let mut tpl = Vec::new();
    for b in templates::newsletter_builtins() {
        let v = NewsletterTemplate::Builtin(b.key.clone()).form_value();
        tpl.push(context! { value => v, name => b.name, group => "Built-in" });
    }
    let customs: Vec<CustomTemplate> = state.repo.ws_list(&ctx.ws).await?;
    for c in customs.iter().filter(|c| c.based_on_key.starts_with("newsletter.")) {
        tpl.push(context! { value => NewsletterTemplate::Custom(c.id.clone()).form_value(), name => &c.name, group => "Custom" });
    }
    let current_tpl = n.template.form_value();
    if !tpl
        .iter()
        .any(|t| t.get_attr("value").ok().and_then(|v| v.as_str().map(str::to_owned)) == Some(current_tpl.clone()))
    {
        tpl.push(context! { value => current_tpl.clone(), name => current_tpl.clone(), group => "Current" });
    }
    let mut dests: Vec<Destination> = state.repo.ws_list(&ctx.ws).await?;
    dests.sort_by_key(|a| a.name.to_lowercase());
    let dest_rows: Vec<_> = dests
        .iter()
        .map(|d| {
            let fmt = match d.kind {
                DestinationKind::Resend { .. } => "HTML email",
                DestinationKind::Apprise { .. } => "Markdown / text",
            };
            context! {
                id => &d.id, name => &d.name, kind => d.kind.kind_slug(), format => fmt, enabled => d.enabled,
                checked => n.destination_ids.contains(&d.id),
            }
        })
        .collect();
    let resend: Vec<_> = dests
        .iter()
        .filter(|d| matches!(d.kind, DestinationKind::Resend { .. }))
        .map(|d| context! { id => &d.id, name => &d.name })
        .collect();
    let resend_api = if resend.is_empty() {
        crate::web::resend::picker_context(None, false)
    } else {
        let settings = state.repo.settings(&ctx.ws).await?;
        let acc = crate::resend_api::account(&state.delivery, &ctx.ws, &settings).await;
        crate::web::resend::picker_context(acc.as_deref(), settings.resend_api_key.is_some())
    };
    let runs = if n.id.is_empty() { Vec::new() } else { nl::list_runs(&state.repo, &ctx.ws, &n.id).await? };
    let run_rows: Vec<_> = runs.iter().map(run_row).collect();
    let frequencies: Vec<_> =
        Frequency::ALL.iter().map(|f| context! { slug => f.slug(), label => f.label() }).collect();
    let weekdays: Vec<_> = nl::WEEKDAYS.iter().enumerate().map(|(i, d)| context! { value => i, label => *d }).collect();
    let timezones = nl::timezone_names();
    let next =
        if n.id.is_empty() || !n.enabled { None } else { nl::next_run(n, util::now()).map(|t| local_time(n, t)) };
    let mut res = ui::page(
        state,
        ctx,
        headers,
        "newsletter_form.html",
        "newsletters",
        context! {
            n => context! {
                id => &n.id, name => &n.name, enabled => n.enabled, title => &n.title, intro => &n.intro, footer => &n.footer,
                frequency => n.schedule.frequency.slug(), weekday => n.schedule.weekday,
                day_of_month => n.schedule.day_of_month, hour => n.schedule.hour, minute => n.schedule.minute,
                timezone => &n.schedule.timezone, lookahead_days => n.lookahead_days, skip_if_empty => n.skip_if_empty,
                template => current_tpl, schedule => n.schedule.describe(),
                audience_destination => n.resend_audience.as_ref().map(|a| a.destination_id.clone()),
                segment_id => n.resend_audience.as_ref().map(|a| a.segment_id.clone()),
                topic_id => n.resend_audience.as_ref().and_then(|a| a.topic_id.clone()),
            },
            source_groups => groups, details => details, templates => tpl, destinations => dest_rows, resend => resend,
            resend_api => resend_api,
            runs => run_rows, frequencies => frequencies, weekdays => weekdays, timezones => timezones,
            next_run => next, error => &error,
        },
    )
    .await?;
    if error.is_some() {
        *res.status_mut() = axum::http::StatusCode::UNPROCESSABLE_ENTITY;
    }
    Ok(res)
}

fn run_row(r: &NewsletterRun) -> Value {
    let reported = r.sources.iter().filter(|s| s.state == nl::JobState::Reported).count();
    context! {
        id => &r.id, period_key => &r.period_key, status => r.status.slug(), level => r.status.level(),
        manual => r.manual, created_at => Serde(r.created_at), sent_at => Serde(r.sent_at), items => r.total_items,
        sources => r.sources.len(), reported => reported, error => &r.error,
    }
}

pub async fn new_page(State(state): State<AppState>, ctx: AuthCtx, headers: HeaderMap) -> AppResult {
    ctx.require(Role::Operator)?;
    form_page(&state, &ctx, &headers, &default_newsletter(), None).await
}

pub async fn edit_page(
    State(state): State<AppState>,
    ctx: AuthCtx,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> AppResult {
    let n: Newsletter = state.repo.ws_get(&ctx.ws, &id).await?.ok_or(AppError::NotFound)?;
    form_page(&state, &ctx, &headers, &n, None).await
}

async fn save(state: &AppState, f: &AuthForm, existing: Option<Newsletter>) -> AppResult {
    let ctx = &f.ctx;
    let sources: Vec<Source> = state.repo.ws_list(&ctx.ws).await?;
    let base = existing.clone().unwrap_or_else(default_newsletter);
    let (mut n, err) = parse_form(&f.form, &base, &sources);
    let empty = HeaderMap::new();
    if let Some(e) = err {
        return form_page(state, ctx, &empty, &n, Some(e)).await;
    }
    if let Err(e) = nl::validate(&state.repo, &ctx.ws, &n).await {
        return form_page(state, ctx, &empty, &n, Some(e)).await;
    }
    let now = util::now();
    let is_new = existing.is_none();
    if is_new {
        n.id = util::new_id();
        n.created_at = now;
    }
    n.updated_at = now;
    if is_new {
        // Do not send a period that started before the newsletter existed.
        n.last_period_key = None;
    }
    state.repo.ws_put(&ctx.ws, &n.id, &n).await?;
    let action = if is_new { "newsletter.created" } else { "newsletter.updated" };
    state.repo.audit(&ctx.ws, ctx.uid(), action, &n.name, &n.schedule.describe()).await;
    Ok(redirect_flash(
        state,
        &format!("/newsletters/{}", n.id),
        "success",
        &format!("Newsletter \"{}\" saved.", n.name),
    ))
}

pub async fn create(State(state): State<AppState>, f: AuthForm) -> AppResult {
    f.ctx.require(Role::Operator)?;
    save(&state, &f, None).await
}

pub async fn update(State(state): State<AppState>, Path(id): Path<String>, f: AuthForm) -> AppResult {
    f.ctx.require(Role::Operator)?;
    let existing: Newsletter = state.repo.ws_get(&f.ctx.ws, &id).await?.ok_or(AppError::NotFound)?;
    save(&state, &f, Some(existing)).await
}

pub async fn delete(State(state): State<AppState>, Path(id): Path<String>, f: AuthForm) -> AppResult {
    let ctx = &f.ctx;
    ctx.require(Role::Operator)?;
    let n: Newsletter = state.repo.ws_get(&ctx.ws, &id).await?.ok_or(AppError::NotFound)?;
    state.repo.ws_delete::<Newsletter>(&ctx.ws, &id).await?;
    nl::delete_all_runs(&state.repo, &ctx.ws, &id).await?;
    state.repo.audit(&ctx.ws, ctx.uid(), "newsletter.deleted", &n.name, &id).await;
    Ok(redirect_flash(&state, "/newsletters", "success", &format!("Newsletter \"{}\" deleted.", n.name)))
}

pub async fn send_now(State(state): State<AppState>, Path(id): Path<String>, f: AuthForm) -> AppResult {
    let ctx = &f.ctx;
    ctx.require(Role::Operator)?;
    let n: Newsletter = state.repo.ws_get(&ctx.ws, &id).await?.ok_or(AppError::NotFound)?;
    if let Err(e) = nl::validate(&state.repo, &ctx.ws, &n).await {
        return Ok(redirect_flash(&state, &format!("/newsletters/{id}"), "error", &e));
    }
    if n.destination_ids.is_empty() && n.resend_audience.is_none() {
        return Ok(redirect_flash(&state, &format!("/newsletters/{id}"), "error", "Choose a destination first."));
    }
    let run = nl::start_manual_run(&state.delivery, &ctx.ws, &n).await?;
    state.repo.audit(&ctx.ws, ctx.uid(), "newsletter.send_now", &n.name, &run.period_key).await;
    Ok(redirect_flash(
        &state,
        &format!("/newsletters/{id}/runs/{}", run.period_key),
        "success",
        "Run started: connectors report within a minute or two, then the newsletter is rendered and sent.",
    ))
}

// ---- preview -------------------------------------------------------------------

/// Sample data limited to the configured sections (falls back to the full sample).
pub fn sample_context(n: &Newsletter, sources: &[Source]) -> NewsletterContext {
    let sample = templates::sample_newsletter();
    let mut sections = Vec::new();
    for ns in n.sources.iter().filter(|s| s.enabled) {
        let Some(src) = sources.iter().find(|s| s.id == ns.source_id) else { continue };
        for sec in &ns.sections {
            let slug = sec.slug();
            let found = sample
                .sections
                .iter()
                .find(|s| s.section == slug && s.app == Some(src.app))
                .or_else(|| sample.sections.iter().find(|s| s.section == slug));
            let items = found.map(|s| s.items.clone()).unwrap_or_default();
            let max = ns.max_items as usize;
            let total = found.map(|s| s.total).unwrap_or(0).max(items.len() as u32);
            let shown: Vec<_> = items.into_iter().take(max.max(1)).collect();
            if !shown.is_empty() {
                sections.push(nl::section_view(src.app, &src.name, *sec, shown, total));
            }
        }
    }
    let mut ctx = sample;
    if !sections.is_empty() {
        ctx.sections = sections;
    }
    ctx.total_items = ctx.sections.iter().map(|s| s.items.len() as u32).sum();
    ctx.title = if n.title.is_empty() { ctx.title } else { n.title.clone() };
    ctx.intro = n.intro.clone();
    ctx.footer = n.footer.clone();
    ctx.details = n.details.iter().map(|d| d.slug()).collect();
    let until = util::now();
    ctx.period_label = nl::period_label(&n.schedule, nl::lookback(n.schedule.frequency, until), until);
    ctx
}

async fn preview_for(state: &AppState, ws: &WorkspaceId, n: &Newsletter) -> String {
    let sources: Vec<Source> = state.repo.ws_list(ws).await.unwrap_or_default();
    let mut nctx = None;
    if !n.id.is_empty() {
        if let Ok(runs) = nl::list_runs(&state.repo, ws, &n.id).await {
            if let Some(run) = runs.iter().find(|r| !r.reports.is_empty()) {
                let c = nl::build_context(n, run);
                if c.total_items > 0 {
                    nctx = Some(c);
                }
            }
        }
    }
    let nctx = nctx.unwrap_or_else(|| sample_context(n, &sources));
    let Some(set) = nl::template_set(&state.repo, ws, &n.template).await else {
        return message_html("The selected newsletter template was not found.");
    };
    let brand = state.repo.settings(ws).await.map(|s| s.brand).unwrap_or_default();
    let rctx = RenderContext { brand, allow_sensitive: false, allow_remote_images: false, source_name: n.name.clone() };
    match templates::render_newsletter(&set, &nctx, &rctx) {
        Ok(r) => {
            r.html.unwrap_or_else(|| format!("<!doctype html><html><body><pre>{}</pre></body></html>", esc(&r.text)))
        }
        Err(e) => message_html(&format!("Render error: {e}")),
    }
}

pub async fn preview_saved(
    State(state): State<AppState>,
    ctx: AuthCtx,
    Path(id): Path<String>,
) -> Result<Response, AppError> {
    let n: Newsletter = state.repo.ws_get(&ctx.ws, &id).await?.ok_or(AppError::NotFound)?;
    Ok(preview_response(preview_for(&state, &ctx.ws, &n).await))
}

/// Preview unsaved form values (form posted into the preview iframe).
pub async fn preview_form(State(state): State<AppState>, f: AuthForm) -> Result<Response, AppError> {
    let ctx = &f.ctx;
    let sources: Vec<Source> = state.repo.ws_list(&ctx.ws).await?;
    let id = f.form.text_or("id");
    let base = match state.repo.ws_get::<Newsletter>(&ctx.ws, &id).await {
        Ok(Some(n)) if !id.is_empty() => n,
        _ => default_newsletter(),
    };
    let (n, err) = parse_form(&f.form, &base, &sources);
    if let Some(e) = err {
        return Ok(preview_response(message_html(&e)));
    }
    Ok(preview_response(preview_for(&state, &ctx.ws, &n).await))
}

// ---- runs ----------------------------------------------------------------------

pub async fn run_page(
    State(state): State<AppState>,
    ctx: AuthCtx,
    headers: HeaderMap,
    Path((id, key)): Path<(String, String)>,
) -> AppResult {
    let n: Newsletter = state.repo.ws_get(&ctx.ws, &id).await?.ok_or(AppError::NotFound)?;
    let run = nl::get_run(&state.repo, &ctx.ws, &id, &key).await?.ok_or(AppError::NotFound)?;
    let dests: Vec<Destination> = state.repo.ws_list(&ctx.ws).await?;
    let sources: Vec<_> = run
        .sources
        .iter()
        .map(|s| {
            let state_slug = match s.state {
                nl::JobState::Pending => "pending",
                nl::JobState::Reported => "ok",
                nl::JobState::Failed => "failed",
                nl::JobState::TimedOut => "stale",
            };
            let label = match s.state {
                nl::JobState::Pending => "waiting",
                nl::JobState::Reported => "reported",
                nl::JobState::Failed => "failed",
                nl::JobState::TimedOut => "timed out",
            };
            context! {
                name => &s.source_name, app => s.app.display_name(), slug => s.app.slug(),
                state => state_slug, label => label, items => s.items, error => &s.error, reported_at => Serde(s.reported_at),
            }
        })
        .collect();
    let deliveries: Vec<_> = run
        .deliveries
        .iter()
        .map(|d| {
            let name = dests.iter().find(|x| x.id == d.destination_id).map(|x| x.name.clone());
            context! { name => name.unwrap_or_else(|| "(deleted)".into()), day => &d.day, id => &d.delivery_id }
        })
        .collect();
    let summary = run_row(&run);
    ui::page(
        &state,
        &ctx,
        &headers,
        "newsletter_run.html",
        "newsletters",
        context! {
            n => context! { id => n.id, name => n.name },
            run => summary, since => Serde(run.since), until => Serde(run.until), sources => sources, deliveries => deliveries,
            notes => run.notes, broadcast_id => run.broadcast_id,
            subject => run.rendered.as_ref().map(|r| r.subject.clone()),
            has_render => run.rendered.is_some(),
            text => run.rendered.as_ref().map(|r| r.text.clone()),
            key => run.period_key,
        },
    )
    .await
}

pub async fn run_preview(
    State(state): State<AppState>,
    ctx: AuthCtx,
    Path((id, key)): Path<(String, String)>,
) -> Result<Response, AppError> {
    let run = nl::get_run(&state.repo, &ctx.ws, &id, &key).await?.ok_or(AppError::NotFound)?;
    let html = match run.rendered {
        Some(r) => {
            r.html.unwrap_or_else(|| format!("<!doctype html><html><body><pre>{}</pre></body></html>", esc(&r.text)))
        }
        None => message_html("This run has not been rendered (yet)."),
    };
    Ok(preview_response(html))
}

/// Apps with newsletter support (for the empty state).
pub fn newsletter_apps() -> Vec<&'static str> {
    AppKind::ALL.iter().filter(|a| a.supports_newsletter()).map(|a| a.display_name()).collect()
}
