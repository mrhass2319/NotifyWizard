//! `/rules`: routing rules (builder, summaries and a scriptless "test rule").

use std::collections::HashMap;

use axum::extract::{Path, Query, State};
use axum::http::HeaderMap;
use minijinja::value::Serde;
use minijinja::{context, Value};
use shared_types::{AppKind, EventKind, Severity};

use crate::auth::{AuthCtx, AuthForm};
use crate::models::*;
use crate::routing::{self, FieldFilter, QuietHours, RuleExt, Throttle};
use crate::state::AppState;
use crate::ui::{self, redirect_flash};
use crate::util;
use crate::web::{AppError, AppResult};

const SEVERITIES: [Severity; 4] = [Severity::Info, Severity::Success, Severity::Warning, Severity::Failure];

/// Category used to group event kinds in the rule builder.
pub fn kind_category(k: EventKind) -> &'static str {
    use EventKind::*;
    match k {
        Grab
        | Imported
        | Upgraded
        | ImportComplete
        | Renamed
        | Retagged
        | DownloadAdded
        | DownloadCompleted
        | DownloadFailed
        | ImportFailed
        | ManualInteractionRequired
        | QueueStalled => "Downloads & imports",
        MediaAdded
        | MediaDeleted
        | FileDeleted
        | BookAdded
        | PodcastEpisodeDownloaded
        | SubtitleDownloaded
        | MissingDigest => "Library",
        RequestCreated | RequestApproved | RequestDeclined | RequestAvailable | RequestFailed | IssueReported
        | IssueResolved => "Requests & issues",
        HealthIssue | HealthRestored | ApplicationUpdate | IndexerDown | IndexerRecovered | BackupCompleted
        | BackupFailed | FeedFailed | SyncCompleted | SyncFailed => "Health & maintenance",
        ExtractionStarted | ExtractionComplete | ExtractionFailed => "Extraction",
        _ => "Other",
    }
}

const CATEGORIES: [&str; 6] =
    ["Downloads & imports", "Library", "Requests & issues", "Health & maintenance", "Extraction", "Other"];

fn grouped_kinds() -> Vec<Value> {
    let caps: Vec<(AppKind, Vec<EventKind>)> =
        AppKind::ALL.iter().map(|a| (*a, adapters::capabilities(*a).events)).collect();
    CATEGORIES
        .iter()
        .map(|cat| {
            let kinds: Vec<Value> = EventKind::ALL
                .iter()
                .filter(|k| kind_category(**k) == *cat)
                .map(|k| {
                    let apps: Vec<&str> =
                        caps.iter().filter(|(_, ev)| ev.contains(k)).map(|(a, _)| a.display_name()).collect();
                    let hint = match apps.len() {
                        0 => "Ingest only".to_string(),
                        n if n == caps.len() => "All apps".to_string(),
                        n if n > 4 => format!("{} +{}", apps[..4].join(", "), n - 4),
                        _ => apps.join(", "),
                    };
                    context! { slug => k.slug(), name => k.label(), hint => hint }
                })
                .collect();
            context! { name => *cat, kinds => kinds }
        })
        .collect()
}

struct Names {
    dests: Vec<(String, String)>,
    sources: Vec<(String, String)>,
    templates: Vec<(String, String)>,
}

impl Names {
    fn of(list: &[(String, String)], id: &str) -> String {
        list.iter().find(|(i, _)| i == id).map(|(_, n)| n.clone()).unwrap_or_else(|| "(deleted)".into())
    }
}

async fn names(state: &AppState, ctx: &AuthCtx) -> Result<(Names, Vec<Destination>, Vec<Source>), AppError> {
    let dests: Vec<Destination> = state.repo.ws_list(&ctx.ws).await?;
    let sources: Vec<Source> = state.repo.ws_list(&ctx.ws).await?;
    let templates: Vec<CustomTemplate> = state.repo.ws_list(&ctx.ws).await?;
    let n = Names {
        dests: dests.iter().map(|d| (d.id.clone(), d.name.clone())).collect(),
        sources: sources.iter().map(|d| (d.id.clone(), d.name.clone())).collect(),
        templates: templates.iter().map(|d| (d.id.clone(), d.name.clone())).collect(),
    };
    Ok((n, dests, sources))
}

fn describe_rule(r: &Rule, n: &Names) -> String {
    routing::describe(r, |id| Names::of(&n.sources, id), |id| Names::of(&n.dests, id))
}

pub async fn list(State(state): State<AppState>, ctx: AuthCtx, headers: HeaderMap) -> AppResult {
    let rules: Vec<Rule> = state.repo.ws_list(&ctx.ws).await?;
    let mut sorted: Vec<&Rule> = rules.iter().collect();
    routing::sort_rules(&mut sorted);
    let (n, _, sources) = names(&state, &ctx).await?;
    let rows: Vec<_> = sorted
        .iter()
        .map(|r| {
            let mut apps: Vec<AppKind> = r.apps.clone();
            for sid in &r.source_ids {
                if let Some(s) = sources.iter().find(|s| &s.id == sid) {
                    if !apps.contains(&s.app) {
                        apps.push(s.app);
                    }
                }
            }
            context! {
                id => &r.id, name => &r.name, enabled => r.enabled, min_severity => r.min_severity.slug(),
                order => r.ext.order,
                sentence => describe_rule(r, &n),
                apps => apps.iter().map(|a| context! { slug => a.slug(), name => a.display_name() }).collect::<Vec<_>>(),
                destinations => r.destination_ids.iter().map(|d| Names::of(&n.dests, d)).collect::<Vec<_>>(),
                template => match &r.template { TemplateRef::Builtin => "Built-in".to_string(), TemplateRef::Custom(id) => Names::of(&n.templates, id) },
                quiet => r.ext.quiet_hours.is_some(),
                throttled => r.ext.throttle.is_some(),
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
    contains: String,
    exclude: String,
    origins: Vec<String>,
    quiet_enabled: bool,
    quiet_start: String,
    quiet_end: String,
    quiet_offset: String,
    quiet_allow_failures: bool,
    throttle_max: String,
    throttle_window_min: String,
    order: String,
    field_filters: Vec<FieldFilter>,
}

/// Distinct metadata values for `field` across `sources` (connector-reported, bounded).
pub fn metadata_values(sources: &[&Source], field: &str) -> Vec<String> {
    let mut seen = std::collections::BTreeSet::new();
    let mut out: Vec<String> = Vec::new();
    for s in sources {
        let Some(m) = s.status.as_ref().and_then(|st| st.metadata.as_ref()) else { continue };
        for v in m.values_for(field) {
            if seen.insert(v.to_lowercase()) {
                out.push(v.clone());
            }
        }
    }
    out.sort_by_key(|v| v.to_lowercase());
    out.truncate(shared_types::SourceMetadata::MAX_VALUES);
    out
}

/// Field filter widgets: a multi-select of known values (from cached source
/// metadata) plus a free-text box for anything else.
fn filter_widgets(view: &RuleView, sources: &[Source]) -> Vec<Value> {
    let all: Vec<&Source> = sources.iter().collect();
    routing::filter_fields()
        .map(|(field, label)| {
            let options: Vec<(String, String)> = if field == "health_category" {
                shared_types::health_category::ALL.iter().map(|(v, l)| ((*v).to_owned(), (*l).to_owned())).collect()
            } else {
                metadata_values(&all, field).into_iter().map(|v| (v.clone(), v)).collect()
            };
            let selected: Vec<String> =
                view.field_filters.iter().filter(|f| f.field == field).flat_map(|f| f.values.clone()).collect();
            let (known, other): (Vec<String>, Vec<String>) =
                selected.into_iter().partition(|v| options.iter().any(|(o, _)| o.eq_ignore_ascii_case(v)));
            let opts: Vec<Value> = options
                .iter()
                .map(|(v, l)| {
                    let sel = known.iter().any(|k| k.eq_ignore_ascii_case(v));
                    context! { value => v, label => l, selected => sel }
                })
                .collect();
            context! {
                field => field, label => label, size => opts.len().clamp(2, 6),
                options => opts, other => other.join(", "), active => !known.is_empty() || !other.is_empty(),
            }
        })
        .collect()
}

fn parse_field_filters(form: &crate::auth::FormData) -> Result<Vec<FieldFilter>, &'static str> {
    let mut out = Vec::new();
    for (field, _) in routing::filter_fields() {
        let mut values: Vec<String> = Vec::new();
        let other = util::truncate(&form.text_or(&format!("ff_{field}_other")), 2500);
        for v in form.all(&format!("ff_{field}")).into_iter().chain(other.split(',').map(str::to_owned)) {
            let v = util::truncate(v.trim(), 100);
            if !v.is_empty() && !values.iter().any(|x| x.eq_ignore_ascii_case(&v)) {
                values.push(v);
            }
        }
        if values.len() > routing::MAX_FILTER_VALUES {
            return Err("Field filters: at most 50 values per field.");
        }
        if !values.is_empty() {
            out.push(FieldFilter { field: field.to_owned(), values });
        }
    }
    if out.len() > routing::MAX_FIELD_FILTERS {
        return Err("Too many field filters.");
    }
    Ok(out)
}

fn hhmm(min: u16) -> String {
    format!("{:02}:{:02}", min / 60, min % 60)
}

fn parse_hhmm(s: &str) -> Option<u16> {
    let (h, m) = s.trim().split_once(':')?;
    let (h, m): (u16, u16) = (h.parse().ok()?, m.get(..2).unwrap_or(m).parse().ok()?);
    (h < 24 && m < 60).then_some(h * 60 + m)
}

impl From<&Rule> for RuleView {
    fn from(r: &Rule) -> Self {
        let x = &r.ext;
        let q = x.quiet_hours.unwrap_or(QuietHours { start_min: 22 * 60, end_min: 7 * 60, ..Default::default() });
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
            contains: x.contains.join(", "),
            exclude: x.exclude.join(", "),
            origins: x.origins.iter().map(|o| routing::origin_slug(*o).to_owned()).collect(),
            quiet_enabled: x.quiet_hours.is_some(),
            quiet_start: hhmm(q.start_min),
            quiet_end: hhmm(q.end_min),
            quiet_offset: q.utc_offset_min.to_string(),
            quiet_allow_failures: q.allow_failures,
            throttle_max: x.throttle.map(|t| t.max.to_string()).unwrap_or_default(),
            throttle_window_min: x.throttle.map(|t| (t.window_secs / 60).to_string()).unwrap_or_default(),
            order: x.order.to_string(),
            field_filters: x.field_filters.clone(),
        }
    }
}

fn new_view() -> RuleView {
    RuleView {
        enabled: true,
        min_severity: "info".into(),
        template: "builtin".into(),
        quiet_start: "22:00".into(),
        quiet_end: "07:00".into(),
        quiet_offset: "0".into(),
        order: "0".into(),
        ..Default::default()
    }
}

/// Parameters of the "Test rule" panel (GET query on the edit page).
fn test_result(rule: &Rule, sources: &[Source], q: &HashMap<String, String>) -> Option<Value> {
    q.get("test")?;
    let app = q.get("app").and_then(|a| AppKind::from_slug(a)).or_else(|| rule.apps.first().copied());
    let app = app.unwrap_or(AppKind::Sonarr);
    let kind = q.get("kind").and_then(|k| EventKind::from_slug(k)).or_else(|| rule.kinds.first().copied());
    let kind = kind.unwrap_or(EventKind::Imported);
    let mut ev = templates::sample_event(app, kind);
    ev.source_id = q
        .get("source")
        .filter(|s| sources.iter().any(|x| &x.id == *s))
        .cloned()
        .unwrap_or_else(|| "sample-source".into());
    if let Some(s) = q.get("severity").and_then(|s| Severity::from_slug(s)) {
        ev.severity = s;
    }
    if let Some(o) = q.get("origin").and_then(|o| routing::origin_from_slug(o)) {
        ev.origin = o;
    }
    if let Some(t) = q.get("title").map(|t| t.trim()).filter(|t| !t.is_empty()) {
        ev.title = util::truncate(t, 200);
    }
    let checks = routing::explain(rule, &ev, util::now());
    let matched = checks.iter().all(|c| c.passed);
    Some(context! {
        matched => matched, checks => Serde(checks),
        app => app.slug(), kind => kind.slug(), severity => ev.severity.slug(), origin => routing::origin_slug(ev.origin),
        source => q.get("source").cloned().unwrap_or_default(), title => ev.title, summary => ev.summary,
    })
}

async fn form_page(
    state: &AppState,
    ctx: &AuthCtx,
    headers: &HeaderMap,
    view: RuleView,
    error: Option<String>,
    sentence: Option<String>,
    test: Option<Value>,
) -> AppResult {
    let dests: Vec<Destination> = state.repo.ws_list(&ctx.ws).await?;
    let sources: Vec<Source> = state.repo.ws_list(&ctx.ws).await?;
    let templates: Vec<CustomTemplate> = state.repo.ws_list(&ctx.ws).await?;
    let widgets = filter_widgets(&view, &sources);
    let filters_open = !view.field_filters.is_empty();
    let mut res = ui::page(
        state,
        ctx,
        headers,
        "rule_form.html",
        "rules",
        context! {
            rule => Serde(view), error => &error, sentence => sentence, test => test,
            destinations => dests.iter().map(|d| context! { id => &d.id, name => &d.name, kind => d.kind.kind_slug(), enabled => d.enabled }).collect::<Vec<_>>(),
            sources => sources.iter().map(|s| context! { id => &s.id, name => &s.name, app => s.app.display_name(), app_slug => s.app.slug() }).collect::<Vec<_>>(),
            apps => AppKind::ALL.iter().map(|a| context! { slug => a.slug(), name => a.display_name() }).collect::<Vec<_>>(),
            kinds => EventKind::ALL.iter().map(|k| context! { slug => k.slug(), name => k.label() }).collect::<Vec<_>>(),
            kind_groups => grouped_kinds(),
            origins => routing::ORIGINS.iter().map(|o| context! { slug => routing::origin_slug(*o), name => routing::origin_label(*o) }).collect::<Vec<_>>(),
            severities => SEVERITIES.iter().map(|s| s.slug()).collect::<Vec<_>>(),
            templates => templates.iter().map(|t| context! { id => &t.id, name => &t.name }).collect::<Vec<_>>(),
            field_filters => widgets, filters_open => filters_open,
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
    form_page(&state, &ctx, &headers, new_view(), None, None, None).await
}

pub async fn edit(
    State(state): State<AppState>,
    ctx: AuthCtx,
    headers: HeaderMap,
    Path(id): Path<String>,
    Query(q): Query<HashMap<String, String>>,
) -> AppResult {
    let r: Rule = state.repo.ws_get(&ctx.ws, &id).await?.ok_or(AppError::NotFound)?;
    let (n, _, sources) = names(&state, &ctx).await?;
    let test = test_result(&r, &sources, &q);
    form_page(&state, &ctx, &headers, RuleView::from(&r), None, Some(describe_rule(&r, &n)), test).await
}

fn parse_ext(view: &RuleView) -> Result<RuleExt, &'static str> {
    let mut origins = Vec::new();
    for o in &view.origins {
        match routing::origin_from_slug(o) {
            Some(o) if !origins.contains(&o) => origins.push(o),
            Some(_) => {}
            None => return Err("Unknown origin."),
        }
    }
    let quiet_hours = if view.quiet_enabled {
        let start = parse_hhmm(&view.quiet_start).ok_or("Quiet hours: start must be HH:MM.")?;
        let end = parse_hhmm(&view.quiet_end).ok_or("Quiet hours: end must be HH:MM.")?;
        let offset: i16 = view.quiet_offset.trim().parse().map_err(|_| "Quiet hours: invalid UTC offset.")?;
        if !(-720..=840).contains(&offset) {
            return Err("Quiet hours: UTC offset must be between -720 and 840 minutes.");
        }
        if start == end {
            return Err("Quiet hours: start and end must differ.");
        }
        Some(QuietHours {
            start_min: start,
            end_min: end,
            utc_offset_min: offset,
            allow_failures: view.quiet_allow_failures,
        })
    } else {
        None
    };
    let throttle = match (view.throttle_max.trim(), view.throttle_window_min.trim()) {
        ("", _) => None,
        (max, win) => {
            let max: u32 = max.parse().map_err(|_| "Throttle: maximum must be a number.")?;
            let win: u32 =
                if win.is_empty() { 60 } else { win.parse().map_err(|_| "Throttle: window must be a number.")? };
            let window_secs = win.saturating_mul(60);
            if max == 0 || max > routing::MAX_THROTTLE_COUNT {
                return Err("Throttle: maximum must be between 1 and 10000.");
            }
            if window_secs == 0 || window_secs > routing::MAX_THROTTLE_WINDOW_SECS {
                return Err("Throttle: window must be between 1 minute and 7 days.");
            }
            Some(Throttle { max, window_secs })
        }
    };
    let order: i32 = match view.order.trim() {
        "" => 0,
        o => o.parse().map_err(|_| "Order must be a whole number.")?,
    };
    if !(-1000..=1000).contains(&order) {
        return Err("Order must be between -1000 and 1000.");
    }
    Ok(RuleExt {
        contains: routing::normalize_keywords(&view.contains),
        exclude: routing::normalize_keywords(&view.exclude),
        origins,
        quiet_hours,
        throttle,
        order,
        field_filters: view.field_filters.clone(),
    })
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
        contains: util::truncate(&form.text_or("contains"), 2500),
        exclude: util::truncate(&form.text_or("exclude"), 2500),
        origins: form.all("origins"),
        quiet_enabled: form.checked("quiet_enabled"),
        quiet_start: util::truncate(&form.text_or("quiet_start"), 8),
        quiet_end: util::truncate(&form.text_or("quiet_end"), 8),
        quiet_offset: util::truncate(&form.text("quiet_offset").unwrap_or_else(|| "0".into()), 8),
        quiet_allow_failures: form.checked("quiet_allow_failures"),
        throttle_max: util::truncate(&form.text_or("throttle_max"), 8),
        throttle_window_min: util::truncate(&form.text_or("throttle_window_min"), 8),
        order: util::truncate(&form.text_or("order"), 8),
        field_filters: Vec::new(),
    };
    let mut view = view;
    let filters = parse_field_filters(form);
    if let Ok(f) = &filters {
        view.field_filters = f.clone();
    }
    let empty = HeaderMap::new();
    macro_rules! fail {
        ($msg:expr) => {
            return form_page(state, ctx, &empty, view.clone(), Some($msg.to_string()), None, None).await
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
    if let Err(e) = filters {
        fail!(e);
    }
    let ext = match parse_ext(&view) {
        Ok(x) => x,
        Err(e) => fail!(e),
    };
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
        ext,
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hhmm_roundtrip_and_validation() {
        assert_eq!(parse_hhmm("07:30"), Some(450));
        assert_eq!(parse_hhmm("23:59"), Some(1439));
        assert_eq!(parse_hhmm("24:00"), None);
        assert_eq!(parse_hhmm("7"), None);
        assert_eq!(hhmm(450), "07:30");
    }

    #[test]
    fn every_kind_has_a_listed_category() {
        for k in EventKind::ALL {
            assert!(CATEGORIES.contains(&kind_category(k)));
        }
    }

    #[test]
    fn parse_ext_validates() {
        let mut v = new_view();
        v.throttle_max = "5".into();
        v.throttle_window_min = "10".into();
        v.quiet_enabled = true;
        v.quiet_offset = "120".into();
        v.origins = vec!["poll".into(), "poll".into()];
        v.contains = "Foo, bar".into();
        let x = parse_ext(&v).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(x.throttle, Some(Throttle { max: 5, window_secs: 600 }));
        assert_eq!(x.origins.len(), 1);
        assert_eq!(x.contains, vec!["foo", "bar"]);
        assert_eq!(x.quiet_hours.map(|q| q.utc_offset_min), Some(120));
        v.quiet_offset = "9999".into();
        assert!(parse_ext(&v).is_err());
        v.quiet_offset = "0".into();
        v.throttle_max = "0".into();
        assert!(parse_ext(&v).is_err());
        v.throttle_max = String::new();
        v.origins = vec!["bogus".into()];
        assert!(parse_ext(&v).is_err());
    }
}
