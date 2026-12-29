//! `/templates`: built-in catalog, custom templates, scriptless editor with
//! live (form-submitted) previews, variable palette, history and diffs.

use std::collections::{BTreeMap, HashMap};

use axum::extract::{Path, Query, State};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::Response;
use minijinja::value::Serde;
use minijinja::{context, Value};
use shared_types::{AppKind, EventKind};
use templates::{fields, BuiltinTemplate, RenderContext, Rendered, TemplateError, TemplateSet};

use crate::auth::{AuthCtx, AuthForm};
use crate::models::*;
use crate::security::PREVIEW_CSP;
use crate::state::AppState;
use crate::ui::{self, redirect_flash};
use crate::util;
use crate::web::{AppError, AppResult};

pub const HISTORY_LEN: usize = 10;
/// Max lines per side fed to the LCS diff (after trimming common ends).
const MAX_DIFF_LINES: usize = 800;
const PARTS: [&str; 4] = ["subject", "text", "markdown", "html"];

fn is_newsletter_key(key: &str) -> bool {
    key.starts_with("newsletter.")
}

/// Built-in event templates, editor presets and newsletter templates.
fn all_builtins() -> Vec<BuiltinTemplate> {
    let mut v = templates::builtin_catalog();
    v.extend(templates::style_presets());
    v.extend(templates::newsletter_builtins());
    v
}

fn find_builtin(key: &str) -> Option<BuiltinTemplate> {
    all_builtins().into_iter().find(|b| b.key == key)
}

/// Preview selection: sample app/event and light/dark email.
#[derive(Clone, Copy)]
struct PreviewOpts {
    app: AppKind,
    kind: EventKind,
    dark: bool,
}

impl PreviewOpts {
    fn from(get: impl Fn(&str) -> Option<String>, app: AppKind, kind: EventKind) -> Self {
        PreviewOpts {
            app: get("app").and_then(|a| AppKind::from_slug(&a)).unwrap_or(app),
            kind: get("kind").and_then(|k| EventKind::from_slug(&k)).unwrap_or(kind),
            dark: get("theme").as_deref() == Some("dark"),
        }
    }
    fn query(&self) -> String {
        format!("app={}&kind={}&theme={}", self.app.slug(), self.kind.slug(), if self.dark { "dark" } else { "light" })
    }
}

fn defaults_for(b: Option<&BuiltinTemplate>) -> (AppKind, EventKind) {
    (
        b.and_then(|b| b.app).unwrap_or(AppKind::Sonarr),
        b.and_then(|b| b.kinds.first().copied()).unwrap_or(EventKind::Imported),
    )
}

fn render_ctx(settings: &Settings) -> RenderContext {
    RenderContext {
        brand: settings.brand.clone(),
        allow_sensitive: false,
        allow_remote_images: false,
        source_name: "Preview source".into(),
    }
}

fn render_set(
    set: &TemplateSet,
    newsletter: bool,
    settings: &Settings,
    o: PreviewOpts,
) -> Result<Rendered, TemplateError> {
    if newsletter {
        templates::render_newsletter(set, &templates::sample_newsletter(), &render_ctx(settings))
    } else {
        templates::render(set, &templates::sample_event(o.app, o.kind), &render_ctx(settings))
    }
}

/// Line number from a MiniJinja message such as `… (in text:3)`.
pub(crate) fn error_line(msg: &str) -> Option<usize> {
    let start = msg.rfind("(in ")?;
    let rest = &msg[start + 4..];
    let inner = &rest[..rest.find(')')?];
    inner.rsplit_once(':')?.1.trim().parse().ok()
}

fn error_part(e: &TemplateError) -> &'static str {
    match e {
        TemplateError::Syntax { part, .. } | TemplateError::Render { part, .. } | TemplateError::TooLarge { part } => {
            part
        }
    }
}

fn error_view(e: &TemplateError) -> Value {
    let message = match e {
        TemplateError::Syntax { message, .. } | TemplateError::Render { message, .. } => message.clone(),
        TemplateError::TooLarge { .. } => format!("too large (max {} KiB)", templates::MAX_TEMPLATE_LEN / 1024),
    };
    let part = error_part(e);
    context! { part => part, line => error_line(&message), message => message, full => e.to_string() }
}

fn part_src<'a>(set: &'a TemplateSet, part: &str) -> &'a str {
    match part {
        "subject" => &set.subject,
        "text" => &set.text,
        "markdown" => set.markdown.as_deref().unwrap_or(""),
        _ => set.html.as_deref().unwrap_or(""),
    }
}

/// Per-part line/char counts shown under each editor.
fn part_stats(set: &TemplateSet) -> Value {
    let m: BTreeMap<&str, Value> = PARTS
        .iter()
        .map(|p| {
            let s = part_src(set, p);
            (*p, context! { lines => s.lines().count().max(1), chars => s.len() })
        })
        .collect();
    Value::from(m)
}

// ---- variable palette ----

fn app_fields(app: AppKind) -> &'static [&'static str] {
    match app {
        AppKind::Sonarr => fields::SONARR,
        AppKind::Radarr => fields::RADARR,
        AppKind::Lidarr => fields::LIDARR,
        AppKind::Prowlarr => fields::PROWLARR,
        AppKind::WhisparrV2 | AppKind::WhisparrEros => fields::WHISPARR,
        AppKind::BookOrbit => fields::BOOK_ORBIT,
        AppKind::Audiobookshelf => fields::AUDIOBOOKSHELF,
        AppKind::Shelfmark => fields::SHELFMARK,
        AppKind::Seerr | AppKind::Ombi => fields::REQUESTS,
        AppKind::Bazarr => fields::BAZARR,
        AppKind::Unpackerr => fields::UNPACKERR,
        AppKind::Recyclarr => fields::RECYCLARR,
        AppKind::Qbittorrent => fields::QBITTORRENT,
        AppKind::Slskd => fields::SLSKD,
        AppKind::Jdownloader => fields::JDOWNLOADER,
        AppKind::Questarr => fields::QUESTARR,
        _ => &[],
    }
}

const EVENT_VARS: &[(&str, &str)] = &[
    ("event.title", "Title (redacted for sensitive events)"),
    ("event.summary", "One-line summary"),
    ("event.kind_label", "Event name, e.g. Imported"),
    ("event.kind", "Event slug"),
    ("event.severity", "info, success, warning or failure"),
    ("event.app_name", "App display name"),
    ("event.app", "App slug"),
    ("event.source_name", "Your source's name"),
    ("event.occurred_at", "RFC 3339 timestamp"),
    ("event.sensitive", "true for sensitive events"),
    ("event.redacted", "true when details are hidden"),
    ("brand", "Workspace brand name"),
    ("images", "true if remote images are allowed"),
];

const NEWSLETTER_VARS: &[(&str, &str)] = &[
    ("newsletter.title", "Newsletter title"),
    ("newsletter.intro", "Intro text"),
    ("newsletter.period_label", "e.g. Week of 3 – 9 March"),
    ("newsletter.total_items", "Number of items"),
    ("newsletter.sections", "List of sections (loop)"),
    ("newsletter.footer", "Footer text"),
    ("newsletter.show.poster", "Show posters? (also overview, genres, rating, year, runtime, network, quality, link)"),
    ("newsletter.unsubscribe_url", "Unsubscribe link, if any"),
    ("brand", "Workspace brand name"),
];

const SECTION_VARS: &[(&str, &str)] = &[
    ("section.label", "Section heading"),
    ("section.app_name", "App name"),
    ("section.source_name", "Source name"),
    ("section.color", "Brand colour"),
    ("section.on_color", "Text colour on brand colour"),
    ("section.icon_url", "App icon URL"),
    ("section.monogram", "Monogram fallback"),
    ("section.items", "Items (loop)"),
    ("section.total", "Total items"),
    ("section.more", "Items not shown"),
];

const ITEM_VARS: &[&str] = &[
    "title",
    "subtitle",
    "year",
    "overview",
    "genres",
    "rating",
    "runtime_minutes",
    "network",
    "quality",
    "poster_url",
    "link",
    "date",
];

const FILTERS: &[(&str, &str)] = &[
    ("{{ event.title|truncate(80) }}", "Cut to N characters"),
    ("{{ event.app_name|upper }}", "Upper case (also lower)"),
    ("{{ event.fields.quality|default(\"unknown\") }}", "Fallback for missing values"),
    ("{{ event.fields.items|join(\", \") }}", "Join a list"),
    ("{{ event.fields.size_bytes|filesizeformat }}", "1.2 GB"),
    ("{{ event.occurred_at|datetimeformat }}", "Readable date"),
    ("{{ event.severity|severity_color }}", "Hex colour for a severity"),
];

const SNIPPETS: &[(&str, &str)] = &[
    ("If a field is present", "{% if event.fields.quality %}Quality: {{ event.fields.quality }}{% endif %}"),
    ("If / else", "{% if event.severity == \"failure\" %}⚠️ {% else %}✅ {% endif %}{{ event.title }}"),
    ("Loop over a list", "{% for item in event.fields.items %}\n- {{ item }}\n{% endfor %}"),
    ("Loop with index", "{% for item in event.fields.items %}{{ loop.index }}. {{ item }}\n{% endfor %}"),
    ("Newsletter sections", "{% for section in newsletter.sections %}\n## {{ section.label }}\n{% for item in section.items %}- {{ item.title }}{% if item.year %} ({{ item.year }}){% endif %}\n{% endfor %}{% endfor %}"),
];

fn sample_str(v: &serde_json::Value) -> String {
    let s = match v {
        serde_json::Value::String(s) => s.clone(),
        other => other.to_string(),
    };
    util::truncate(&s, 48)
}

type VarList = Vec<(String, String)>;

/// Variables for the editor palette, grouped by namespace (`event`, `event.fields`, …)
/// into `<details>` sections, so no page reload is needed to browse them.
fn palette(newsletter: bool, o: PreviewOpts) -> Vec<Value> {
    let mut groups: Vec<Value> = Vec::new();
    let mut push = |ns: &str, title: String, items: Vec<(String, String)>| {
        if items.is_empty() {
            return;
        }
        let open = groups.len() < 2;
        let vars: Vec<Value> = items
            .into_iter()
            .map(|(code, hint)| context! { code => format!("{{{{ {code} }}}}"), name => code, hint => hint })
            .collect();
        groups.push(context! { ns => ns, title => title, vars => vars, open => open });
    };
    let split = |vars: &[(&str, &str)], prefix: &str| -> (VarList, VarList) {
        vars.iter().map(|(c, h)| ((*c).to_owned(), (*h).to_owned())).partition(|(c, _)| c.starts_with(prefix))
    };
    if newsletter {
        let (nl, workspace) = split(NEWSLETTER_VARS, "newsletter.");
        push("newsletter", "Newsletter".into(), nl);
        push(
            "section",
            "Inside {% for section in newsletter.sections %}".into(),
            SECTION_VARS.iter().map(|(c, h)| ((*c).into(), (*h).into())).collect(),
        );
        push(
            "item",
            "Inside {% for item in section.items %}".into(),
            ITEM_VARS.iter().map(|c| (format!("item.{c}"), String::new())).collect(),
        );
        push("workspace", "Workspace".into(), workspace);
    } else {
        let (event, workspace) = split(EVENT_VARS, "event.");
        push("event", "Event".into(), event);
        let ev = templates::sample_event(o.app, o.kind);
        let sample: Vec<(String, String)> =
            ev.fields.iter().map(|(k, v)| (format!("event.fields.{k}"), format!("e.g. {}", sample_str(v)))).collect();
        push("event.fields", format!("In this sample ({} · {})", o.app.display_name(), o.kind.label()), sample);
        let mut more: Vec<&str> = app_fields(o.app).iter().chain(fields::GENERIC).copied().collect();
        more.sort_unstable();
        more.dedup();
        let other: Vec<(String, String)> = more
            .into_iter()
            .filter(|k| !ev.fields.contains_key(*k))
            .map(|k| (format!("event.fields.{k}"), "May be present for other events".into()))
            .collect();
        push("event.fields", format!("Other {} fields", o.app.display_name()), other);
        push("workspace", "Workspace".into(), workspace);
    }
    groups
}

fn filters_and_snippets() -> Value {
    context! {
        filters => FILTERS.iter().map(|(c, h)| context! { code => *c, hint => *h }).collect::<Vec<_>>(),
        snippets => SNIPPETS.iter().map(|(n, c)| context! { name => *n, code => *c }).collect::<Vec<_>>(),
    }
}

fn selectors(o: PreviewOpts) -> Value {
    context! {
        app => o.app.slug(), kind => o.kind.slug(), dark => o.dark,
        app_name => o.app.display_name(), kind_name => o.kind.label(),
        apps => AppKind::ALL.iter().map(|a| context! { slug => a.slug(), name => a.display_name() }).collect::<Vec<_>>(),
        kinds => EventKind::ALL.iter().map(|k| context! { slug => k.slug(), name => k.label() }).collect::<Vec<_>>(),
    }
}

// ---- line diff ----

/// Simple LCS line diff: `(op, line)` with op `ctx`, `add` or `del`.
/// `None` when the changed region is too large to diff.
pub(crate) fn line_diff(old: &str, new: &str) -> Option<Vec<(&'static str, String)>> {
    let a: Vec<&str> = old.lines().collect();
    let b: Vec<&str> = new.lines().collect();
    let prefix = a.iter().zip(&b).take_while(|(x, y)| x == y).count();
    let suffix = a[prefix..].iter().rev().zip(b[prefix..].iter().rev()).take_while(|(x, y)| x == y).count();
    let (am, bm) = (&a[prefix..a.len() - suffix], &b[prefix..b.len() - suffix]);
    if am.len() > MAX_DIFF_LINES || bm.len() > MAX_DIFF_LINES {
        return None;
    }
    let (n, m) = (am.len(), bm.len());
    let mut t = vec![0u32; (n + 1) * (m + 1)];
    for i in (0..n).rev() {
        for j in (0..m).rev() {
            t[i * (m + 1) + j] = if am[i] == bm[j] {
                t[(i + 1) * (m + 1) + j + 1] + 1
            } else {
                t[(i + 1) * (m + 1) + j].max(t[i * (m + 1) + j + 1])
            };
        }
    }
    let mut out: Vec<(&'static str, String)> = a[..prefix].iter().map(|l| ("ctx", (*l).to_owned())).collect();
    let (mut i, mut j) = (0, 0);
    while i < n && j < m {
        if am[i] == bm[j] {
            out.push(("ctx", am[i].to_owned()));
            i += 1;
            j += 1;
        } else if t[(i + 1) * (m + 1) + j] >= t[i * (m + 1) + j + 1] {
            out.push(("del", am[i].to_owned()));
            i += 1;
        } else {
            out.push(("add", bm[j].to_owned()));
            j += 1;
        }
    }
    out.extend(am[i..].iter().map(|l| ("del", (*l).to_owned())));
    out.extend(bm[j..].iter().map(|l| ("add", (*l).to_owned())));
    out.extend(a[a.len() - suffix..].iter().map(|l| ("ctx", (*l).to_owned())));
    Some(out)
}

fn diff_view(old: &TemplateSet, new: &TemplateSet) -> Vec<Value> {
    PARTS
        .iter()
        .map(|p| {
            let (a, b) = (part_src(old, p), part_src(new, p));
            if a == b {
                return context! { part => *p, changed => false };
            }
            match line_diff(a, b) {
                Some(lines) => context! {
                    part => *p, changed => true,
                    lines => lines.into_iter().map(|(op, text)| context! { op => op, text => text }).collect::<Vec<_>>(),
                },
                None => context! { part => *p, changed => true, too_large => true },
            }
        })
        .collect()
}

// ---- list ----

fn builtin_card(b: &BuiltinTemplate) -> Value {
    let kinds: Vec<String> = b.kinds.iter().map(|k| k.label()).collect();
    let all_kinds = kinds.len() >= EventKind::ALL.len();
    context! {
        key => &b.key, name => &b.name,
        app => b.app.map(|a| a.display_name()).unwrap_or("All apps"), slug => b.app.map(|a| a.slug()),
        kinds => if all_kinds { Vec::new() } else { kinds },
    }
}

pub async fn list(
    State(state): State<AppState>,
    ctx: AuthCtx,
    headers: HeaderMap,
    Query(q): Query<HashMap<String, String>>,
) -> AppResult {
    let query = q.get("q").map(|s| util::truncate(s.trim(), 100)).unwrap_or_default();
    let needle = query.to_lowercase();
    let hit = |b: &BuiltinTemplate| {
        needle.is_empty()
            || b.name.to_lowercase().contains(&needle)
            || b.key.to_lowercase().contains(&needle)
            || b.app.is_some_and(|a| a.display_name().to_lowercase().contains(&needle))
            || b.kinds.iter().any(|k| k.label().to_lowercase().contains(&needle))
    };

    let mut by_app: BTreeMap<usize, (Option<AppKind>, Vec<Value>)> = BTreeMap::new();
    let mut builtin_count = 0;
    for b in templates::builtin_catalog().iter().filter(|b| hit(b)) {
        builtin_count += 1;
        let pos = b.app.and_then(|a| AppKind::ALL.iter().position(|x| *x == a)).unwrap_or(usize::MAX);
        by_app.entry(pos).or_insert_with(|| (b.app, Vec::new())).1.push(builtin_card(b));
    }
    let groups: Vec<Value> = by_app
        .into_values()
        .map(|(app, items)| {
            context! {
                name => app.map(|a| a.display_name()).unwrap_or("All apps (generic)"),
                slug => app.map(|a| a.slug()), count => items.len(), items => items,
            }
        })
        .collect();
    let presets: Vec<Value> = templates::style_presets().iter().filter(|b| hit(b)).map(builtin_card).collect();
    let newsletters: Vec<Value> =
        templates::newsletter_builtins().iter().filter(|b| hit(b)).map(builtin_card).collect();

    let rules: Vec<Rule> = state.repo.ws_list(&ctx.ws).await?;
    let mut custom: Vec<CustomTemplate> = state.repo.ws_list(&ctx.ws).await?;
    custom.sort_by_key(|t| t.name.to_lowercase());
    let builtins = all_builtins();
    let custom: Vec<_> = custom
        .iter()
        .filter(|t| {
            needle.is_empty()
                || t.name.to_lowercase().contains(&needle)
                || t.based_on_key.to_lowercase().contains(&needle)
        })
        .map(|t| {
            let base = builtins.iter().find(|b| b.key == t.based_on_key);
            let used = rules.iter().filter(|r| r.template == TemplateRef::Custom(t.id.clone())).count();
            context! {
                id => &t.id, name => &t.name, based_on => &t.based_on_key, base_name => base.map(|b| b.name.clone()),
                slug => base.and_then(|b| b.app).map(|a| a.slug()), newsletter => is_newsletter_key(&t.based_on_key),
                updated_at => Serde(&t.updated_at), used => used, versions => t.history.len(),
            }
        })
        .collect();
    ui::page(
        &state,
        &ctx,
        &headers,
        "templates.html",
        "templates",
        context! {
            q => query, custom => custom, groups => groups, presets => presets, newsletters => newsletters,
            builtin_count => builtin_count,
        },
    )
    .await
}

// ---- built-in view ----

pub async fn view_builtin(
    State(state): State<AppState>,
    ctx: AuthCtx,
    headers: HeaderMap,
    Path(key): Path<String>,
    Query(q): Query<HashMap<String, String>>,
) -> AppResult {
    let b = find_builtin(&key).ok_or(AppError::NotFound)?;
    let (app, kind) = defaults_for(Some(&b));
    let o = PreviewOpts::from(|k| q.get(k).cloned(), app, kind);
    let newsletter = is_newsletter_key(&b.key);
    let settings = state.repo.settings(&ctx.ws).await?;
    let rendered = render_set(&b.set, newsletter, &settings, o);
    ui::page(
        &state,
        &ctx,
        &headers,
        "template_edit.html",
        "templates",
        context! {
            builtin => true, key => b.key.clone(), name => b.name, set => Serde(&b.set), newsletter => newsletter,
            app_slug => b.app.map(|a| a.slug()),
            rendered => Serde(rendered.as_ref().ok()), render_error => rendered.as_ref().err().map(error_view),
            stats => part_stats(&b.set), sel => selectors(o), active_tab => "subject",
            preview_src => format!("/templates/builtin/{}/preview.html?{}", b.key, o.query()),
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

// ---- custom editor ----

struct EditState<'a> {
    error: Option<Value>,
    error_part: Option<&'static str>,
    draft: Option<&'a TemplateSet>,
    notice: Option<String>,
}

async fn edit_page(
    state: &AppState,
    ctx: &AuthCtx,
    headers: &HeaderMap,
    t: &CustomTemplate,
    q: &HashMap<String, String>,
    es: EditState<'_>,
) -> AppResult {
    let base = find_builtin(&t.based_on_key);
    let newsletter = is_newsletter_key(&t.based_on_key);
    let (app, kind) = defaults_for(base.as_ref());
    let o = PreviewOpts::from(|k| q.get(k).cloned(), app, kind);

    // "Start from" presets: load into the editor without saving.
    let mut notice = es.notice;
    let preset = q.get("preset").and_then(|k| find_builtin(k)).filter(|p| is_newsletter_key(&p.key) == newsletter);
    if let Some(p) = &preset {
        notice = Some(format!("Loaded “{}” into the editor. Nothing is saved until you click Save.", p.name));
    }
    let set = es.draft.or(preset.as_ref().map(|p| &p.set)).unwrap_or(&t.set);

    let presets: Vec<Value> = if newsletter {
        templates::newsletter_builtins()
    } else {
        let mut v = templates::style_presets();
        if let Some(b) = &base {
            v.insert(0, b.clone());
        }
        v
    }
    .iter()
    .map(|p| context! { key => &p.key, name => &p.name, original => p.key == t.based_on_key })
    .collect();

    let history: Vec<_> = t
        .history
        .iter()
        .enumerate()
        .rev()
        .map(|(i, (at, s))| context! { idx => i, at => Serde(at), subject => &s.subject })
        .collect();
    let diff_idx = q.get("diff").and_then(|d| d.parse::<usize>().ok());
    let diff = diff_idx
        .and_then(|i| t.history.get(i).map(|(at, old)| (i, at, old)))
        .map(|(i, at, old)| context! { idx => i, at => Serde(at), parts => diff_view(old, &t.set) });

    let active_tab = es.error_part.or_else(|| q.get("tab").and_then(|t| PARTS.iter().find(|p| *p == t).copied()));
    let status = if es.error.is_some() { StatusCode::UNPROCESSABLE_ENTITY } else { StatusCode::OK };
    let mut res = ui::page(
        state,
        ctx,
        headers,
        "template_edit.html",
        "templates",
        context! {
            builtin => false, id => &t.id, name => &t.name, based_on => &t.based_on_key, newsletter => newsletter,
            base_name => base.as_ref().map(|b| b.name.clone()), app_slug => base.as_ref().and_then(|b| b.app).map(|a| a.slug()),
            set => Serde(set), stats => part_stats(set), error => es.error, notice => notice, unsaved => es.draft.is_some() || preset.is_some(),
            active_tab => active_tab.unwrap_or("subject"),
            history => history, diff => diff, presets => presets,
            palette => palette(newsletter, o), lib => filters_and_snippets(),
            max_len => templates::MAX_TEMPLATE_LEN,
            sel => selectors(o),
            preview_src => format!("/templates/{}/preview.html?{}", t.id, o.query()),
            self_url => format!("/templates/{}", t.id),
        },
    )
    .await?;
    *res.status_mut() = status;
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
    edit_page(&state, &ctx, &headers, &t, &q, EditState { error: None, error_part: None, draft: None, notice: None })
        .await
}

fn opt_part(s: Option<&str>) -> Option<String> {
    s.filter(|v| !v.trim().is_empty()).map(str::to_owned)
}

fn form_set(form: &crate::auth::FormData) -> TemplateSet {
    TemplateSet {
        subject: form.get("subject").unwrap_or_default().to_owned(),
        text: form.get("text").unwrap_or_default().to_owned(),
        markdown: opt_part(form.get("markdown")),
        html: opt_part(form.get("html")),
    }
}

/// Keep preview selection across a failed save.
fn form_query(form: &crate::auth::FormData) -> HashMap<String, String> {
    ["app", "kind", "theme", "tab"]
        .iter()
        .filter_map(|k| form.get(k).map(|v| ((*k).to_owned(), v.to_owned())))
        .collect()
}

pub async fn save(State(state): State<AppState>, Path(id): Path<String>, f: AuthForm) -> AppResult {
    let ctx = &f.ctx;
    ctx.require(Role::Operator)?;
    let t: CustomTemplate = state.repo.ws_get(&ctx.ws, &id).await?.ok_or(AppError::NotFound)?;
    let form = &f.form;
    let set = form_set(form);
    let name = util::truncate(&form.text_or("name"), 100);
    let q = form_query(form);
    let empty = HeaderMap::new();
    let fail = |error: Value, part: Option<&'static str>| EditState {
        error: Some(error),
        error_part: part,
        draft: Some(&set),
        notice: None,
    };
    if name.is_empty() || set.subject.trim().is_empty() || set.text.trim().is_empty() {
        let part = if set.subject.trim().is_empty() { Some("subject") } else { Some("text") };
        let err = context! { message => "Name, subject and text are required.", full => "Name, subject and text are required." };
        return edit_page(&state, ctx, &empty, &t, &q, fail(err, part)).await;
    }
    if let Err(e) = templates::validate(&set) {
        return edit_page(&state, ctx, &empty, &t, &q, fail(error_view(&e), Some(error_part(&e)))).await;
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
    let query = PreviewOpts::from(|k| q.get(k).cloned(), AppKind::Sonarr, EventKind::Imported).query();
    let url = if q.contains_key("app") { format!("/templates/{id}?{query}") } else { format!("/templates/{id}") };
    Ok(redirect_flash(&state, &url, "success", "Template saved."))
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

// ---- previews (sandboxed iframe documents) ----

/// Rendered HTML for the sandboxed preview iframe, with its own strict CSP.
fn preview_response(html: String) -> Response {
    let mut res = ui::html(html);
    let h = res.headers_mut();
    h.insert(header::CONTENT_SECURITY_POLICY, HeaderValue::from_static(PREVIEW_CSP));
    h.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("SAMEORIGIN"));
    res
}

fn esc(s: &str) -> String {
    let mut o = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => o.push_str("&amp;"),
            '<' => o.push_str("&lt;"),
            '>' => o.push_str("&gt;"),
            '"' => o.push_str("&quot;"),
            '\'' => o.push_str("&#39;"),
            c => o.push(c),
        }
    }
    o
}

const DOC_CSS_LIGHT: &str = "body{margin:0;padding:18px;font:14px/1.55 -apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,sans-serif;background:#fff;color:#16161d}";
const DOC_CSS_DARK: &str = "body{margin:0;padding:18px;font:14px/1.55 -apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,sans-serif;background:#0f0f14;color:#ecedf0}";
const DOC_CSS: &str = "h2{font-size:11px;letter-spacing:.08em;text-transform:uppercase;opacity:.65;margin:18px 0 6px}pre{white-space:pre-wrap;overflow-wrap:anywhere;margin:0;padding:10px 12px;border-radius:8px;border:1px solid rgba(127,127,127,.3);font:12.5px/1.55 ui-monospace,SFMono-Regular,Menlo,monospace}.subject{font-size:16px;font-weight:600}.err{border-color:#e5484d;color:#e5484d}";

fn doc(dark: bool, body: &str) -> String {
    format!(
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><title>Preview</title><style>{}{}</style></head><body>{}</body></html>",
        if dark { DOC_CSS_DARK } else { DOC_CSS_LIGHT },
        DOC_CSS,
        body
    )
}

const DARK_MEDIA: &str = "@media (prefers-color-scheme: dark){";

/// The body of the email layout's `@media (prefers-color-scheme: dark)` block.
fn dark_rules(html: &str) -> Option<&str> {
    let start = html.find(DARK_MEDIA)? + DARK_MEDIA.len();
    let mut depth = 1usize;
    for (i, c) in html[start..].char_indices() {
        match c {
            '{' => depth += 1,
            '}' => {
                depth -= 1;
                if depth == 0 {
                    return Some(&html[start..start + i]);
                }
            }
            _ => {}
        }
    }
    None
}

fn inject_head(html: &str, style: &str) -> String {
    match html.find("</head>") {
        Some(i) => format!("{}{}{}", &html[..i], style, &html[i..]),
        None => format!("{style}{html}"),
    }
}

/// Render the email as a dark-mode mail client would. The email layout ships
/// real `prefers-color-scheme: dark` styles; they are applied directly (the
/// iframe also gets `color-scheme: dark`), so the preview is what dark clients show.
/// Documents without dark styles fall back to an inverted rendering.
fn darken(html: &str) -> String {
    match dark_rules(html) {
        Some(rules) => inject_head(html, &format!("<style>:root{{color-scheme:dark}}{rules}</style>")),
        None => inject_head(
            html,
            "<style>:root{color-scheme:dark}html{background:#fff;filter:invert(1) hue-rotate(180deg)}img,picture,video{filter:invert(1) hue-rotate(180deg)}</style>",
        ),
    }
}

/// Pin the light rendering even when the viewer's system is dark.
fn lighten(html: &str) -> String {
    inject_head(html, "<style>:root{color-scheme:light}</style>")
}

/// `view`: `html` (email document) or `text` (subject, text and markdown).
fn preview_document(rendered: Result<Rendered, TemplateError>, view: &str, dark: bool) -> String {
    match rendered {
        Err(e) => {
            let msg = match &e {
                TemplateError::Syntax { message, .. } | TemplateError::Render { message, .. } => message.clone(),
                TemplateError::TooLarge { .. } => "too large".into(),
            };
            let line = error_line(&msg).map(|l| format!(", line {l}")).unwrap_or_default();
            doc(dark, &format!("<h2>Error in {}{}</h2><pre class=\"err\">{}</pre>", error_part(&e), line, esc(&msg)))
        }
        Ok(r) if view == "html" => match r.html {
            Some(h) if dark => darken(&h),
            Some(h) => lighten(&h),
            None => doc(dark, "<p>This template has no HTML output.</p>"),
        },
        Ok(r) => {
            let mut body = format!(
                "<h2>Subject</h2><pre class=\"subject\">{}</pre><h2>Text</h2><pre>{}</pre>",
                esc(&r.subject),
                esc(&r.text)
            );
            if let Some(md) = &r.markdown {
                body.push_str(&format!("<h2>Markdown</h2><pre>{}</pre>", esc(md)));
            }
            doc(dark, &body)
        }
    }
}

pub async fn preview_builtin(
    State(state): State<AppState>,
    ctx: AuthCtx,
    Path(key): Path<String>,
    Query(q): Query<HashMap<String, String>>,
) -> AppResult {
    let b = find_builtin(&key).ok_or(AppError::NotFound)?;
    let (app, kind) = defaults_for(Some(&b));
    let o = PreviewOpts::from(|k| q.get(k).cloned(), app, kind);
    let settings = state.repo.settings(&ctx.ws).await?;
    let view = q.get("view").map_or("html", String::as_str);
    Ok(preview_response(preview_document(render_set(&b.set, is_newsletter_key(&b.key), &settings, o), view, o.dark)))
}

pub async fn preview_custom(
    State(state): State<AppState>,
    ctx: AuthCtx,
    Path(id): Path<String>,
    Query(q): Query<HashMap<String, String>>,
) -> AppResult {
    let t: CustomTemplate = state.repo.ws_get(&ctx.ws, &id).await?.ok_or(AppError::NotFound)?;
    let base = find_builtin(&t.based_on_key);
    let (app, kind) = defaults_for(base.as_ref());
    let o = PreviewOpts::from(|k| q.get(k).cloned(), app, kind);
    let settings = state.repo.settings(&ctx.ws).await?;
    let view = q.get("view").map_or("html", String::as_str);
    let newsletter = is_newsletter_key(&t.based_on_key);
    Ok(preview_response(preview_document(render_set(&t.set, newsletter, &settings, o), view, o.dark)))
}

/// POST preview of unsaved editor content, targeted at the preview iframe.
pub async fn preview_draft(State(state): State<AppState>, f: AuthForm) -> AppResult {
    let ctx = &f.ctx;
    ctx.require(Role::Operator)?;
    let form = &f.form;
    let set = form_set(form);
    let newsletter = form.get("mode") == Some("newsletter");
    let o = PreviewOpts::from(|k| form.get(k).map(str::to_owned), AppKind::Sonarr, EventKind::Imported);
    let settings = state.repo.settings(&ctx.ws).await?;
    let view = if form.get("view") == Some("text") { "text" } else { "html" };
    let rendered = templates::validate(&set).and_then(|_| render_set(&set, newsletter, &settings, o));
    Ok(preview_response(preview_document(rendered, view, o.dark)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn error_line_parses_minijinja_location() {
        assert_eq!(error_line("unexpected end of input (in text:3)"), Some(3));
        assert_eq!(error_line("syntax error: bad (in subject:12)"), Some(12));
        assert_eq!(error_line("no location"), None);
    }

    #[test]
    fn line_diff_marks_changes() {
        let d = line_diff("a\nb\nc\nd", "a\nB\nc\nd\ne").unwrap_or_default();
        let ops: Vec<String> = d.iter().map(|(op, l)| format!("{op}:{l}")).collect();
        assert_eq!(ops, ["ctx:a", "del:b", "add:B", "ctx:c", "ctx:d", "add:e"]);
        assert!(line_diff("same", "same").is_some_and(|d| d.iter().all(|(op, _)| *op == "ctx")));
        let big: String = (0..MAX_DIFF_LINES + 5).map(|i| format!("{i}\n")).collect();
        assert!(line_diff(&big, "x").is_none());
    }

    #[test]
    fn palette_groups_by_namespace() {
        let o = PreviewOpts { app: AppKind::Sonarr, kind: EventKind::Imported, dark: false };
        let groups = palette(false, o);
        assert!(groups.len() >= 3);
        let first = format!("{:?}", groups[0]);
        assert!(first.contains("event.kind_label") && !first.contains("event.fields.") && !first.contains("brand"));
        let s = format!("{groups:?}");
        assert!(s.contains("event.fields.series") && s.contains("brand"));
        let ns: Vec<String> = groups.iter().filter_map(|g| g.get_attr("ns").ok()).map(|v| v.to_string()).collect();
        assert!(ns.iter().any(|n| n == "workspace") && ns.iter().any(|n| n == "event.fields"), "{ns:?}");
        let n = format!("{:?}", palette(true, o));
        assert!(n.contains("newsletter.title") && n.contains("item.poster_url"));
    }

    #[test]
    fn dark_preview_applies_layout_dark_styles() {
        let email = "<html><head><style>a{color:red}@media (prefers-color-scheme: dark){.nw-card{color:#eee !important;}.x{y:z}}</style></head><body></body></html>";
        let d = darken(email);
        assert!(
            d.contains("<style>:root{color-scheme:dark}.nw-card{color:#eee !important;}.x{y:z}</style></head>"),
            "{d}"
        );
        assert!(!d.contains("invert(1)"));
        assert!(lighten(email).contains(":root{color-scheme:light}"));
        let d = darken("<html><head><title>x</title></head><body></body></html>");
        assert!(d.contains("invert(1)") && d.find("<style>") < d.find("</head>"));
        let doc = preview_document(
            Err(TemplateError::Syntax { part: "text", message: "bad <x> (in text:2)".into() }),
            "html",
            false,
        );
        assert!(doc.contains("Error in text, line 2") && doc.contains("bad &lt;x&gt;"));
    }
}
