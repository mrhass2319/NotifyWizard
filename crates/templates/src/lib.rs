//! Safe notification template rendering and built-in template catalog.
//!
//! Templates are MiniJinja with no loader (no includes/imports from disk),
//! bounded fuel, auto-escaping for HTML, and a restricted set of filters.
//! HTML output is sanitized (no scripts, event handlers, forms, iframes,
//! unsafe URL schemes, remote images unless allowed); inline CSS is limited
//! to an allowlist of properties.
//!
//! # Template language restrictions
//!
//! Only `if`/`elif`/`else`/`endif` and `for`/`endfor` block tags are accepted
//! (no `set`, `macro`, `call`, `filter`, `with`, `autoescape`, `raw`, `include`,
//! ...), `for ... recursive` and the `*`/`**` operators are rejected. Together
//! with fuel, a recursion limit and a hard cap on output size this bounds CPU
//! and memory per render. `trim_blocks` and `lstrip_blocks` are enabled.
//!
//! Filters: `truncate(length=255, end="…")`, `upper`, `lower`,
//! `default(value, boolean=false)`, `join(sep="")`, `filesizeformat`,
//! `datetimeformat` (`2025-03-09 18:30 UTC`), `date` (`9 Mar 2025`),
//! `severity_color`. Tests: `defined`, `undefined`, `none`.
//!
//! # Event variables
//!
//! `event.*` (see [`render`]), `brand` and `images` (true when remote https
//! images are allowed for the destination, so templates can skip poster cells).
//!
//! # Newsletter variables
//!
//! `newsletter.title`, `.intro`, `.period_label`, `.total_items`, `.footer`,
//! `.details` (list of detail slugs), `.show.<detail>` (booleans for
//! `poster`, `overview`, `genres`, `rating`, `year`, `runtime`, `network`,
//! `quality`, `link`; `poster` is only true when remote images are allowed),
//! `.unsubscribe_url` (https only) and `.sections[]` with `app`, `app_name`,
//! `source_name`, `section`, `label`, `color`, `on_color`, `icon_url`,
//! `monogram`, `total`, `more` and `items[]` (`title`, `subtitle`, `year`,
//! `overview`, `genres`, `rating` (e.g. `"8.7"`), `runtime_minutes`,
//! `network`, `quality`, `poster_url`, `link` (https only), `date` (RFC 3339),
//! `count`). Plus `brand`.
//!
//! # Classes
//!
//! HTML templates may use the layout classes `nw-muted`, `nw-panel`,
//! `nw-border`, `nw-col` (stacks on mobile), `nw-keep`, `nw-btn` and
//! `nw-hide-sm`; any other class is removed.

use std::collections::BTreeMap;
use std::io::Write;

use minijinja::value::{Serde, Value};
use minijinja::{AutoEscape, Environment, UndefinedBehavior};
use serde::{Deserialize, Serialize};
use shared_types::{AppKind, EventKind, NormalizedEvent, Severity};

mod brand;
mod catalog;
mod layout;
mod newsletter;
mod sample;
mod sanitize;

pub use catalog::fields;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct TemplateSet {
    pub subject: String,
    pub text: String,
    #[serde(default)]
    pub markdown: Option<String>,
    #[serde(default)]
    pub html: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct Rendered {
    pub subject: String,
    pub text: String,
    pub markdown: Option<String>,
    /// Sanitized and wrapped in the email layout.
    pub html: Option<String>,
}

#[derive(Debug, Clone, Default)]
pub struct RenderContext {
    /// Name shown in the email layout header.
    pub brand: String,
    /// Show sensitive titles (destination opted in).
    pub allow_sensitive: bool,
    /// Allow remote `<img>` sources (https only).
    pub allow_remote_images: bool,
    /// Source display name.
    pub source_name: String,
}

#[derive(Debug, Clone, thiserror::Error, PartialEq, Eq)]
pub enum TemplateError {
    #[error("syntax error in {part}: {message}")]
    Syntax { part: &'static str, message: String },
    #[error("render error in {part}: {message}")]
    Render { part: &'static str, message: String },
    #[error("{part} too large")]
    TooLarge { part: &'static str },
}

pub const MAX_TEMPLATE_LEN: usize = 32 * 1024;
pub const MAX_OUTPUT_LEN: usize = 256 * 1024;
/// Output cap per part for newsletters (they list many items).
pub const MAX_NEWSLETTER_OUTPUT_LEN: usize = 512 * 1024;

/// Max characters in a rendered subject.
pub const MAX_SUBJECT_CHARS: usize = 200;
const FUEL: u64 = 50_000;
const NEWSLETTER_FUEL: u64 = 600_000;
const RECURSION_LIMIT: usize = 32;

const PART_SUBJECT: &str = "subject";
const PART_TEXT: &str = "text";
const PART_MARKDOWN: &str = "markdown";
const PART_HTML: &str = "html";

const ALLOWED_BLOCK_TAGS: &[&str] = &["if", "elif", "else", "endif", "for", "endfor"];

fn parts(set: &TemplateSet) -> Vec<(&'static str, &str)> {
    let mut v = vec![(PART_SUBJECT, set.subject.as_str()), (PART_TEXT, set.text.as_str())];
    if let Some(m) = &set.markdown {
        v.push((PART_MARKDOWN, m.as_str()));
    }
    if let Some(h) = &set.html {
        v.push((PART_HTML, h.as_str()));
    }
    v
}

fn syntax(part: &'static str, message: impl Into<String>) -> TemplateError {
    TemplateError::Syntax { part, message: message.into() }
}

/// Reject language features that could bypass escaping or allow unbounded
/// memory growth. Works on the raw source, skipping string literals.
fn check_restricted(part: &'static str, src: &str) -> Result<(), TemplateError> {
    let b = src.as_bytes();
    let mut i = 0;
    while i + 1 < b.len() {
        if b[i] != b'{' || !matches!(b[i + 1], b'{' | b'%' | b'#') {
            i += 1;
            continue;
        }
        let kind = b[i + 1];
        let start = i + 2;
        if kind == b'#' {
            match src[start..].find("#}") {
                Some(off) => i = start + off + 2,
                None => return Err(syntax(part, "unterminated comment")),
            }
            continue;
        }
        let close = if kind == b'{' { b'}' } else { b'%' };
        // Scan the tag body, honouring string literals.
        let mut j = start;
        let mut code = String::new();
        let mut end = None;
        while j < b.len() {
            let c = b[j];
            if c == b'"' || c == b'\'' {
                let q = c;
                j += 1;
                while j < b.len() && b[j] != q {
                    if b[j] == b'\\' {
                        j += 1;
                    }
                    j += 1;
                }
                code.push_str(" \"\" ");
                j += 1;
                continue;
            }
            if c == close && b.get(j + 1) == Some(&b'}') {
                end = Some(j + 2);
                break;
            }
            code.push(char::from(c));
            j += 1;
        }
        let Some(end) = end else {
            return Err(syntax(part, "unterminated tag"));
        };
        if code.contains('*') {
            return Err(syntax(part, "the `*` operator is not allowed"));
        }
        if kind == b'%' {
            let trimmed = code.trim().trim_start_matches(['-', '+', '~']).trim_end_matches(['-', '+', '~']).trim();
            let tag: String = trimmed.chars().take_while(|c| c.is_ascii_alphanumeric() || *c == '_').collect();
            if !ALLOWED_BLOCK_TAGS.contains(&tag.as_str()) {
                return Err(syntax(part, format!("block tag `{tag}` is not allowed (only if/for)")));
            }
            if tag == "for"
                && trimmed.split(|c: char| !(c.is_ascii_alphanumeric() || c == '_')).any(|w| w == "recursive")
            {
                return Err(syntax(part, "recursive loops are not allowed"));
            }
        }
        i = end;
    }
    Ok(())
}

fn value_str(v: &Value) -> String {
    if v.is_undefined() || v.is_none() {
        String::new()
    } else {
        v.to_string()
    }
}

fn severity_color(sev: &str) -> &'static str {
    match Severity::from_slug(sev) {
        Some(Severity::Info) => "#2563eb",
        Some(Severity::Success) => "#16a34a",
        Some(Severity::Warning) => "#d97706",
        Some(Severity::Failure) => "#dc2626",
        None => "#6b7280",
    }
}

fn filesizeformat(v: &Value) -> String {
    let n = match f64::try_from(v.clone()) {
        Ok(n) => n,
        Err(_) => match value_str(v).trim().parse::<f64>() {
            Ok(n) => n,
            Err(_) => return value_str(v),
        },
    };
    if !n.is_finite() || n < 0.0 {
        return value_str(v);
    }
    const UNITS: [&str; 6] = ["B", "KB", "MB", "GB", "TB", "PB"];
    let mut size = n;
    let mut unit = 0;
    while size >= 1024.0 && unit + 1 < UNITS.len() {
        size /= 1024.0;
        unit += 1;
    }
    if unit == 0 {
        format!("{} B", size.round())
    } else {
        format!("{size:.1} {}", UNITS[unit])
    }
}

fn datetimeformat(v: &Value) -> String {
    let s = value_str(v);
    match chrono::DateTime::parse_from_rfc3339(s.trim()) {
        Ok(dt) => dt.with_timezone(&chrono::Utc).format("%Y-%m-%d %H:%M UTC").to_string(),
        Err(_) => s,
    }
}

fn short_date(v: &Value) -> String {
    let s = value_str(v);
    match chrono::DateTime::parse_from_rfc3339(s.trim()) {
        Ok(dt) => dt.with_timezone(&chrono::Utc).format("%-d %b %Y").to_string(),
        Err(_) => s,
    }
}

fn too_large(what: &str) -> minijinja::Error {
    minijinja::Error::new(minijinja::ErrorKind::InvalidOperation, format!("{what} result too large"))
}

fn build_env(set: &TemplateSet) -> Result<Environment<'_>, TemplateError> {
    build_env_with_fuel(set, FUEL)
}

fn build_env_with_fuel(set: &TemplateSet, fuel: u64) -> Result<Environment<'_>, TemplateError> {
    let mut env = Environment::empty();
    env.set_fuel(Some(fuel));
    env.set_recursion_limit(RECURSION_LIMIT);
    env.set_undefined_behavior(UndefinedBehavior::Chainable);
    env.set_syntax(
        env.syntax()
            .to_builder()
            .trim_blocks(true)
            .lstrip_blocks(true)
            .build()
            .map_err(|e| syntax(PART_TEXT, e.to_string()))?,
    );
    env.set_auto_escape_callback(|name| if name == PART_HTML { AutoEscape::Html } else { AutoEscape::None });

    env.add_filter("truncate", |v: Value, length: Option<usize>, end: Option<String>| -> String {
        let s = value_str(&v);
        let length = length.unwrap_or(255);
        if s.chars().count() <= length {
            return s;
        }
        let end = end.unwrap_or_else(|| "…".to_owned());
        let keep = length.saturating_sub(end.chars().count());
        let mut out: String = s.chars().take(keep).collect();
        out.push_str(&end);
        out
    });
    env.add_filter("upper", |v: Value| value_str(&v).to_uppercase());
    env.add_filter("lower", |v: Value| value_str(&v).to_lowercase());
    env.add_filter("default", |v: Value, d: Option<Value>, boolean: Option<bool>| -> Value {
        let missing = v.is_undefined() || v.is_none() || (boolean.unwrap_or(false) && !v.is_true());
        if missing {
            d.unwrap_or_else(|| Value::from(""))
        } else {
            v
        }
    });
    env.add_filter("join", |v: Value, sep: Option<String>| -> Result<String, minijinja::Error> {
        if v.is_undefined() || v.is_none() {
            return Ok(String::new());
        }
        if let Some(s) = v.as_str() {
            return Ok(s.to_owned());
        }
        let sep = sep.unwrap_or_default();
        let mut out = String::new();
        for (i, item) in v.try_iter()?.enumerate() {
            if i > 0 {
                out.push_str(&sep);
            }
            out.push_str(&value_str(&item));
            if out.len() > MAX_OUTPUT_LEN {
                return Err(too_large("join"));
            }
        }
        Ok(out)
    });
    env.add_filter("filesizeformat", |v: Value| filesizeformat(&v));
    env.add_filter("datetimeformat", |v: Value| datetimeformat(&v));
    env.add_filter("date", |v: Value| short_date(&v));
    env.add_filter("severity_color", |v: Value| severity_color(&value_str(&v)));
    env.add_test("defined", |v: Value| !v.is_undefined());
    env.add_test("undefined", |v: Value| v.is_undefined());
    env.add_test("none", |v: Value| v.is_none());

    for (part, src) in parts(set) {
        if src.len() > MAX_TEMPLATE_LEN {
            return Err(TemplateError::TooLarge { part });
        }
        check_restricted(part, src)?;
        env.add_template(part, src).map_err(|e| syntax(part, e.to_string()))?;
    }
    Ok(env)
}

/// Compile all parts without rendering.
pub fn validate(set: &TemplateSet) -> Result<(), TemplateError> {
    build_env(set).map(|_| ())
}

/// `io::Write` sink that refuses to grow past `limit`.
struct LimitedBuf {
    buf: Vec<u8>,
    limit: usize,
    exceeded: bool,
}

impl Write for LimitedBuf {
    fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
        if self.buf.len() + data.len() > self.limit {
            self.exceeded = true;
            return Err(std::io::Error::other("output limit exceeded"));
        }
        self.buf.extend_from_slice(data);
        Ok(data.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn render_part(env: &Environment<'_>, part: &'static str, ctx: &Value) -> Result<String, TemplateError> {
    render_part_limited(env, part, ctx, MAX_OUTPUT_LEN)
}

fn render_part_limited(
    env: &Environment<'_>,
    part: &'static str,
    ctx: &Value,
    limit: usize,
) -> Result<String, TemplateError> {
    let tmpl = env.get_template(part).map_err(|e| TemplateError::Render { part, message: e.to_string() })?;
    let mut out = LimitedBuf { buf: Vec::new(), limit, exceeded: false };
    let result = tmpl.render_captured_to(ctx, &mut out);
    if out.exceeded {
        return Err(TemplateError::TooLarge { part });
    }
    result.map_err(|e| TemplateError::Render { part, message: e.to_string() })?;
    String::from_utf8(out.buf).map_err(|_| TemplateError::Render { part, message: "invalid utf-8".into() })
}

fn event_context(event: &NormalizedEvent, ctx: &RenderContext) -> Value {
    let kind_label = event.kind.label();
    let app_name = event.app.display_name();
    let redact = event.sensitive && !ctx.allow_sensitive;
    let (title, summary, fields) = if redact {
        ("[redacted]".to_owned(), format!("{kind_label} ({app_name})"), BTreeMap::new())
    } else {
        (event.title.clone(), event.summary.clone(), event.fields.clone())
    };
    let brand = if ctx.brand.trim().is_empty() { "NotifyWizard" } else { ctx.brand.as_str() };
    to_value(serde_json::json!({
        "event": {
            "kind": event.kind.slug(),
            "kind_label": kind_label,
            "severity": event.severity.slug(),
            "title": title,
            "summary": summary,
            "occurred_at": event.occurred_at.to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
            "app": event.app.slug(),
            "app_name": app_name,
            "source_name": ctx.source_name,
            "fields": fields,
            "sensitive": event.sensitive,
            "redacted": redact,
        },
        "brand": brand,
        "images": ctx.allow_remote_images,
    }))
}

fn clean_subject(s: &str) -> String {
    let flat: String = s.chars().map(|c| if c.is_control() { ' ' } else { c }).collect();
    flat.split_whitespace().collect::<Vec<_>>().join(" ").chars().take(MAX_SUBJECT_CHARS).collect()
}

/// Convert any serializable value into a template value.
pub(crate) fn to_value<T: Serialize>(v: T) -> Value {
    Value::from(Serde(v))
}

pub(crate) fn escape_html(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#x27;"),
            _ => out.push(c),
        }
    }
    out
}

fn markdown_to_html(md: &str, allow_remote_images: bool) -> String {
    use pulldown_cmark::{Event, Options, Parser};
    let parser = Parser::new_ext(md, Options::ENABLE_TABLES | Options::ENABLE_STRIKETHROUGH)
        .filter(|e| !matches!(e, Event::Html(_) | Event::InlineHtml(_)));
    let mut html = String::new();
    pulldown_cmark::html::push_html(&mut html, parser);
    sanitize_html(&html, allow_remote_images)
}

fn text_to_html(text: &str) -> String {
    let body = escape_html(text.trim()).replace("\r\n", "\n").replace('\n', "<br>\n");
    format!("<p style=\"margin:0;white-space:normal;\">{body}</p>")
}

fn event_layout(subject: &str, ctx: &RenderContext, event: &NormalizedEvent, body: &str) -> String {
    let app = brand::of(event.app);
    let redact = event.sensitive && !ctx.allow_sensitive;
    let title = if redact { "[redacted]".to_owned() } else { event.title.clone() };
    let summary = if redact { String::new() } else { event.summary.clone() };
    let brand_name = if ctx.brand.trim().is_empty() { "NotifyWizard" } else { ctx.brand.as_str() };
    let icon = match brand::safe_https(app.icon_url) {
        Some(url) if ctx.allow_remote_images => layout::Icon::Image(url),
        _ => layout::Icon::Chip(app.monogram, app.color, app.on_color),
    };
    let app_url = if redact { None } else { event.fields.get("app_url").and_then(|v| v.as_str()) };
    let cta_label = format!("Open {}", app.name);
    let cta = app_url.and_then(brand::safe_https).map(|u| (u, cta_label.as_str(), app.color, app.on_color));
    let source = ctx.source_name.trim();
    let occurred = event.occurred_at.format("%Y-%m-%d %H:%M UTC").to_string();
    let footer = [format!(
        "{brand_name} · {}{} · {occurred}",
        app.name,
        if source.is_empty() { String::new() } else { format!(" ({source})") }
    )];
    let kind_label = event.kind.label();
    layout::document(&layout::Doc {
        subject,
        preheader: if summary.is_empty() { kind_label.as_str() } else { summary.as_str() },
        accent: app.color,
        icon,
        eyebrow: app.name,
        eyebrow_sub: if source.is_empty() { brand_name } else { source },
        pill: Some((&kind_label, severity_color(event.severity.slug()))),
        title: &title,
        subtitle: "",
        body,
        cta,
        footer_lines: &footer,
        unsubscribe: None,
    })
}

/// Render. Variables available: `event` (kind, kind_label, severity, title,
/// summary, occurred_at, app, app_name, source_name, fields.*), `brand`.
/// When the event is sensitive and not allowed, title/summary/fields are redacted.
///
/// `html` is always produced: from the html part if present, else from the
/// markdown part (raw HTML dropped), else from the text part.
pub fn render(set: &TemplateSet, event: &NormalizedEvent, ctx: &RenderContext) -> Result<Rendered, TemplateError> {
    let env = build_env(set)?;
    let vars = event_context(event, ctx);
    let subject = clean_subject(&render_part(&env, PART_SUBJECT, &vars)?);
    let text = render_part(&env, PART_TEXT, &vars)?;
    let markdown = match set.markdown {
        Some(_) => Some(render_part(&env, PART_MARKDOWN, &vars)?),
        None => None,
    };
    let body = if set.html.is_some() {
        sanitize_html(&render_part(&env, PART_HTML, &vars)?, ctx.allow_remote_images)
    } else if let Some(md) = &markdown {
        markdown_to_html(md, ctx.allow_remote_images)
    } else {
        text_to_html(&text)
    };
    if body.len() > MAX_OUTPUT_LEN {
        return Err(TemplateError::TooLarge { part: PART_HTML });
    }
    let html = event_layout(&subject, ctx, event, &body);
    Ok(Rendered { subject, text, markdown, html: Some(html) })
}

/// Sanitize untrusted HTML (used by `render` and the preview).
pub fn sanitize_html(html: &str, allow_remote_images: bool) -> String {
    sanitize::sanitize(html, allow_remote_images)
}

#[derive(Debug, Clone, Serialize)]
pub struct BuiltinTemplate {
    /// Stable key, e.g. `sonarr.imported` or `generic.health_issue`.
    pub key: String,
    pub name: String,
    pub app: Option<AppKind>,
    pub kinds: Vec<EventKind>,
    pub set: TemplateSet,
}

/// All built-in templates.
pub fn builtin_catalog() -> Vec<BuiltinTemplate> {
    catalog::all()
}

/// Best built-in template for an app/event (app specific, else generic).
pub fn builtin_for(app: AppKind, kind: EventKind) -> BuiltinTemplate {
    catalog::app_specific(app, kind).unwrap_or_else(|| catalog::generic(kind))
}

/// Synthetic event for previews and test sends.
pub fn sample_event(app: AppKind, kind: EventKind) -> NormalizedEvent {
    sample::event(app, kind)
}

// ---- brand & newsletter API (contract; implemented by the templates work) ----

/// Visual identity of an application (official colour + icon).
#[derive(Debug, Clone, Copy, Serialize)]
pub struct Brand {
    pub name: &'static str,
    /// Primary brand colour, `#rrggbb`.
    pub color: &'static str,
    /// Readable text colour on top of `color`.
    pub on_color: &'static str,
    /// Public https PNG icon (used in emails when remote images are allowed).
    pub icon_url: &'static str,
    /// Hub-relative static asset path (`/static/icons/<slug>.svg`) for the web UI.
    pub icon_path: &'static str,
    /// One or two letter monogram fallback.
    pub monogram: &'static str,
}

/// Brand for an app.
pub fn brand(app: AppKind) -> Brand {
    brand::of(app)
}

/// One rendered newsletter section (one app source x one category).
#[derive(Debug, Clone, Serialize, Default)]
pub struct NewsletterSectionView {
    pub app: Option<AppKind>,
    pub app_name: String,
    pub source_name: String,
    pub section: String,
    pub label: String,
    pub color: String,
    pub icon_url: String,
    pub items: Vec<shared_types::NewsletterItem>,
    pub total: u32,
    /// `total - items.len()`, for "and N more".
    pub more: u32,
}

/// Variables available to newsletter templates as `newsletter.*`.
#[derive(Debug, Clone, Serialize, Default)]
pub struct NewsletterContext {
    pub title: String,
    pub intro: String,
    /// e.g. "Week of 3 – 9 March 2025".
    pub period_label: String,
    pub sections: Vec<NewsletterSectionView>,
    pub total_items: u32,
    pub footer: String,
    /// Shown details (slugs of `NewsletterDetail`).
    pub details: Vec<String>,
    pub unsubscribe_url: Option<String>,
}

/// Built-in newsletter templates (keys `newsletter.<style>`).
pub fn newsletter_builtins() -> Vec<BuiltinTemplate> {
    newsletter::builtins()
}

/// Render a newsletter. `html` is the full email document.
pub fn render_newsletter(
    set: &TemplateSet,
    newsletter: &NewsletterContext,
    ctx: &RenderContext,
) -> Result<Rendered, TemplateError> {
    newsletter::render(set, newsletter, ctx)
}

/// Generic starting-point presets for the editor (keys `preset.*`).
pub fn style_presets() -> Vec<BuiltinTemplate> {
    catalog::presets()
}

/// AppKind slugs that have an SVG icon under `crates/hub/ui/icons/`.
pub const ICON_SLUGS: &[&str] = &[
    "sonarr",
    "radarr",
    "lidarr",
    "prowlarr",
    "whisparr_v2",
    "whisparr_eros",
    "book_orbit",
    "audiobookshelf",
    "shelfmark",
    "seerr",
    "ombi",
    "bazarr",
    "unpackerr",
    "recyclarr",
    "qbittorrent",
    "slskd",
    "jdownloader",
    "questarr",
    "custom",
];

/// Sample newsletter for previews.
pub fn sample_newsletter() -> NewsletterContext {
    newsletter::sample()
}

#[cfg(test)]
mod tests;
