//! Safe notification template rendering and built-in template catalog.
//!
//! Templates are MiniJinja with no loader (no includes/imports from disk),
//! bounded fuel, auto-escaping for HTML, and a restricted set of filters.
//! HTML output is sanitized (no scripts, event handlers, forms, iframes,
//! unsafe URL schemes, remote images unless allowed); inline CSS is limited
//! to an allowlist of properties.

use serde::{Deserialize, Serialize};
use shared_types::{AppKind, EventKind, NormalizedEvent};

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

/// Compile all parts without rendering.
pub fn validate(set: &TemplateSet) -> Result<(), TemplateError> {
    let _ = set;
    todo!()
}

/// Render. Variables available: `event` (kind, kind_label, severity, title,
/// summary, occurred_at, app, app_name, source_name, fields.*), `brand`.
/// When the event is sensitive and not allowed, title/summary/fields are redacted.
pub fn render(set: &TemplateSet, event: &NormalizedEvent, ctx: &RenderContext) -> Result<Rendered, TemplateError> {
    let _ = (set, event, ctx);
    todo!()
}

/// Sanitize untrusted HTML (used by `render` and the preview).
pub fn sanitize_html(html: &str, allow_remote_images: bool) -> String {
    let _ = (html, allow_remote_images);
    todo!()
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
    todo!()
}

/// Best built-in template for an app/event (app specific, else generic).
pub fn builtin_for(app: AppKind, kind: EventKind) -> BuiltinTemplate {
    let _ = (app, kind);
    todo!()
}

/// Synthetic event for previews and test sends.
pub fn sample_event(app: AppKind, kind: EventKind) -> NormalizedEvent {
    let _ = (app, kind);
    todo!()
}
