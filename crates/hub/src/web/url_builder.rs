//! `/url-builder`: build Apprise notification URLs from a service's template
//! (no JavaScript; everything is server-side forms).

use std::collections::HashMap;

use apprise_rs::ServiceInfo;
use axum::extract::{Path, Query, State};
use axum::http::HeaderMap;
use minijinja::{context, Value};

use crate::auth::{AuthCtx, AuthForm, FormData};
use crate::state::AppState;
use crate::ui;
use crate::web::{AppError, AppResult};

/// Maximum length of each field / the pasted URL.
pub const MAX_FIELD: usize = 512;
pub const MAX_EXTRA: usize = 1024;

/// Services shown first when no search term is given.
const POPULAR: &[&str] = &[
    "discord", "tgram", "ntfy", "gotify", "pover", "slack", "mailto", "matrix", "msteams", "pbul", "signal", "json",
    "apprise", "mqtt", "rocket", "mmost", "zulip", "line", "twilio", "sns", "ses", "sendgrid", "resend",
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Part {
    Lit(String),
    Field(String),
}

/// Split the part after `schema://` of an example URL into literals and `{placeholders}`.
pub fn parse_template(example: &str) -> (String, Vec<Part>) {
    let (schema, rest) = example.split_once("://").unwrap_or(("", example));
    let mut parts = Vec::new();
    let mut lit = String::new();
    let mut chars = rest.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '{' {
            let mut name = String::new();
            let mut closed = false;
            for n in chars.by_ref() {
                if n == '}' {
                    closed = true;
                    break;
                }
                name.push(n);
            }
            if closed && !name.is_empty() {
                if !lit.is_empty() {
                    parts.push(Part::Lit(std::mem::take(&mut lit)));
                }
                parts.push(Part::Field(name));
            } else {
                lit.push('{');
                lit.push_str(&name);
            }
        } else {
            lit.push(c);
        }
    }
    if !lit.is_empty() {
        parts.push(Part::Lit(lit));
    }
    (schema.to_owned(), parts)
}

/// Unique field names in template order.
pub fn field_names(parts: &[Part]) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for p in parts {
        if let Part::Field(n) = p {
            if !out.contains(n) {
                out.push(n.clone());
            }
        }
    }
    out
}

/// Does a placeholder hold a credential (rendered as a password input)?
pub fn is_secret(name: &str) -> bool {
    let n = name.to_ascii_lowercase();
    if n.starts_with("public") {
        return false;
    }
    n == "auth"
        || [
            "token",
            "apikey",
            "api_key",
            "password",
            "secret",
            "key",
            "passcode",
            "nsec",
            "authkey",
            "signature",
            "seed",
            "hook",
        ]
        .iter()
        .any(|s| n.contains(s))
}

/// Host-like placeholders keep `:port` / IPv6 brackets unencoded.
pub fn is_host(name: &str) -> bool {
    let n = name.to_ascii_lowercase();
    n == "host" || n.ends_with("_host")
}

fn label(name: &str) -> String {
    let s = name.replace(['_', '#'], " ").replace("  ", " ");
    let s = s.trim();
    let mut c = s.chars();
    match c.next() {
        Some(f) => f.to_uppercase().collect::<String>() + c.as_str(),
        None => String::new(),
    }
}

fn unreserved(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~')
}

/// Percent-encode everything except RFC 3986 unreserved characters.
pub fn encode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if unreserved(b) {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// Percent-decode (invalid sequences are kept literally).
pub fn decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' && i + 2 < b.len() {
            let hex = std::str::from_utf8(&b[i + 1..i + 3]).ok().and_then(|h| u8::from_str_radix(h, 16).ok());
            if let Some(v) = hex {
                out.push(v);
                i += 3;
                continue;
            }
        }
        out.push(b[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn valid_host(v: &str) -> bool {
    v.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b':' | b'[' | b']' | b'_'))
}

/// User input for building a URL.
#[derive(Debug, Clone, Default)]
pub struct BuildInput {
    pub schema: String,
    pub values: HashMap<String, String>,
    pub format: String,
    pub overflow: String,
    pub extra: String,
}

pub const FORMATS: [&str; 3] = ["text", "markdown", "html"];
pub const OVERFLOWS: [&str; 3] = ["upstream", "truncate", "split"];

fn parse_extra(raw: &str) -> Result<Vec<(String, String)>, String> {
    let raw = raw.trim().trim_start_matches(['?', '&']);
    if raw.len() > MAX_EXTRA {
        return Err(format!("Extra query parameters are too long (max {MAX_EXTRA} characters)."));
    }
    let mut out = Vec::new();
    for pair in raw.split(['&', '\n', '\r']).map(str::trim).filter(|p| !p.is_empty()) {
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        let k = decode(k.trim());
        let ok = !k.is_empty()
            && k.len() <= 64
            && k.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'+' | b':' | b'.'));
        if !ok {
            return Err(format!("Invalid extra parameter name \"{}\" (letters, digits, _ - + : .).", util_trunc(&k)));
        }
        out.push((k, decode(v.trim())));
    }
    if out.len() > 20 {
        return Err("At most 20 extra parameters.".into());
    }
    Ok(out)
}

fn util_trunc(s: &str) -> String {
    crate::util::truncate(s, 40)
}

/// Build the URL. Errors are keyed by field (`""` = general).
pub fn build(svc: &ServiceInfo, input: &BuildInput) -> Result<String, Vec<(String, String)>> {
    let (default_schema, parts) = parse_template(svc.example);
    let mut errors = Vec::new();
    let schema = if input.schema.is_empty() { default_schema } else { input.schema.to_ascii_lowercase() };
    if !svc.schemas.iter().any(|s| s.eq_ignore_ascii_case(&schema)) {
        errors.push((String::new(), "Choose one of the service's URL schemes.".into()));
    }
    let mut url = format!("{schema}://");
    for p in &parts {
        match p {
            Part::Lit(l) => url.push_str(l),
            Part::Field(name) => {
                let v = input.values.get(name).map(|v| v.trim()).unwrap_or_default();
                if v.is_empty() {
                    errors.push((name.clone(), "Required.".into()));
                } else if v.chars().count() > MAX_FIELD {
                    errors.push((name.clone(), format!("Too long (max {MAX_FIELD} characters).")));
                } else if v.chars().any(char::is_control) {
                    errors.push((name.clone(), "Must not contain control characters or line breaks.".into()));
                } else if is_host(name) {
                    if valid_host(v) {
                        url.push_str(v);
                    } else {
                        errors.push((name.clone(), "Enter a hostname or IP, optionally with :port.".into()));
                    }
                } else {
                    url.push_str(&encode(v));
                }
            }
        }
    }
    let mut query: Vec<(String, String)> = Vec::new();
    if !input.format.is_empty() {
        if FORMATS.contains(&input.format.as_str()) {
            query.push(("format".into(), input.format.clone()));
        } else {
            errors.push(("format".into(), "Unknown format.".into()));
        }
    }
    if !input.overflow.is_empty() {
        if OVERFLOWS.contains(&input.overflow.as_str()) {
            query.push(("overflow".into(), input.overflow.clone()));
        } else {
            errors.push(("overflow".into(), "Unknown overflow mode.".into()));
        }
    }
    match parse_extra(&input.extra) {
        Ok(extra) => {
            for (k, v) in extra {
                if query.iter().any(|(q, _)| q.eq_ignore_ascii_case(&k)) {
                    continue;
                }
                query.push((k, v));
            }
        }
        Err(e) => errors.push(("extra".into(), e)),
    }
    if !errors.is_empty() {
        return Err(errors);
    }
    for (k, v) in query {
        url.push(if url.contains('?') { '&' } else { '?' });
        // Keys are validated to URL-safe characters (`+`/`-`/`:` prefixes are Apprise syntax).
        url.push_str(&k);
        url.push('=');
        url.push_str(&encode(&v));
    }
    if url.len() > apprise_rs::MAX_URL_LEN {
        return Err(vec![(String::new(), format!("The URL is longer than {} characters.", apprise_rs::MAX_URL_LEN))]);
    }
    Ok(url)
}

/// Parse an existing URL against the service template (pre-fills the form).
pub fn parse_existing(svc: &ServiceInfo, raw: &str) -> Result<BuildInput, String> {
    let raw = raw.trim();
    if raw.len() > apprise_rs::MAX_URL_LEN {
        return Err("The pasted URL is too long.".into());
    }
    let (schema, mut rest) =
        raw.split_once("://").ok_or("That does not look like a notification URL (missing ://).")?;
    let schema = schema.to_ascii_lowercase();
    if !svc.schemas.iter().any(|s| s.eq_ignore_ascii_case(&schema)) {
        return Err(format!("This URL uses \"{schema}://\", which belongs to a different service."));
    }
    let (_, parts) = parse_template(svc.example);
    let template_has_query = parts.iter().any(|p| matches!(p, Part::Lit(l) if l.contains('?')));
    let mut input = BuildInput { schema, ..Default::default() };
    let mut i = 0;
    while i < parts.len() {
        match &parts[i] {
            Part::Lit(l) => {
                rest = match rest.strip_prefix(l.as_str()) {
                    Some(r) => r,
                    // A trailing literal (e.g. "/") may be omitted.
                    None if i + 1 == parts.len() && l.trim_matches('/').is_empty() => rest,
                    None => {
                        return Err(format!("Expected \"{l}\" in the URL; it does not match this service's format."))
                    }
                };
            }
            Part::Field(name) => {
                let next_lit = parts.get(i + 1).and_then(|p| match p {
                    Part::Lit(l) => Some(l.as_str()),
                    Part::Field(_) => None,
                });
                let (value, remaining) = match next_lit {
                    Some(l) => match rest.find(l) {
                        Some(pos) => (&rest[..pos], &rest[pos..]),
                        None if i + 2 == parts.len() && l.trim_matches('/').is_empty() => {
                            split_tail(rest, template_has_query)
                        }
                        None => return Err(format!("Could not find \"{l}\" after {}.", label(name))),
                    },
                    None => split_tail(rest, template_has_query),
                };
                input.values.insert(name.clone(), decode(value));
                rest = remaining;
            }
        }
        i += 1;
    }
    let tail = rest.trim_start_matches(['?', '&']);
    let mut extra = Vec::new();
    for pair in tail.split('&').filter(|p| !p.is_empty()) {
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        match decode(k).to_ascii_lowercase().as_str() {
            "format" if FORMATS.contains(&decode(v).as_str()) => input.format = decode(v),
            "overflow" if OVERFLOWS.contains(&decode(v).as_str()) => input.overflow = decode(v),
            _ => extra.push(format!("{}={}", decode(k), decode(v))),
        }
    }
    input.extra = extra.join("\n");
    Ok(input)
}

fn split_tail(rest: &str, template_has_query: bool) -> (&str, &str) {
    let stop = if template_has_query { '&' } else { '?' };
    match rest.find(stop) {
        Some(pos) => (&rest[..pos], &rest[pos..]),
        None => (rest, ""),
    }
}

fn find_service(id: &str) -> Option<&'static ServiceInfo> {
    apprise_rs::services().into_iter().find(|s| s.id == id)
}

fn service_card(s: &ServiceInfo) -> Value {
    context! {
        id => s.id, name => s.name, schemas => s.schemas.to_vec(), tier => s.tier,
        markdown => s.supports_markdown, html => s.supports_html,
    }
}

// ---- handlers ------------------------------------------------------------------

pub async fn index(
    State(state): State<AppState>,
    ctx: AuthCtx,
    headers: HeaderMap,
    Query(q): Query<HashMap<String, String>>,
) -> AppResult {
    let term: String = q.get("q").map(|s| s.trim().chars().take(64).collect()).unwrap_or_default();
    let mut all = apprise_rs::services();
    all.sort_by_key(|s| s.name.to_ascii_lowercase());
    let total = all.len();
    let list: Vec<&ServiceInfo> = if term.is_empty() {
        let mut popular: Vec<&ServiceInfo> =
            POPULAR.iter().filter_map(|p| all.iter().copied().find(|s| s.id == *p || s.schemas.contains(p))).collect();
        let mut seen = std::collections::HashSet::new();
        popular.retain(|s| seen.insert(s.id));
        popular
    } else {
        let t = term.to_ascii_lowercase();
        all.iter()
            .copied()
            .filter(|s| {
                s.name.to_ascii_lowercase().contains(&t)
                    || s.id.contains(&t)
                    || s.schemas.iter().any(|x| x.contains(&t))
            })
            .collect()
    };
    let others: Vec<Value> = if term.is_empty() {
        all.iter().filter(|s| !list.iter().any(|p| p.id == s.id)).map(|s| service_card(s)).collect()
    } else {
        Vec::new()
    };
    ui::page(
        &state,
        &ctx,
        &headers,
        "url_builder.html",
        "url_builder",
        context! {
            q => term, services => list.iter().map(|s| service_card(s)).collect::<Vec<_>>(), others => others,
            total => total,
        },
    )
    .await
}

struct PageData<'a> {
    input: BuildInput,
    errors: Vec<(String, String)>,
    notice: Option<String>,
    result: Option<Value>,
    paste_error: Option<String>,
    svc: &'a ServiceInfo,
}

async fn render_service(state: &AppState, ctx: &AuthCtx, headers: &HeaderMap, d: PageData<'_>) -> AppResult {
    let (default_schema, parts) = parse_template(d.svc.example);
    let err_for = |k: &str| d.errors.iter().find(|(f, _)| f == k).map(|(_, e)| e.clone());
    let fields: Vec<Value> = field_names(&parts)
        .iter()
        .enumerate()
        .map(|(i, name)| {
            let secret = is_secret(name);
            context! {
                key => format!("f{i}"), name => name, label => label(name), secret => secret, host => is_host(name),
                // Secrets are never echoed back into the form after a build.
                value => if secret && d.result.is_some() { String::new() } else { d.input.values.get(name).cloned().unwrap_or_default() },
                error => err_for(name),
            }
        })
        .collect();
    let schema = if d.input.schema.is_empty() { default_schema } else { d.input.schema.clone() };
    let general: Vec<String> = d.errors.iter().filter(|(f, _)| f.is_empty()).map(|(_, e)| e.clone()).collect();
    let mut res = ui::page(
        state,
        ctx,
        headers,
        "url_builder_service.html",
        "url_builder",
        context! {
            s => context! {
                id => d.svc.id, name => d.svc.name, schemas => d.svc.schemas.to_vec(), docs_url => d.svc.docs_url,
                tier => d.svc.tier, markdown => d.svc.supports_markdown, html => d.svc.supports_html,
                example => d.svc.example, max_body => d.svc.max_body_len,
            },
            fields => fields, schema => schema, format => d.input.format, overflow => d.input.overflow,
            extra => d.input.extra, formats => FORMATS, overflows => OVERFLOWS,
            format_error => err_for("format"), overflow_error => err_for("overflow"), extra_error => err_for("extra"),
            general_errors => general, notice => d.notice, result => d.result, paste_error => &d.paste_error,
            max_field => MAX_FIELD,
        },
    )
    .await?;
    if !d.errors.is_empty() || d.paste_error.is_some() {
        *res.status_mut() = axum::http::StatusCode::UNPROCESSABLE_ENTITY;
    }
    Ok(res)
}

pub async fn service(
    State(state): State<AppState>,
    ctx: AuthCtx,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> AppResult {
    let svc = find_service(&id).ok_or(AppError::NotFound)?;
    let d = PageData {
        input: BuildInput::default(),
        errors: Vec::new(),
        notice: None,
        result: None,
        paste_error: None,
        svc,
    };
    render_service(&state, &ctx, &headers, d).await
}

fn read_input(svc: &ServiceInfo, form: &FormData) -> Result<BuildInput, Vec<(String, String)>> {
    let (_, parts) = parse_template(svc.example);
    let mut input = BuildInput {
        schema: form.text_or("schema"),
        format: form.text_or("format"),
        overflow: form.text_or("overflow"),
        extra: form.get("extra").unwrap_or_default().to_owned(),
        values: HashMap::new(),
    };
    let mut errors = Vec::new();
    for (i, name) in field_names(&parts).iter().enumerate() {
        let v = form.get(&format!("f{i}")).unwrap_or_default();
        if v.chars().count() > MAX_FIELD {
            errors.push((name.clone(), format!("Too long (max {MAX_FIELD} characters).")));
            continue;
        }
        input.values.insert(name.clone(), v.trim().to_owned());
    }
    if input.extra.len() > MAX_EXTRA {
        errors.push(("extra".into(), format!("Too long (max {MAX_EXTRA} characters).")));
        input.extra.clear();
    }
    if input.schema.len() > 32 {
        input.schema.clear();
    }
    if errors.is_empty() {
        Ok(input)
    } else {
        Err(errors)
    }
}

pub async fn service_post(State(state): State<AppState>, Path(id): Path<String>, f: AuthForm) -> AppResult {
    let svc = find_service(&id).ok_or(AppError::NotFound)?;
    let headers = HeaderMap::new();
    let form = &f.form;
    let mut d = PageData {
        input: BuildInput::default(),
        errors: Vec::new(),
        notice: None,
        result: None,
        paste_error: None,
        svc,
    };
    if form.get("action") == Some("parse") {
        let raw = form.get("paste").unwrap_or_default();
        if raw.len() > apprise_rs::MAX_URL_LEN {
            d.paste_error = Some("The pasted URL is too long.".into());
        } else {
            match parse_existing(svc, raw) {
                Ok(input) => {
                    d.input = input;
                    d.notice = Some("Fields were filled from the pasted URL. Review them and build the URL.".into());
                }
                Err(e) => d.paste_error = Some(e),
            }
        }
        return render_service(&state, &f.ctx, &headers, d).await;
    }
    let input = match read_input(svc, form) {
        Ok(i) => i,
        Err(errors) => {
            d.errors = errors;
            return render_service(&state, &f.ctx, &headers, d).await;
        }
    };
    d.input = input;
    match build(svc, &d.input) {
        Ok(url) => match apprise_rs::parse(&url) {
            Ok(notifier) => {
                d.result = Some(context! {
                    url => url, redacted => notifier.redacted_url(), hosts => notifier.target_hosts(),
                    service => notifier.service().name, name => svc.name,
                });
            }
            Err(e) => d.errors.push((String::new(), format!("Apprise rejected the URL: {e}"))),
        },
        Err(errors) => d.errors = errors,
    }
    render_service(&state, &f.ctx, &headers, d).await
}
