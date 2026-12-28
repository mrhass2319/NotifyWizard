//! Shared helpers for the cloud batch (email APIs, token caching, small
//! response parsers).

use std::sync::Mutex;
use std::time::{Duration, Instant};

use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine as _;
use secrecy::SecretString;

use super::super::*;
use crate::format::{convert, sanitize_html, title_text};
use crate::url::AppriseUrl;
use crate::{BodyFormat, Message};

pub(crate) const EMPTY_SUBJECT: &str = "<no subject>";

/// A validated email address with optional display name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Addr {
    pub name: Option<String>,
    pub email: String,
}

impl Addr {
    /// RFC 5322 display form (`Name <email>` or bare `email`).
    pub(crate) fn formatted(&self) -> String {
        match &self.name {
            Some(n) => format!("{} <{}>", display_name(n), self.email),
            None => self.email.clone(),
        }
    }

    pub(crate) fn with_name(mut self, name: Option<&str>) -> Self {
        if let Some(n) = name.map(str::trim).filter(|n| !n.is_empty() && valid_name(n)) {
            self.name = Some(n.to_string());
        }
        self
    }
}

/// Encode a display name like Python's `formataddr` (quote specials,
/// RFC 2047 for non-ASCII).
pub(crate) fn display_name(n: &str) -> String {
    if !n.is_ascii() {
        return format!("=?utf-8?b?{}?=", b64(n.as_bytes()));
    }
    if n.chars().any(|c| "()<>[]:;@\\,.\"".contains(c)) {
        format!("\"{}\"", n.replace('\\', "\\\\").replace('"', "\\\""))
    } else {
        n.to_string()
    }
}

fn valid_name(n: &str) -> bool {
    n.chars().count() <= 128 && !n.chars().any(|c| c.is_control() || c == '<' || c == '>')
}

fn valid_email(email: &str) -> bool {
    let Some((local, domain)) = email.rsplit_once('@') else { return false };
    !local.is_empty()
        && local.len() <= 64
        && !local.starts_with('.')
        && !local.ends_with('.')
        && !local.contains("..")
        && local.chars().all(|c| c.is_ascii_alphanumeric() || "._%+-'!#$&*=^`{|}~".contains(c))
        && domain.contains('.')
        && crate::url::validate_hostname(domain).is_ok()
}

/// Parse `email` or `Name <email>`.
pub(crate) fn parse_addr(s: &str) -> Option<Addr> {
    let s = s.trim();
    if s.is_empty() || s.len() > 320 || s.chars().any(char::is_control) {
        return None;
    }
    let (name, email) = match (s.rfind('<'), s.strip_suffix('>')) {
        (Some(i), Some(inner)) => {
            let n = s[..i].trim().trim_matches('"').trim();
            (Some(n).filter(|n| !n.is_empty()), inner[i + 1..].trim())
        }
        (None, None) => (None, s.strip_prefix("mailto:").unwrap_or(s)),
        _ => return None,
    };
    if !valid_email(email) || name.is_some_and(|n| !valid_name(n)) {
        return None;
    }
    Some(Addr { name: name.map(str::to_string), email: email.to_string() })
}

pub(crate) fn addr(s: &str, field: &'static str) -> Result<Addr, ParseError> {
    parse_addr(s).ok_or_else(|| invalid(field, "invalid email address"))
}

/// Split an Apprise email list, keeping `Name <email>` entries intact.
pub(crate) fn split_emails(s: &str) -> Vec<String> {
    let mut out = Vec::new();
    for part in s.split([',', ';']).map(str::trim).filter(|p| !p.is_empty()) {
        if part.contains('<') {
            out.push(part.to_string());
        } else {
            out.extend(part.split_whitespace().map(str::to_string));
        }
    }
    out
}

/// Parse a list of addresses, de-duplicating by email (case-insensitive).
pub(crate) fn addrs<I: IntoIterator<Item = String>>(items: I, field: &'static str) -> Result<Vec<Addr>, ParseError> {
    let mut out: Vec<Addr> = Vec::new();
    for item in items {
        let a = addr(&item, field)?;
        if !out.iter().any(|o| o.email.eq_ignore_ascii_case(&a.email)) {
            out.push(a);
        }
    }
    if out.len() > 100 {
        return Err(invalid(field, "too many recipients (max 100)"));
    }
    Ok(out)
}

/// Query list values for an email list argument (`to`, `cc`, ...).
pub(crate) fn query_emails(u: &AppriseUrl, key: &str) -> Vec<String> {
    u.query.iter().filter(|(k, _)| k == key).flat_map(|(_, v)| split_emails(v)).collect()
}

/// Recipients sharing one message (Apprise cc/bcc semantics).
#[derive(Debug, Clone, Default)]
pub(crate) struct Recipients {
    pub to: Vec<Addr>,
    pub cc: Vec<Addr>,
    pub bcc: Vec<Addr>,
    pub reply: Vec<Addr>,
}

fn contains(list: &[&str], email: &str) -> bool {
    list.iter().any(|e| e.eq_ignore_ascii_case(email))
}

impl Recipients {
    /// Parse `cc`, `bcc` and `reply` query args (targets are filled by caller).
    pub(crate) fn from_query(u: &AppriseUrl, reply_key: &str) -> Result<Self, ParseError> {
        Ok(Self {
            to: Vec::new(),
            cc: addrs(query_emails(u, "cc"), "cc")?,
            bcc: addrs(query_emails(u, "bcc"), "bcc")?,
            reply: addrs(query_emails(u, reply_key), "reply")?,
        })
    }

    /// cc minus bcc minus the given target emails.
    pub(crate) fn cc_for(&self, targets: &[&str]) -> Vec<&Addr> {
        self.cc
            .iter()
            .filter(|a| {
                !contains(targets, &a.email) && !self.bcc.iter().any(|b| b.email.eq_ignore_ascii_case(&a.email))
            })
            .collect()
    }

    /// bcc minus the given target emails.
    pub(crate) fn bcc_for(&self, targets: &[&str]) -> Vec<&Addr> {
        self.bcc.iter().filter(|a| !contains(targets, &a.email)).collect()
    }

    pub(crate) fn reply_for(&self, targets: &[&str]) -> Vec<&Addr> {
        self.reply.iter().filter(|a| !contains(targets, &a.email)).collect()
    }

    /// Short display of targets for redacted URLs.
    pub(crate) fn display_to(&self) -> String {
        self.to.iter().map(|a| crate::url::enc(&a.email)).collect::<Vec<_>>().join("/")
    }

    /// `cc`/`bcc`/`reply` query string fragment for redacted URLs.
    pub(crate) fn display_query(&self, reply_key: &str) -> String {
        let mut q = Vec::new();
        for (k, l) in [("cc", &self.cc), ("bcc", &self.bcc), (reply_key, &self.reply)] {
            if !l.is_empty() {
                let v = l.iter().map(|a| crate::url::enc(&a.email)).collect::<Vec<_>>().join(",");
                q.push(format!("{k}={v}"));
            }
        }
        q.join("&")
    }
}

/// Whether the email body should be HTML (`?format=text` selects plain text).
pub(crate) fn wants_html(u: &AppriseUrl) -> Result<bool, ParseError> {
    match u.get("format").map(str::to_ascii_lowercase).as_deref() {
        None | Some("html") | Some("markdown") => Ok(true),
        Some("text") => Ok(false),
        Some(_) => Err(invalid("format", "expected html, markdown or text")),
    }
}

/// Rendered email content.
pub(crate) struct Content {
    pub subject: String,
    pub html: String,
    pub text: String,
    /// Primary format (HTML unless a plain-text message or `format=text`).
    pub is_html: bool,
}

impl Content {
    pub(crate) fn new(message: &Message, html_default: bool, empty_subject: &str) -> Self {
        let title = title_text(message);
        let subject = if title.is_empty() { empty_subject.to_string() } else { title };
        let html = sanitize_html(&convert(&message.body, message.format, BodyFormat::Html));
        let text = convert(&message.body, message.format, BodyFormat::Text);
        Self { subject, html, text, is_html: html_default }
    }

    /// Primary body according to `is_html`.
    pub(crate) fn body(&self) -> &str {
        if self.is_html {
            &self.html
        } else {
            &self.text
        }
    }
}

/// Validated email API key (`[A-Za-z0-9._-]`).
pub(crate) fn api_key(v: Option<&str>, field: &'static str) -> Result<String, ParseError> {
    token(v, field, 1..=256, |c| alnum_dash(c) || c == '.')
}

/// Common URL form `{schema}://{apikey}:{from_user}@{domain}/{targets}`
/// (also `?apikey=`, `?from=`, `?name=`, `?to=`).
pub(crate) struct KeyFromUrl {
    pub apikey: String,
    pub from: Addr,
    pub rcpt: Recipients,
}

pub(crate) fn parse_key_from(
    u: &AppriseUrl,
    key_ok: impl Fn(Option<&str>) -> Result<String, ParseError>,
    reply_key: &str,
) -> Result<KeyFromUrl, ParseError> {
    let apikey = key_ok(u.get("apikey").or(u.user.as_deref()))?;
    let mut targets: Vec<String> = Vec::new();
    let from_str = match u.get("from") {
        Some(f) => {
            if parse_addr(&u.host).is_some() {
                targets.push(u.host.clone());
            }
            f.to_string()
        }
        None => {
            let local = u.password.as_deref().or(u.user.as_deref()).ok_or(ParseError::Missing("from"))?;
            if u.host.is_empty() {
                return Err(ParseError::Missing("from"));
            }
            format!("{local}@{}", u.host)
        }
    };
    let from = addr(&from_str, "from")?.with_name(u.get("name"));
    targets.extend(u.path.iter().cloned());
    targets.extend(query_emails(u, "to"));
    let mut rcpt = Recipients::from_query(u, reply_key)?;
    rcpt.to = addrs(targets, "to")?;
    if rcpt.to.is_empty() {
        rcpt.to.push(Addr { name: None, email: from.email.clone() });
    }
    Ok(KeyFromUrl { apikey, from, rcpt })
}

/// Cached OAuth bearer token with expiry.
#[derive(Default)]
pub(crate) struct TokenCache(Mutex<Option<(SecretString, Instant)>>);

impl TokenCache {
    pub(crate) fn get(&self) -> Option<SecretString> {
        let guard = self.0.lock().ok()?;
        guard.as_ref().filter(|(_, exp)| Instant::now() < *exp).map(|(t, _)| t.clone())
    }

    /// Store a token valid for `expires_in` seconds (minus a safety margin).
    pub(crate) fn set(&self, token: SecretString, expires_in: u64) {
        let ttl = Duration::from_secs(expires_in.clamp(20, 24 * 3600).saturating_sub(10));
        if let Ok(mut g) = self.0.lock() {
            *g = Some((token, Instant::now() + ttl));
        }
    }

    pub(crate) fn clear(&self) {
        if let Ok(mut g) = self.0.lock() {
            *g = None;
        }
    }
}

/// Parse an OAuth token response: `(access_token, expires_in)`.
pub(crate) fn token_response(v: &serde_json::Value, default_ttl: u64) -> Option<(String, u64)> {
    let tok = v.get("access_token")?.as_str()?.trim();
    if tok.is_empty() || !tok.chars().all(|c| c.is_ascii_graphic()) {
        return None;
    }
    let ttl = match v.get("expires_in") {
        Some(serde_json::Value::Number(n)) => n.as_u64(),
        Some(serde_json::Value::String(s)) => s.parse().ok(),
        _ => None,
    }
    .unwrap_or(default_ttl);
    Some((tok.to_string(), ttl))
}

/// First `<tag>value</tag>` in an XML document (AWS query API responses).
pub(crate) fn xml_tag(body: &[u8], tag: &str) -> Option<String> {
    let s = std::str::from_utf8(body).ok()?;
    let open = format!("<{tag}>");
    let start = s.find(&open)? + open.len();
    let end = s[start..].find(&format!("</{tag}>"))? + start;
    let v = s[start..end].trim();
    (!v.is_empty()).then(|| v.to_string())
}

pub(crate) fn b64(data: &[u8]) -> String {
    STANDARD.encode(data)
}

pub(crate) fn b64url(data: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(data)
}

/// Decode base64url (padding optional; standard alphabet tolerated).
pub(crate) fn b64url_decode(s: &str) -> Option<Vec<u8>> {
    let s = s.trim().trim_end_matches('=');
    let s: String = s
        .chars()
        .map(|c| {
            if c == '+' {
                '-'
            } else if c == '/' {
                '_'
            } else {
                c
            }
        })
        .collect();
    URL_SAFE_NO_PAD.decode(s.as_bytes()).ok()
}

/// Apprise `is_phone_no`: 10-14 digits once formatting is stripped; returns
/// `+digits`.
pub(crate) fn phone(s: &str) -> Option<String> {
    let s = s.trim();
    if s.is_empty() || !s.chars().all(|c| c.is_ascii_digit() || matches!(c, '+' | '-' | '(' | ')' | ' ' | '.')) {
        return None;
    }
    let digits: String = s.chars().filter(char::is_ascii_digit).collect();
    (10..=14).contains(&digits.len()).then(|| format!("+{digits}"))
}

/// Redacted display URL: `{schema}://{parts...}/?{params}`.
pub(crate) fn redacted(schema: &str, parts: &[&str], params: &[(&str, String)]) -> String {
    let q: Vec<String> =
        params.iter().filter(|(_, v)| !v.is_empty()).map(|(k, v)| format!("{k}={}", crate::url::enc(v))).collect();
    let q = if q.is_empty() { String::new() } else { format!("?{}", q.join("&")) };
    format!("{schema}://{}/{q}", parts.iter().filter(|p| !p.is_empty()).copied().collect::<Vec<_>>().join("/"))
}

/// Send one request per primary recipient and combine the outcomes.
pub(crate) async fn per_target<F>(transport: &crate::Transport, to: &[Addr], build: F, ok: &[u16]) -> Outcome
where
    F: Fn(&Addr) -> crate::transport::HttpRequest,
{
    let mut outs = Vec::with_capacity(to.len());
    for a in to {
        outs.push(send_ok(transport, build(a), ok, |_| None).await);
    }
    combine(outs)
}

/// Like `Transport::send`, but 2xx statuses not in `ok` are rejected.
pub(crate) async fn send_ok(
    transport: &crate::Transport,
    req: crate::transport::HttpRequest,
    ok: &[u16],
    id: impl Fn(&serde_json::Value) -> Option<String>,
) -> Outcome {
    match transport.execute(req).await {
        Ok(r) if r.ok() && !ok.contains(&r.status) => {
            crate::transport::rejected(&format!("unexpected HTTP {}", r.status))
        }
        Ok(r) => {
            let pid = if r.ok() { r.json().and_then(|v| id(&v)) } else { None };
            r.outcome(pid)
        }
        Err(o) => o,
    }
}

/// `[{"email": ...}]` (with `name` when present).
pub(crate) fn email_objs(list: &[&Addr]) -> serde_json::Value {
    list.iter()
        .map(|a| match &a.name {
            Some(n) => serde_json::json!({"email": a.email, "name": n}),
            None => serde_json::json!({"email": a.email}),
        })
        .collect()
}

pub(crate) fn formatted(list: &[&Addr]) -> Vec<String> {
    list.iter().map(|a| a.formatted()).collect()
}

/// Redacted URL for the `{apikey}:{from}@{domain}` email family.
pub(crate) fn redacted_key_from(schema: &str, from: &Addr, rcpt: &Recipients, reply_key: &str) -> String {
    let mut q = vec![("from", from.email.clone())];
    if let Some(n) = &from.name {
        q.push(("name", n.clone()));
    }
    let base = redacted(schema, &[MASK, &rcpt.display_to()], &q);
    let extra = rcpt.display_query(reply_key);
    if extra.is_empty() {
        base
    } else {
        format!("{base}&{extra}")
    }
}

/// Common URL form `{schema}://{user}@{domain}/{apikey}/{targets}` with
/// `?name=`, `?to=`, `?cc=`, `?bcc=`, `?batch=`, `+headers` and `:tokens`.
pub(crate) struct DomainKeyUrl {
    pub apikey: String,
    pub from: Addr,
    pub rcpt: Recipients,
    pub headers: Vec<(String, String)>,
    pub tokens: Vec<(String, String)>,
    pub batch: bool,
}

pub(crate) fn parse_domain_key(u: &AppriseUrl, allow_from: bool) -> Result<DomainKeyUrl, ParseError> {
    let mut path = u.path.clone();
    let apikey = if path.is_empty() { None } else { Some(path.remove(0)) };
    let apikey = api_key(apikey.as_deref(), "apikey")?;
    let user = u.user.as_deref().ok_or(ParseError::Missing("user"))?;
    let domain = crate::url::validate_hostname(&u.host)?;
    let mut from = match u.get("from").filter(|_| allow_from) {
        Some(f) => addr(f, "from")?,
        None => addr(&format!("{user}@{domain}"), "user")?,
    };
    from = from.with_name(u.get("name"));
    path.extend(query_emails(u, "to"));
    let mut rcpt = Recipients::from_query(u, "reply")?;
    rcpt.to = addrs(path, "to")?;
    if rcpt.to.is_empty() {
        rcpt.to.push(from.clone());
    }
    for (k, v) in u.headers.iter().chain(u.payload_map.iter()) {
        if k.is_empty() || k.len() > 128 || !k.chars().all(token_char) || v.chars().any(char::is_control) {
            return Err(invalid("headers", format!("invalid header or token `{k}`")));
        }
    }
    Ok(DomainKeyUrl {
        apikey,
        from,
        rcpt,
        headers: u.headers.clone(),
        tokens: u.payload_map.clone(),
        batch: u.get_bool("batch", false),
    })
}

/// `us` (default) or `eu`.
pub(crate) fn region_eu(u: &AppriseUrl) -> Result<bool, ParseError> {
    match u.get("region").map(str::to_ascii_lowercase).as_deref() {
        None | Some("us") => Ok(false),
        Some("eu") => Ok(true),
        Some(_) => Err(invalid("region", "expected us or eu")),
    }
}

/// Redacted URL for the `{user}@{domain}/{apikey}` email family.
pub(crate) fn redacted_domain_key(schema: &str, p: &DomainKeyUrl, extra: &[(&str, String)]) -> String {
    let from = crate::url::enc(&p.from.email).replace("%40", "@");
    let mut q: Vec<(&str, String)> = Vec::new();
    if let Some(n) = &p.from.name {
        q.push(("name", n.clone()));
    }
    if p.batch {
        q.push(("batch", "yes".into()));
    }
    q.extend(extra.iter().cloned());
    let base = redacted(schema, &[&from, MASK, &p.rcpt.display_to()], &q);
    let extra = p.rcpt.display_query("reply");
    if extra.is_empty() {
        base
    } else {
        format!("{base}{}{extra}", if base.contains('?') { "&" } else { "?" })
    }
}

/// Split targets into batches (`size` when batching, else one each).
pub(crate) fn batches(to: &[Addr], batch: bool, size: usize) -> Vec<&[Addr]> {
    to.chunks(if batch { size.max(1) } else { 1 }).collect()
}
