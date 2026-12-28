//! Shared helpers for the ops batch.

use sha2::{Digest, Sha256};

use super::super::{invalid, token, token_char};
use crate::transport::HttpRequest;
use crate::url::{enc, validate_hostname, AppriseUrl};
use crate::{Outcome, ParseError, Transport};

/// Apprise `app_desc` equivalent used as a fallback title.
pub(crate) const APP_DESC: &str = "NotifyWizard Notifications";

pub(crate) fn sha256_hex(s: &str) -> String {
    hex::encode(Sha256::digest(s.as_bytes()))
}

/// Optional free-text query argument (first matching key), rejecting
/// control characters and capping the length.
pub(crate) fn text(
    u: &AppriseUrl,
    keys: &[&str],
    field: &'static str,
    max: usize,
) -> Result<Option<String>, ParseError> {
    match u.get_any(keys).map(str::trim).filter(|v| !v.is_empty()) {
        None => Ok(None),
        Some(v) if v.chars().count() > max || v.chars().any(char::is_control) => {
            Err(invalid(field, "unexpected format"))
        }
        Some(v) => Ok(Some(v.to_string())),
    }
}

/// Apprise `parse_choice`: case-insensitive match on the full value or a
/// unique prefix.
pub(crate) fn choice(v: &str, options: &[&'static str]) -> Option<&'static str> {
    let v = v.trim().to_ascii_lowercase();
    if v.is_empty() {
        return None;
    }
    if let Some(o) = options.iter().find(|o| o.eq_ignore_ascii_case(&v)) {
        return Some(o);
    }
    let mut hits = options.iter().filter(|o| o.to_ascii_lowercase().starts_with(&v));
    match (hits.next(), hits.next()) {
        (Some(o), None) => Some(o),
        _ => None,
    }
}

/// Optional choice-valued query argument.
pub(crate) fn choice_arg(
    u: &AppriseUrl,
    keys: &[&str],
    field: &'static str,
    options: &[&'static str],
    default: &'static str,
) -> Result<&'static str, ParseError> {
    match u.get_any(keys) {
        None => Ok(default),
        Some(v) => choice(v, options).ok_or_else(|| invalid(field, format!("expected one of {}", options.join("|")))),
    }
}

/// Opaque secret token from the first non-empty candidate.
pub(crate) fn secret_token(
    v: Option<&str>,
    field: &'static str,
    len: std::ops::RangeInclusive<usize>,
) -> Result<String, ParseError> {
    token(v, field, len, token_char)
}

/// Execute `req`; on HTTP 2xx run `check` over the response body (JSON or
/// `Null`) to confirm acceptance; other statuses use the generic mapping.
pub(crate) async fn send_check(
    transport: &Transport,
    req: HttpRequest,
    check: impl Fn(&serde_json::Value) -> Result<Option<String>, String>,
) -> Outcome {
    match transport.execute(req).await {
        Ok(resp) if resp.ok() => {
            let v = resp.json().unwrap_or(serde_json::Value::Null);
            match check(&v) {
                Ok(provider_id) => Outcome::Accepted { provider_id },
                Err(reason) => Outcome::Rejected { reason },
            }
        }
        Ok(resp) => resp.outcome(None),
        Err(o) => o,
    }
}

/// Canonical (hyphenated) UUID, returned lower-cased.
pub(crate) fn uuid_str(v: &str) -> Option<String> {
    let v = v.trim();
    let ok = v.len() == 36
        && v.char_indices().all(|(i, c)| if matches!(i, 8 | 13 | 18 | 23) { c == '-' } else { c.is_ascii_hexdigit() });
    ok.then(|| v.to_ascii_lowercase())
}

/// `+key=value` query entries (Apprise `qsd+`) as validated pairs.
pub(crate) fn plus_args(u: &AppriseUrl, field: &'static str) -> Result<Vec<(String, String)>, ParseError> {
    let mut out = Vec::new();
    for (k, v) in &u.headers {
        if k.is_empty() || k.len() > 256 || v.len() > 1024 || k.chars().chain(v.chars()).any(char::is_control) {
            return Err(invalid(field, "unexpected format"));
        }
        out.push((k.clone(), v.clone()));
    }
    Ok(out)
}

pub(crate) fn pairs_json(pairs: &[(String, String)]) -> serde_json::Value {
    serde_json::Value::Object(pairs.iter().map(|(k, v)| (k.clone(), serde_json::json!(v))).collect())
}

/// Redacted `&+k=v` suffix for `plus_args`.
pub(crate) fn pairs_query(pairs: &[(String, String)]) -> String {
    pairs.iter().map(|(k, v)| format!("&+{}={}", enc(k), enc(v))).collect()
}

/// Incident de-duplication key (Apprise semantics): explicit key, else a
/// per-notifier random key for pure `trigger` mode, else a SHA-256 of the
/// title (or first body line) so related firing/resolve events correlate.
pub(crate) fn dedup_key(explicit: Option<&str>, trigger: bool, trigger_key: &str, title: &str, body: &str) -> String {
    match explicit {
        Some(d) => d.to_string(),
        None if trigger => trigger_key.to_string(),
        None => {
            let seed = if title.is_empty() { body.split('\n').next().unwrap_or_default().trim() } else { title };
            sha256_hex(seed)
        }
    }
}

/// Apprise default-theme notification image (128x128).
pub(crate) fn image_url(t: crate::NotifyType) -> String {
    format!(
        "https://github.com/caronc/apprise/raw/master/apprise/assets/themes/default/apprise-{}-128x128.png",
        super::super::type_str(t)
    )
}

const FORBIDDEN_HEADERS: &[&str] = &[
    "host",
    "content-length",
    "content-type",
    "transfer-encoding",
    "connection",
    "upgrade",
    "te",
    "trailer",
    "keep-alive",
    "proxy-authorization",
    "proxy-connection",
    "expect",
];

/// `+Header=value` entries validated as extra HTTP headers.
pub(crate) fn extra_headers(u: &AppriseUrl) -> Result<Vec<(String, String)>, ParseError> {
    let mut out = Vec::new();
    for (k, v) in &u.headers {
        let name_ok = !k.is_empty()
            && k.len() <= 128
            && k.chars().all(|c| c.is_ascii_alphanumeric() || "!#$%&'*+-.^_`|~".contains(c));
        if !name_ok || FORBIDDEN_HEADERS.contains(&k.to_ascii_lowercase().as_str()) {
            return Err(invalid("header", format!("header `{k}` is not allowed")));
        }
        if v.len() > 4096 || v.chars().any(char::is_control) {
            return Err(invalid("header", format!("invalid value for header `{k}`")));
        }
        out.push((k.clone(), v.clone()));
    }
    Ok(out)
}

/// Minimal `local@domain.tld` check.
pub(crate) fn is_email(s: &str) -> bool {
    let Some((local, domain)) = s.split_once('@') else { return false };
    !local.is_empty()
        && local.len() <= 64
        && !local.chars().any(|c| c.is_whitespace() || c.is_control() || "<>(),;:\\\"[]@".contains(c))
        && domain.contains('.')
        && validate_hostname(domain).is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn choice_prefix() {
        assert_eq!(choice("TRIG", &["trigger", "resolve"]), Some("trigger"));
        assert_eq!(choice("x", &["trigger", "resolve"]), None);
        assert_eq!(choice("r", &["resolve", "recover"]), None);
        assert_eq!(choice("resolve", &["resolve", "resolved"]), Some("resolve"));
    }
}
