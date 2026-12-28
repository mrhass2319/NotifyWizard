//! Shared helpers for the chat batch.

use serde_json::Value;
use url::Url;

use crate::services::{token, type_str};
use crate::transport::HttpRequest;
use crate::{NotifyType, Outcome, ParseError, Transport};

const IMAGE_BASE: &str = "https://github.com/caronc/apprise/raw/master/apprise/assets/themes/default";

/// Apprise default theme icon URL for a notification type (`size` e.g. `72x72`).
pub(super) fn image_url(t: NotifyType, size: &str) -> String {
    format!("{IMAGE_BASE}/apprise-{}-{size}.png", type_str(t))
}

/// Execute `req`; on HTTP 2xx run `check` against the JSON body (`Null` if the
/// body is not JSON). `check` returns the provider id or a short failure label.
pub(super) async fn send_checked(
    transport: &Transport,
    req: HttpRequest,
    check: impl Fn(&Value) -> Result<Option<String>, &'static str>,
) -> Outcome {
    match transport.execute(req).await {
        Err(o) => o,
        Ok(resp) if !resp.ok() => resp.outcome(None),
        Ok(resp) => {
            let v = resp.json().unwrap_or(Value::Null);
            match check(&v) {
                Ok(id) => Outcome::Accepted { provider_id: id },
                Err(label) => {
                    let snip = resp.snippet();
                    Outcome::Rejected {
                        reason: if snip.is_empty() { label.to_string() } else { format!("{label}: {snip}") },
                    }
                }
            }
        }
    }
}

/// Truncate to at most `max` UTF-8 bytes on a char boundary.
pub(super) fn truncate_bytes(s: &str, max: usize) -> String {
    if s.len() <= max {
        return s.to_string();
    }
    let mut end = max;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    s[..end].to_string()
}

/// Validate an opaque secret token (no whitespace/control/URL structure chars).
pub(super) fn opaque(v: Option<&str>, field: &'static str) -> Result<String, ParseError> {
    token(v, field, 1..=512, crate::services::token_char)
}

/// Match a native `http(s)://host/prefix.../rest` URL. Returns the remaining
/// path segments and the raw query (with leading `?`, or empty).
pub(super) fn native(url: &str, hosts: &[&str], prefix: &[&str]) -> Option<(Vec<String>, String)> {
    let u = Url::parse(url).ok()?;
    if !matches!(u.scheme(), "https" | "http") || u.port().is_some() {
        return None;
    }
    let host = u.host_str()?.to_ascii_lowercase();
    if !hosts.contains(&host.as_str()) {
        return None;
    }
    let mut segs: Vec<String> = u.path_segments()?.filter(|s| !s.is_empty()).map(str::to_string).collect();
    if segs.len() < prefix.len() || !segs.iter().zip(prefix).all(|(a, b)| a.eq_ignore_ascii_case(b)) {
        return None;
    }
    segs.drain(..prefix.len());
    let q = u.query().map(|q| format!("?{q}")).unwrap_or_default();
    Some((segs, q))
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

/// Validate user supplied `+Header=Value` pairs.
pub(super) fn custom_headers(pairs: &[(String, String)]) -> Result<Vec<(String, String)>, ParseError> {
    for (k, v) in pairs {
        let name_ok = !k.is_empty()
            && k.len() <= 128
            && k.chars().all(|c| c.is_ascii_alphanumeric() || "!#$%&'*+-.^_`|~".contains(c));
        if !name_ok || FORBIDDEN_HEADERS.contains(&k.to_ascii_lowercase().as_str()) {
            return Err(crate::services::invalid("header", format!("header `{k}` is not allowed")));
        }
        if v.len() > 4096 || v.chars().any(|c| c.is_control()) {
            return Err(crate::services::invalid("header", format!("invalid value for header `{k}`")));
        }
    }
    Ok(pairs.to_vec())
}

/// Validate a `url_prefix` argument into path segments.
pub(super) fn url_prefix(p: Option<&str>) -> Result<Vec<String>, ParseError> {
    let Some(p) = p else { return Ok(Vec::new()) };
    let segs: Vec<String> = p.split('/').filter(|s| !s.is_empty()).map(str::to_string).collect();
    let ok = |s: &String| s != "." && s != ".." && s.chars().all(|c| c.is_ascii_alphanumeric() || "-._~".contains(c));
    if segs.len() > 16 || !segs.iter().all(ok) {
        return Err(crate::services::invalid("url_prefix", "invalid path prefix"));
    }
    Ok(segs)
}
