//! Shared helpers for the push batch.

use ::url::Url;

use crate::format::{body_as, title_text, truncate};
use crate::services::*;
use crate::transport::{HttpRequest, HttpResponse};
use crate::url::AppriseUrl;
use crate::{BodyFormat, Message, NotifyType, Outcome, Transport};

/// Apprise `asset.ascii()` status markers.
pub(super) fn ascii(t: NotifyType) -> &'static str {
    match t {
        NotifyType::Info => "[i]",
        NotifyType::Success => "[+]",
        NotifyType::Warning => "[~]",
        NotifyType::Failure => "[!]",
    }
}

/// Body as plain text, truncated to `max` characters.
pub(super) fn text(m: &Message, max: Option<usize>) -> String {
    body_as(m, BodyFormat::Text, max)
}

/// Plain-text title, truncated to `max` characters.
pub(super) fn title(m: &Message, max: usize) -> String {
    truncate(&title_text(m), max)
}

/// Query argument (first matching alias) or the URL host, as Apprise does for
/// single-token services.
pub(super) fn arg_or_host<'a>(u: &'a AppriseUrl, keys: &[&str]) -> Option<&'a str> {
    u.get_any(keys).or_else(|| Some(u.host.as_str()).filter(|h| !h.is_empty()))
}

/// Execute `req`; on a 2xx response apply `check` to the body. A failed
/// check is a permanent rejection.
pub(super) async fn send_check(
    transport: &Transport,
    req: HttpRequest,
    check: impl Fn(&HttpResponse) -> Result<Option<String>, String>,
) -> Outcome {
    match transport.execute(req).await {
        Ok(resp) if resp.ok() => match check(&resp) {
            Ok(provider_id) => Outcome::Accepted { provider_id },
            Err(reason) => Outcome::Rejected { reason },
        },
        Ok(resp) => resp.outcome(None),
        Err(o) => o,
    }
}

/// Response-check helper: JSON `key` must equal one of `ok` (numbers or
/// strings, compared textually; booleans never match).
pub(super) fn json_code(resp: &HttpResponse, key: &str, ok: &[&str]) -> Result<serde_json::Value, String> {
    let v = resp.json().ok_or_else(|| format!("unexpected response: {}", resp.snippet()))?;
    match v.get(key) {
        Some(serde_json::Value::Number(n)) if ok.contains(&n.to_string().as_str()) => Ok(v),
        Some(serde_json::Value::String(s)) if ok.contains(&s.as_str()) => Ok(v),
        _ => Err(format!("provider refused the notification: {}", resp.snippet())),
    }
}

/// Match a native `https://` URL against `host` and a fixed path prefix;
/// returns the parsed URL and the remaining path segments.
pub(super) fn native(url: &str, hosts: &[&str], prefix: &[&str], allow_http: bool) -> Option<(Url, Vec<String>)> {
    let u = Url::parse(url).ok()?;
    if !(u.scheme() == "https" || (allow_http && u.scheme() == "http")) {
        return None;
    }
    let host = u.host_str()?;
    if !hosts.iter().any(|h| h.eq_ignore_ascii_case(host)) || u.port().is_some() {
        return None;
    }
    let segs: Vec<String> = u.path_segments()?.filter(|s| !s.is_empty()).map(str::to_string).collect();
    if segs.len() < prefix.len() || !segs.iter().zip(prefix).all(|(a, b)| a == b) {
        return None;
    }
    Some((u.clone(), segs[prefix.len()..].to_vec()))
}

/// Query string of a native URL (for re-parsing as an Apprise URL).
pub(super) fn native_query(u: &Url) -> String {
    u.query().map(|q| format!("?{q}")).unwrap_or_default()
}

/// Validate an optional `http(s)://` link argument.
pub(super) fn link(v: Option<&str>, field: &'static str) -> Result<Option<String>, ParseError> {
    match v {
        None => Ok(None),
        Some(v) => {
            let ok = Url::parse(v).ok().is_some_and(|u| matches!(u.scheme(), "http" | "https") && u.has_host());
            if ok && !v.chars().any(char::is_whitespace) {
                Ok(Some(v.to_string()))
            } else {
                Err(invalid(field, "expected an http(s) URL"))
            }
        }
    }
}

/// Lowercase hex check.
pub(super) fn is_hex(c: char) -> bool {
    c.is_ascii_hexdigit()
}

/// UUID (any version) validation, case-insensitive.
pub(super) fn uuid_like(v: Option<&str>, field: &'static str, v4: bool) -> Result<String, ParseError> {
    let s = token(v, field, 36..=36, |c| is_hex(c) || c == '-')?;
    let parts: Vec<&str> = s.split('-').collect();
    let lens = [8, 4, 4, 4, 12];
    let shape = parts.len() == 5 && parts.iter().zip(lens).all(|(p, l)| p.len() == l);
    let version = !v4
        || (parts.get(2).is_some_and(|p| p.starts_with('4'))
            && parts.get(3).is_some_and(|p| p.starts_with(['8', '9', 'a', 'b', 'A', 'B'])));
    if shape && version {
        Ok(s)
    } else {
        Err(invalid(field, "expected a UUID"))
    }
}

/// `schema://{MASK}/?k=v...` style redacted URL.
pub(super) fn redacted(schema: &str, parts: &[&str], params: &[(&str, String)]) -> String {
    let q: Vec<String> =
        params.iter().filter(|(_, v)| !v.is_empty()).map(|(k, v)| format!("{k}={}", crate::url::enc(v))).collect();
    let q = if q.is_empty() { String::new() } else { format!("?{}", q.join("&")) };
    format!("{schema}://{}/{q}", parts.join("/"))
}

const FORBIDDEN_HEADERS: &[&str] = &[
    "host",
    "content-length",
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

/// Validate user-supplied `+Header=value` pairs.
pub(super) fn headers(list: &[(String, String)]) -> Result<Vec<(String, String)>, ParseError> {
    for (k, v) in list {
        let name_ok = !k.is_empty()
            && k.len() <= 128
            && k.chars().all(|c| c.is_ascii_alphanumeric() || "!#$%&'*+-.^_`|~".contains(c));
        if !name_ok || FORBIDDEN_HEADERS.contains(&k.to_ascii_lowercase().as_str()) {
            return Err(invalid("header", format!("header `{k}` is not allowed")));
        }
        if v.len() > 4096 || v.chars().any(char::is_control) {
            return Err(invalid("header", format!("invalid value for header `{k}`")));
        }
    }
    Ok(list.to_vec())
}

/// Apprise default theme image for a notification type.
pub(super) fn image_url(t: NotifyType, size: &str) -> String {
    format!(
        "https://github.com/caronc/apprise/raw/master/apprise/assets/themes/default/apprise-{}-{size}.png",
        type_str(t)
    )
}

/// AES-128-CBC with PKCS#7 padding (built on the block cipher re-exported by `aes-gcm`).
pub(super) fn aes128_cbc(key: &[u8; 16], iv: &[u8; 16], data: &[u8]) -> Vec<u8> {
    use aes_gcm::aes::cipher::{generic_array::GenericArray, BlockEncrypt, KeyInit};
    let cipher = aes_gcm::aes::Aes128::new(GenericArray::from_slice(key));
    let pad = 16 - data.len() % 16;
    let mut buf = data.to_vec();
    buf.extend(std::iter::repeat_n(pad as u8, pad));
    let mut prev = *iv;
    for chunk in buf.chunks_mut(16) {
        for (b, p) in chunk.iter_mut().zip(prev) {
            *b ^= p;
        }
        let block = GenericArray::from_mut_slice(chunk);
        cipher.encrypt_block(block);
        prev.copy_from_slice(chunk);
    }
    buf
}
