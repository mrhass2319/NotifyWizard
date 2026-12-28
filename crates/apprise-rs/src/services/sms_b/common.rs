//! Shared helpers for the sms_b batch.

use serde_json::Value;

use crate::format::merged;
use crate::services::invalid;
use crate::transport::HttpRequest;
use crate::url::{validate_hostname, AppriseUrl};
use crate::{BodyFormat, Message, Outcome, ParseError, Transport};

/// SMS-style body: Apprise `title_maxlen = 0` merges the title into the body.
pub(super) fn sms_body(msg: &Message, max: Option<usize>) -> String {
    merged(msg, BodyFormat::Text, max)
}

/// Execute `req`; statuses in `ok` are passed to `check` (JSON body or
/// `Null`), other 2xx statuses are rejected and the rest use the generic
/// status mapping.
pub(super) async fn send_checked(
    transport: &Transport,
    req: HttpRequest,
    ok: &[u16],
    check: impl Fn(&Value) -> Result<Option<String>, String>,
) -> Outcome {
    let resp = match transport.execute(req).await {
        Ok(r) => r,
        Err(o) => return o,
    };
    if ok.contains(&resp.status) {
        let v = resp.json().unwrap_or(Value::Null);
        return match check(&v) {
            Ok(provider_id) => Outcome::Accepted { provider_id },
            Err(reason) => {
                let snip = resp.snippet();
                Outcome::Rejected { reason: if snip.is_empty() { reason } else { format!("{reason}: {snip}") } }
            }
        };
    }
    if resp.ok() {
        return Outcome::Rejected { reason: format!("unexpected HTTP {}: {}", resp.status, resp.snippet()) };
    }
    resp.outcome(None)
}

/// Accept any 2xx JSON response from the listed statuses.
pub(super) fn any_ok(_: &Value) -> Result<Option<String>, String> {
    Ok(None)
}

/// Optional free-text argument (sender names, labels, ...): no control
/// characters, bounded length.
pub(super) fn text_arg(v: Option<&str>, field: &'static str, max: usize) -> Result<Option<String>, ParseError> {
    match v.map(str::trim).filter(|v| !v.is_empty()) {
        None => Ok(None),
        Some(v) if v.chars().count() <= max && !v.chars().any(char::is_control) => Ok(Some(v.to_string())),
        Some(_) => Err(invalid(field, format!("must be at most {max} printable characters"))),
    }
}

/// Apprise `parse_choice`: exact match, else the first choice starting with
/// the (lowercase) value.
pub(super) fn choice(v: &str, choices: &[&'static str], field: &'static str) -> Result<&'static str, ParseError> {
    let v = v.trim().to_ascii_lowercase();
    if v.is_empty() {
        return Err(invalid(field, "empty value"));
    }
    choices
        .iter()
        .find(|c| **c == v)
        .or_else(|| choices.iter().find(|c| c.starts_with(&v)))
        .copied()
        .ok_or_else(|| invalid(field, format!("expected one of {}", choices.join("|"))))
}

/// Strict bool query argument (rejects unknown values).
pub(super) fn bool_arg(u: &AppriseUrl, key: &'static str, default: bool) -> Result<bool, ParseError> {
    match u.get(key) {
        None => Ok(default),
        Some(_) => {
            let t = u.get_bool(key, true);
            let f = u.get_bool(key, false);
            if t == f {
                Ok(t)
            } else {
                Err(invalid(key, "expected yes/no"))
            }
        }
    }
}

/// Minimal email validation (`local@domain.tld`), returning the address.
pub(super) fn email(s: &str) -> Option<String> {
    let s = s.trim();
    let (local, domain) = s.rsplit_once('@')?;
    let local_ok = !local.is_empty()
        && local.len() <= 64
        && local.chars().all(|c| c.is_ascii_alphanumeric() || "!#$%&'*+-/=?^_`{|}~.".contains(c))
        && !local.starts_with('.')
        && !local.ends_with('.');
    if !local_ok || !domain.contains('.') {
        return None;
    }
    let domain = validate_hostname(domain).ok()?;
    Some(format!("{local}@{domain}"))
}

/// `user@host` style email built from URL components.
pub(super) fn email_required(s: Option<&str>, field: &'static str) -> Result<String, ParseError> {
    let s = s.map(str::trim).filter(|s| !s.is_empty()).ok_or(ParseError::Missing(field))?;
    email(s).ok_or_else(|| invalid(field, "not a valid email address"))
}

/// Apprise ASCII notify-type marker.
pub(super) fn ascii_marker(t: crate::NotifyType) -> &'static str {
    match t {
        crate::NotifyType::Info => "[i]",
        crate::NotifyType::Success => "[+]",
        crate::NotifyType::Warning => "[~]",
        crate::NotifyType::Failure => "[!]",
    }
}

/// Percent-encoded (form style) variant of a secret, for redaction of
/// secrets carried in query strings.
pub(super) fn form_encoded(s: &str) -> String {
    serde_urlencoded::to_string([("", s)]).map(|e| e.trim_start_matches('=').to_string()).unwrap_or_default()
}
