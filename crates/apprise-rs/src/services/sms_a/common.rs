//! Shared helpers for the sms_a batch (phone numbers, emails, bodies).

use crate::format::merged;
use crate::url::{split_list, validate_hostname, AppriseUrl};
use crate::{BodyFormat, Message, ParseError};

use crate::services::{invalid, token, token_char};

/// Validate a phone number like Apprise `is_phone_no`: only digits, spaces,
/// `+`, `-`, `(`, `)` (optionally a leading `+`), and `min..=15` digits
/// once separators are stripped. Returns the digits only.
pub(crate) fn phone_min(s: &str, min: usize) -> Result<String, ParseError> {
    let s = s.trim();
    if s.is_empty()
        || !s.chars().all(|c| c.is_ascii_digit() || matches!(c, '+' | '-' | '(' | ')' | ' '))
        || !s.chars().any(|c| c.is_ascii_digit())
    {
        return Err(invalid("phone", format!("`{s}` is not a phone number")));
    }
    let digits: String = s.chars().filter(char::is_ascii_digit).collect();
    if !(min..=15).contains(&digits.len()) {
        return Err(invalid("phone", format!("`{s}` must have {min}-15 digits")));
    }
    Ok(digits)
}

pub(crate) fn phone(s: &str) -> Result<String, ParseError> {
    phone_min(s, 10)
}

/// Validate every entry as a phone number (digits only).
pub(crate) fn phones<I, S>(items: I) -> Result<Vec<String>, ParseError>
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    items.into_iter().map(|s| phone(s.as_ref())).collect()
}

/// Path segments followed by `?to=` entries (Apprise `split_path` + `parse_phone_no`).
pub(crate) fn path_and_to(u: &AppriseUrl) -> Vec<String> {
    u.path.iter().cloned().chain(u.get_list("to")).collect()
}

/// Host (decoded) as a list entry if non-empty.
pub(crate) fn host_entry(u: &AppriseUrl) -> Option<String> {
    let h = u.host.trim();
    (!h.is_empty()).then(|| h.to_string())
}

/// Opaque API key/secret validation (no whitespace/control/URL structure chars).
pub(crate) fn key(v: Option<&str>, field: &'static str) -> Result<String, ParseError> {
    token(v, field, 1..=256, token_char)
}

/// Sender id / free-form label sent in a request body.
pub(crate) fn label(v: &str, field: &'static str, max: usize) -> Result<String, ParseError> {
    let v = v.trim();
    if v.is_empty() || v.chars().count() > max || v.chars().any(|c| c.is_control()) {
        return Err(invalid(field, "unexpected format"));
    }
    Ok(v.to_string())
}

/// Minimal email address validation: `local@domain`.
pub(crate) fn email(s: &str) -> Result<String, ParseError> {
    let s = s.trim();
    let (local, domain) = s.rsplit_once('@').ok_or_else(|| invalid("email", format!("`{s}` is not an email")))?;
    let local_ok = !local.is_empty()
        && local.len() <= 64
        && local.chars().all(|c| c.is_ascii_alphanumeric() || "!#$%&'*+-/=?^_`{|}~.".contains(c));
    if !local_ok || !domain.contains('.') || validate_hostname(domain).is_err() || domain.starts_with('[') {
        return Err(invalid("email", format!("`{s}` is not an email")));
    }
    Ok(format!("{local}@{}", domain.to_ascii_lowercase()))
}

pub(crate) fn emails(v: Option<&str>) -> Result<Vec<String>, ParseError> {
    v.map(split_list).unwrap_or_default().iter().map(|e| email(e)).collect()
}

/// Apprise `parse_choice`: case-insensitive, prefix match against `choices`.
pub(crate) fn choice(
    v: Option<&str>,
    field: &'static str,
    choices: &[&'static str],
    default: &'static str,
) -> Result<&'static str, ParseError> {
    let Some(v) = v.map(str::trim).filter(|v| !v.is_empty()) else {
        return Ok(default);
    };
    let v = v.to_ascii_lowercase();
    choices
        .iter()
        .find(|c| c.eq_ignore_ascii_case(&v))
        .or_else(|| choices.iter().find(|c| c.to_ascii_lowercase().starts_with(&v)))
        .copied()
        .ok_or_else(|| invalid(field, format!("expected one of {}", choices.join("|"))))
}

/// Optional unsigned integer query argument.
pub(crate) fn num<T: std::str::FromStr>(
    u: &AppriseUrl,
    keys: &[&str],
    field: &'static str,
) -> Result<Option<T>, ParseError> {
    u.get_any(keys).map(|v| v.trim().parse::<T>().map_err(|_| invalid(field, "must be a number"))).transpose()
}

/// Plain-text SMS body: title merged into body (Apprise `title_maxlen = 0`).
pub(crate) fn sms_body(msg: &Message, max: Option<usize>) -> String {
    merged(msg, BodyFormat::Text, max)
}

/// Split `targets` into chunks of `size` (1 when batching is disabled).
pub(crate) fn chunks(targets: &[String], batch: bool, size: usize) -> impl Iterator<Item = &[String]> {
    targets.chunks(if batch { size.max(1) } else { 1 })
}

/// Reject obviously unsafe characters in user-supplied identifiers.
pub(crate) fn ident(v: Option<&str>, field: &'static str, max: usize) -> Result<String, ParseError> {
    token(v, field, 1..=max, token_char)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn phone_validation() {
        assert_eq!(phone("+1 (555) 123-4567").ok().as_deref(), Some("15551234567"));
        assert!(phone("12345").is_err());
        assert!(phone("1234567890123456").is_err());
        assert!(phone("555abc1234567").is_err());
        assert!(phone("+").is_err());
        assert!(email("a.b@example.com").is_ok());
        assert!(email("a b@example.com").is_err());
        assert!(email("ab@localhost").is_err());
        assert_eq!(choice(Some("PRE"), "mode", &["bulksms", "premium"], "bulksms").ok(), Some("premium"));
    }
}
