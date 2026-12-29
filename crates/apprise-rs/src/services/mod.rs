//! Service implementations and registry.

use secrecy::{ExposeSecret, SecretString};

use crate::{Notifier, NotifyType, Outcome, ParseError, ServiceInfo};

pub(crate) mod bark;
#[cfg(test)]
mod contracts;
pub(crate) mod discord;
pub(crate) mod email;
pub(crate) mod gchat;
pub(crate) mod gotify;
pub(crate) mod hassio;
pub(crate) mod matrix;
pub(crate) mod mattermost;
pub(crate) mod ntfy;
pub(crate) mod pagerduty;
pub(crate) mod pushbullet;
pub(crate) mod pushover;
pub(crate) mod rocketchat;
pub(crate) mod signal;
pub(crate) mod slack;
pub(crate) mod telegram;
pub(crate) mod webhook;
pub(crate) mod workflows;
pub(crate) mod zulip;

// Tier 2 batches (each owns its folder and exports REGISTRY + NATIVE).
pub(crate) mod chat;
pub(crate) mod cloud;
pub(crate) mod ops;
pub(crate) mod proto;
pub(crate) mod push;
pub(crate) mod sms_a;
pub(crate) mod sms_b;
pub(crate) mod social;

pub(crate) type ParseFn = fn(&str) -> Result<Box<dyn Notifier>, ParseError>;

const CORE: &[(&ServiceInfo, ParseFn)] = &[
    (&email::INFO, email::parse),
    (&discord::INFO, discord::parse),
    (&slack::INFO, slack::parse),
    (&workflows::INFO, workflows::parse),
    (&telegram::INFO, telegram::parse),
    (&matrix::INFO, matrix::parse),
    (&ntfy::INFO, ntfy::parse),
    (&gotify::INFO, gotify::parse),
    (&pushover::INFO, pushover::parse),
    (&pushbullet::INFO, pushbullet::parse),
    (&signal::INFO, signal::parse),
    (&mattermost::INFO, mattermost::parse),
    (&rocketchat::INFO, rocketchat::parse),
    (&gchat::INFO, gchat::parse),
    (&hassio::INFO, hassio::parse),
    (&webhook::JSON_INFO, webhook::parse),
    (&webhook::FORM_INFO, webhook::parse),
    (&webhook::XML_INFO, webhook::parse),
    (&zulip::INFO, zulip::parse),
    (&bark::INFO, bark::parse),
    (&pagerduty::INFO, pagerduty::parse),
];

pub(crate) type NativeFn = fn(&str) -> Option<Result<Box<dyn Notifier>, ParseError>>;

/// Native `https://` webhook URLs recognised for well-known providers.
const CORE_NATIVE: &[NativeFn] =
    &[discord::parse_native, slack::parse_native, gchat::parse_native, workflows::parse_native];

const BATCHES: &[&[(&ServiceInfo, ParseFn)]] = &[
    CORE,
    chat::REGISTRY,
    social::REGISTRY,
    push::REGISTRY,
    ops::REGISTRY,
    sms_a::REGISTRY,
    sms_b::REGISTRY,
    cloud::REGISTRY,
    proto::REGISTRY,
];

const NATIVE_BATCHES: &[&[NativeFn]] = &[
    CORE_NATIVE,
    chat::NATIVE,
    social::NATIVE,
    push::NATIVE,
    ops::NATIVE,
    sms_a::NATIVE,
    sms_b::NATIVE,
    cloud::NATIVE,
    proto::NATIVE,
];

fn registry() -> impl Iterator<Item = &'static (&'static ServiceInfo, ParseFn)> {
    BATCHES.iter().flat_map(|b| b.iter())
}

fn natives() -> impl Iterator<Item = &'static NativeFn> {
    NATIVE_BATCHES.iter().flat_map(|b| b.iter())
}

pub(crate) fn parse(schema: &str, url: &str) -> Result<Box<dyn Notifier>, ParseError> {
    if schema == "https" || schema == "http" {
        for native in natives() {
            if let Some(r) = native(url) {
                return r;
            }
        }
        return Err(ParseError::UnsupportedSchema(schema.to_string()));
    }
    registry()
        .find(|(info, _)| info.schemas.contains(&schema))
        .map(|(_, parse)| parse(url))
        .unwrap_or_else(|| Err(ParseError::UnsupportedSchema(schema.to_string())))
}

pub(crate) fn catalog() -> Vec<&'static ServiceInfo> {
    registry().map(|(info, _)| *info).collect()
}

pub(crate) const MASK: &str = "****";

pub(crate) fn secret(s: impl Into<String>) -> SecretString {
    SecretString::from(s.into())
}

pub(crate) fn expose(s: &SecretString) -> &str {
    s.expose_secret()
}

pub(crate) fn invalid(field: &'static str, reason: impl Into<String>) -> ParseError {
    ParseError::InvalidValue { field, reason: reason.into() }
}

/// Validate a token against a character predicate and length range.
pub(crate) fn token(
    v: Option<&str>,
    field: &'static str,
    len: std::ops::RangeInclusive<usize>,
    ok: impl Fn(char) -> bool,
) -> Result<String, ParseError> {
    let v = v.map(str::trim).filter(|v| !v.is_empty()).ok_or(ParseError::Missing(field))?;
    if !len.contains(&v.chars().count()) || !v.chars().all(ok) {
        return Err(invalid(field, "unexpected format"));
    }
    Ok(v.to_string())
}

pub(crate) fn alnum_dash(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '-' || c == '_'
}

/// Characters acceptable in opaque API tokens (no whitespace/control/URL
/// structure characters).
pub(crate) fn token_char(c: char) -> bool {
    c.is_ascii_graphic() && !matches!(c, '/' | '?' | '#' | '@' | '&' | '%' | '\\')
}

/// Apprise notification colours.
pub(crate) fn color(t: NotifyType) -> &'static str {
    match t {
        NotifyType::Info => "#3AA3E3",
        NotifyType::Success => "#3AA337",
        NotifyType::Warning => "#CACF29",
        NotifyType::Failure => "#A32037",
    }
}

pub(crate) fn color_int(t: NotifyType) -> u32 {
    u32::from_str_radix(color(t).trim_start_matches('#'), 16).unwrap_or(0)
}

pub(crate) fn type_str(t: NotifyType) -> &'static str {
    match t {
        NotifyType::Info => "info",
        NotifyType::Success => "success",
        NotifyType::Warning => "warning",
        NotifyType::Failure => "failure",
    }
}

pub(crate) const APP_ID: &str = "NotifyWizard";

/// Aggregate per-target outcomes: any transient → retry; then unknown; then
/// rejected; otherwise accepted.
pub(crate) fn combine(mut outcomes: Vec<Outcome>) -> Outcome {
    let total = outcomes.len();
    if total == 1 {
        if let Some(o) = outcomes.pop() {
            return o;
        }
    }
    if total == 0 {
        return Outcome::Rejected { reason: "no targets".into() };
    }
    let mut ids = Vec::new();
    let (mut transient, mut unknown, mut rejected) = (None, None, None);
    let mut failures = 0;
    for o in outcomes {
        match o {
            Outcome::Accepted { provider_id } => ids.extend(provider_id),
            Outcome::Transient { reason, retry_after } => {
                failures += 1;
                transient.get_or_insert((reason, retry_after));
            }
            Outcome::Unknown { reason } => {
                failures += 1;
                unknown.get_or_insert(reason);
            }
            Outcome::Rejected { reason } => {
                failures += 1;
                rejected.get_or_insert(reason);
            }
        }
    }
    let prefix = |r: String| format!("{failures}/{total} targets failed; first: {r}");
    if let Some((reason, retry_after)) = transient {
        Outcome::Transient { reason: prefix(reason), retry_after }
    } else if let Some(reason) = unknown {
        Outcome::Unknown { reason: prefix(reason) }
    } else if let Some(reason) = rejected {
        Outcome::Rejected { reason: prefix(reason) }
    } else {
        Outcome::Accepted { provider_id: (!ids.is_empty()).then(|| ids.join(",")) }
    }
}

/// `host[:port]` display form of a base URL.
pub(crate) fn display_host(u: &::url::Url) -> String {
    let host = u.host_str().unwrap_or_default();
    match u.port() {
        Some(p) => format!("{host}:{p}"),
        None => host.to_string(),
    }
}

/// Base URL path (without trailing slash) for redacted display.
pub(crate) fn display_path(u: &::url::Url) -> String {
    u.path().trim_end_matches('/').to_string()
}

/// Is `base` still the service's well-known API host?
pub(crate) fn is_host(base: &::url::Url, host: &str) -> bool {
    base.host_str().is_some_and(|h| h.eq_ignore_ascii_case(host))
}

pub(crate) fn json_str(v: &serde_json::Value, key: &str) -> Option<String> {
    match v.get(key)? {
        serde_json::Value::String(s) => Some(s.clone()),
        serde_json::Value::Number(n) => Some(n.to_string()),
        _ => None,
    }
}

/// Default base URL for a fixed-host service.
pub(crate) fn fixed_base(url: &str) -> ::url::Url {
    #[allow(clippy::expect_used)]
    ::url::Url::parse(url).expect("static base URL is valid")
}
