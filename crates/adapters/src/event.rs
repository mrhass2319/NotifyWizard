//! Helpers shared by all adapters: event construction, JSON accessors,
//! URL sanitisation and bounded dedup memory.

use std::collections::BTreeMap;

use chrono::{DateTime, Utc};
use serde_json::Value;
use sha2::{Digest, Sha256};
use shared_types::{AppKind, EventKind, NormalizedEvent, Origin, PollState};

pub(crate) type Fields = BTreeMap<String, Value>;

/// Max dedup keys remembered in `PollState::recent_keys`.
pub const RECENT_KEYS_MAX: usize = 500;

/// First 16 hex chars of SHA-256; used to keep dedup keys short and opaque.
pub(crate) fn short_hash(s: &str) -> String {
    let digest = Sha256::digest(s.as_bytes());
    hex::encode(&digest[..8])
}

/// Build the canonical dedup key: `<source_id>:<app>:<suffix>`.
pub(crate) fn dedup_key(source_id: &str, app: AppKind, suffix: &str) -> String {
    format!("{source_id}:{}:{suffix}", app.slug())
}

pub(crate) struct EventCtx<'a> {
    pub app: AppKind,
    pub source_id: &'a str,
    pub origin: Origin,
}

impl EventCtx<'_> {
    pub fn event(
        &self,
        kind: EventKind,
        key_suffix: &str,
        occurred_at: DateTime<Utc>,
        title: impl Into<String>,
        summary: impl Into<String>,
        fields: Fields,
    ) -> NormalizedEvent {
        NormalizedEvent {
            dedup_key: dedup_key(self.source_id, self.app, key_suffix),
            source_id: self.source_id.to_owned(),
            app: self.app,
            kind,
            severity: kind.default_severity(),
            origin: self.origin,
            occurred_at,
            title: truncate(&title.into(), 300),
            summary: truncate(&summary.into(), 1000),
            fields,
            sensitive: self.app.sensitive_by_default(),
        }
    }
}

pub(crate) fn truncate(s: &str, max_chars: usize) -> String {
    if s.chars().count() <= max_chars {
        return s.to_owned();
    }
    let mut out: String = s.chars().take(max_chars.saturating_sub(1)).collect();
    out.push('…');
    out
}

/// Look up a dotted path (`a.b.c`); numeric segments index arrays.
pub(crate) fn at<'a>(v: &'a Value, path: &str) -> Option<&'a Value> {
    let mut cur = v;
    for seg in path.split('.') {
        cur = match cur {
            Value::Object(m) => m.get(seg)?,
            Value::Array(a) => a.get(seg.parse::<usize>().ok()?)?,
            _ => return None,
        };
    }
    if cur.is_null() {
        None
    } else {
        Some(cur)
    }
}

/// Non-empty string at path.
pub(crate) fn s<'a>(v: &'a Value, path: &str) -> Option<&'a str> {
    at(v, path).and_then(Value::as_str).map(str::trim).filter(|x| !x.is_empty())
}

/// String or number at path rendered as a string (ids are sometimes either).
pub(crate) fn id_str(v: &Value, path: &str) -> Option<String> {
    match at(v, path)? {
        Value::String(x) if !x.trim().is_empty() => Some(x.trim().to_owned()),
        Value::Number(n) => Some(n.to_string()),
        _ => None,
    }
}

pub(crate) fn i64_at(v: &Value, path: &str) -> Option<i64> {
    match at(v, path)? {
        Value::Number(n) => n.as_i64().or_else(|| n.as_f64().map(|f| f as i64)),
        Value::String(x) => x.trim().parse().ok(),
        _ => None,
    }
}

pub(crate) fn bool_at(v: &Value, path: &str) -> Option<bool> {
    match at(v, path)? {
        Value::Bool(b) => Some(*b),
        Value::String(x) => match x.to_ascii_lowercase().as_str() {
            "true" | "1" | "yes" => Some(true),
            "false" | "0" | "no" => Some(false),
            _ => None,
        },
        Value::Number(n) => n.as_i64().map(|i| i != 0),
        _ => None,
    }
}

/// Case-insensitive top-level key lookup (Ombi serialises keys inconsistently).
pub(crate) fn get_ci<'a>(v: &'a Value, key: &str) -> Option<&'a Value> {
    v.as_object()?.iter().find(|(k, _)| k.eq_ignore_ascii_case(key)).map(|(_, v)| v).filter(|v| !v.is_null())
}

pub(crate) fn s_ci<'a>(v: &'a Value, key: &str) -> Option<&'a str> {
    get_ci(v, key).and_then(Value::as_str).map(str::trim).filter(|x| !x.is_empty())
}

pub(crate) fn date_at(v: &Value, path: &str) -> Option<DateTime<Utc>> {
    parse_date(s(v, path)?)
}

pub(crate) fn parse_date(raw: &str) -> Option<DateTime<Utc>> {
    if let Ok(d) = DateTime::parse_from_rfc3339(raw) {
        return Some(d.with_timezone(&Utc));
    }
    // Servarr sometimes omits the offset; treat as UTC.
    chrono::NaiveDateTime::parse_from_str(raw, "%Y-%m-%dT%H:%M:%S%.f").ok().map(|n| n.and_utc())
}

/// Only http(s) URLs without credentials are passed through.
pub(crate) fn safe_http_url(raw: &str) -> Option<String> {
    let u = url::Url::parse(raw.trim()).ok()?;
    if !matches!(u.scheme(), "http" | "https") || !u.username().is_empty() || u.password().is_some() {
        return None;
    }
    u.host_str()?;
    Some(u.to_string())
}

/// Only remote https URLs without credentials or query strings (which may hold tokens).
pub(crate) fn safe_https_url(raw: &str) -> Option<String> {
    let u = url::Url::parse(raw.trim()).ok()?;
    if u.scheme() != "https" || !u.username().is_empty() || u.password().is_some() || u.query().is_some() {
        return None;
    }
    u.host_str()?;
    Some(u.to_string())
}

pub(crate) fn put<V: Into<Value>>(fields: &mut Fields, key: &str, value: Option<V>) {
    if let Some(v) = value {
        fields.insert(key.to_owned(), v.into());
    }
}

/// Record `key` in the bounded recent list. Returns false if it was already present.
pub(crate) fn remember(state: &mut PollState, key: &str) -> bool {
    if state.recent_keys.iter().any(|k| k == key) {
        return false;
    }
    state.recent_keys.push(key.to_owned());
    if state.recent_keys.len() > RECENT_KEYS_MAX {
        let excess = state.recent_keys.len() - RECENT_KEYS_MAX;
        state.recent_keys.drain(..excess);
    }
    true
}

/// Unique-ish suffix for events that must never be deduplicated (tests).
pub(crate) fn unique_suffix() -> String {
    let now = Utc::now();
    format!("{}", now.timestamp_nanos_opt().unwrap_or_else(|| now.timestamp_micros()))
}

/// Minute bucket used for events without a natural identity.
pub(crate) fn minute_bucket(t: DateTime<Utc>) -> i64 {
    t.timestamp().div_euclid(60)
}

pub(crate) fn human_size(bytes: i64) -> String {
    const UNITS: [&str; 5] = ["B", "KiB", "MiB", "GiB", "TiB"];
    let mut v = bytes.max(0) as f64;
    let mut i = 0;
    while v >= 1024.0 && i < UNITS.len() - 1 {
        v /= 1024.0;
        i += 1;
    }
    if i == 0 {
        format!("{bytes} B")
    } else {
        format!("{v:.1} {}", UNITS[i])
    }
}

/// Extract a JSON array from responses that may wrap it (`records`, `results`, `data`, ...).
pub(crate) fn as_list(v: &Value) -> Vec<&Value> {
    if let Some(a) = v.as_array() {
        return a.iter().collect();
    }
    for key in ["records", "results", "data", "items", "jobs", "requests", "history", "libraries"] {
        if let Some(a) = v.get(key).and_then(Value::as_array) {
            return a.iter().collect();
        }
    }
    Vec::new()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn remember_is_bounded() {
        let mut st = PollState::default();
        for i in 0..(RECENT_KEYS_MAX + 20) {
            assert!(remember(&mut st, &format!("k{i}")));
        }
        assert_eq!(st.recent_keys.len(), RECENT_KEYS_MAX);
        assert!(!remember(&mut st, &format!("k{}", RECENT_KEYS_MAX + 19)));
    }

    #[test]
    fn url_filters() {
        assert!(safe_http_url("http://sonarr.lan:8989").is_some());
        assert!(safe_http_url("http://u:p@sonarr.lan").is_none());
        assert!(safe_http_url("file:///etc/passwd").is_none());
        assert!(safe_https_url("http://x/y.jpg").is_none());
        assert!(safe_https_url("https://artworks.thetvdb.com/p.jpg").is_some());
        assert!(safe_https_url("https://x/p.jpg?token=1").is_none());
    }
}
