//! ntfy-compatible publish messages mapped to events.
//!
//! The connector accepts `PUT|POST /ntfy/<topic>` and JSON publishes; this
//! module holds the transport-independent parsing and mapping.

use chrono::Utc;
use serde::Deserialize;
use shared_types::{AppKind, EventKind, NormalizedEvent, Origin, Severity};

use crate::event::{minute_bucket, put, safe_https_url, short_hash, truncate, EventCtx, Fields};

/// Max tags kept from one message.
const MAX_TAGS: usize = 10;

/// One ntfy publish (`{topic, message, title, priority, tags, click, icon, markdown}`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(default)]
pub struct NtfyMessage {
    pub topic: String,
    pub message: String,
    pub title: Option<String>,
    /// 1 (min) to 5 (max); 3 is the default.
    pub priority: Option<u8>,
    pub tags: Vec<String>,
    pub click: Option<String>,
    /// Notification icon URL (kept only when it is a public https URL).
    pub icon: Option<String>,
    pub markdown: bool,
}

/// ntfy topic names: `[A-Za-z0-9_-]{1,64}`.
pub fn valid_topic(topic: &str) -> bool {
    !topic.is_empty() && topic.len() <= 64 && topic.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
}

/// Parse `1-5` or `min|low|default|high|urgent|max`.
pub fn parse_priority(raw: &str) -> Option<u8> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "1" | "min" => Some(1),
        "2" | "low" => Some(2),
        "3" | "default" => Some(3),
        "4" | "high" => Some(4),
        "5" | "urgent" | "max" => Some(5),
        _ => None,
    }
}

/// Comma-separated tags, trimmed, bounded.
pub fn parse_tags(raw: &str) -> Vec<String> {
    raw.split(',').map(str::trim).filter(|t| !t.is_empty()).take(MAX_TAGS).map(|t| truncate(t, 64)).collect()
}

/// Decode RFC 2047 encoded words (`=?UTF-8?B?...?=`, `=?UTF-8?Q?...?=`, case-insensitive)
/// as used by ntfy clients for non-ASCII header values. Unsupported charsets and
/// malformed words are left unchanged; whitespace between adjacent encoded words is dropped.
pub fn decode_header(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut rest = raw;
    let mut pending_ws: Option<&str> = None;
    let mut prev_encoded = false;
    while !rest.is_empty() {
        if let Some((decoded, used)) = encoded_word(rest) {
            if let Some(ws) = pending_ws.take() {
                if !prev_encoded {
                    out.push_str(ws);
                }
            }
            out.push_str(&decoded);
            rest = &rest[used..];
            prev_encoded = true;
            continue;
        }
        let ws_len = rest.len() - rest.trim_start_matches([' ', '\t', '\r', '\n']).len();
        if ws_len > 0 {
            if let Some(ws) = pending_ws.take() {
                out.push_str(ws);
            }
            pending_ws = Some(&rest[..ws_len]);
            rest = &rest[ws_len..];
            continue;
        }
        if let Some(ws) = pending_ws.take() {
            out.push_str(ws);
        }
        let ch_len = rest.chars().next().map_or(1, char::len_utf8);
        out.push_str(&rest[..ch_len]);
        rest = &rest[ch_len..];
        prev_encoded = false;
    }
    if let Some(ws) = pending_ws {
        out.push_str(ws);
    }
    out
}

/// Decode one encoded word at the start of `s`, returning the text and bytes consumed.
fn encoded_word(s: &str) -> Option<(String, usize)> {
    let inner = s.strip_prefix("=?")?;
    let (charset_raw, after) = inner.split_once('?')?;
    let (enc, after) = after.split_once('?')?;
    let end = after.find("?=")?;
    let text = &after[..end];
    if charset_raw.is_empty() || enc.len() != 1 || text.contains(char::is_whitespace) {
        return None;
    }
    // RFC 2231 language suffix: `UTF-8*en`.
    let charset = charset_raw.split('*').next().unwrap_or_default().to_ascii_lowercase();
    let bytes = match enc.as_bytes()[0].to_ascii_uppercase() {
        b'B' => {
            use base64::Engine;
            base64::engine::general_purpose::STANDARD
                .decode(text)
                .or_else(|_| base64::engine::general_purpose::STANDARD_NO_PAD.decode(text.trim_end_matches('=')))
                .ok()?
        }
        b'Q' => decode_q(text)?,
        _ => return None,
    };
    let decoded = match charset.as_str() {
        "utf-8" | "utf8" | "us-ascii" | "ascii" => String::from_utf8(bytes).ok()?,
        "iso-8859-1" | "latin1" | "latin-1" => bytes.iter().map(|b| char::from(*b)).collect(),
        _ => return None,
    };
    // `=?` charset `?` enc `?` text `?=`
    let consumed = 2 + charset_raw.len() + 1 + enc.len() + 1 + end + 2;
    Some((decoded, consumed))
}

fn decode_q(text: &str) -> Option<Vec<u8>> {
    let raw = text.as_bytes();
    let mut out = Vec::with_capacity(raw.len());
    let mut i = 0;
    while i < raw.len() {
        match raw[i] {
            b'_' => out.push(b' '),
            b'=' => {
                let hex = raw.get(i + 1..i + 3)?;
                let hex = std::str::from_utf8(hex).ok()?;
                out.push(u8::from_str_radix(hex, 16).ok()?);
                i += 2;
            }
            b => out.push(b),
        }
        i += 1;
    }
    Some(out)
}

/// `yes|true|1` (ntfy's boolean headers).
pub fn parse_bool(raw: &str) -> bool {
    matches!(raw.trim().to_ascii_lowercase().as_str(), "1" | "yes" | "true")
}

fn tag_severity(tags: &[String]) -> Option<Severity> {
    let mut best: Option<Severity> = None;
    for t in tags {
        let sev = match t.to_ascii_lowercase().as_str() {
            "rotating_light" | "x" | "no_entry" | "no_entry_sign" | "skull" | "fire" | "sos" | "red_circle"
            | "error" | "failure" | "failed" => Severity::Failure,
            "warning" | "triangular_flag_on_post" | "exclamation" | "heavy_exclamation_mark" | "warn" => {
                Severity::Warning
            }
            "white_check_mark" | "heavy_check_mark" | "tada" | "+1" | "thumbsup" | "partying_face" | "success"
            | "ok" => Severity::Success,
            _ => continue,
        };
        best = Some(best.map_or(sev, |b| b.max(sev)));
    }
    best
}

fn severity(msg: &NtfyMessage) -> Severity {
    let by_priority = match msg.priority {
        Some(5) => Some(Severity::Failure),
        Some(4) => Some(Severity::Warning),
        _ => None,
    };
    match (tag_severity(&msg.tags), by_priority) {
        (Some(t), Some(p)) => t.max(p),
        (Some(t), None) => t,
        (None, Some(p)) => p,
        (None, None) => Severity::Info,
    }
}

/// Map an ntfy publish into an event (`Origin::NtfyIngest`).
pub fn from_ntfy(app: AppKind, source_id: &str, msg: &NtfyMessage) -> NormalizedEvent {
    let now = Utc::now();
    let title = msg.title.as_deref().map(str::trim).unwrap_or_default();
    let body = msg.message.trim();
    let detected = match app {
        AppKind::Audiobookshelf => crate::audiobookshelf::classify(title),
        AppKind::Shelfmark => crate::shelfmark::classify(title, body),
        AppKind::Recyclarr => crate::recyclarr::classify(title, body),
        _ => None,
    };
    let kind = detected.unwrap_or(EventKind::Generic);
    let hash = short_hash(&format!("{}\u{1f}{title}\u{1f}{body}\u{1f}{}", msg.topic, minute_bucket(now)));
    let ctx = EventCtx { app, source_id, origin: Origin::NtfyIngest };
    let shown_title = if title.is_empty() { format!("{} notification", app.display_name()) } else { title.to_owned() };
    let mut fields = Fields::new();
    put(&mut fields, "body", Some(truncate(body, 4000)));
    put(&mut fields, "body_format", Some(if msg.markdown { "markdown" } else { "text" }));
    put(&mut fields, "topic", Some(msg.topic.clone()));
    if !msg.tags.is_empty() {
        put(&mut fields, "tags", Some(msg.tags.iter().take(MAX_TAGS).cloned().collect::<Vec<_>>()));
    }
    put(&mut fields, "priority", msg.priority);
    put(&mut fields, "link", msg.click.as_deref().and_then(safe_https_url));
    put(&mut fields, "icon", msg.icon.as_deref().and_then(safe_https_url));
    let mut ev = ctx.event(kind, &format!("ntfy:{hash}"), now, shown_title, truncate(body, 1000), fields);
    ev.severity = match detected {
        Some(k) => k.default_severity().max(severity(msg)),
        None => severity(msg),
    };
    ev
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parsing_helpers() {
        assert!(valid_topic("backups_01-x"));
        assert!(!valid_topic(""));
        assert!(!valid_topic("a/b"));
        assert!(!valid_topic(&"a".repeat(65)));
        assert_eq!(parse_priority("urgent"), Some(5));
        assert_eq!(parse_priority(" 2 "), Some(2));
        assert_eq!(parse_priority("9"), None);
        assert_eq!(parse_tags("warning, skull,,x"), vec!["warning", "skull", "x"]);
        assert!(parse_bool("yes") && !parse_bool("no"));
    }

    #[test]
    fn rfc2047_headers() {
        assert_eq!(decode_header("=?UTF-8?B?QmFja3VwIOKchQ==?="), "Backup \u{2705}");
        assert_eq!(decode_header("=?utf-8?q?Caf=C3=A9_ok?="), "Caf\u{e9} ok");
        // Whitespace between adjacent encoded words is dropped, but kept around plain text.
        assert_eq!(decode_header("=?UTF-8?Q?a?= =?UTF-8?Q?b?= c"), "ab c");
        assert_eq!(decode_header("x =?ISO-8859-1?Q?=E9?="), "x \u{e9}");
        assert_eq!(decode_header("=?UTF-8?B?w6k?="), "\u{e9}");
        // Malformed or unsupported words pass through.
        for raw in ["plain", "=?UTF-8?B?***?=", "=?UTF-8?X?abc?=", "=?KOI8-R?B?QQ==?=", "=?UTF-8?Q?=Z?=", "=?broken"] {
            assert_eq!(decode_header(raw), raw);
        }
    }

    #[test]
    fn severity_mapping() {
        let mut m = NtfyMessage { topic: "t".into(), message: "Backup done".into(), ..Default::default() };
        let ev = from_ntfy(AppKind::Custom, "c1", &m);
        assert_eq!((ev.kind, ev.severity, ev.origin), (EventKind::Generic, Severity::Info, Origin::NtfyIngest));
        assert_eq!(ev.title, "Other app (Apprise / ntfy) notification");
        m.tags = vec!["white_check_mark".into()];
        assert_eq!(from_ntfy(AppKind::Custom, "c1", &m).severity, Severity::Success);
        m.priority = Some(4);
        m.tags = vec![];
        assert_eq!(from_ntfy(AppKind::Custom, "c1", &m).severity, Severity::Warning);
        m.priority = Some(5);
        assert_eq!(from_ntfy(AppKind::Custom, "c1", &m).severity, Severity::Failure);
        m.priority = Some(3);
        m.tags = vec!["rotating_light".into()];
        m.click = Some("http://lan.local/x".into());
        let ev = from_ntfy(AppKind::Custom, "c1", &m);
        assert_eq!(ev.severity, Severity::Failure);
        assert!(!ev.fields.contains_key("link"));
        assert!(ev.dedup_key.starts_with("c1:custom:ntfy:"));
        // Same content within the same minute dedups.
        assert_eq!(ev.dedup_key, from_ntfy(AppKind::Custom, "c1", &m).dedup_key);
    }

    #[test]
    fn app_classifier_applies() {
        let m = NtfyMessage {
            topic: "abs".into(),
            title: Some("Backup Failed".into()),
            message: "disk full".into(),
            ..Default::default()
        };
        let ev = from_ntfy(AppKind::Audiobookshelf, "a", &m);
        assert_eq!(ev.kind, EventKind::BackupFailed);
        assert_eq!(ev.severity, Severity::Failure);
    }
}
