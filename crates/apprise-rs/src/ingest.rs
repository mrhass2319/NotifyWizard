//! Apprise API compatible ingest payloads (stateless `/notify` subset).

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::{BodyFormat, NotifyType};

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize, Default)]
pub struct IngestPayload {
    #[serde(default)]
    pub title: String,
    #[serde(default)]
    pub body: String,
    #[serde(default, rename = "type")]
    pub notify_type: NotifyType,
    #[serde(default)]
    pub format: BodyFormat,
    #[serde(default)]
    pub tag: Option<String>,
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum IngestError {
    #[error("payload too large")]
    TooLarge,
    #[error("unsupported content type")]
    ContentType,
    #[error("malformed payload: {0}")]
    Malformed(String),
    #[error("body is required")]
    EmptyBody,
}

/// Max accepted ingest payload size.
pub const MAX_PAYLOAD: usize = 64 * 1024;

fn notify_type(s: &str) -> NotifyType {
    match s.trim().to_ascii_lowercase().as_str() {
        "success" => NotifyType::Success,
        "warning" => NotifyType::Warning,
        "failure" => NotifyType::Failure,
        _ => NotifyType::Info,
    }
}

fn body_format(s: &str) -> BodyFormat {
    match s.trim().to_ascii_lowercase().as_str() {
        "markdown" => BodyFormat::Markdown,
        "html" => BodyFormat::Html,
        _ => BodyFormat::Text,
    }
}

fn apply(p: &mut IngestPayload, key: &str, value: &str) {
    match key {
        "title" => p.title = value.to_string(),
        "body" => p.body = value.to_string(),
        "type" => p.notify_type = notify_type(value),
        "format" => p.format = body_format(value),
        "tag" | "tags" if !value.trim().is_empty() => p.tag = Some(value.trim().to_string()),
        // `urls`, `attach`, and unknown fields are ignored.
        _ => {}
    }
}

/// Parse JSON (`application/json`) or form (`application/x-www-form-urlencoded`)
/// bodies as sent by Apprise clients. Any `urls` field is ignored.
pub fn parse_payload(content_type: &str, body: &[u8]) -> Result<IngestPayload, IngestError> {
    if body.len() > MAX_PAYLOAD {
        return Err(IngestError::TooLarge);
    }
    let mime = content_type.split(';').next().unwrap_or_default().trim().to_ascii_lowercase();
    let mut p = IngestPayload::default();
    if mime == "application/json" || mime.ends_with("+json") {
        let v: Value = serde_json::from_slice(body).map_err(|e| IngestError::Malformed(e.to_string()))?;
        let Value::Object(map) = v else {
            return Err(IngestError::Malformed("expected a JSON object".into()));
        };
        for (k, v) in &map {
            let key = k.to_ascii_lowercase();
            match v {
                Value::String(s) => apply(&mut p, &key, s),
                Value::Number(n) => apply(&mut p, &key, &n.to_string()),
                Value::Array(items) if key == "tag" || key == "tags" => {
                    let tags: Vec<&str> = items.iter().filter_map(Value::as_str).collect();
                    apply(&mut p, &key, &tags.join(","));
                }
                Value::Null => {}
                _ if matches!(key.as_str(), "title" | "body" | "type" | "format") => {
                    return Err(IngestError::Malformed(format!("`{key}` must be a string")));
                }
                _ => {}
            }
        }
    } else if mime == "application/x-www-form-urlencoded" {
        let pairs: Vec<(String, String)> =
            serde_urlencoded::from_bytes(body).map_err(|e| IngestError::Malformed(e.to_string()))?;
        for (k, v) in &pairs {
            apply(&mut p, &k.to_ascii_lowercase(), v);
        }
    } else {
        return Err(IngestError::ContentType);
    }
    if p.body.trim().is_empty() {
        return Err(IngestError::EmptyBody);
    }
    Ok(p)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_json() {
        let p = parse_payload(
            "application/json; charset=utf-8",
            br#"{"title":"T","body":"B","type":"WARNING","format":"markdown","urls":"x://y","tag":"a"}"#,
        )
        .expect("json");
        assert_eq!(p.title, "T");
        assert_eq!(p.body, "B");
        assert_eq!(p.notify_type, NotifyType::Warning);
        assert_eq!(p.format, BodyFormat::Markdown);
        assert_eq!(p.tag.as_deref(), Some("a"));
        let p = parse_payload("application/json", br#"{"body":"B","type":"bogus"}"#).expect("json");
        assert_eq!(p.notify_type, NotifyType::Info);
    }

    #[test]
    fn parses_form() {
        let p = parse_payload(
            "Application/X-WWW-Form-Urlencoded;charset=UTF-8",
            b"title=Hi+there&body=a%26b&type=failure&format=html&urls=ignored",
        )
        .expect("form");
        assert_eq!(p.title, "Hi there");
        assert_eq!(p.body, "a&b");
        assert_eq!(p.notify_type, NotifyType::Failure);
        assert_eq!(p.format, BodyFormat::Html);
    }

    #[test]
    fn rejects_bad_input() {
        assert!(matches!(parse_payload("application/json", b"[1,2]"), Err(IngestError::Malformed(_))));
        assert_eq!(parse_payload("application/json", &vec![b' '; MAX_PAYLOAD + 1]), Err(IngestError::TooLarge));
        assert_eq!(parse_payload("application/json", br#"{"title":"x","body":"  "}"#), Err(IngestError::EmptyBody));
        assert_eq!(parse_payload("text/plain", b"body=x"), Err(IngestError::ContentType));
        assert!(matches!(parse_payload("application/json", br#"{"body":{"a":1}}"#), Err(IngestError::Malformed(_))));
    }
}
