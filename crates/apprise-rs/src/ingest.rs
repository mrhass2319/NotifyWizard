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

/// Max accepted ingest payload size (JSON / urlencoded bodies, and the text
/// fields of a multipart body).
pub const MAX_PAYLOAD: usize = 64 * 1024;
/// Max accepted `multipart/form-data` body; file parts are skipped, not stored.
pub const MAX_MULTIPART_PAYLOAD: usize = 1024 * 1024;
const MAX_PARTS: usize = 64;
const MAX_PART_HEADERS: usize = 8 * 1024;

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
        // Apprise's `json://` plugin sends the text as `message`.
        "message" if p.body.is_empty() => p.body = value.to_string(),
        "type" => p.notify_type = notify_type(value),
        "format" => p.format = body_format(value),
        "tag" | "tags" if !value.trim().is_empty() => p.tag = Some(value.trim().to_string()),
        // `urls`, `attach`, and unknown fields are ignored.
        _ => {}
    }
}

fn find(haystack: &[u8], needle: &[u8], from: usize) -> Option<usize> {
    haystack.get(from..)?.windows(needle.len()).position(|w| w == needle).map(|i| i + from)
}

/// `boundary` parameter of a multipart content type (RFC 2046: 1-70 chars).
fn multipart_boundary(content_type: &str) -> Result<String, IngestError> {
    let boundary = content_type
        .split(';')
        .skip(1)
        .filter_map(|p| p.split_once('='))
        .find(|(k, _)| k.trim().eq_ignore_ascii_case("boundary"))
        .map(|(_, v)| v.trim().trim_matches('"').to_owned())
        .ok_or_else(|| IngestError::Malformed("missing multipart boundary".into()))?;
    if boundary.is_empty() || boundary.len() > 70 || !boundary.bytes().all(|b| b.is_ascii_graphic() || b == b' ') {
        return Err(IngestError::Malformed("invalid multipart boundary".into()));
    }
    Ok(boundary)
}

/// `name` and whether a `filename` is present, from a part's `Content-Disposition`.
fn disposition(headers: &str) -> Result<(String, bool), IngestError> {
    let line = headers
        .split("\r\n")
        .find_map(|l| l.split_once(':').filter(|(k, _)| k.trim().eq_ignore_ascii_case("content-disposition")))
        .map(|(_, v)| v)
        .ok_or_else(|| IngestError::Malformed("multipart part without Content-Disposition".into()))?;
    let mut parts = line.split(';');
    if !parts.next().is_some_and(|d| d.trim().eq_ignore_ascii_case("form-data")) {
        return Err(IngestError::Malformed("multipart part is not form-data".into()));
    }
    let (mut name, mut file) = (None, false);
    for param in parts {
        let Some((k, v)) = param.split_once('=') else { continue };
        match k.trim().to_ascii_lowercase().as_str() {
            "name" => name = Some(v.trim().trim_matches('"').to_owned()),
            "filename" | "filename*" => file = true,
            _ => {}
        }
    }
    let name = name.ok_or_else(|| IngestError::Malformed("multipart part without a name".into()))?;
    Ok((name, file))
}

/// Strict `multipart/form-data` parser: text fields only, file parts are skipped.
fn parse_multipart(content_type: &str, body: &[u8], p: &mut IngestPayload) -> Result<(), IngestError> {
    let boundary = multipart_boundary(content_type)?;
    let malformed = |m: &str| IngestError::Malformed(m.into());
    let open = format!("--{boundary}");
    let delim = format!("\r\n--{boundary}");
    // The body starts with the first delimiter (an optional preamble ends with CRLF).
    let mut pos = if body.starts_with(open.as_bytes()) {
        open.len()
    } else {
        find(body, delim.as_bytes(), 0).ok_or_else(|| malformed("multipart boundary not found"))? + delim.len()
    };
    let mut text_bytes = 0usize;
    for _ in 0..=MAX_PARTS {
        let rest = body.get(pos..).unwrap_or_default();
        if rest.starts_with(b"--") {
            return Ok(());
        }
        // Transport padding after the delimiter, then CRLF.
        let pad = rest.iter().take_while(|b| **b == b' ' || **b == b'\t').count();
        if !rest[pad..].starts_with(b"\r\n") {
            return Err(malformed("invalid multipart delimiter"));
        }
        let head_start = pos + pad + 2;
        let head_end = find(body, b"\r\n\r\n", head_start)
            .filter(|e| e - head_start <= MAX_PART_HEADERS)
            .ok_or_else(|| malformed("invalid multipart part headers"))?;
        let headers = std::str::from_utf8(&body[head_start..head_end])
            .map_err(|_| malformed("multipart headers must be UTF-8"))?;
        let (name, is_file) = disposition(headers)?;
        let content_start = head_end + 4;
        let content_end =
            find(body, delim.as_bytes(), content_start).ok_or_else(|| malformed("unterminated multipart body"))?;
        if !is_file
            && matches!(name.to_ascii_lowercase().as_str(), "title" | "body" | "type" | "format" | "tag" | "tags")
        {
            let value = &body[content_start..content_end];
            text_bytes += value.len();
            if text_bytes > MAX_PAYLOAD {
                return Err(IngestError::TooLarge);
            }
            let value = std::str::from_utf8(value).map_err(|_| malformed("multipart text fields must be UTF-8"))?;
            apply(p, &name.to_ascii_lowercase(), value);
        }
        pos = content_end + delim.len();
    }
    Err(malformed("too many multipart parts"))
}

/// Parse JSON (`application/json`), form (`application/x-www-form-urlencoded`)
/// or `multipart/form-data` bodies as sent by Apprise clients. Any `urls` field
/// and attachments are ignored.
pub fn parse_payload(content_type: &str, body: &[u8]) -> Result<IngestPayload, IngestError> {
    let mime = content_type.split(';').next().unwrap_or_default().trim().to_ascii_lowercase();
    let limit = if mime == "multipart/form-data" { MAX_MULTIPART_PAYLOAD } else { MAX_PAYLOAD };
    if body.len() > limit {
        return Err(IngestError::TooLarge);
    }
    let mut p = IngestPayload::default();
    if mime == "multipart/form-data" {
        parse_multipart(content_type, body, &mut p)?;
    } else if mime == "application/json" || mime.ends_with("+json") {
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
                _ if matches!(key.as_str(), "title" | "body" | "message" | "type" | "format") => {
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
        // Apprise `json://` payload shape.
        let p = parse_payload("application/json", br#"{"version":"1.0","title":"T","message":"M","type":"info"}"#)
            .expect("json:// payload");
        assert_eq!(p.body, "M");
        let p = parse_payload("application/json", br#"{"body":"B","message":"M"}"#).expect("json");
        assert_eq!(p.body, "B");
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

    fn multipart(parts: &[(&str, Option<&str>, &[u8])]) -> Vec<u8> {
        let mut out = Vec::new();
        for (name, file, value) in parts {
            out.extend_from_slice(b"--XyZ\r\nContent-Disposition: form-data; name=\"");
            out.extend_from_slice(name.as_bytes());
            out.extend_from_slice(b"\"");
            if let Some(f) = file {
                out.extend_from_slice(format!("; filename=\"{f}\"\r\nContent-Type: image/png").as_bytes());
            }
            out.extend_from_slice(b"\r\n\r\n");
            out.extend_from_slice(value);
            out.extend_from_slice(b"\r\n");
        }
        out.extend_from_slice(b"--XyZ--\r\n");
        out
    }

    #[test]
    fn parses_multipart() {
        let big_file = vec![0xffu8; MAX_PAYLOAD * 2];
        let body = multipart(&[
            ("title", None, "Caf\u{e9}".as_bytes()),
            ("body", None, b"line1\r\nline2"),
            ("type", None, b"warning"),
            ("format", None, b"markdown"),
            ("tag", None, b"ops"),
            ("attach", Some("shot.png"), &big_file),
            ("urls", None, b"ignored://x"),
        ]);
        let p = parse_payload("multipart/form-data; boundary=\"XyZ\"", &body).expect("multipart");
        assert_eq!(p.title, "Caf\u{e9}");
        assert_eq!(p.body, "line1\r\nline2");
        assert_eq!(p.notify_type, NotifyType::Warning);
        assert_eq!(p.format, BodyFormat::Markdown);
        assert_eq!(p.tag.as_deref(), Some("ops"));
    }

    #[test]
    fn rejects_bad_multipart() {
        let ok = multipart(&[("body", None, b"hi")]);
        let ct = "multipart/form-data; boundary=XyZ";
        assert!(parse_payload(ct, &ok).is_ok());
        let bad = |ct: &str, body: &[u8]| matches!(parse_payload(ct, body), Err(IngestError::Malformed(_)));
        assert!(bad("multipart/form-data", &ok), "missing boundary");
        assert!(bad("multipart/form-data; boundary=Other", &ok), "wrong boundary");
        assert!(bad(ct, &ok[..ok.len() - 9]), "unterminated");
        assert!(bad(ct, b"--XyZ\r\nContent-Type: text/plain\r\n\r\nhi\r\n--XyZ--"), "no disposition");
        assert!(bad(ct, b"--XyZ\r\nContent-Disposition: form-data; name=\"body\"\r\n\r\n\xff\r\n--XyZ--"));
        assert!(bad(ct, b"--XyZjunk"), "bad delimiter");
        let many: Vec<(&str, Option<&str>, &[u8])> = (0..=MAX_PARTS).map(|_| ("x", None, &b"1"[..])).collect();
        assert!(bad(ct, &multipart(&many)), "too many parts");
        let huge_text = vec![b'a'; MAX_PAYLOAD + 1];
        assert_eq!(parse_payload(ct, &multipart(&[("body", None, &huge_text)])), Err(IngestError::TooLarge));
        assert_eq!(parse_payload(ct, &vec![b'a'; MAX_MULTIPART_PAYLOAD + 1]), Err(IngestError::TooLarge));
        assert_eq!(parse_payload(ct, &multipart(&[("attach", Some("a.txt"), b"x")])), Err(IngestError::EmptyBody));
    }
}
