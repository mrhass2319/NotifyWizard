//! Hardened read-only HTTP helper used by every poller.
//!
//! * API keys travel only in request headers, never in the URL.
//! * Every request URL must share scheme/host/port with the configured base
//!   URL, so links returned by an upstream cannot redirect us elsewhere (SSRF).
//! * Responses are capped at [`MAX_RESPONSE_BYTES`] and must be JSON.

use reqwest::header::{HeaderName, HeaderValue, ACCEPT, AUTHORIZATION, CONTENT_TYPE};
use secrecy::ExposeSecret;
use serde_json::Value;
use shared_types::AppKind;
use url::Url;

use crate::{AdapterError, SourceSpec};

pub const MAX_RESPONSE_BYTES: usize = 4 * 1024 * 1024;

/// Larger cap for library-wide listings used by newsletters (`/api/v3/series`, ...).
pub const MAX_LIBRARY_BYTES: usize = 16 * 1024 * 1024;

/// How credentials are presented to each app.
enum AuthStyle {
    Header(&'static str),
    Bearer,
    /// Optional HTTP Basic from `username`/`password` (e.g. JDownloader behind a proxy).
    Basic,
    /// No credentials (ingest-only apps).
    None,
}

fn auth_style(app: AppKind) -> AuthStyle {
    match app {
        // Header names are case-insensitive: Bazarr's `X-API-KEY` is the same header.
        AppKind::Ombi => AuthStyle::Header("apikey"),
        AppKind::Audiobookshelf => AuthStyle::Bearer,
        AppKind::Jdownloader => AuthStyle::Basic,
        // qBittorrent 5.2+ accepts WebUI API keys as a bearer token; without a
        // key the adapter falls back to its own cookie login.
        AppKind::Qbittorrent => AuthStyle::Bearer,
        AppKind::Custom => AuthStyle::None,
        _ => AuthStyle::Header("x-api-key"),
    }
}

/// Refuse any URL that does not point at the configured upstream origin.
pub fn ensure_same_origin(base: &Url, target: &Url) -> Result<(), AdapterError> {
    let same = base.scheme() == target.scheme()
        && base.host_str().map(str::to_ascii_lowercase) == target.host_str().map(str::to_ascii_lowercase)
        && base.port_or_known_default() == target.port_or_known_default()
        && target.username().is_empty()
        && target.password().is_none();
    if same {
        Ok(())
    } else {
        Err(AdapterError::Malformed("refusing request to a host other than the configured base URL".into()))
    }
}

/// Build `{base}{path}` with properly encoded query pairs.
pub fn endpoint(base: &Url, path: &str, query: &[(&str, &str)]) -> Result<Url, AdapterError> {
    let raw = format!("{}/{}", base.as_str().trim_end_matches('/'), path.trim_start_matches('/'));
    let mut url = Url::parse(&raw).map_err(|e| AdapterError::Malformed(format!("bad endpoint: {e}")))?;
    if !query.is_empty() {
        let mut qp = url.query_pairs_mut();
        for (k, v) in query {
            qp.append_pair(k, v);
        }
    }
    ensure_same_origin(base, &url)?;
    Ok(url)
}

fn sensitive(value: &str) -> Result<HeaderValue, AdapterError> {
    let mut hv = HeaderValue::from_str(value)
        .map_err(|_| AdapterError::Malformed("credential contains invalid characters".into()))?;
    hv.set_sensitive(true);
    Ok(hv)
}

/// Attach the app's credentials to a request.
fn authorize(spec: &SourceSpec, mut req: reqwest::RequestBuilder) -> Result<reqwest::RequestBuilder, AdapterError> {
    match auth_style(spec.app) {
        AuthStyle::Header(h) => {
            if let Some(key) = &spec.api_key {
                req = req.header(HeaderName::from_static(h), sensitive(key.expose_secret())?);
            }
        }
        AuthStyle::Bearer => {
            if let Some(key) = &spec.api_key {
                req = req.header(AUTHORIZATION, sensitive(&format!("Bearer {}", key.expose_secret()))?);
            }
        }
        AuthStyle::Basic => {
            if let (Some(user), Some(pass)) = (&spec.username, &spec.password) {
                use base64::Engine;
                let raw = format!("{user}:{}", pass.expose_secret());
                let enc = base64::engine::general_purpose::STANDARD.encode(raw.as_bytes());
                req = req.header(AUTHORIZATION, sensitive(&format!("Basic {enc}"))?);
            }
        }
        AuthStyle::None => {}
    }
    Ok(req)
}

/// A bounded raw upstream response.
pub(crate) struct Fetched {
    pub status: u16,
    pub headers: reqwest::header::HeaderMap,
    pub body: Vec<u8>,
}

impl Fetched {
    pub fn is_json(&self) -> bool {
        self.headers
            .get(CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .map(|ct| ct.to_ascii_lowercase().contains("json"))
            .unwrap_or(false)
    }

    pub fn json(&self) -> Result<Value, AdapterError> {
        serde_json::from_slice(&self.body).map_err(|e| AdapterError::Malformed(format!("invalid JSON: {e}")))
    }

    pub fn text(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }
}

/// Send a request to the upstream after the origin check, with the app's
/// credentials, and read at most `max` bytes. Any HTTP status is returned.
pub(crate) async fn fetch(
    spec: &SourceSpec,
    req: reqwest::RequestBuilder,
    url: &Url,
    max: usize,
) -> Result<Fetched, AdapterError> {
    ensure_same_origin(&spec.base_url, url)?;
    let req = authorize(spec, req)?;
    let mut resp = req.send().await.map_err(|e| AdapterError::Unreachable(e.without_url().to_string()))?;
    let status = resp.status().as_u16();
    if resp.content_length().is_some_and(|n| n > max as u64) {
        return Err(AdapterError::Malformed("upstream response too large".into()));
    }
    let mut body = Vec::new();
    while let Some(chunk) = resp.chunk().await.map_err(|e| AdapterError::Unreachable(e.without_url().to_string()))? {
        if body.len() + chunk.len() > max {
            return Err(AdapterError::Malformed("upstream response too large".into()));
        }
        body.extend_from_slice(&chunk);
    }
    Ok(Fetched { status, headers: resp.headers().clone(), body })
}

/// Max characters of an upstream 403 reason kept in [`AdapterError::Forbidden`].
pub const FORBIDDEN_REASON_MAX: usize = 160;

/// Short, display-safe reason from a 403 body: JSON `message`/`error`/`detail`
/// or plain text. Control characters are stripped, URLs and token-like words
/// are redacted, and the result is capped at [`FORBIDDEN_REASON_MAX`] chars.
pub(crate) fn forbidden_reason(f: &Fetched) -> Option<String> {
    let raw = match serde_json::from_slice::<Value>(&f.body) {
        Ok(v) => ["message", "error", "detail", "error.message", "error.detail"]
            .iter()
            .find_map(|k| crate::event::s(&v, k).filter(|m| !m.trim().is_empty()).map(str::to_owned))?,
        Err(_) => {
            let text = f.text();
            let t = text.trim_start();
            if t.starts_with('<') {
                return None;
            }
            text
        }
    };
    sanitize_reason(&raw)
}

fn sanitize_reason(raw: &str) -> Option<String> {
    let cleaned: String = raw.chars().map(|c| if c.is_control() { ' ' } else { c }).collect();
    let words: Vec<&str> = cleaned
        .split_whitespace()
        .map(|w| {
            let tokenish = w.chars().count() >= 24
                && w.chars().any(|c| c.is_ascii_digit())
                && w.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | '=' | '+' | '/'));
            let url_or_mail = w.contains("://") || (w.contains('@') && w.contains('.'));
            if url_or_mail || tokenish {
                "[redacted]"
            } else {
                w
            }
        })
        .collect();
    let joined = words.join(" ");
    (!joined.is_empty()).then(|| crate::event::truncate(&joined, FORBIDDEN_REASON_MAX))
}

/// Map auth failures and non-2xx statuses to errors.
pub(crate) fn check_status(f: Fetched) -> Result<Fetched, AdapterError> {
    match f.status {
        401 => Err(AdapterError::Unauthorized),
        403 => Err(AdapterError::Forbidden(forbidden_reason(&f))),
        200..=299 => Ok(f),
        other => Err(AdapterError::Status(other)),
    }
}

async fn get_json_max(
    client: &reqwest::Client,
    spec: &SourceSpec,
    url: Url,
    max: usize,
) -> Result<Value, AdapterError> {
    let req = client.get(url.clone()).header(ACCEPT, "application/json");
    let f = check_status(fetch(spec, req, &url, max).await?)?;
    if !f.is_json() {
        return Err(AdapterError::Malformed("upstream did not return JSON".into()));
    }
    f.json()
}

/// GET a JSON document from the upstream described by `spec`.
pub async fn get_json(client: &reqwest::Client, spec: &SourceSpec, url: Url) -> Result<Value, AdapterError> {
    get_json_max(client, spec, url, MAX_RESPONSE_BYTES).await
}

/// Convenience wrapper bound to one source.
pub(crate) struct Api<'a> {
    pub client: &'a reqwest::Client,
    pub spec: &'a SourceSpec,
}

impl Api<'_> {
    pub async fn get(&self, path: &str, query: &[(&str, &str)]) -> Result<Value, AdapterError> {
        let url = endpoint(&self.spec.base_url, path, query)?;
        get_json(self.client, self.spec, url).await
    }

    /// Like [`Api::get`] with the larger [`MAX_LIBRARY_BYTES`] cap.
    pub async fn get_large(&self, path: &str, query: &[(&str, &str)]) -> Result<Value, AdapterError> {
        let url = endpoint(&self.spec.base_url, path, query)?;
        get_json_max(self.client, self.spec, url, MAX_LIBRARY_BYTES).await
    }

    /// GET with extra (sensitive) headers, returning the raw bounded response.
    pub async fn get_raw(
        &self,
        path: &str,
        query: &[(&str, &str)],
        headers: &[(HeaderName, HeaderValue)],
        max: usize,
    ) -> Result<Fetched, AdapterError> {
        let url = endpoint(&self.spec.base_url, path, query)?;
        let mut req = self.client.get(url.clone()).header(ACCEPT, "application/json, text/plain");
        for (k, v) in headers {
            req = req.header(k.clone(), v.clone());
        }
        fetch(self.spec, req, &url, max).await
    }

    /// POST a body to a documented read-safe endpoint (login, query), returning the raw response.
    pub async fn post_raw(
        &self,
        path: &str,
        content_type: &'static str,
        body: Vec<u8>,
        headers: &[(HeaderName, HeaderValue)],
        max: usize,
    ) -> Result<Fetched, AdapterError> {
        let url = endpoint(&self.spec.base_url, path, &[])?;
        let mut req = self
            .client
            .post(url.clone())
            .header(ACCEPT, "application/json, text/plain")
            .header(CONTENT_TYPE, content_type)
            .body(body);
        for (k, v) in headers {
            req = req.header(k.clone(), v.clone());
        }
        fetch(self.spec, req, &url, max).await
    }
}

/// Header value marked sensitive (never printed by `Debug`).
pub(crate) fn secret_header(value: &str) -> Result<HeaderValue, AdapterError> {
    sensitive(value)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn origin_checks() {
        let base = Url::parse("http://sonarr.lan:8989/sonarr").unwrap_or_else(|_| unreachable!());
        assert!(endpoint(&base, "/api/v3/health", &[]).is_ok());
        let u = endpoint(&base, "/api/v3/history/since", &[("date", "2024-01-01T00:00:00Z")])
            .unwrap_or_else(|_| unreachable!());
        assert_eq!(u.as_str(), "http://sonarr.lan:8989/sonarr/api/v3/history/since?date=2024-01-01T00%3A00%3A00Z");
        for bad in [
            "http://evil.example:8989/x",
            "https://sonarr.lan:8989/x",
            "http://sonarr.lan:9999/x",
            "http://a:b@sonarr.lan:8989/",
        ] {
            let t = Url::parse(bad).unwrap_or_else(|_| unreachable!());
            assert!(ensure_same_origin(&base, &t).is_err(), "{bad}");
        }
        // Path tricks cannot escape the host.
        assert!(endpoint(&base, "//evil.example/x", &[]).is_ok_and(|u| u.host_str() == Some("sonarr.lan")));
    }

    fn fetched(status: u16, body: &str) -> Fetched {
        Fetched { status, headers: Default::default(), body: body.as_bytes().to_vec() }
    }

    #[test]
    fn forbidden_is_distinct_from_unauthorized() {
        assert!(matches!(check_status(fetched(401, "")), Err(AdapterError::Unauthorized)));
        let body = r#"{"statusCode":403,"message":"Missing permission: book_request_access","error":"Forbidden"}"#;
        let e = check_status(fetched(403, body)).err();
        assert!(matches!(&e, Some(AdapterError::Forbidden(Some(r))) if r == "Missing permission: book_request_access"));
        assert_eq!(
            e.map(|e| e.to_string()).as_deref(),
            Some("access denied by upstream: Missing permission: book_request_access")
        );
        assert!(matches!(check_status(fetched(403, "")), Err(AdapterError::Forbidden(None))));
        assert!(matches!(check_status(fetched(403, "<html>nope</html>")), Err(AdapterError::Forbidden(None))));
        assert_eq!(
            AdapterError::Unauthorized.to_string(),
            "upstream authentication failed (check the API key / credentials)"
        );
    }

    #[test]
    fn forbidden_reason_is_sanitized() {
        let r = |b: &str| forbidden_reason(&fetched(403, b));
        assert_eq!(r(r#"{"detail":"no\u0007 access\n here"}"#).as_deref(), Some("no access here"));
        assert_eq!(r("Forbidden\r\n\t").as_deref(), Some("Forbidden"));
        let leak = "denied for http://10.0.0.5:8080/api?apikey=x key 0123456789abcdef0123456789abcdef";
        assert_eq!(r(leak).as_deref(), Some("denied for [redacted] key [redacted]"));
        let long = r(&"x".repeat(500)).unwrap_or_default();
        assert_eq!(long.chars().count(), FORBIDDEN_REASON_MAX);
        assert_eq!(r(r#"{"statusCode":403}"#), None);
    }
}
