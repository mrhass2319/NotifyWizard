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

/// How the API key is presented to each app.
enum AuthStyle {
    Header(&'static str),
    Bearer,
}

fn auth_style(app: AppKind) -> AuthStyle {
    match app {
        // Header names are case-insensitive: Bazarr's `X-API-KEY` is the same header.
        AppKind::Ombi => AuthStyle::Header("apikey"),
        AppKind::Audiobookshelf => AuthStyle::Bearer,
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

/// GET a JSON document from the upstream described by `spec`.
pub async fn get_json(client: &reqwest::Client, spec: &SourceSpec, url: Url) -> Result<Value, AdapterError> {
    ensure_same_origin(&spec.base_url, &url)?;
    let mut req = client.get(url).header(ACCEPT, "application/json");
    if let Some(key) = &spec.api_key {
        let (name, value) = match auth_style(spec.app) {
            AuthStyle::Header(h) => (HeaderName::from_static(h), key.expose_secret().to_owned()),
            AuthStyle::Bearer => (AUTHORIZATION, format!("Bearer {}", key.expose_secret())),
        };
        let mut hv = HeaderValue::from_str(&value)
            .map_err(|_| AdapterError::Malformed("API key contains invalid characters".into()))?;
        hv.set_sensitive(true);
        req = req.header(name, hv);
    }
    let mut resp = req.send().await.map_err(|e| AdapterError::Unreachable(e.without_url().to_string()))?;
    let status = resp.status();
    if status.as_u16() == 401 || status.as_u16() == 403 {
        return Err(AdapterError::Unauthorized);
    }
    if !status.is_success() {
        return Err(AdapterError::Status(status.as_u16()));
    }
    let is_json = resp
        .headers()
        .get(CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .map(|ct| ct.to_ascii_lowercase().contains("json"))
        .unwrap_or(false);
    if !is_json {
        return Err(AdapterError::Malformed("upstream did not return JSON".into()));
    }
    if resp.content_length().is_some_and(|n| n > MAX_RESPONSE_BYTES as u64) {
        return Err(AdapterError::Malformed("upstream response too large".into()));
    }
    let mut buf = Vec::new();
    while let Some(chunk) = resp.chunk().await.map_err(|e| AdapterError::Unreachable(e.without_url().to_string()))? {
        if buf.len() + chunk.len() > MAX_RESPONSE_BYTES {
            return Err(AdapterError::Malformed("upstream response too large".into()));
        }
        buf.extend_from_slice(&chunk);
    }
    serde_json::from_slice(&buf).map_err(|e| AdapterError::Malformed(format!("invalid JSON: {e}")))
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
}
