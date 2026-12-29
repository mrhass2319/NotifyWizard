//! Outbound-only client for the hub API.

use std::time::Duration;

use anyhow::{anyhow, bail, Context};
use reqwest::header::{HeaderValue, AUTHORIZATION};
use reqwest::{Response, StatusCode};
use secrecy::{ExposeSecret, SecretString};
use serde::de::DeserializeOwned;
use serde::Serialize;
use shared_types::protocol::{self, EnrollRequest, EnrollResponse, EventBatch, EventBatchResponse, StatusReport};
use shared_types::{ConnectorConfig, NewsletterReport, NormalizedEvent};
use url::Url;

const MAX_HUB_RESPONSE: usize = 8 * 1024 * 1024;

/// Hub-call failure classes the callers react to differently.
#[derive(Debug, thiserror::Error)]
pub enum HubError {
    #[error("hub rejected the connector credentials")]
    Unauthorized,
    #[error("hub rejected the request (status {0})")]
    Rejected(u16),
    #[error("hub temporarily unavailable: {0}")]
    Transient(String),
}

/// HTTP client for the hub. With `ca_pem`, only that CA is trusted (no public roots).
fn http_client(ca_pem: Option<&str>) -> anyhow::Result<reqwest::Client> {
    let mut b = reqwest::Client::builder();
    if let Some(pem) = ca_pem {
        let certs = reqwest::Certificate::from_pem_bundle(pem.as_bytes()).context("parsing hub CA PEM")?;
        if certs.is_empty() {
            bail!("hub CA PEM contains no certificate");
        }
        b = b.tls_built_in_root_certs(false);
        for c in certs {
            b = b.add_root_certificate(c);
        }
    }
    b.use_rustls_tls()
        .https_only(false)
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(30))
        .connect_timeout(Duration::from_secs(10))
        .user_agent(concat!("notifywizard-connector/", env!("CARGO_PKG_VERSION")))
        .build()
        .context("building hub HTTP client")
}

/// `{base}{path}` keeping any path prefix on the hub URL.
pub fn hub_endpoint(base: &Url, path: &str) -> anyhow::Result<Url> {
    let raw = format!("{}/{}", base.as_str().trim_end_matches('/'), path.trim_start_matches('/'));
    let url = Url::parse(&raw).context("invalid hub endpoint")?;
    if url.host_str() != base.host_str()
        || url.scheme() != base.scheme()
        || url.port_or_known_default() != base.port_or_known_default()
    {
        bail!("hub endpoint escaped the configured hub origin");
    }
    Ok(url)
}

async fn read_json<T: DeserializeOwned>(mut resp: Response) -> Result<T, HubError> {
    let status = resp.status();
    if status == StatusCode::UNAUTHORIZED || status == StatusCode::FORBIDDEN {
        return Err(HubError::Unauthorized);
    }
    if status.is_server_error() || status == StatusCode::TOO_MANY_REQUESTS || status == StatusCode::REQUEST_TIMEOUT {
        return Err(HubError::Transient(format!("status {}", status.as_u16())));
    }
    if !status.is_success() {
        return Err(HubError::Rejected(status.as_u16()));
    }
    let mut buf = Vec::new();
    while let Some(chunk) = resp.chunk().await.map_err(|e| HubError::Transient(e.without_url().to_string()))? {
        if buf.len() + chunk.len() > MAX_HUB_RESPONSE {
            return Err(HubError::Transient("hub response too large".into()));
        }
        buf.extend_from_slice(&chunk);
    }
    if buf.is_empty() {
        buf.extend_from_slice(b"null");
    }
    serde_json::from_slice(&buf).map_err(|e| HubError::Transient(format!("invalid hub response: {e}")))
}

/// First-run enrollment (no bearer token yet).
pub async fn enroll(base: &Url, ca_pem: Option<&str>, req: &EnrollRequest) -> anyhow::Result<EnrollResponse> {
    let client = http_client(ca_pem)?;
    let resp = client
        .post(hub_endpoint(base, protocol::ENROLL_PATH)?)
        .json(req)
        .send()
        .await
        .map_err(|e| anyhow!("enrollment request failed: {}", e.without_url()))?;
    read_json(resp).await.map_err(|e| match e {
        HubError::Unauthorized | HubError::Rejected(_) => {
            anyhow!("hub refused enrollment ({e}); the token may be invalid, expired or already used")
        }
        other => anyhow!(other),
    })
}

pub struct HubClient {
    http: reqwest::Client,
    base: Url,
    token: SecretString,
}

impl HubClient {
    pub fn new(base: Url, token: SecretString, ca_pem: Option<&str>) -> anyhow::Result<Self> {
        Ok(Self { http: http_client(ca_pem)?, base, token })
    }

    fn auth(&self) -> Result<HeaderValue, HubError> {
        let mut v = HeaderValue::from_str(&format!("Bearer {}", self.token.expose_secret()))
            .map_err(|_| HubError::Unauthorized)?;
        v.set_sensitive(true);
        Ok(v)
    }

    fn url(&self, path: &str) -> Result<Url, HubError> {
        hub_endpoint(&self.base, path).map_err(|e| HubError::Transient(e.to_string()))
    }

    async fn send<T: DeserializeOwned>(&self, req: reqwest::RequestBuilder) -> Result<T, HubError> {
        let resp = req
            .header(AUTHORIZATION, self.auth()?)
            .send()
            .await
            .map_err(|e| HubError::Transient(e.without_url().to_string()))?;
        read_json(resp).await
    }

    async fn post<B: Serialize + ?Sized, T: DeserializeOwned>(&self, path: &str, body: &B) -> Result<T, HubError> {
        self.send(self.http.post(self.url(path)?).json(body)).await
    }

    pub async fn fetch_config(&self) -> Result<ConnectorConfig, HubError> {
        self.send(self.http.get(self.url(protocol::CONFIG_PATH)?)).await
    }

    pub async fn post_events(&self, events: &[NormalizedEvent]) -> Result<EventBatchResponse, HubError> {
        #[derive(Serialize)]
        struct Batch<'a> {
            events: &'a [NormalizedEvent],
        }
        // Same wire shape as `protocol::EventBatch` without cloning the events.
        let _shape_check: fn(EventBatch) = |_| {};
        self.post(protocol::EVENTS_PATH, &Batch { events }).await
    }

    pub async fn post_status(&self, report: &StatusReport) -> Result<(), HubError> {
        let _: serde_json::Value = self.post(protocol::STATUS_PATH, report).await?;
        Ok(())
    }

    /// Deliver the result of one newsletter job (single attempt; callers retry).
    pub async fn post_newsletter(&self, report: &NewsletterReport) -> Result<(), HubError> {
        let _: serde_json::Value = self.post(protocol::NEWSLETTER_PATH, report).await?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use wiremock::matchers::{header, method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    #[test]
    fn endpoint_keeps_prefix() {
        let base = Url::parse("https://hub.example.org/prefix/").unwrap_or_else(|e| panic!("{e}"));
        let u = hub_endpoint(&base, protocol::EVENTS_PATH).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(u.as_str(), "https://hub.example.org/prefix/connector/v1/events");
    }

    #[tokio::test]
    async fn bearer_token_and_error_mapping() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path(protocol::EVENTS_PATH))
            .and(header("authorization", "Bearer tok123"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(serde_json::json!({"accepted": 0, "duplicates": 0, "rejected": 0})),
            )
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path(protocol::CONFIG_PATH))
            .respond_with(ResponseTemplate::new(401))
            .mount(&server)
            .await;
        let base = Url::parse(&server.uri()).unwrap_or_else(|e| panic!("{e}"));
        let hub = HubClient::new(base, SecretString::from("tok123".to_owned()), None).unwrap_or_else(|e| panic!("{e}"));
        let r = hub.post_events(&[]).await.unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(r.accepted, 0);
        assert!(matches!(hub.fetch_config().await, Err(HubError::Unauthorized)));
    }

    #[tokio::test]
    async fn newsletter_report_is_posted_with_bearer() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path(protocol::NEWSLETTER_PATH))
            .and(header("authorization", "Bearer tok123"))
            .and(wiremock::matchers::body_partial_json(serde_json::json!({"job_id": "n1:w10", "app": "sonarr"})))
            .respond_with(ResponseTemplate::new(204))
            .mount(&server)
            .await;
        let base = Url::parse(&server.uri()).unwrap_or_else(|e| panic!("{e}"));
        let hub = HubClient::new(base, SecretString::from("tok123".to_owned()), None).unwrap_or_else(|e| panic!("{e}"));
        let report = NewsletterReport {
            job_id: "n1:w10".into(),
            source_id: "s1".into(),
            app: shared_types::AppKind::Sonarr,
            sections: vec![],
            error: None,
        };
        hub.post_newsletter(&report).await.unwrap_or_else(|e| panic!("{e}"));
    }
}
