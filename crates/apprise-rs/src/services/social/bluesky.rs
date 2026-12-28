//! BlueSky (AT Protocol) posts. Ported from Apprise `bluesky.py`.

use std::sync::Mutex;
use std::time::Duration;

use async_trait::async_trait;
use reqwest::Method;
use secrecy::SecretString;
use serde_json::{json, Value};
use url::Url;

use super::common::{send_checked, TokenCache};
use crate::format::merged;
use crate::services::*;
use crate::transport::HttpRequest;
use crate::url::{enc, validate_hostname, AppriseUrl};
use crate::{BodyFormat, Message, Transport};

pub(crate) static INFO: ServiceInfo = ServiceInfo {
    id: "bluesky",
    name: "BlueSky",
    schemas: &["bsky", "bluesky"],
    docs_url: "https://appriseit.com/services/bluesky/",
    tier: 2,
    supports_markdown: false,
    supports_html: false,
    max_body_len: Some(280),
    example: "bsky://{handle}@{app_password}",
};

const DEFAULT_HOST: &str = "bsky.social";

pub(crate) struct BlueSky {
    handle: String,
    password: SecretString,
    pub(crate) resolver: Url,
    pub(crate) plc: Url,
    /// Tests only: allow a plain-http PDS endpoint.
    pub(crate) allow_http_pds: bool,
    identity: Mutex<Option<(String, Url)>>,
    access: TokenCache,
}

impl BlueSky {
    pub(crate) fn from_url(url: &str) -> Result<Self, ParseError> {
        let u = AppriseUrl::parse(url)?;
        let user = u.user.clone().filter(|s| !s.is_empty()).ok_or(ParseError::Missing("user"))?;
        let user = user.strip_prefix('@').unwrap_or(&user).to_lowercase();
        let handle = if user.contains('.') { user } else { format!("{user}.{DEFAULT_HOST}") };
        if handle.len() > 253
            || !handle
                .split('.')
                .all(|l| !l.is_empty() && l.len() <= 63 && l.chars().all(|c| c.is_ascii_alphanumeric() || c == '-'))
        {
            return Err(invalid("user", "not a valid BlueSky handle"));
        }
        let pw = u
            .password
            .clone()
            .filter(|p| !p.is_empty())
            .or_else(|| (!u.host.is_empty()).then(|| u.host.clone()))
            .ok_or(ParseError::Missing("password"))?;
        Ok(Self {
            handle,
            password: secret(pw),
            resolver: fixed_base("https://public.api.bsky.app"),
            plc: fixed_base("https://plc.directory"),
            allow_http_pds: false,
            identity: Mutex::new(None),
            access: TokenCache::default(),
        })
    }

    async fn get_json(transport: &Transport, url: Url, fixed: bool) -> Result<Value, Outcome> {
        let resp = transport.execute(HttpRequest::new(Method::GET, url).fixed(fixed)).await?;
        if !resp.ok() {
            return Err(resp.outcome(None));
        }
        resp.json().ok_or_else(|| Outcome::Rejected { reason: "invalid JSON from BlueSky".into() })
    }

    async fn identify(&self, transport: &Transport) -> Result<(String, Url), Outcome> {
        if let Some(id) = self.identity.lock().ok().and_then(|g| g.clone()) {
            return Ok(id);
        }
        let bad = |r: &str| Outcome::Rejected { reason: format!("BlueSky identity lookup failed: {r}") };
        let mut url = self.resolver.clone();
        url.set_path("/xrpc/com.atproto.identity.resolveHandle");
        url.query_pairs_mut().append_pair("handle", &self.handle);
        let v = Self::get_json(transport, url, true).await?;
        let did = v.get("did").and_then(Value::as_str).ok_or_else(|| bad("no DID"))?.to_string();
        let (doc_url, fixed) = if did.starts_with("did:plc:") && did.len() < 128 {
            let mut u = self.plc.clone();
            u.set_path(&format!("/{did}"));
            (u, true)
        } else if let Some(host) = did.strip_prefix("did:web:") {
            if validate_hostname(host).is_err() {
                return Err(bad("invalid did:web host"));
            }
            let u = Url::parse(&format!("https://{host}/.well-known/did.json")).map_err(|_| bad("invalid did:web"))?;
            (u, false)
        } else {
            return Err(bad("unsupported DID method"));
        };
        let doc = Self::get_json(transport, doc_url, fixed).await?;
        let endpoint = doc
            .get("service")
            .and_then(Value::as_array)
            .and_then(|s| s.iter().find(|e| e.get("type").and_then(Value::as_str) == Some("AtprotoPersonalDataServer")))
            .and_then(|e| e.get("serviceEndpoint"))
            .and_then(Value::as_str)
            .and_then(|e| Url::parse(e).ok())
            .filter(|e| {
                (e.scheme() == "https" || (self.allow_http_pds && e.scheme() == "http"))
                    && e.query().is_none()
                    && e.host_str().is_some()
            })
            .ok_or_else(|| bad("no secure PDS endpoint"))?;
        if let Ok(mut g) = self.identity.lock() {
            *g = Some((did.clone(), endpoint.clone()));
        }
        Ok((did, endpoint))
    }

    fn xrpc(endpoint: &Url, method: &str) -> Url {
        let mut u = endpoint.clone();
        let p = format!("{}/xrpc/{method}", u.path().trim_end_matches('/'));
        u.set_path(&p);
        u
    }

    async fn login(&self, transport: &Transport, did: &str, endpoint: &Url) -> Result<String, Outcome> {
        if let Some(t) = self.access.get() {
            return Ok(t);
        }
        let req = HttpRequest::post(Self::xrpc(endpoint, "com.atproto.server.createSession"))
            .secret(expose(&self.password))
            .json(json!({ "identifier": did, "password": expose(&self.password) }));
        let resp = transport.execute(req).await?;
        if !resp.ok() {
            return Err(resp.outcome(None));
        }
        let tok = resp
            .json()
            .and_then(|v| v.get("accessJwt").and_then(Value::as_str).map(str::to_string))
            .ok_or_else(|| Outcome::Rejected { reason: "BlueSky login returned no access token".into() })?;
        self.access.set(&tok, Duration::from_secs(3600 - 10));
        Ok(tok)
    }
}

pub(crate) fn parse(url: &str) -> Result<Box<dyn Notifier>, ParseError> {
    Ok(Box::new(BlueSky::from_url(url)?))
}

#[async_trait]
impl Notifier for BlueSky {
    fn service(&self) -> &'static ServiceInfo {
        &INFO
    }

    fn redacted_url(&self) -> String {
        format!("bsky://{}@{MASK}", enc(&self.handle))
    }

    fn target_hosts(&self) -> Vec<String> {
        vec![display_host(&self.resolver)]
    }

    async fn send(&self, transport: &Transport, message: &Message) -> Outcome {
        let (did, endpoint) = match self.identify(transport).await {
            Ok(v) => v,
            Err(o) => return o,
        };
        let tok = match self.login(transport, &did, &endpoint).await {
            Ok(t) => t,
            Err(o) => return o,
        };
        let payload = json!({
            "collection": "app.bsky.feed.post",
            "repo": did,
            "record": {
                "text": merged(message, BodyFormat::Text, INFO.max_body_len),
                "createdAt": chrono::Utc::now().format("%Y-%m-%dT%H:%M:%SZ").to_string(),
                "$type": "app.bsky.feed.post",
            },
        });
        let req = HttpRequest::post(Self::xrpc(&endpoint, "com.atproto.repo.createRecord")).bearer(&tok).json(payload);
        let out = send_checked(transport, req, |r| Ok(r.json().and_then(|v| json_str(&v, "uri")))).await;
        if matches!(out, Outcome::Rejected { .. }) {
            self.access.clear();
        }
        out
    }
}
