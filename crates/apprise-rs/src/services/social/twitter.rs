//! Twitter / X tweets and direct messages (OAuth 1.0a). Ported from Apprise `twitter.py`.

use std::collections::HashMap;
use std::sync::Mutex;

use async_trait::async_trait;
use base64::Engine as _;
use hmac::{Hmac, KeyInit as _, Mac};
use rand::distributions::Alphanumeric;
use rand::Rng;
use reqwest::Method;
use secrecy::SecretString;
use serde_json::{json, Value};
use sha1::Sha1;
use url::Url;

use super::common::{choice, targets};
use crate::format::merged;
use crate::services::*;
use crate::transport::HttpRequest;
use crate::url::{enc, AppriseUrl};
use crate::{BodyFormat, Message, Transport};

pub(crate) static INFO: ServiceInfo = ServiceInfo {
    id: "twitter",
    name: "Twitter / X",
    schemas: &["x", "twitter", "tweet"],
    docs_url: "https://appriseit.com/services/twitter/",
    tier: 2,
    supports_markdown: false,
    supports_html: false,
    max_body_len: Some(10_000),
    example: "x://{consumer_key}/{consumer_secret}/{access_key}/{access_secret}",
};

const TWEET_MAX: usize = 280;

pub(crate) struct Twitter {
    ckey: SecretString,
    csecret: SecretString,
    akey: SecretString,
    asecret: SecretString,
    users: Vec<String>,
    tweet: bool,
    cache: bool,
    ids: Mutex<HashMap<String, String>>,
    me: Mutex<Option<String>>,
    pub(crate) base: Url,
}

/// RFC 3986 percent-encoding as required by OAuth 1.0a.
fn pct(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(char::from(b));
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

fn key(v: &str, field: &'static str) -> Result<String, ParseError> {
    token(Some(v), field, 1..=256, |c| c.is_ascii_graphic())
}

/// Build the OAuth 1.0a `Authorization` header value (HMAC-SHA1).
pub(crate) fn oauth1_header(method: &str, url: &Url, creds: [&str; 4], nonce: &str, timestamp: &str) -> Option<String> {
    let [ckey, csecret, akey, asecret] = creds;
    let oauth = [
        ("oauth_consumer_key", ckey),
        ("oauth_nonce", nonce),
        ("oauth_signature_method", "HMAC-SHA1"),
        ("oauth_timestamp", timestamp),
        ("oauth_token", akey),
        ("oauth_version", "1.0"),
    ];
    let mut params: Vec<(String, String)> = oauth.iter().map(|(k, v)| (pct(k), pct(v))).collect();
    params.extend(url.query_pairs().map(|(k, v)| (pct(&k), pct(&v))));
    params.sort();
    let param_str = params.iter().map(|(k, v)| format!("{k}={v}")).collect::<Vec<_>>().join("&");
    let host = url.host_str()?.to_ascii_lowercase();
    let port = url.port().map(|p| format!(":{p}")).unwrap_or_default();
    let base_url = format!("{}://{host}{port}{}", url.scheme(), url.path());
    let base = format!("{}&{}&{}", method.to_ascii_uppercase(), pct(&base_url), pct(&param_str));
    let mut mac = Hmac::<Sha1>::new_from_slice(format!("{}&{}", pct(csecret), pct(asecret)).as_bytes()).ok()?;
    mac.update(base.as_bytes());
    let sig = base64::engine::general_purpose::STANDARD.encode(mac.finalize().into_bytes());
    let mut parts: Vec<String> = oauth.iter().map(|(k, v)| format!("{k}=\"{}\"", pct(v))).collect();
    parts.push(format!("oauth_signature=\"{}\"", pct(&sig)));
    Some(format!("OAuth {}", parts.join(", ")))
}

impl Twitter {
    pub(crate) fn from_url(url: &str) -> Result<Self, ParseError> {
        let u = AppriseUrl::parse(url)?;
        let mut path = u.path.clone();
        let mut next = |f: &'static str| if path.is_empty() { Err(ParseError::Missing(f)) } else { Ok(path.remove(0)) };
        let ckey = key(&u.host, "consumer_key")?;
        let csecret = key(&next("consumer_secret")?, "consumer_secret")?;
        let akey = key(&next("access_key")?, "access_key")?;
        let asecret = key(&next("access_secret")?, "access_secret")?;
        let tweet = match u.get("mode") {
            Some(m) => choice(m, &["dm", "tweet"]).ok_or_else(|| invalid("mode", "expected dm|tweet"))? == "tweet",
            None => u.schema == "tweet",
        };
        let mut raw: Vec<String> = u.user.iter().cloned().collect();
        raw.extend(targets(&u, &path));
        let mut users = Vec::new();
        for t in raw {
            let n = t.trim().trim_start_matches('@');
            if n.is_empty() || n.len() > 50 || !n.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
                return Err(invalid("target", format!("`{t}` is not a valid username")));
            }
            users.push(n.to_string());
        }
        Ok(Self {
            ckey: secret(ckey),
            csecret: secret(csecret),
            akey: secret(akey),
            asecret: secret(asecret),
            users,
            tweet,
            cache: u.get_bool("cache", true),
            ids: Mutex::new(HashMap::new()),
            me: Mutex::new(None),
            base: fixed_base("https://api.twitter.com"),
        })
    }

    fn request(&self, method: Method, url: Url) -> HttpRequest {
        let nonce: String = rand::thread_rng().sample_iter(&Alphanumeric).take(32).map(char::from).collect();
        let ts = chrono::Utc::now().timestamp().to_string();
        let creds = [expose(&self.ckey), expose(&self.csecret), expose(&self.akey), expose(&self.asecret)];
        let mut req = HttpRequest::new(method.clone(), url.clone()).fixed(true);
        if let Some(h) = oauth1_header(method.as_str(), &url, creds, &nonce, &ts) {
            req = req.header("Authorization", &h).secret(&h);
        }
        for c in creds {
            req = req.secret(c);
        }
        req
    }

    fn api(&self, path: &str) -> Url {
        let mut u = self.base.clone();
        u.set_path(path);
        u
    }

    async fn get(&self, transport: &Transport, url: Url) -> Result<Value, Outcome> {
        let resp = transport.execute(self.request(Method::GET, url)).await?;
        if !resp.ok() {
            return Err(resp.outcome(None));
        }
        resp.json().ok_or_else(|| Outcome::Rejected { reason: "invalid JSON from Twitter".into() })
    }

    async fn whoami(&self, transport: &Transport) -> Result<String, Outcome> {
        if self.cache {
            if let Some(id) = self.me.lock().ok().and_then(|g| g.clone()) {
                return Ok(id);
            }
        }
        let v = self.get(transport, self.api("/2/users/me")).await?;
        let id = v
            .get("data")
            .and_then(|d| json_str(d, "id"))
            .ok_or_else(|| Outcome::Rejected { reason: "could not determine Twitter account id".into() })?;
        if let Ok(mut g) = self.me.lock() {
            *g = Some(id.clone());
        }
        Ok(id)
    }

    async fn lookup(&self, transport: &Transport) -> Result<HashMap<String, String>, Outcome> {
        let mut found =
            if self.cache { self.ids.lock().map(|g| g.clone()).unwrap_or_default() } else { HashMap::new() };
        let wanted: Vec<String> =
            self.users.iter().filter(|u| !found.contains_key(&u.to_lowercase())).cloned().collect();
        for chunk in wanted.chunks(100) {
            let mut url = self.api("/2/users/by");
            url.query_pairs_mut().append_pair("usernames", &chunk.join(","));
            let v = self.get(transport, url).await?;
            for e in v.get("data").and_then(Value::as_array).into_iter().flatten() {
                if let (Some(name), Some(id)) = (e.get("username").and_then(Value::as_str), json_str(e, "id")) {
                    found.insert(name.to_lowercase(), id);
                }
            }
        }
        if let Ok(mut g) = self.ids.lock() {
            g.extend(found.iter().map(|(k, v)| (k.clone(), v.clone())));
        }
        Ok(found)
    }

    async fn post(&self, transport: &Transport, path: &str, text: &str) -> Outcome {
        let req = self.request(Method::POST, self.api(path)).json(json!({ "text": text }));
        transport
            .send(req, |v| v.get("data").and_then(|d| json_str(d, "id").or_else(|| json_str(d, "dm_event_id"))))
            .await
    }
}

pub(crate) fn parse(url: &str) -> Result<Box<dyn Notifier>, ParseError> {
    Ok(Box::new(Twitter::from_url(url)?))
}

#[async_trait]
impl Notifier for Twitter {
    fn service(&self) -> &'static ServiceInfo {
        &INFO
    }

    fn redacted_url(&self) -> String {
        let t: Vec<String> = self.users.iter().map(|u| format!("@{}", enc(u))).collect();
        format!(
            "x://{MASK}/{MASK}/{MASK}/{MASK}/{}?mode={}&cache={}",
            t.join("/"),
            if self.tweet { "tweet" } else { "dm" },
            if self.cache { "yes" } else { "no" }
        )
    }

    fn target_hosts(&self) -> Vec<String> {
        vec![display_host(&self.base)]
    }

    async fn send(&self, transport: &Transport, message: &Message) -> Outcome {
        if self.tweet {
            let text = merged(message, BodyFormat::Text, Some(TWEET_MAX));
            return self.post(transport, "/2/tweets", &text).await;
        }
        let text = merged(message, BodyFormat::Text, INFO.max_body_len);
        let mut ids = Vec::new();
        let mut out = Vec::new();
        if self.users.is_empty() {
            match self.whoami(transport).await {
                Ok(id) => ids.push(id),
                Err(o) => return o,
            }
        } else {
            let found = match self.lookup(transport).await {
                Ok(f) => f,
                Err(o) => return o,
            };
            for u in &self.users {
                match found.get(&u.to_lowercase()) {
                    Some(id) => ids.push(id.clone()),
                    None => out.push(Outcome::Rejected { reason: format!("Twitter user @{u} not found") }),
                }
            }
        }
        for id in ids {
            out.push(self.post(transport, &format!("/2/dm_conversations/with/{id}/messages"), &text).await);
        }
        combine(out)
    }
}
