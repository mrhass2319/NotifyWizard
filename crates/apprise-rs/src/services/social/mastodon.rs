//! Mastodon statuses (toots). Ported from Apprise `mastodon.py`.

use async_trait::async_trait;
use secrecy::SecretString;
use serde_json::json;
use url::Url;

use super::common::{choice, opaque, targets};
use crate::format::{merged, truncate};
use crate::services::*;
use crate::transport::HttpRequest;
use crate::url::{enc, join, AppriseUrl};
use crate::{BodyFormat, Message, Transport};

pub(crate) static INFO: ServiceInfo = ServiceInfo {
    id: "mastodon",
    name: "Mastodon",
    schemas: &["mastodon", "toot", "mastodons", "toots"],
    docs_url: "https://appriseit.com/services/mastodon/",
    tier: 2,
    supports_markdown: false,
    supports_html: false,
    max_body_len: Some(500),
    example: "mastodons://{token}@{host}",
};

const VISIBILITIES: &[&str] = &["default", "direct", "private", "unlisted", "public"];
const MAX_LEN: usize = 500;

pub(crate) struct Mastodon {
    token: SecretString,
    visibility: &'static str,
    users: Vec<String>,
    hashtags: Vec<String>,
    ping: Vec<String>,
    sensitive: bool,
    spoiler: Option<String>,
    key: Option<String>,
    language: Option<String>,
    schema: &'static str,
    pub(crate) base: Url,
}

fn user(t: &str) -> Option<String> {
    let t = t.strip_prefix('@').unwrap_or(t);
    let (name, host) = match t.split_once('@') {
        Some((n, h)) => (n, Some(h)),
        None => (t, None),
    };
    let name_ok = !name.is_empty() && name.len() <= 64 && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_');
    let host_ok = host.is_none_or(|h| {
        !h.is_empty() && h.len() <= 253 && h.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-'))
    });
    (name_ok && host_ok).then(|| format!("@{t}"))
}

fn hashtag(t: &str) -> Option<String> {
    let v = t.strip_prefix('#')?;
    let first_ok = v.chars().next().is_some_and(|c| c.is_alphanumeric());
    let ok = first_ok
        && v.chars().count() <= 100
        && v.chars().all(|c| c.is_alphanumeric() || c == '_')
        && !v.replace('_', "").chars().all(|c| c.is_ascii_digit());
    ok.then(|| t.to_string())
}

/// Mentions and hashtags already present in `text` (lowercased).
fn mentioned(text: &str) -> Vec<String> {
    text.split(|c: char| c.is_whitespace() || matches!(c, ',' | '(' | ')' | '[' | ']' | '<' | '>' | '&'))
        .map(|w| w.trim_end_matches('.'))
        .filter_map(|w| if w.starts_with('@') { user(w) } else { hashtag(w) })
        .map(|w| w.to_lowercase())
        .collect()
}

impl Mastodon {
    pub(crate) fn from_url(url: &str) -> Result<Self, ParseError> {
        let u = AppriseUrl::parse(url)?;
        let secure = u.schema.ends_with('s');
        let tok = u.get("token").or(if u.password.is_none() { u.user.as_deref() } else { None });
        let tok = opaque(tok, "token", 512)?;
        let visibility = match u.get("visibility") {
            Some(v) => choice(v, VISIBILITIES)
                .ok_or_else(|| invalid("visibility", "expected default|direct|private|unlisted|public"))?,
            None if u.schema.starts_with("toot") => "public",
            None => "default",
        };
        let (mut users, mut hashtags) = (Vec::new(), Vec::new());
        for t in targets(&u, &u.path) {
            if let Some(h) = t.starts_with('#').then(|| hashtag(&t)).flatten() {
                if !hashtags.iter().any(|x: &String| x.eq_ignore_ascii_case(&h)) {
                    hashtags.push(h);
                }
            } else if let Some(usr) = user(&t) {
                users.push(usr);
            } else {
                return Err(invalid("target", format!("`{t}` is not a user or hashtag")));
            }
        }
        let mut ping: Vec<String> = Vec::new();
        for p in u.get_list("ping") {
            let n = if p.starts_with('#') {
                hashtag(&p)
            } else if p.starts_with('@') {
                user(&p)
            } else {
                None
            };
            if let Some(n) = n.filter(|n| !ping.iter().any(|x| x.eq_ignore_ascii_case(n))) {
                ping.push(n);
            }
        }
        let schema = match (u.schema.starts_with("toot"), secure) {
            (true, true) => "toots",
            (true, false) => "toot",
            (false, true) => "mastodons",
            (false, false) => "mastodon",
        };
        let text = |k: &'static str, max: usize| -> Result<Option<String>, ParseError> {
            match u.get(k) {
                Some(v) if v.chars().count() > max || v.chars().any(char::is_control) => {
                    Err(invalid(k, "unexpected format"))
                }
                v => Ok(v.map(str::to_string)),
            }
        };
        Ok(Self {
            token: secret(tok),
            visibility,
            users,
            hashtags,
            ping,
            sensitive: u.get_bool("sensitive", false),
            spoiler: text("spoiler", 500)?,
            key: text("key", 128)?,
            language: text("language", 16)?,
            schema,
            base: u.base_url(secure, &[])?,
        })
    }

    fn req(&self, url: Url) -> HttpRequest {
        HttpRequest::post(url).header("Accept", "application/json").bearer(expose(&self.token))
    }

    async fn whoami(&self, transport: &Transport) -> Result<String, Outcome> {
        let mut req = self.req(join(&self.base, &["api", "v1", "accounts", "verify_credentials"]));
        req.method = reqwest::Method::GET;
        let resp = transport.execute(req).await?;
        if !resp.ok() {
            return Err(resp.outcome(None));
        }
        resp.json()
            .and_then(|v| v.get("username").and_then(|u| u.as_str()).and_then(user))
            .ok_or_else(|| Outcome::Rejected { reason: "could not determine account username".into() })
    }
}

pub(crate) fn parse(url: &str) -> Result<Box<dyn Notifier>, ParseError> {
    Ok(Box::new(Mastodon::from_url(url)?))
}

#[async_trait]
impl Notifier for Mastodon {
    fn service(&self) -> &'static ServiceInfo {
        &INFO
    }

    fn redacted_url(&self) -> String {
        let t: Vec<String> = self.users.iter().chain(&self.hashtags).map(|t| enc(t)).collect();
        format!(
            "{}://{MASK}@{}/{}?visibility={}&sensitive={}",
            self.schema,
            display_host(&self.base),
            t.join("/"),
            self.visibility,
            if self.sensitive { "yes" } else { "no" }
        )
    }

    fn target_hosts(&self) -> Vec<String> {
        vec![display_host(&self.base)]
    }

    async fn send(&self, transport: &Transport, message: &Message) -> Outcome {
        let body = merged(message, BodyFormat::Text, None);
        let in_body = mentioned(&body);
        let mut prefix: Vec<String> = Vec::new();
        if self.visibility == "direct" {
            prefix = self.users.iter().filter(|u| !in_body.contains(&u.to_lowercase())).cloned().collect();
            if self.users.is_empty() {
                match self.whoami(transport).await {
                    Ok(me) if !in_body.contains(&me.to_lowercase()) => prefix.push(me),
                    Ok(_) => {}
                    Err(o) => return o,
                }
            }
        }
        let mut seen: Vec<String> = prefix.iter().map(|p| p.to_lowercase()).chain(in_body).collect();
        let mut suffix = Vec::new();
        for t in self.users.iter().chain(&self.hashtags).chain(&self.ping) {
            let k = t.to_lowercase();
            if !seen.contains(&k) {
                seen.push(k);
                suffix.push(t.clone());
            }
        }
        let tail = if suffix.is_empty() { String::new() } else { format!(" {}", suffix.join(" ")) };
        let head = if prefix.is_empty() { String::new() } else { format!("{} ", prefix.join(" ")) };
        let room = MAX_LEN.saturating_sub(tail.chars().count() + head.chars().count());
        let status = format!("{head}{}{tail}", truncate(&body, room));
        let mut payload = json!({ "status": status, "sensitive": self.sensitive });
        if self.visibility != "default" {
            payload["visibility"] = json!(self.visibility);
        }
        if let Some(s) = &self.spoiler {
            payload["spoiler_text"] = json!(s);
        }
        if let Some(l) = &self.language {
            payload["language"] = json!(l);
        }
        let mut req = self.req(join(&self.base, &["api", "v1", "statuses"]));
        if let Some(k) = &self.key {
            payload["Idempotency-Key"] = json!(k);
            req = req.header("Idempotency-Key", k.as_str());
        }
        transport.send(req.json(payload), |v| json_str(v, "id")).await
    }
}
