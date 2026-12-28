//! Pushed. Ported from Apprise `pushed.py`.

use async_trait::async_trait;
use secrecy::SecretString;
use serde_json::json;
use url::Url;

use super::common::*;
use crate::format::merged;
use crate::services::*;
use crate::transport::HttpRequest;
use crate::url::AppriseUrl;
use crate::{BodyFormat, Message, Transport};

pub(crate) static INFO: ServiceInfo = ServiceInfo {
    id: "pushed",
    name: "Pushed",
    schemas: &["pushed"],
    docs_url: "https://github.com/caronc/apprise/wiki/Notify_pushed",
    tier: 2,
    supports_markdown: false,
    supports_html: false,
    max_body_len: Some(160),
    example: "pushed://{app_key}/{app_secret}",
};

const API: &str = "https://api.pushed.co/1/push";

pub(crate) struct Pushed {
    app_key: SecretString,
    app_secret: SecretString,
    channels: Vec<String>,
    users: Vec<String>,
    pub(crate) base: Url,
}

impl Pushed {
    pub(crate) fn from_url(url: &str) -> Result<Self, ParseError> {
        let u = AppriseUrl::parse(url)?;
        let key = token(Some(&u.host), "app_key", 1..=256, token_char)?;
        let sec = token(u.path.first().map(String::as_str), "app_secret", 1..=256, token_char)?;
        let (mut channels, mut users) = (Vec::new(), Vec::new());
        for t in u.path.iter().skip(1).cloned().chain(u.get_list("to")) {
            let alnum = |s: &str| !s.is_empty() && s.chars().all(|c| c.is_ascii_alphanumeric());
            if let Some(user) = t.strip_prefix('@').filter(|s| alnum(s)) {
                users.push(user.to_string());
            } else if let Some(ch) = Some(t.strip_prefix('#').unwrap_or(&t)).filter(|s| alnum(s)) {
                channels.push(ch.to_string());
            } else {
                return Err(invalid("target", format!("`{t}` is not a valid channel or user")));
            }
        }
        Ok(Self { app_key: secret(key), app_secret: secret(sec), channels, users, base: fixed_base(API) })
    }
}

pub(crate) fn parse(url: &str) -> Result<Box<dyn Notifier>, ParseError> {
    Ok(Box::new(Pushed::from_url(url)?))
}

#[async_trait]
impl Notifier for Pushed {
    fn service(&self) -> &'static ServiceInfo {
        &INFO
    }

    fn redacted_url(&self) -> String {
        let mut parts = vec![MASK.to_string(), MASK.to_string()];
        parts.extend(self.channels.iter().map(|c| format!("%23{c}")));
        parts.extend(self.users.iter().map(|c| format!("@{c}")));
        let parts: Vec<&str> = parts.iter().map(String::as_str).collect();
        redacted("pushed", &parts, &[])
    }

    fn target_hosts(&self) -> Vec<String> {
        vec![display_host(&self.base)]
    }

    async fn send(&self, transport: &Transport, message: &Message) -> Outcome {
        let base = json!({
            "app_key": expose(&self.app_key),
            "app_secret": expose(&self.app_secret),
            "target_type": "app",
            "content": merged(message, BodyFormat::Text, INFO.max_body_len),
        });
        let mut payloads = Vec::new();
        if self.channels.is_empty() && self.users.is_empty() {
            payloads.push(base);
        } else {
            for c in &self.channels {
                let mut p = base.clone();
                p["target_type"] = json!("channel");
                p["target_alias"] = json!(c);
                payloads.push(p);
            }
            for u in &self.users {
                let mut p = base.clone();
                p["target_type"] = json!("pushed_id");
                p["pushed_id"] = json!(u);
                payloads.push(p);
            }
        }
        let mut outcomes = Vec::new();
        for p in payloads {
            let req = HttpRequest::post(self.base.clone())
                .json(p)
                .fixed(is_host(&self.base, "api.pushed.co"))
                .secret(expose(&self.app_key))
                .secret(expose(&self.app_secret));
            outcomes.push(transport.send(req, |_| None).await);
        }
        combine(outcomes)
    }
}
