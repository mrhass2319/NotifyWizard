//! Pushbullet. Ported from Apprise `pushbullet.py`.

use async_trait::async_trait;
use secrecy::SecretString;
use serde_json::{json, Value};
use url::Url;

use super::*;
use crate::format::{body_as, title_text};
use crate::transport::HttpRequest;
use crate::url::AppriseUrl;
use crate::{BodyFormat, Message, Transport};

pub(crate) static INFO: ServiceInfo = ServiceInfo {
    id: "pushbullet",
    name: "Pushbullet",
    schemas: &["pbul"],
    docs_url: "https://appriseit.com/services/pushbullet/",
    tier: 1,
    supports_markdown: false,
    supports_html: false,
    max_body_len: None,
    example: "pbul://{access_token}",
};

const API: &str = "https://api.pushbullet.com/v2/pushes";

enum Target {
    All,
    Device(String),
    Channel(String),
    Email(String),
}

pub(crate) struct Pushbullet {
    token: SecretString,
    targets: Vec<Target>,
    pub(crate) base: Url,
}

impl Pushbullet {
    pub(crate) fn from_url(url: &str) -> Result<Self, ParseError> {
        let u = AppriseUrl::parse(url)?;
        let tok = token(Some(&u.host), "access_token", 8..=128, |c| alnum_dash(c) || c == '.')?;
        let mut targets = Vec::new();
        for t in u.path.iter().cloned().chain(u.get_list("to")) {
            let target = if let Some(ch) = t.strip_prefix('#') {
                Target::Channel(token(Some(ch), "channel", 1..=64, alnum_dash)?)
            } else if t.contains('@') {
                if t.len() > 254 || t.chars().any(|c| c.is_whitespace()) {
                    return Err(invalid("email", "invalid email address"));
                }
                Target::Email(t)
            } else {
                Target::Device(token(Some(&t), "device", 1..=64, alnum_dash)?)
            };
            targets.push(target);
        }
        if targets.is_empty() {
            targets.push(Target::All);
        }
        Ok(Self { token: secret(tok), targets, base: fixed_base(API) })
    }
}

pub(crate) fn parse(url: &str) -> Result<Box<dyn Notifier>, ParseError> {
    Ok(Box::new(Pushbullet::from_url(url)?))
}

#[async_trait]
impl Notifier for Pushbullet {
    fn service(&self) -> &'static ServiceInfo {
        &INFO
    }

    fn redacted_url(&self) -> String {
        let t: Vec<String> = self
            .targets
            .iter()
            .filter_map(|t| match t {
                Target::All => None,
                Target::Device(d) => Some(d.clone()),
                Target::Channel(c) => Some(format!("%23{c}")),
                Target::Email(e) => Some(crate::url::enc(e)),
            })
            .collect();
        format!("pbul://{MASK}/{}", t.join("/"))
    }

    fn target_hosts(&self) -> Vec<String> {
        vec![display_host(&self.base)]
    }

    async fn send(&self, transport: &Transport, message: &Message) -> Outcome {
        let body = body_as(message, BodyFormat::Text, INFO.max_body_len);
        let title = title_text(message);
        let mut outcomes = Vec::new();
        for t in &self.targets {
            let mut p = json!({ "type": "note", "title": title, "body": body });
            match t {
                Target::All => {}
                Target::Device(d) => p["device_iden"] = Value::String(d.clone()),
                Target::Channel(c) => p["channel_tag"] = Value::String(c.clone()),
                Target::Email(e) => p["email"] = Value::String(e.clone()),
            }
            let req = HttpRequest::post(self.base.clone())
                .header("Access-Token", expose(&self.token))
                .secret(expose(&self.token))
                .fixed(is_host(&self.base, "api.pushbullet.com"))
                .json(p);
            outcomes.push(transport.send(req, |v| json_str(v, "iden")).await);
        }
        combine(outcomes)
    }
}
