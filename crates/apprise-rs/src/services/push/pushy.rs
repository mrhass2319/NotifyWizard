//! Pushy. Ported from Apprise `pushy.py`.

use async_trait::async_trait;
use secrecy::SecretString;
use serde_json::json;
use url::Url;

use super::common::*;
use crate::services::*;
use crate::transport::HttpRequest;
use crate::url::AppriseUrl;
use crate::{Message, Transport};

pub(crate) static INFO: ServiceInfo = ServiceInfo {
    id: "pushy",
    name: "Pushy",
    schemas: &["pushy"],
    docs_url: "https://github.com/caronc/apprise/wiki/Notify_pushy",
    tier: 2,
    supports_markdown: false,
    supports_html: false,
    max_body_len: Some(4096),
    example: "pushy://{apikey}/{targets}",
};

const API: &str = "https://api.pushy.me/push";

pub(crate) struct Pushy {
    apikey: SecretString,
    topics: Vec<String>,
    devices: Vec<String>,
    sound: Option<String>,
    badge: Option<u32>,
    pub(crate) base: Url,
}

impl Pushy {
    pub(crate) fn from_url(url: &str) -> Result<Self, ParseError> {
        let u = AppriseUrl::parse(url)?;
        let key = token(u.get("key").or(Some(&u.host)), "apikey", 1..=256, |c| c.is_ascii_alphanumeric())?;
        let (mut topics, mut devices) = (Vec::new(), Vec::new());
        let alnum = |s: &str| !s.is_empty() && s.len() <= 256 && s.chars().all(|c| c.is_ascii_alphanumeric());
        for t in u.path.iter().cloned().chain(u.get_list("to")) {
            if let Some(d) = t.strip_prefix('@').filter(|d| alnum(d)) {
                devices.push(d.to_string());
            } else if let Some(tp) = Some(t.strip_prefix('#').unwrap_or(&t)).filter(|d| alnum(d)) {
                topics.push(tp.to_string());
            } else {
                return Err(invalid("target", format!("`{t}` is not a valid device or topic")));
            }
        }
        if topics.is_empty() && devices.is_empty() {
            return Err(invalid("targets", "at least one device or topic is required"));
        }
        let badge = match u.get("badge").map(str::trim).filter(|b| !b.is_empty()) {
            Some(b) => Some(b.parse::<u32>().map_err(|_| invalid("badge", "must be a non-negative integer"))?),
            None => None,
        };
        let sound = u
            .get("sound")
            .filter(|s| !s.is_empty())
            .map(|s| token(Some(s), "sound", 1..=128, token_char))
            .transpose()?;
        Ok(Self { apikey: secret(key), topics, devices, sound, badge, base: fixed_base(API) })
    }
}

pub(crate) fn parse(url: &str) -> Result<Box<dyn Notifier>, ParseError> {
    Ok(Box::new(Pushy::from_url(url)?))
}

#[async_trait]
impl Notifier for Pushy {
    fn service(&self) -> &'static ServiceInfo {
        &INFO
    }

    fn redacted_url(&self) -> String {
        let mut parts = vec![MASK.to_string()];
        parts.extend(self.topics.iter().map(|t| format!("%23{t}")));
        parts.extend(self.devices.iter().map(|t| format!("@{t}")));
        let parts: Vec<&str> = parts.iter().map(String::as_str).collect();
        redacted(
            "pushy",
            &parts,
            &[
                ("sound", self.sound.clone().unwrap_or_default()),
                ("badge", self.badge.map(|b| b.to_string()).unwrap_or_default()),
            ],
        )
    }

    fn target_hosts(&self) -> Vec<String> {
        vec![display_host(&self.base)]
    }

    async fn send(&self, transport: &Transport, message: &Message) -> Outcome {
        let body = text(message, INFO.max_body_len);
        let t = title(message, 250);
        let mut url = self.base.clone();
        url.query_pairs_mut().append_pair("api_key", expose(&self.apikey));
        let mut outcomes = Vec::new();
        for target in self.topics.iter().chain(&self.devices) {
            let mut p = json!({ "to": target, "data": { "message": body }, "notification": { "body": body } });
            if !t.is_empty() {
                p["notification"]["title"] = json!(t);
            }
            if let Some(s) = &self.sound {
                p["notification"]["sound"] = json!(s);
            }
            if let Some(b) = self.badge {
                p["notification"]["badge"] = json!(b);
            }
            let req = HttpRequest::post(url.clone())
                .header("Accept", "application/json")
                .json(p)
                .fixed(is_host(&self.base, "api.pushy.me"))
                .secret(expose(&self.apikey));
            outcomes.push(
                send_check(transport, req, |r| match r.json() {
                    Some(v) if v.get("success").and_then(serde_json::Value::as_bool) == Some(true) => {
                        Ok(json_str(&v, "id"))
                    }
                    _ => Err(format!("Pushy refused the notification: {}", r.snippet())),
                })
                .await,
            );
        }
        combine(outcomes)
    }
}
