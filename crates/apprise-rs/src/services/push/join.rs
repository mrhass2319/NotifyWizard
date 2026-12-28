//! Join. Ported from Apprise `join.py`.

use async_trait::async_trait;
use secrecy::SecretString;
use url::Url;

use super::common::*;
use crate::services::*;
use crate::transport::HttpRequest;
use crate::url::{enc, AppriseUrl};
use crate::{Message, Transport};

pub(crate) static INFO: ServiceInfo = ServiceInfo {
    id: "join",
    name: "Join",
    schemas: &["join"],
    docs_url: "https://github.com/caronc/apprise/wiki/Notify_join",
    tier: 2,
    supports_markdown: false,
    supports_html: false,
    max_body_len: Some(1000),
    example: "join://{apikey}/{device_id}",
};

const API: &str = "https://joinjoaomgcd.appspot.com/_ah/api/messaging/v1/sendPush";
const GROUPS: &[&str] = &["all", "android", "chrome", "windows10", "phone", "tablet", "pc"];
const PRIORITIES: &[(&str, i8)] =
    &[("l", -2), ("m", -1), ("n", 0), ("h", 1), ("e", 2), ("-2", -2), ("-1", -1), ("0", 0), ("1", 1), ("2", 2)];

pub(crate) struct Join {
    apikey: SecretString,
    targets: Vec<String>,
    priority: i8,
    include_image: bool,
    pub(crate) base: Url,
}

fn is_device(t: &str) -> bool {
    t.len() == 32 && t.chars().all(|c| c.is_ascii_alphanumeric())
}

fn normalize(t: &str) -> Result<String, ParseError> {
    let lower = t.to_ascii_lowercase();
    let name = lower.strip_prefix("group.").unwrap_or(&lower);
    if GROUPS.contains(&name) {
        return Ok(format!("group.{name}"));
    }
    token(Some(t), "target", 1..=128, |c| token_char(c) || c == ' ')
}

impl Join {
    pub(crate) fn from_url(url: &str) -> Result<Self, ParseError> {
        let u = AppriseUrl::parse(url)?;
        let key = u.user.as_deref().unwrap_or(&u.host);
        let key = token(Some(key), "apikey", 32..=32, |c| c.is_ascii_alphanumeric())?;
        let mut raw = Vec::new();
        if u.user.is_some() && !u.host.is_empty() {
            raw.push(u.host.clone());
        }
        raw.extend(u.path.iter().cloned());
        raw.extend(u.get_list("to"));
        let mut targets = raw.iter().map(|t| normalize(t)).collect::<Result<Vec<_>, _>>()?;
        if targets.is_empty() {
            targets.push("group.all".into());
        }
        let priority = u
            .get("priority")
            .map(str::to_ascii_lowercase)
            .and_then(|p| PRIORITIES.iter().find(|(k, _)| p.starts_with(k)).map(|(_, v)| *v))
            .unwrap_or(0);
        Ok(Self {
            apikey: secret(key),
            targets,
            priority,
            include_image: u.get_bool("image", true),
            base: fixed_base(API),
        })
    }
}

pub(crate) fn parse(url: &str) -> Result<Box<dyn Notifier>, ParseError> {
    Ok(Box::new(Join::from_url(url)?))
}

#[async_trait]
impl Notifier for Join {
    fn service(&self) -> &'static ServiceInfo {
        &INFO
    }

    fn redacted_url(&self) -> String {
        let mut parts = vec![MASK.to_string()];
        parts.extend(self.targets.iter().map(|t| enc(t)));
        let parts: Vec<&str> = parts.iter().map(String::as_str).collect();
        let pri = match self.priority {
            -2 => "low",
            -1 => "moderate",
            1 => "high",
            2 => "emergency",
            _ => "normal",
        };
        redacted(
            "join",
            &parts,
            &[("priority", pri.into()), ("image", if self.include_image { "yes" } else { "no" }.into())],
        )
    }

    fn target_hosts(&self) -> Vec<String> {
        vec![display_host(&self.base)]
    }

    async fn send(&self, transport: &Transport, message: &Message) -> Outcome {
        let body = text(message, INFO.max_body_len);
        let t = title(message, 250);
        let mut outcomes = Vec::new();
        for target in &self.targets {
            let mut url = self.base.clone();
            {
                let mut q = url.query_pairs_mut();
                q.append_pair("apikey", expose(&self.apikey))
                    .append_pair("priority", &self.priority.to_string())
                    .append_pair("title", &t)
                    .append_pair("text", &body);
                if target.starts_with("group.") || is_device(target) {
                    q.append_pair("deviceId", target);
                } else {
                    q.append_pair("deviceNames", target);
                }
                if self.include_image {
                    q.append_pair("icon", &image_url(message.notify_type, "72x72"));
                }
            }
            let req = HttpRequest::post(url)
                .form(Vec::new())
                .fixed(is_host(&self.base, "joinjoaomgcd.appspot.com"))
                .secret(expose(&self.apikey));
            outcomes.push(transport.send(req, |_| None).await);
        }
        combine(outcomes)
    }
}
