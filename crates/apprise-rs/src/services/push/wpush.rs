//! WPush (wpush.cn). Ported from Apprise `wpush.py`.

use async_trait::async_trait;
use secrecy::SecretString;
use serde_json::json;
use url::Url;

use super::common::*;
use crate::format::{title_text, truncate};
use crate::services::*;
use crate::transport::HttpRequest;
use crate::url::{enc, split_list, AppriseUrl};
use crate::{Message, Transport};

pub(crate) static INFO: ServiceInfo = ServiceInfo {
    id: "wpush",
    name: "WPush",
    schemas: &["wpush"],
    docs_url: "https://github.com/caronc/apprise/wiki/Notify_wpush",
    tier: 2,
    supports_markdown: false,
    supports_html: false,
    max_body_len: Some(10000),
    example: "wpush://{apikey}",
};

const API: &str = "https://api.wpush.cn/api/v1/send";
const CHANNELS: &[&str] =
    &["wechat", "app", "sms", "mail", "webhook", "dingtalk", "feishu", "wechat_work", "clawbot", "qqbot"];

pub(crate) struct WPush {
    apikey: SecretString,
    channels: Vec<String>,
    topics: Vec<String>,
    group: Option<String>,
    click: Option<String>,
    pub(crate) base: Url,
}

impl WPush {
    pub(crate) fn from_url(url: &str) -> Result<Self, ParseError> {
        let u = AppriseUrl::parse(url)?;
        let key = token(arg_or_host(&u, &["apikey"]), "apikey", 32..=32, |c| c.is_ascii_alphanumeric())?;
        if !key.to_ascii_uppercase().starts_with("WPUSH") {
            return Err(invalid("apikey", "WPush API keys start with `WPUSH`"));
        }
        let mut channels = Vec::new();
        for c in u.get("channel").map(split_list).unwrap_or_default() {
            let c = c.to_ascii_lowercase();
            if !CHANNELS.contains(&c.as_str()) {
                return Err(invalid("channel", format!("unsupported WPush channel `{c}`")));
            }
            if !channels.contains(&c) {
                channels.push(c);
            }
        }
        channels.sort();
        if channels.is_empty() {
            channels.push("wechat".into());
        }
        let topics = u
            .path
            .iter()
            .cloned()
            .chain(u.get_list("to"))
            .chain(u.get_list("topic_code"))
            .chain(u.get_list("topic"))
            .map(|t| token(Some(&t), "topic", 1..=128, token_char))
            .collect::<Result<Vec<_>, _>>()?;
        let group = u.get_any(&["group", "option"]).map(str::trim).filter(|g| !g.is_empty());
        let group = group.map(|g| token(Some(g), "group", 1..=128, token_char)).transpose()?;
        Ok(Self {
            apikey: secret(key),
            channels,
            topics,
            group,
            click: link(u.get("url"), "url")?,
            base: fixed_base(API),
        })
    }
}

pub(crate) fn parse(url: &str) -> Result<Box<dyn Notifier>, ParseError> {
    Ok(Box::new(WPush::from_url(url)?))
}

/// `https://api.wpush.cn/api/v1/send?apikey=...`
pub(crate) fn parse_native(url: &str) -> Option<Result<Box<dyn Notifier>, ParseError>> {
    let (u, rest) = native(url, &["api.wpush.cn"], &["api", "v1", "send"], true)?;
    if !rest.is_empty() {
        return None;
    }
    let key = u.query_pairs().find(|(k, _)| k.eq_ignore_ascii_case("apikey")).map(|(_, v)| v.into_owned())?;
    Some(parse(&format!("wpush://{}/{}", enc(&key), native_query(&u))))
}

#[async_trait]
impl Notifier for WPush {
    fn service(&self) -> &'static ServiceInfo {
        &INFO
    }

    fn redacted_url(&self) -> String {
        let mut parts = vec![MASK.to_string()];
        parts.extend(self.topics.iter().map(|t| enc(t)));
        let parts: Vec<&str> = parts.iter().map(String::as_str).collect();
        let ch = self.channels.join(",");
        redacted(
            "wpush",
            &parts,
            &[
                ("channel", if ch == "wechat" { String::new() } else { ch }),
                ("group", self.group.clone().unwrap_or_default()),
                ("url", self.click.clone().unwrap_or_default()),
            ],
        )
    }

    fn target_hosts(&self) -> Vec<String> {
        vec![display_host(&self.base)]
    }

    async fn send(&self, transport: &Transport, message: &Message) -> Outcome {
        let body = text(message, INFO.max_body_len);
        let t = title_text(message);
        let t = truncate(if t.is_empty() { &body } else { &t }, 255);
        let mut base = json!({
            "apikey": expose(&self.apikey),
            "title": t,
            "content": body,
            "channel": self.channels.join(","),
        });
        if let Some(c) = &self.click {
            base["url"] = json!(c);
        }
        let mut payloads = Vec::new();
        for topic in &self.topics {
            let mut p = base.clone();
            p["topic_code"] = json!(topic);
            payloads.push(p);
        }
        if payloads.is_empty() {
            if let Some(g) = &self.group {
                base["option"] = json!(g);
            }
            payloads.push(base);
        }
        let mut outcomes = Vec::new();
        for p in payloads {
            let req = HttpRequest::post(self.base.clone())
                .header("X-API-Key", expose(&self.apikey))
                .header("X-Idempotency-Key", uuid::Uuid::new_v4().to_string())
                .json(p)
                .fixed(is_host(&self.base, "api.wpush.cn"))
                .secret(expose(&self.apikey));
            outcomes.push(send_check(transport, req, |r| json_code(r, "code", &["0"]).map(|_| None)).await);
        }
        combine(outcomes)
    }
}
