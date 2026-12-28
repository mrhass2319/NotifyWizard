//! Trigv. Ported from Apprise `trigv.py`.

use async_trait::async_trait;
use secrecy::SecretString;
use serde_json::json;
use url::Url;

use super::super::*;
use super::common::{choice_arg, text, APP_DESC};
use crate::format::{body_as, title_text, truncate};
use crate::transport::HttpRequest;
use crate::url::{enc, split_list, AppriseUrl};
use crate::{BodyFormat, Message, NotifyType, Transport};

pub(crate) static INFO: ServiceInfo = ServiceInfo {
    id: "trigv",
    name: "Trigv",
    schemas: &["trigv", "trigvs"],
    docs_url: "https://trigv.com/docs/learn/api-keys",
    tier: 2,
    supports_markdown: false,
    supports_html: false,
    max_body_len: Some(1000),
    example: "trigv://{api_key}/{channel}",
};

const API: &str = "https://api.trigv.com/v1/events";
const HOST: &str = "api.trigv.com";

pub(crate) struct Trigv {
    api_key: SecretString,
    secure: bool,
    custom_host: bool,
    channels: Vec<String>,
    url: Option<String>,
    image_url: Option<String>,
    event_type: Option<String>,
    priority: Option<i64>,
    urgency: &'static str,
    pub(crate) base: Url,
}

fn api_key(v: Option<&str>) -> Result<String, ParseError> {
    let k = token(v, "api_key", 46..=46, |c| c.is_ascii_alphanumeric() || c == '_')?;
    let parts: Vec<&str> = k.split('_').collect();
    if parts.len() != 3 || !parts[0].eq_ignore_ascii_case("trgv") || parts[1].len() != 8 || parts[2].len() != 32 {
        return Err(invalid("api_key", "expected trgv_<8>_<32>"));
    }
    Ok(k)
}

fn channel(c: &str) -> Result<String, ParseError> {
    let ok = !c.is_empty()
        && c.len() <= 120
        && c.chars().next().is_some_and(|f| f.is_ascii_alphanumeric())
        && c.chars().all(|x| x.is_ascii_alphanumeric() || x == '_' || x == '-');
    if ok {
        Ok(c.to_string())
    } else {
        Err(invalid("targets", format!("invalid channel `{c}`")))
    }
}

impl Trigv {
    pub(crate) fn from_url(url: &str) -> Result<Self, ParseError> {
        let u = AppriseUrl::parse(url)?;
        let secure = u.schema == "trigvs";
        let custom_host = u.user.is_some();
        let key = api_key(if custom_host { u.user.as_deref() } else { Some(&u.host) })?;
        let mut channels = u.path.iter().map(|c| channel(c)).collect::<Result<Vec<_>, _>>()?;
        for c in u.get("to").map(split_list).unwrap_or_default() {
            channels.push(channel(&c)?);
        }
        if channels.is_empty() {
            channels.push("general".into());
        }
        let priority = u.get("priority").and_then(|p| p.trim().parse::<i64>().ok());
        let base = if custom_host {
            u.base_url(secure, &["api".into(), "v1".into(), "events".into()])?
        } else {
            fixed_base(API)
        };
        Ok(Self {
            api_key: secret(key),
            secure,
            custom_host,
            channels,
            url: text(&u, &["url"], "url", 2048)?,
            image_url: text(&u, &["image_url"], "image_url", 2048)?,
            event_type: text(&u, &["event_type"], "event_type", 256)?,
            priority,
            urgency: choice_arg(&u, &["urgency"], "urgency", &["standard", "time_sensitive"], "standard")?,
            base,
        })
    }
}

pub(crate) fn parse(url: &str) -> Result<Box<dyn Notifier>, ParseError> {
    Ok(Box::new(Trigv::from_url(url)?))
}

#[async_trait]
impl Notifier for Trigv {
    fn service(&self) -> &'static ServiceInfo {
        &INFO
    }

    fn redacted_url(&self) -> String {
        let schema = if self.secure { "trigvs" } else { "trigv" };
        let host = if self.custom_host { format!("{MASK}@{}", display_host(&self.base)) } else { MASK.to_string() };
        let chans: Vec<String> = self.channels.iter().map(|c| enc(c)).collect();
        let mut q = format!("urgency={}", self.urgency);
        for (k, v) in [("url", &self.url), ("image_url", &self.image_url), ("event_type", &self.event_type)] {
            if let Some(v) = v {
                q.push_str(&format!("&{k}={}", enc(v)));
            }
        }
        if let Some(p) = self.priority {
            q.push_str(&format!("&priority={p}"));
        }
        format!("{schema}://{host}/{}/?{q}", chans.join("/"))
    }

    fn target_hosts(&self) -> Vec<String> {
        vec![display_host(&self.base)]
    }

    async fn send(&self, transport: &Transport, message: &Message) -> Outcome {
        let title = title_text(message);
        let title = truncate(if title.is_empty() { APP_DESC } else { &title }, 255);
        let mut body = body_as(message, BodyFormat::Text, INFO.max_body_len);
        if body.is_empty() {
            body = title.clone();
        }
        let urgency = if self.urgency != "standard"
            || self.priority.is_some_and(|p| p >= 1)
            || message.notify_type == NotifyType::Failure
        {
            "time_sensitive"
        } else {
            "standard"
        };
        let level = match message.notify_type {
            NotifyType::Success => "success",
            NotifyType::Warning => "warning",
            NotifyType::Failure => "error",
            _ => "info",
        };
        let key = expose(&self.api_key);
        let mut outcomes = Vec::new();
        for ch in &self.channels {
            let mut payload = json!({
                "channel": ch,
                "title": title,
                "level": level,
                "description": body,
                "delivery_urgency": urgency,
                "idempotency_key": uuid::Uuid::new_v4().to_string(),
            });
            for (k, v) in [("url", &self.url), ("image_url", &self.image_url), ("event_type", &self.event_type)] {
                if let Some(v) = v {
                    payload[k] = json!(v);
                }
            }
            let req = HttpRequest::post(self.base.clone())
                .header("Accept", "application/json")
                .bearer(key)
                .json(payload)
                .fixed(is_host(&self.base, HOST));
            outcomes.push(transport.send(req, |v| json_str(v, "id")).await);
        }
        combine(outcomes)
    }
}
