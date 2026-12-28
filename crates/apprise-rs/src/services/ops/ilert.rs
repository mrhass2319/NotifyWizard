//! ilert. Ported from Apprise `ilert.py`.

use async_trait::async_trait;
use secrecy::SecretString;
use serde_json::json;
use url::Url;

use super::super::*;
use super::common::{choice, choice_arg, dedup_key, image_url, pairs_json, pairs_query, plus_args, text};
use crate::format::{body_as, title_text, truncate};
use crate::transport::HttpRequest;
use crate::url::{enc, AppriseUrl};
use crate::{BodyFormat, Message, NotifyType, Transport};

pub(crate) static INFO: ServiceInfo = ServiceInfo {
    id: "ilert",
    name: "ilert",
    schemas: &["ilert"],
    docs_url: "https://appriseit.com/services/ilert/",
    tier: 2,
    supports_markdown: true,
    supports_html: false,
    max_body_len: None,
    example: "ilert://{key}",
};

const API: &str = "https://api.ilert.com/api/events";
const HOST: &str = "api.ilert.com";
const ACTIONS: &[&str] = &["map", "trigger", "acknowledge", "resolve"];

pub(crate) struct ILert {
    key: SecretString,
    action: &'static str,
    dedup: Option<String>,
    priority: Option<&'static str>,
    route: Option<String>,
    click: Option<String>,
    image: bool,
    labels: Vec<(String, String)>,
    trigger_key: String,
    pub(crate) base: Url,
}

impl ILert {
    pub(crate) fn from_url(url: &str) -> Result<Self, ParseError> {
        let u = AppriseUrl::parse(url)?;
        let key = token(u.get("key").or(Some(&u.host)), "key", 1..=256, alnum_dash)?;
        let priority = match u.get("priority") {
            None => None,
            Some(p) => Some(choice(p, &["high", "low"]).ok_or_else(|| invalid("priority", "expected high|low"))?),
        };
        Ok(Self {
            key: secret(key),
            action: choice_arg(&u, &["action"], "action", ACTIONS, "map")?,
            dedup: text(&u, &["dedup"], "dedup", 256)?,
            priority,
            route: text(&u, &["route"], "route", 256)?,
            click: text(&u, &["click"], "click", 2048)?,
            image: u.get_bool("image", true),
            labels: plus_args(&u, "labels")?,
            trigger_key: uuid::Uuid::new_v4().to_string(),
            base: fixed_base(API),
        })
    }
}

pub(crate) fn parse(url: &str) -> Result<Box<dyn Notifier>, ParseError> {
    Ok(Box::new(ILert::from_url(url)?))
}

#[async_trait]
impl Notifier for ILert {
    fn service(&self) -> &'static ServiceInfo {
        &INFO
    }

    fn redacted_url(&self) -> String {
        let mut q = format!("action={}&image={}", self.action, if self.image { "yes" } else { "no" });
        for (k, v) in [("dedup", &self.dedup), ("route", &self.route), ("click", &self.click)] {
            if let Some(v) = v {
                q.push_str(&format!("&{k}={}", enc(v)));
            }
        }
        if let Some(p) = self.priority {
            q.push_str(&format!("&priority={p}"));
        }
        q.push_str(&pairs_query(&self.labels));
        format!("ilert://{MASK}/?{q}")
    }

    fn target_hosts(&self) -> Vec<String> {
        vec![display_host(&self.base)]
    }

    async fn send(&self, transport: &Transport, message: &Message) -> Outcome {
        let event_type = match self.action {
            "map" if message.notify_type == NotifyType::Success => "RESOLVE",
            "acknowledge" => "ACCEPT",
            "resolve" => "RESOLVE",
            _ => "ALERT",
        };
        let title = title_text(message);
        let body = body_as(message, BodyFormat::Markdown, None);
        let plain = body_as(message, BodyFormat::Text, None);
        let alert_key = dedup_key(self.dedup.as_deref(), self.action == "trigger", &self.trigger_key, &title, &plain);
        let summary = if title.is_empty() { truncate(&plain, 250) } else { title };
        let key = expose(&self.key);
        let mut payload = json!({
            "integrationKey": key,
            "eventType": event_type,
            "summary": summary,
            "details": body,
            "alertKey": alert_key,
        });
        if let Some(p) = self.priority {
            payload["priority"] = json!(p.to_ascii_uppercase());
        }
        if let Some(r) = &self.route {
            payload["routingKey"] = json!(r);
        }
        if let Some(c) = &self.click {
            payload["links"] = json!([{ "href": c }]);
        }
        if self.image {
            payload["images"] =
                json!([{ "src": image_url(message.notify_type), "alt": type_str(message.notify_type) }]);
        }
        if !self.labels.is_empty() {
            payload["labels"] = pairs_json(&self.labels);
        }
        let req = HttpRequest::post(self.base.clone())
            .header("Accept", "application/json")
            .json(payload)
            .secret(key)
            .fixed(is_host(&self.base, HOST));
        transport.send(req, |_| None).await
    }
}
