//! PagerTree. Ported from Apprise `pagertree.py`.

use async_trait::async_trait;
use secrecy::SecretString;
use serde_json::json;
use url::Url;

use super::super::*;
use super::common::{dedup_key, extra_headers, pairs_json, text, APP_DESC};
use crate::format::{body_as, title_text};
use crate::transport::HttpRequest;
use crate::url::{enc, join, split_list, AppriseUrl};
use crate::{BodyFormat, Message, NotifyType, Transport};

pub(crate) static INFO: ServiceInfo = ServiceInfo {
    id: "pagertree",
    name: "PagerTree",
    schemas: &["pagertree"],
    docs_url: "https://appriseit.com/services/pagertree/",
    tier: 2,
    supports_markdown: false,
    supports_html: false,
    max_body_len: None,
    example: "pagertree://{integration}",
};

const API: &str = "https://api.pagertree.com/integration/";
const HOST: &str = "api.pagertree.com";
const URGENCIES: &[&str] = &["silent", "low", "medium", "high", "critical"];

pub(crate) struct PagerTree {
    integration: SecretString,
    action: &'static str,
    thirdparty: Option<String>,
    urgency: Option<&'static str>,
    tags: Vec<String>,
    headers: Vec<(String, String)>,
    payload_extras: Vec<(String, String)>,
    meta_extras: Vec<(String, String)>,
    trigger_key: String,
    pub(crate) base: Url,
}

impl PagerTree {
    pub(crate) fn from_url(url: &str) -> Result<Self, ParseError> {
        let u = AppriseUrl::parse(url)?;
        let id = token(u.get_any(&["id", "integration"]).or(Some(&u.host)), "integration", 11..=18, alnum_dash)?;
        if !id.starts_with("int_") {
            return Err(invalid("integration", "expected an `int_` integration id"));
        }
        // Unknown actions/urgencies fall back to defaults upstream.
        let action = match u.get("action").map(|a| a.trim().to_ascii_lowercase()).as_deref() {
            Some("acknowledge") => "acknowledge",
            Some("resolve") => "resolve",
            Some("map") => "map",
            _ => "create",
        };
        let urgency =
            u.get("urgency").and_then(|v| URGENCIES.iter().copied().find(|x| x.eq_ignore_ascii_case(v.trim())));
        let tags = u.get("tags").map(split_list).unwrap_or_default();
        if tags.iter().any(|t| t.len() > 128) {
            return Err(invalid("tags", "tag too long"));
        }
        let mut payload_extras = Vec::new();
        for (k, v) in u.payload_map.iter().chain(u.params.iter()) {
            if k.is_empty() || k.chars().chain(v.chars()).any(char::is_control) {
                return Err(invalid("extras", "unexpected format"));
            }
            payload_extras.push((k.clone(), v.clone()));
        }
        let meta_extras = payload_extras.split_off(u.payload_map.len());
        Ok(Self {
            integration: secret(id),
            action,
            thirdparty: text(&u, &["tid", "thirdparty", "dedup"], "thirdparty", 256)?,
            urgency,
            tags,
            headers: extra_headers(&u)?,
            payload_extras,
            meta_extras,
            trigger_key: uuid::Uuid::new_v4().to_string(),
            base: fixed_base(API),
        })
    }
}

pub(crate) fn parse(url: &str) -> Result<Box<dyn Notifier>, ParseError> {
    Ok(Box::new(PagerTree::from_url(url)?))
}

#[async_trait]
impl Notifier for PagerTree {
    fn service(&self) -> &'static ServiceInfo {
        &INFO
    }

    fn redacted_url(&self) -> String {
        let mut q = format!("action={}", self.action);
        if let Some(t) = &self.thirdparty {
            q.push_str(&format!("&tid={}", enc(t)));
        }
        if let Some(x) = self.urgency {
            q.push_str(&format!("&urgency={x}"));
        }
        if !self.tags.is_empty() {
            q.push_str(&format!("&tags={}", enc(&self.tags.join(","))));
        }
        for (k, _) in &self.headers {
            q.push_str(&format!("&+{}={MASK}", enc(k)));
        }
        for (k, v) in &self.payload_extras {
            q.push_str(&format!("&:{}={}", enc(k), enc(v)));
        }
        for (k, v) in &self.meta_extras {
            q.push_str(&format!("&-{}={}", enc(k), enc(v)));
        }
        format!("pagertree://{MASK}/?{q}")
    }

    fn target_hosts(&self) -> Vec<String> {
        vec![display_host(&self.base)]
    }

    async fn send(&self, transport: &Transport, message: &Message) -> Outcome {
        let event_type = match self.action {
            "map" if message.notify_type == NotifyType::Success => "resolve",
            "map" => "create",
            other => other,
        };
        let title = title_text(message);
        let body = body_as(message, BodyFormat::Text, None);
        let id = dedup_key(self.thirdparty.as_deref(), self.action == "create", &self.trigger_key, &title, &body);
        let mut payload = json!({ "id": id, "event_type": event_type });
        if event_type == "create" {
            payload["title"] = json!(if title.is_empty() { APP_DESC.to_string() } else { title });
            payload["description"] = json!(body);
            payload["meta"] = pairs_json(&self.meta_extras);
            payload["tags"] = json!(self.tags);
            if let Some(x) = self.urgency {
                payload["urgency"] = json!(x);
            }
        }
        for (k, v) in &self.payload_extras {
            payload[k.as_str()] = json!(v);
        }
        let integration = expose(&self.integration);
        let mut req = HttpRequest::post(join(&self.base, &[integration]))
            .json(payload)
            .secret(integration)
            .fixed(is_host(&self.base, HOST));
        for (k, v) in &self.headers {
            req = req.header(k, v.as_str()).secret(v);
        }
        transport.send(req, |_| None).await
    }
}
