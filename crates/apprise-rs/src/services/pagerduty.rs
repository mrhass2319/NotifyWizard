//! PagerDuty Events API v2. Ported from Apprise `pagerduty.py`.

use async_trait::async_trait;
use secrecy::SecretString;
use serde_json::{json, Value};
use url::Url;

use super::*;
use crate::format::merged;
use crate::transport::HttpRequest;
use crate::url::AppriseUrl;
use crate::{BodyFormat, Message, NotifyType, Transport};

pub(crate) static INFO: ServiceInfo = ServiceInfo {
    id: "pagerduty",
    name: "PagerDuty",
    schemas: &["pagerduty"],
    docs_url: "https://appriseit.com/services/pagerduty/",
    tier: 1,
    supports_markdown: false,
    supports_html: false,
    max_body_len: Some(1024),
    example: "pagerduty://{integration_key}@{api_key}",
};

const US: &str = "https://events.pagerduty.com/v2/enqueue";
const EU: &str = "https://events.eu.pagerduty.com/v2/enqueue";

pub(crate) struct PagerDuty {
    integration_key: SecretString,
    api_key: SecretString,
    source: String,
    component: String,
    group: Option<String>,
    class: Option<String>,
    severity: Option<String>,
    click: Option<String>,
    eu: bool,
    pub(crate) base: Url,
}

fn severity(t: NotifyType) -> &'static str {
    match t {
        NotifyType::Info | NotifyType::Success => "info",
        NotifyType::Warning => "warning",
        NotifyType::Failure => "critical",
    }
}

fn label(v: &str, field: &'static str) -> Result<String, ParseError> {
    token(Some(v), field, 1..=255, |c| !c.is_control())
}

impl PagerDuty {
    pub(crate) fn from_url(url: &str) -> Result<Self, ParseError> {
        let u = AppriseUrl::parse(url)?;
        let tok = |c: char| alnum_dash(c) || c == '+';
        let integration_key = token(u.get("integrationkey").or(u.user.as_deref()), "integration_key", 1..=64, tok)?;
        let api_key = token(u.get("apikey").or(Some(&u.host)), "api_key", 1..=64, tok)?;
        let source = u.get("source").or(u.path.first().map(String::as_str)).unwrap_or("Apprise");
        let component = u.get("component").or(u.path.get(1).map(String::as_str)).unwrap_or("Notification");
        let eu = match u.get("region").map(str::to_ascii_lowercase).as_deref() {
            None | Some("us") => false,
            Some("eu") => true,
            Some(_) => return Err(invalid("region", "expected us or eu")),
        };
        let severity = match u.get("severity").map(str::to_ascii_lowercase) {
            None => None,
            Some(s) if ["info", "warning", "error", "critical"].contains(&s.as_str()) => Some(s),
            Some(_) => return Err(invalid("severity", "expected info|warning|error|critical")),
        };
        Ok(Self {
            integration_key: secret(integration_key),
            api_key: secret(api_key),
            source: label(source, "source")?,
            component: label(component, "component")?,
            group: u.get("group").map(|g| label(g, "group")).transpose()?,
            class: u.get("class").map(|g| label(g, "class")).transpose()?,
            severity,
            click: u.get("click").map(str::to_string),
            eu,
            base: fixed_base(if eu { EU } else { US }),
        })
    }
}

pub(crate) fn parse(url: &str) -> Result<Box<dyn Notifier>, ParseError> {
    Ok(Box::new(PagerDuty::from_url(url)?))
}

#[async_trait]
impl Notifier for PagerDuty {
    fn service(&self) -> &'static ServiceInfo {
        &INFO
    }

    fn redacted_url(&self) -> String {
        let region = if self.eu { "eu" } else { "us" };
        format!(
            "pagerduty://{MASK}@{MASK}/{}/{}/?region={region}",
            crate::url::enc(&self.source),
            crate::url::enc(&self.component)
        )
    }

    fn target_hosts(&self) -> Vec<String> {
        vec![display_host(&self.base)]
    }

    async fn send(&self, transport: &Transport, message: &Message) -> Outcome {
        let mut payload = json!({
            "routing_key": expose(&self.integration_key),
            "event_action": "trigger",
            "client": APP_ID,
            "payload": {
                "summary": merged(message, BodyFormat::Text, INFO.max_body_len),
                "severity": self.severity.as_deref().unwrap_or(severity(message.notify_type)),
                "source": self.source,
                "component": self.component,
            },
        });
        if let Some(g) = &self.group {
            payload["payload"]["group"] = Value::String(g.clone());
        }
        if let Some(c) = &self.class {
            payload["payload"]["class"] = Value::String(c.clone());
        }
        if let Some(c) = &self.click {
            payload["links"] = json!([{ "href": c, "text": APP_ID }]);
        }
        let fixed = is_host(&self.base, "events.pagerduty.com") || is_host(&self.base, "events.eu.pagerduty.com");
        let req = HttpRequest::post(self.base.clone())
            .json(payload)
            .header("Authorization", format!("Token token={}", expose(&self.api_key)))
            .secret(expose(&self.api_key))
            .secret(expose(&self.integration_key))
            .fixed(fixed);
        transport.send(req, |v| json_str(v, "dedup_key")).await
    }
}
