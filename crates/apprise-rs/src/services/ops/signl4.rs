//! SIGNL4. Ported from Apprise `signl4.py`.

use async_trait::async_trait;
use secrecy::SecretString;
use serde_json::json;
use url::Url;

use super::super::*;
use super::common::{choice_arg, secret_token, sha256_hex, text, APP_DESC};
use crate::format::{body_as, title_text};
use crate::transport::HttpRequest;
use crate::url::{enc, join, AppriseUrl};
use crate::{BodyFormat, Message, Transport};

pub(crate) static INFO: ServiceInfo = ServiceInfo {
    id: "signl4",
    name: "SIGNL4",
    schemas: &["signl4"],
    docs_url: "https://appriseit.com/services/signl4/",
    tier: 2,
    supports_markdown: false,
    supports_html: false,
    max_body_len: None,
    example: "signl4://{secret}",
};

const API: &str = "https://connect.signl4.com/webhook/";
const HOST: &str = "connect.signl4.com";
const ACTIONS: &[&str] = &["trigger", "map", "acknowledge", "resolve"];

pub(crate) struct Signl4 {
    secret: SecretString,
    service: Option<String>,
    location: Option<String>,
    scenario: Option<String>,
    filtering: bool,
    external_id: Option<String>,
    status: Option<String>,
    action: &'static str,
    pub(crate) base: Url,
}

impl Signl4 {
    pub(crate) fn from_url(url: &str) -> Result<Self, ParseError> {
        let u = AppriseUrl::parse(url)?;
        let s = secret_token(u.get("secret").or(Some(&u.host)), "secret", 1..=256)?;
        Ok(Self {
            secret: secret(s),
            service: text(&u, &["service"], "service", 256)?,
            location: text(&u, &["location"], "location", 256)?,
            scenario: text(&u, &["alerting_scenario"], "alerting_scenario", 256)?,
            filtering: u.get_bool("filtering", false),
            external_id: text(&u, &["external_id", "dedup"], "external_id", 256)?,
            status: text(&u, &["status"], "status", 64)?,
            action: choice_arg(&u, &["action"], "action", ACTIONS, "trigger")?,
            base: fixed_base(API),
        })
    }
}

pub(crate) fn parse(url: &str) -> Result<Box<dyn Notifier>, ParseError> {
    Ok(Box::new(Signl4::from_url(url)?))
}

#[async_trait]
impl Notifier for Signl4 {
    fn service(&self) -> &'static ServiceInfo {
        &INFO
    }

    fn redacted_url(&self) -> String {
        let mut q = format!("action={}&filtering={}", self.action, if self.filtering { "yes" } else { "no" });
        for (k, v) in [
            ("service", &self.service),
            ("location", &self.location),
            ("alerting_scenario", &self.scenario),
            ("external_id", &self.external_id),
            ("status", &self.status),
        ] {
            if let Some(v) = v {
                q.push_str(&format!("&{k}={}", enc(v)));
            }
        }
        format!("signl4://{MASK}/?{q}")
    }

    fn target_hosts(&self) -> Vec<String> {
        vec![display_host(&self.base)]
    }

    async fn send(&self, transport: &Transport, message: &Message) -> Outcome {
        let title = title_text(message);
        let body = body_as(message, BodyFormat::Text, None);
        let status = self.status.clone().or_else(|| match self.action {
            "resolve" => Some("resolved".into()),
            "map" if message.notify_type == crate::NotifyType::Success => Some("resolved".into()),
            "acknowledge" => Some("acknowledged".into()),
            _ => None,
        });
        let external_id = self.external_id.clone().or_else(|| {
            (self.action != "trigger").then(|| {
                let seed = if title.is_empty() { body.split('\n').next().unwrap_or_default().trim() } else { &title };
                sha256_hex(seed)
            })
        });
        let mut payload = json!({
            "title": if title.is_empty() { APP_DESC.to_string() } else { title.clone() },
            "body": body,
            "X-S4-SourceSystem": APP_ID,
        });
        for (k, v) in [
            ("X-S4-Service", &self.service),
            ("X-S4-AlertingScenario", &self.scenario),
            ("X-S4-Location", &self.location),
            ("X-S4-ExternalID", &external_id),
            ("X-S4-Status", &status),
        ] {
            if let Some(v) = v {
                payload[k] = json!(v);
            }
        }
        if self.filtering {
            payload["X-S4-Filtering"] = json!(true);
        }
        let s = expose(&self.secret);
        let req =
            HttpRequest::post(join(&self.base, &[s, ""])).json(payload).fixed(is_host(&self.base, HOST)).secret(s);
        transport.send(req, |_| None).await
    }
}
