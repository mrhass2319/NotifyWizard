//! Microsoft Teams via Workflows / Power Automate (adaptive cards).
//! Ported from Apprise `workflows.py`; `msteams://` is accepted as an alias.

use async_trait::async_trait;
use secrecy::SecretString;
use serde_json::{json, Value};
use url::Url;

use super::*;
use crate::format::{body_as, title_text};
use crate::transport::HttpRequest;
use crate::url::{base_url, join, AppriseUrl};
use crate::{BodyFormat, Message, Transport};

pub(crate) static INFO: ServiceInfo = ServiceInfo {
    id: "workflows",
    name: "Microsoft Teams (Workflows / Power Automate)",
    schemas: &["workflow", "workflows", "msteams"],
    docs_url: "https://appriseit.com/services/workflows/",
    tier: 1,
    supports_markdown: true,
    supports_html: false,
    max_body_len: Some(20000),
    example: "workflows://{host}/{workflow}/{signature}",
};

pub(crate) struct Workflows {
    host: String,
    workflow: String,
    signature: SecretString,
    api_version: String,
    power_automate: bool,
    routing_id: Option<String>,
    wrap: bool,
    pub(crate) base: Url,
}

fn is_ms_host(host: &str) -> bool {
    let h = host.to_ascii_lowercase();
    let labels: Vec<&str> = h.split('.').collect();
    labels.windows(3).any(|w| w[0] == "logic" && w[1] == "azure")
        || labels.iter().any(|l| *l == "powerplatform" || *l == "appsplatform")
}

impl Workflows {
    pub(crate) fn from_url(url: &str) -> Result<Self, ParseError> {
        let u = AppriseUrl::parse(url)?;
        let host = u.hostname()?;
        let workflow = token(u.path.first().map(String::as_str), "workflow", 1..=128, alnum_dash)?;
        let sig = token(u.get("sig").or(u.path.get(1).map(String::as_str)), "signature", 1..=256, alnum_dash)?;
        let power_automate = u.get_bool("pa", false);
        let api_version = u
            .get_any(&["api-version", "ver"])
            .map(str::to_string)
            .unwrap_or_else(|| if power_automate { "1" } else { "2016-06-01" }.to_string());
        if !api_version.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '.') {
            return Err(invalid("api-version", "unexpected format"));
        }
        let routing_id = u.get("route").map(str::to_string);
        if routing_id.as_deref().is_some_and(|r| !r.chars().all(|c| c.is_ascii_digit())) {
            return Err(invalid("route", "must be numeric"));
        }
        Ok(Self {
            base: base_url(true, &host, u.port, &[])?,
            host,
            workflow,
            signature: secret(sig),
            api_version,
            power_automate,
            routing_id,
            wrap: u.get_bool("wrap", true),
        })
    }
}

pub(crate) fn parse(url: &str) -> Result<Box<dyn Notifier>, ParseError> {
    Ok(Box::new(Workflows::from_url(url)?))
}

/// Native Logic Apps / Power Platform workflow URLs.
pub(crate) fn parse_native(url: &str) -> Option<Result<Box<dyn Notifier>, ParseError>> {
    let rest = url.strip_prefix("https://")?;
    let (main, query) = rest.split_once('?')?;
    let (hostport, path) = main.split_once('/')?;
    let host = hostport.split(':').next()?;
    if !is_ms_host(host) {
        return None;
    }
    let segs: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();
    let (pa, route, rest) = match segs.as_slice() {
        ["powerautomate", "automations", "direct", "cu", r, rest @ ..] => (true, Some(*r), rest),
        ["powerautomate", "automations", "direct", rest @ ..] => (true, None, rest),
        rest => (false, None, rest),
    };
    let ["workflows", wf, "triggers", "manual", "paths", "invoke"] = rest else {
        return None;
    };
    let mut extra = String::new();
    if pa {
        extra.push_str("&pa=yes");
    }
    if let Some(r) = route {
        extra.push_str(&format!("&route={r}"));
    }
    Some(parse(&format!("workflows://{hostport}/{wf}/?{query}{extra}")))
}

#[async_trait]
impl Notifier for Workflows {
    fn service(&self) -> &'static ServiceInfo {
        &INFO
    }

    fn redacted_url(&self) -> String {
        let pa = if self.power_automate { "&pa=yes" } else { "" };
        format!("workflows://{}/{}/{MASK}/?ver={}{pa}", display_host(&self.base), self.workflow, self.api_version)
    }

    fn target_hosts(&self) -> Vec<String> {
        vec![display_host(&self.base)]
    }

    async fn send(&self, transport: &Transport, message: &Message) -> Outcome {
        let mut segs: Vec<&str> = Vec::new();
        if self.power_automate {
            segs.extend(["powerautomate", "automations", "direct"]);
            if let Some(r) = &self.routing_id {
                segs.extend(["cu", r.as_str()]);
            }
        }
        segs.extend(["workflows", &self.workflow, "triggers", "manual", "paths", "invoke"]);
        let mut url = join(&self.base, &segs);
        url.query_pairs_mut()
            .append_pair("api-version", &self.api_version)
            .append_pair("sp", "/triggers/manual/run")
            .append_pair("sv", "1.0")
            .append_pair("sig", expose(&self.signature));

        let mut body: Vec<Value> = Vec::new();
        let title = title_text(message);
        if !title.is_empty() {
            body.push(json!({
                "type": "TextBlock", "text": title, "style": "heading",
                "weight": "Bolder", "size": "Large", "id": "title",
            }));
        }
        body.push(json!({
            "type": "TextBlock",
            "text": body_as(message, BodyFormat::Markdown, INFO.max_body_len),
            "style": "default",
            "wrap": self.wrap,
            "id": "body",
        }));
        let payload = json!({
            "type": "message",
            "attachments": [{
                "contentType": "application/vnd.microsoft.card.adaptive",
                "contentUrl": null,
                "content": {
                    "$schema": "http://adaptivecards.io/schemas/adaptive-card.json",
                    "type": "AdaptiveCard",
                    "version": "1.4",
                    "body": body,
                    "msteams": { "width": "full" },
                },
            }],
        });
        let req = HttpRequest::post(url)
            .json(payload)
            .fixed(is_ms_host(&self.host) && is_host(&self.base, &self.host))
            .secret(expose(&self.signature));
        transport.send(req, |_| None).await
    }
}
