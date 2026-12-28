//! incident.io. Ported from Apprise `incidentio.py`.

use async_trait::async_trait;
use secrecy::SecretString;
use serde_json::json;
use url::Url;

use super::super::*;
use super::common::{choice_arg, dedup_key, pairs_json, pairs_query, plus_args, secret_token, text};
use crate::format::{body_as, title_text, truncate};
use crate::transport::HttpRequest;
use crate::url::{enc, join, AppriseUrl};
use crate::{BodyFormat, Message, NotifyType, Transport};

pub(crate) static INFO: ServiceInfo = ServiceInfo {
    id: "incidentio",
    name: "incident.io",
    schemas: &["incidentio"],
    docs_url: "https://appriseit.com/services/incidentio/",
    tier: 2,
    supports_markdown: true,
    supports_html: false,
    max_body_len: None,
    example: "incidentio://{source}/{token}",
};

const API: &str = "https://api.incident.io/v2/alert_events/http/";
const HOST: &str = "api.incident.io";
const ACTIONS: &[&str] = &["map", "trigger", "resolve"];

pub(crate) struct IncidentIo {
    source: String,
    token: SecretString,
    action: &'static str,
    dedup: Option<String>,
    click: Option<String>,
    metadata: Vec<(String, String)>,
    trigger_key: String,
    pub(crate) base: Url,
}

fn source_id(v: Option<&str>) -> Result<String, ParseError> {
    token(v, "source", 1..=64, |c| c.is_ascii_alphanumeric())
}

impl IncidentIo {
    pub(crate) fn from_url(url: &str) -> Result<Self, ParseError> {
        let u = AppriseUrl::parse(url)?;
        let source = source_id(u.get("source").or(Some(&u.host)))?;
        let tok = secret_token(u.get("token").or(u.path.first().map(String::as_str)), "token", 1..=512)?;
        Ok(Self {
            source,
            token: secret(tok),
            action: choice_arg(&u, &["action"], "action", ACTIONS, "map")?,
            dedup: text(&u, &["dedup"], "dedup", 256)?,
            click: text(&u, &["click"], "click", 2048)?,
            metadata: plus_args(&u, "metadata")?,
            trigger_key: uuid::Uuid::new_v4().to_string(),
            base: fixed_base(API),
        })
    }
}

pub(crate) fn parse(url: &str) -> Result<Box<dyn Notifier>, ParseError> {
    Ok(Box::new(IncidentIo::from_url(url)?))
}

pub(crate) fn parse_native(url: &str) -> Option<Result<Box<dyn Notifier>, ParseError>> {
    let (scheme, rest) = url.split_once("://")?;
    if !scheme.eq_ignore_ascii_case("https") && !scheme.eq_ignore_ascii_case("http") {
        return None;
    }
    let (main, query) = rest.split_once('?').map_or((rest, None), |(m, q)| (m, Some(q)));
    let mut parts = main.trim_end_matches('/').split('/');
    if !parts.next()?.eq_ignore_ascii_case(HOST) {
        return None;
    }
    let fixed: Vec<&str> = parts.by_ref().take(3).collect();
    if fixed != ["v2", "alert_events", "http"] {
        return None;
    }
    let source = parts.next()?;
    if parts.next().is_some() || source_id(Some(source)).is_err() {
        return None;
    }
    let q = query.map(|q| format!("/?{q}")).unwrap_or_default();
    Some(parse(&format!("incidentio://{source}{q}")))
}

#[async_trait]
impl Notifier for IncidentIo {
    fn service(&self) -> &'static ServiceInfo {
        &INFO
    }

    fn redacted_url(&self) -> String {
        let mut q = format!("action={}", self.action);
        if let Some(d) = &self.dedup {
            q.push_str(&format!("&dedup={}", enc(d)));
        }
        if let Some(c) = &self.click {
            q.push_str(&format!("&click={}", enc(c)));
        }
        q.push_str(&pairs_query(&self.metadata));
        format!("incidentio://{}/{MASK}/?{q}", self.source)
    }

    fn target_hosts(&self) -> Vec<String> {
        vec![display_host(&self.base)]
    }

    async fn send(&self, transport: &Transport, message: &Message) -> Outcome {
        let resolve = self.action == "resolve" || (self.action == "map" && message.notify_type == NotifyType::Success);
        let title = title_text(message);
        let body = body_as(message, BodyFormat::Markdown, None);
        let plain = body_as(message, BodyFormat::Text, None);
        let dedup = dedup_key(self.dedup.as_deref(), self.action == "trigger", &self.trigger_key, &title, &plain);
        let alert_title = if title.is_empty() { truncate(&plain, 250) } else { title };
        let mut payload = json!({
            "title": alert_title,
            "description": body,
            "status": if resolve { "resolved" } else { "firing" },
            "deduplication_key": dedup,
        });
        if let Some(c) = &self.click {
            payload["source_url"] = json!(c);
        }
        if !self.metadata.is_empty() {
            payload["metadata"] = pairs_json(&self.metadata);
        }
        let req = HttpRequest::post(join(&self.base, &[&self.source]))
            .bearer(expose(&self.token))
            .json(payload)
            .fixed(is_host(&self.base, HOST));
        transport.send(req, |v| json_str(v, "deduplication_key")).await
    }
}
