//! Squadcast. Ported from Apprise `squadcast.py`.

use async_trait::async_trait;
use secrecy::SecretString;
use serde_json::json;
use url::Url;

use super::super::*;
use super::common::{choice_arg, dedup_key, pairs_json, pairs_query, plus_args, text};
use crate::format::{body_as, title_text, truncate};
use crate::transport::HttpRequest;
use crate::url::{enc, join, AppriseUrl};
use crate::{BodyFormat, Message, NotifyType, Transport};

pub(crate) static INFO: ServiceInfo = ServiceInfo {
    id: "squadcast",
    name: "Squadcast",
    schemas: &["squadcast"],
    docs_url: "https://appriseit.com/services/squadcast/",
    tier: 2,
    supports_markdown: true,
    supports_html: false,
    max_body_len: Some(30000),
    example: "squadcast://{key}",
};

const US: &str = "https://api.squadcast.com/v2/incidents/api/";
const EU: &str = "https://api.eu.squadcast.com/v2/incidents/api/";
const ACTIONS: &[&str] = &["map", "trigger", "resolve"];

pub(crate) struct Squadcast {
    key: SecretString,
    eu: bool,
    action: &'static str,
    dedup: Option<String>,
    priority: Option<String>,
    tags: Vec<(String, String)>,
    trigger_key: String,
    pub(crate) base: Url,
}

fn key(v: Option<&str>) -> Result<String, ParseError> {
    token(v, "key", 1..=256, alnum_dash)
}

impl Squadcast {
    pub(crate) fn from_url(url: &str) -> Result<Self, ParseError> {
        let u = AppriseUrl::parse(url)?;
        let k = key(u.get("key").or(Some(&u.host)))?;
        let eu = match u.get("region").map(|r| r.trim().to_ascii_lowercase()).as_deref() {
            None | Some("us") => false,
            Some("eu") => true,
            Some(_) => return Err(invalid("region", "expected us|eu")),
        };
        let priority = match u.get("priority").map(|p| p.trim().to_ascii_uppercase()) {
            None => None,
            Some(p) => {
                let p = if p.chars().all(|c| c.is_ascii_digit()) { format!("P{p}") } else { p };
                if !["P1", "P2", "P3", "P4", "P5"].contains(&p.as_str()) {
                    return Err(invalid("priority", "expected P1-P5"));
                }
                Some(p)
            }
        };
        Ok(Self {
            key: secret(k),
            eu,
            action: choice_arg(&u, &["action"], "action", ACTIONS, "map")?,
            dedup: text(&u, &["dedup"], "dedup", 256)?,
            priority,
            tags: plus_args(&u, "tags")?,
            trigger_key: uuid::Uuid::new_v4().to_string(),
            base: fixed_base(if eu { EU } else { US }),
        })
    }
}

pub(crate) fn parse(url: &str) -> Result<Box<dyn Notifier>, ParseError> {
    Ok(Box::new(Squadcast::from_url(url)?))
}

pub(crate) fn parse_native(url: &str) -> Option<Result<Box<dyn Notifier>, ParseError>> {
    let (scheme, rest) = url.split_once("://")?;
    if !scheme.eq_ignore_ascii_case("https") && !scheme.eq_ignore_ascii_case("http") {
        return None;
    }
    let (main, query) = rest.split_once('?').map_or((rest, None), |(m, q)| (m, Some(q)));
    let mut parts = main.trim_end_matches('/').split('/');
    let host = parts.next()?.to_ascii_lowercase();
    let eu = match host.as_str() {
        "api.squadcast.com" => false,
        "api.eu.squadcast.com" => true,
        _ => return None,
    };
    let fixed: Vec<&str> = parts.by_ref().take(3).collect();
    if fixed != ["v2", "incidents", "api"] {
        return None;
    }
    let k = parts.next()?;
    if parts.next().is_some() || key(Some(k)).is_err() {
        return None;
    }
    let mut q: Vec<String> = query.map(|q| vec![q.to_string()]).unwrap_or_default();
    if eu {
        q.push("region=eu".into());
    }
    let q = if q.is_empty() { String::new() } else { format!("/?{}", q.join("&")) };
    Some(parse(&format!("squadcast://{k}{q}")))
}

#[async_trait]
impl Notifier for Squadcast {
    fn service(&self) -> &'static ServiceInfo {
        &INFO
    }

    fn redacted_url(&self) -> String {
        let mut q = format!("region={}&action={}", if self.eu { "eu" } else { "us" }, self.action);
        if let Some(d) = &self.dedup {
            q.push_str(&format!("&dedup={}", enc(d)));
        }
        if let Some(p) = &self.priority {
            q.push_str(&format!("&priority={p}"));
        }
        q.push_str(&pairs_query(&self.tags));
        format!("squadcast://{MASK}/?{q}")
    }

    fn target_hosts(&self) -> Vec<String> {
        vec![display_host(&self.base)]
    }

    async fn send(&self, transport: &Transport, message: &Message) -> Outcome {
        let resolve = self.action == "resolve" || (self.action == "map" && message.notify_type == NotifyType::Success);
        let title = title_text(message);
        let body = body_as(message, BodyFormat::Markdown, INFO.max_body_len);
        let plain = body_as(message, BodyFormat::Text, None);
        let event_id = dedup_key(self.dedup.as_deref(), self.action == "trigger", &self.trigger_key, &title, &plain);
        let mut payload = json!({
            "message": if title.is_empty() { truncate(&plain, 250) } else { title },
            "description": body,
            "status": if resolve { "resolve" } else { "trigger" },
            "event_id": event_id,
        });
        if let Some(p) = &self.priority {
            payload["priority"] = json!(p);
        }
        if !self.tags.is_empty() {
            payload["tags"] = pairs_json(&self.tags);
        }
        let k = expose(&self.key);
        let fixed = is_host(&self.base, "api.squadcast.com") || is_host(&self.base, "api.eu.squadcast.com");
        let req = HttpRequest::post(join(&self.base, &[k])).json(payload).secret(k).fixed(fixed);
        transport.send(req, |_| None).await
    }
}
