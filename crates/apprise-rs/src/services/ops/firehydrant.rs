//! FireHydrant Signals. Ported from Apprise `firehydrant.py`.

use async_trait::async_trait;
use secrecy::SecretString;
use serde_json::json;
use url::Url;

use super::super::*;
use super::common::{choice_arg, dedup_key, image_url, pairs_json, pairs_query, plus_args, text};
use crate::format::{body_as, title_text, truncate};
use crate::transport::HttpRequest;
use crate::url::{enc, join, split_list, AppriseUrl};
use crate::{BodyFormat, Message, NotifyType, Transport};

pub(crate) static INFO: ServiceInfo = ServiceInfo {
    id: "firehydrant",
    name: "FireHydrant",
    schemas: &["firehydrant"],
    docs_url: "https://appriseit.com/services/firehydrant/",
    tier: 2,
    supports_markdown: false,
    supports_html: false,
    max_body_len: None,
    example: "firehydrant://{token}",
};

const API: &str = "https://signals.firehydrant.com/v1/process/";
const HOST: &str = "signals.firehydrant.com";
const PRIORITY_ANNOTATION: &str = "signals.firehydrant.com/notification-priority";
const ACTIONS: &[&str] = &["map", "trigger", "resolve"];
const LEVELS: &[&str] = &["info", "warn", "error", "fatal"];
const PRIORITIES: &[&str] = &["low", "medium", "high"];

pub(crate) struct FireHydrant {
    token: SecretString,
    action: &'static str,
    level: Option<&'static str>,
    priority: Option<&'static str>,
    dedup: Option<String>,
    click: Option<String>,
    tags: Vec<String>,
    image: bool,
    annotations: Vec<(String, String)>,
    trigger_key: String,
    pub(crate) base: Url,
}

fn tok(v: Option<&str>) -> Result<String, ParseError> {
    token(v, "token", 1..=512, |c| c.is_ascii_alphanumeric() || "_.=-".contains(c))
}

fn opt_choice(
    u: &AppriseUrl,
    key: &'static str,
    values: &'static [&'static str],
) -> Result<Option<&'static str>, ParseError> {
    match u.get(key).map(str::trim).filter(|v| !v.is_empty()) {
        None => Ok(None),
        Some(_) => choice_arg(u, &[key], key, values, values[0]).map(Some),
    }
}

impl FireHydrant {
    pub(crate) fn from_url(url: &str) -> Result<Self, ParseError> {
        let u = AppriseUrl::parse(url)?;
        let t = tok(u.get("token").or(Some(&u.host)))?;
        Ok(Self {
            token: secret(t),
            action: choice_arg(&u, &["action"], "action", ACTIONS, "map")?,
            level: opt_choice(&u, "level", LEVELS)?,
            priority: opt_choice(&u, "priority", PRIORITIES)?,
            dedup: text(&u, &["dedup"], "dedup", 256)?,
            click: text(&u, &["click"], "click", 2048)?,
            tags: u.get("tags").map(split_list).unwrap_or_default(),
            image: u.get_bool("image", true),
            annotations: plus_args(&u, "annotations")?,
            trigger_key: uuid::Uuid::new_v4().to_string(),
            base: fixed_base(API),
        })
    }
}

pub(crate) fn parse(url: &str) -> Result<Box<dyn Notifier>, ParseError> {
    Ok(Box::new(FireHydrant::from_url(url)?))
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
    let fixed: Vec<&str> = parts.by_ref().take(2).collect();
    if fixed != ["v1", "process"] {
        return None;
    }
    let t = parts.next()?;
    if parts.next().is_some() || tok(Some(t)).is_err() {
        return None;
    }
    let q = query.map(|q| format!("/?{q}")).unwrap_or_default();
    Some(parse(&format!("firehydrant://{t}{q}")))
}

#[async_trait]
impl Notifier for FireHydrant {
    fn service(&self) -> &'static ServiceInfo {
        &INFO
    }

    fn redacted_url(&self) -> String {
        let mut q = format!("action={}&image={}", self.action, if self.image { "yes" } else { "no" });
        if let Some(l) = self.level {
            q.push_str(&format!("&level={l}"));
        }
        if let Some(p) = self.priority {
            q.push_str(&format!("&priority={p}"));
        }
        for (k, v) in [("dedup", &self.dedup), ("click", &self.click)] {
            if let Some(v) = v {
                q.push_str(&format!("&{k}={}", enc(v)));
            }
        }
        if !self.tags.is_empty() {
            q.push_str(&format!("&tags={}", enc(&self.tags.join(","))));
        }
        q.push_str(&pairs_query(&self.annotations));
        format!("firehydrant://{MASK}/?{q}")
    }

    fn target_hosts(&self) -> Vec<String> {
        vec![display_host(&self.base)]
    }

    async fn send(&self, transport: &Transport, message: &Message) -> Outcome {
        let resolve = self.action == "resolve" || (self.action == "map" && message.notify_type == NotifyType::Success);
        let title = truncate(&title_text(message), 255);
        let body = body_as(message, BodyFormat::Text, None);
        let key = dedup_key(self.dedup.as_deref(), self.action == "trigger", &self.trigger_key, &title, &body);
        let level = self.level.unwrap_or(match message.notify_type {
            NotifyType::Warning => "warn",
            NotifyType::Failure => "error",
            _ => "info",
        });
        let mut payload = json!({
            "summary": if title.is_empty() { truncate(&body, 255) } else { title },
            "body": body,
            "level": level.to_ascii_uppercase(),
            "status": if resolve { "CLOSED" } else { "OPEN" },
            "idempotency_key": key,
        });
        let mut ann = Vec::new();
        if let Some(p) = self.priority {
            ann.push((PRIORITY_ANNOTATION.to_string(), p.to_ascii_uppercase()));
        }
        for (k, v) in &self.annotations {
            ann.retain(|(x, _)| x != k);
            ann.push((k.clone(), v.clone()));
        }
        if !ann.is_empty() {
            payload["annotations"] = pairs_json(&ann);
        }
        if !self.tags.is_empty() {
            payload["tags"] = json!(self.tags);
        }
        if let Some(c) = &self.click {
            payload["links"] = json!([{ "href": c, "text": c }]);
        }
        if self.image {
            payload["images"] =
                json!([{ "src": image_url(message.notify_type), "alt": type_str(message.notify_type) }]);
        }
        let t = expose(&self.token);
        let req = HttpRequest::post(join(&self.base, &[t])).json(payload).secret(t).fixed(is_host(&self.base, HOST));
        transport.send(req, |_| None).await
    }
}
