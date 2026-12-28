//! Opush. Ported from Apprise `opush.py`.

use async_trait::async_trait;
use secrecy::SecretString;
use serde_json::json;
use url::Url;

use super::common::*;
use crate::format::body_as;
use crate::services::*;
use crate::transport::HttpRequest;
use crate::url::{join, AppriseUrl};
use crate::{BodyFormat, Message, Transport};

pub(crate) static INFO: ServiceInfo = ServiceInfo {
    id: "opush",
    name: "Opush",
    schemas: &["opush"],
    docs_url: "https://github.com/caronc/apprise/wiki/Notify_opush",
    tier: 2,
    supports_markdown: true,
    supports_html: false,
    max_body_len: Some(3500),
    example: "opush://{device_key}",
};

const API: &str = "https://opu.sh/";
const LEVELS: &[&str] = &["active", "timeSensitive", "passive", "critical"];

pub(crate) struct Opush {
    /// (is_channel, key)
    targets: Vec<(bool, SecretString)>,
    include_image: bool,
    level: Option<&'static str>,
    group: Option<String>,
    sound: Option<String>,
    click: Option<String>,
    pub(crate) base: Url,
}

fn is_key(k: &str) -> bool {
    k.len() == 22 && k.chars().all(|c| c.is_ascii_alphanumeric())
}

impl Opush {
    pub(crate) fn from_url(url: &str) -> Result<Self, ParseError> {
        let u = AppriseUrl::parse(url)?;
        let mut targets = Vec::new();
        let raw = std::iter::once(u.host.clone()).chain(u.path.iter().cloned()).chain(u.get_list("to"));
        for t in raw.filter(|t| !t.is_empty()) {
            let channel = t.starts_with('#');
            let key = t.trim_start_matches('#');
            if !is_key(key) {
                return Err(invalid("target", "expected a 22 character Opush key"));
            }
            targets.push((channel, secret(key)));
        }
        if targets.is_empty() {
            return Err(ParseError::Missing("targets"));
        }
        let level = match u.get("level") {
            None => None,
            Some(l) => {
                let l = l.to_ascii_lowercase();
                Some(
                    *LEVELS
                        .iter()
                        .find(|v| v.to_ascii_lowercase().starts_with(&l))
                        .ok_or_else(|| invalid("level", "expected active|timeSensitive|passive|critical"))?,
                )
            }
        };
        let opt = |k: &'static str| -> Result<Option<String>, ParseError> {
            u.get(k).map(|v| token(Some(v), k, 1..=256, |c| !c.is_control())).transpose()
        };
        Ok(Self {
            targets,
            include_image: u.get_bool("image", true),
            level,
            group: opt("group")?,
            sound: opt("sound")?,
            click: link(u.get("click"), "click")?,
            base: fixed_base(API),
        })
    }
}

pub(crate) fn parse(url: &str) -> Result<Box<dyn Notifier>, ParseError> {
    Ok(Box::new(Opush::from_url(url)?))
}

/// `https://opu.sh/{key}` or `https://opu.sh/c/{key}`
pub(crate) fn parse_native(url: &str) -> Option<Result<Box<dyn Notifier>, ParseError>> {
    let (u, rest) = native(url, &["opu.sh"], &[], true)?;
    let q = native_query(&u);
    match rest.as_slice() {
        [k] if is_key(k) => Some(parse(&format!("opush://{k}/{q}"))),
        [c, k] if c == "c" && is_key(k) => Some(parse(&format!("opush://%23{k}/{q}"))),
        _ => None,
    }
}

#[async_trait]
impl Notifier for Opush {
    fn service(&self) -> &'static ServiceInfo {
        &INFO
    }

    fn redacted_url(&self) -> String {
        let parts: Vec<String> =
            self.targets.iter().map(|(c, _)| if *c { format!("%23{MASK}") } else { MASK.to_string() }).collect();
        let parts: Vec<&str> = parts.iter().map(String::as_str).collect();
        redacted(
            "opush",
            &parts,
            &[
                ("image", if self.include_image { "yes" } else { "no" }.into()),
                ("level", self.level.unwrap_or_default().into()),
                ("group", self.group.clone().unwrap_or_default()),
                ("sound", self.sound.clone().unwrap_or_default()),
                ("click", self.click.clone().unwrap_or_default()),
            ],
        )
    }

    fn target_hosts(&self) -> Vec<String> {
        vec![display_host(&self.base)]
    }

    async fn send(&self, transport: &Transport, message: &Message) -> Outcome {
        let mut payload = json!({});
        let t = title(message, 250);
        if !t.is_empty() {
            payload["title"] = json!(t);
        }
        if message.format == BodyFormat::Markdown {
            payload["markdown"] = json!(body_as(message, BodyFormat::Markdown, INFO.max_body_len));
        } else {
            payload["body"] = json!(text(message, INFO.max_body_len));
        }
        if self.include_image {
            payload["icon"] = json!(image_url(message.notify_type, "128x128"));
        }
        for (k, v) in [("level", self.level.map(str::to_string)), ("group", self.group.clone())] {
            if let Some(v) = v {
                payload[k] = json!(v);
            }
        }
        if let Some(s) = &self.sound {
            payload["sound"] = json!(s);
        }
        if let Some(c) = &self.click {
            payload["url"] = json!(c);
        }
        let mut outcomes = Vec::new();
        for (channel, key) in &self.targets {
            let url = if *channel { join(&self.base, &["c", expose(key)]) } else { join(&self.base, &[expose(key)]) };
            let req = HttpRequest::post(url)
                .header("Accept", "application/json")
                .json(payload.clone())
                .fixed(is_host(&self.base, "opu.sh"))
                .secret(expose(key));
            outcomes.push(transport.send(req, |_| None).await);
        }
        combine(outcomes)
    }
}
