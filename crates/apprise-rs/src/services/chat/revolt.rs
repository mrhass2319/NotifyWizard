//! Stoat (formerly Revolt) bot messages, cloud or self-hosted. Ported from
//! Apprise `revolt.py`.

use async_trait::async_trait;
use secrecy::SecretString;
use serde_json::{json, Value};
use url::Url;

use super::common::{image_url, opaque, url_prefix};
use crate::format::{body_as, title_text, truncate};
use crate::services::*;
use crate::transport::HttpRequest;
use crate::url::{enc, join, validate_hostname, AppriseUrl};
use crate::{BodyFormat, Message, Transport};

pub(crate) static INFO: ServiceInfo = ServiceInfo {
    id: "revolt",
    name: "Stoat",
    schemas: &["stoat", "revolt", "stoats", "revolts"],
    docs_url: "https://appriseit.com/services/revolt/",
    tier: 2,
    supports_markdown: true,
    supports_html: false,
    max_body_len: Some(2000),
    example: "stoat://{bot_token}/{targets}",
};

const CLOUD: &str = "https://api.stoat.chat/";

pub(crate) struct Revolt {
    bot_token: SecretString,
    targets: Vec<String>,
    private: bool,
    secure: bool,
    icon_url: Option<String>,
    link: Option<String>,
    pub(crate) base: Url,
}

fn official(host: &str) -> bool {
    let h = host.to_ascii_lowercase();
    ["revolt.chat", "stoat.chat"].iter().any(|d| h == *d || h.ends_with(&format!(".{d}")))
}

fn http_url(v: Option<&str>, field: &'static str) -> Result<Option<String>, ParseError> {
    match v {
        None => Ok(None),
        Some(a) if (a.starts_with("https://") || a.starts_with("http://")) && Url::parse(a).is_ok() => {
            Ok(Some(a.to_string()))
        }
        Some(_) => Err(invalid(field, "must be an http(s) URL")),
    }
}

impl Revolt {
    pub(crate) fn from_url(url: &str) -> Result<Self, ParseError> {
        let u = AppriseUrl::parse(url)?;
        let secure = u.schema.ends_with('s');
        let mut path = u.path.clone();
        let private = match u.get("mode").map(|m| m.trim().to_ascii_lowercase()).as_deref() {
            Some("private") => true,
            Some("cloud") => false,
            Some(_) => return Err(invalid("mode", "expected cloud or private")),
            None => path.len() > 1 && validate_hostname(&u.host).is_ok(),
        };
        let private = private && !official(&u.host);
        let tok = if private {
            if path.is_empty() {
                None
            } else {
                Some(path.remove(0))
            }
        } else {
            Some(u.host.clone())
        };
        let tok = opaque(u.get("bot_token").or(tok.as_deref()), "bot_token")?;
        let mut targets = Vec::new();
        for t in path.into_iter().chain(u.get_list("to")).chain(u.get_list("channel")) {
            targets.push(token(Some(&t), "channel", 1..=64, alnum_dash)?);
        }
        if targets.is_empty() {
            return Err(ParseError::Missing("targets"));
        }
        let base = if private {
            let prefix = match u.get("path") {
                Some(p) => url_prefix(Some(p))?,
                None => vec!["api".to_string()],
            };
            u.base_url(secure, &prefix)?
        } else {
            fixed_base(CLOUD)
        };
        Ok(Self {
            bot_token: secret(tok),
            targets,
            private,
            secure,
            icon_url: http_url(u.get("icon_url"), "icon_url")?,
            link: http_url(u.get("url"), "url")?,
            base,
        })
    }
}

pub(crate) fn parse(url: &str) -> Result<Box<dyn Notifier>, ParseError> {
    Ok(Box::new(Revolt::from_url(url)?))
}

#[async_trait]
impl Notifier for Revolt {
    fn service(&self) -> &'static ServiceInfo {
        &INFO
    }

    fn redacted_url(&self) -> String {
        let mut q = vec![format!("mode={}", if self.private { "private" } else { "cloud" })];
        if let Some(i) = &self.icon_url {
            q.push(format!("icon_url={}", enc(i)));
        }
        if let Some(l) = &self.link {
            q.push(format!("url={}", enc(l)));
        }
        let (schema, server) = if self.private {
            let path = display_path(&self.base);
            if path != "/api" {
                q.push(format!("path={}", enc(&path)));
            }
            (if self.secure { "stoats" } else { "stoat" }, format!("{}/", display_host(&self.base)))
        } else {
            ("stoat", String::new())
        };
        format!("{schema}://{server}{MASK}/{}/?{}", self.targets.join("/"), q.join("&"))
    }

    fn target_hosts(&self) -> Vec<String> {
        vec![display_host(&self.base)]
    }

    async fn send(&self, transport: &Transport, message: &Message) -> Outcome {
        let title = truncate(&title_text(message), 100);
        let embed = message.format == BodyFormat::Markdown || self.icon_url.is_some() || self.link.is_some();
        let payload = if embed {
            let body = body_as(message, BodyFormat::Markdown, INFO.max_body_len);
            let mut e = json!({
                "title": if title.is_empty() { Value::Null } else { json!(title) },
                "description": body,
                "colour": color(message.notify_type),
                "icon_url": self.icon_url.clone().unwrap_or_else(|| image_url(message.notify_type, "256x256")),
            });
            if let Some(l) = &self.link {
                e["url"] = json!(l);
            }
            json!({ "embeds": [e] })
        } else {
            let body = body_as(message, BodyFormat::Text, None);
            let text = if title.is_empty() { body } else { format!("{title}\n{body}") };
            json!({ "content": truncate(&text, INFO.max_body_len.unwrap_or(2000)) })
        };
        let tok = expose(&self.bot_token);
        let mut outcomes = Vec::new();
        for ch in &self.targets {
            let req = HttpRequest::post(join(&self.base, &["channels", ch, "messages"]))
                .json(payload.clone())
                .header("X-Bot-Token", tok)
                .header("Accept", "application/json")
                .fixed(is_host(&self.base, "api.stoat.chat"))
                .secret(tok);
            outcomes.push(transport.send(req, |v| json_str(v, "_id")).await);
        }
        combine(outcomes)
    }
}
