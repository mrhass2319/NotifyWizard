//! anypush. Ported from Apprise `anypush.py`.

use async_trait::async_trait;
use secrecy::SecretString;
use serde_json::json;
use url::Url;

use super::common::*;
use crate::services::*;
use crate::transport::HttpRequest;
use crate::url::{join, AppriseUrl};
use crate::{Message, Transport};

pub(crate) static INFO: ServiceInfo = ServiceInfo {
    id: "anypush",
    name: "anypush",
    schemas: &["anypush"],
    docs_url: "https://github.com/caronc/apprise/wiki/Notify_anypush",
    tier: 2,
    supports_markdown: false,
    supports_html: false,
    max_body_len: Some(4096),
    example: "anypush://{token}",
};

const API: &str = "https://anypush.app/h/";

pub(crate) struct Anypush {
    token: SecretString,
    priority: &'static str,
    click: Option<String>,
    pub(crate) base: Url,
}

impl Anypush {
    pub(crate) fn from_url(url: &str) -> Result<Self, ParseError> {
        let u = AppriseUrl::parse(url)?;
        let tok = token(arg_or_host(&u, &["token"]), "token", 24..=52, |c| {
            c.is_ascii_alphabetic() || ('2'..='7').contains(&c)
        })?
        .to_ascii_lowercase();
        let priority = match u.get("priority").map(str::to_ascii_lowercase) {
            None => "normal",
            Some(p) => {
                const MAP: &[(&str, &str)] = &[
                    ("low", "low"),
                    ("min", "low"),
                    ("normal", "normal"),
                    ("default", "normal"),
                    ("moderate", "normal"),
                    ("high", "high"),
                    ("max", "high"),
                    ("urgent", "high"),
                    ("emergency", "high"),
                ];
                MAP.iter()
                    .find(|(k, _)| k.starts_with(p.as_str()))
                    .map(|(_, v)| *v)
                    .ok_or_else(|| invalid("priority", "expected low|normal|high"))?
            }
        };
        let click = link(u.get("url"), "url")?;
        Ok(Self { token: secret(tok), priority, click, base: fixed_base(API) })
    }
}

pub(crate) fn parse(url: &str) -> Result<Box<dyn Notifier>, ParseError> {
    Ok(Box::new(Anypush::from_url(url)?))
}

/// `https://anypush.app/h/{token}` (also `api.anypush.app`).
pub(crate) fn parse_native(url: &str) -> Option<Result<Box<dyn Notifier>, ParseError>> {
    let (u, rest) = native(url, &["anypush.app", "api.anypush.app"], &["h"], true)?;
    match rest.as_slice() {
        [tok] => Some(parse(&format!("anypush://{tok}/{}", native_query(&u)))),
        _ => None,
    }
}

#[async_trait]
impl Notifier for Anypush {
    fn service(&self) -> &'static ServiceInfo {
        &INFO
    }

    fn redacted_url(&self) -> String {
        redacted(
            "anypush",
            &[MASK],
            &[("priority", self.priority.into()), ("url", self.click.clone().unwrap_or_default())],
        )
    }

    fn target_hosts(&self) -> Vec<String> {
        vec![display_host(&self.base)]
    }

    async fn send(&self, transport: &Transport, message: &Message) -> Outcome {
        let mut payload = json!({ "message": text(message, INFO.max_body_len), "priority": self.priority });
        let t = title(message, 256);
        if !t.is_empty() {
            payload["title"] = json!(t);
        }
        if let Some(c) = &self.click {
            payload["url"] = json!(c);
        }
        let req = HttpRequest::post(join(&self.base, &[expose(&self.token)]))
            .header("Accept", "application/json")
            .header("Idempotency-Key", uuid::Uuid::new_v4().to_string())
            .json(payload)
            .fixed(is_host(&self.base, "anypush.app"))
            .secret(expose(&self.token));
        transport.send(req, |_| None).await
    }
}
