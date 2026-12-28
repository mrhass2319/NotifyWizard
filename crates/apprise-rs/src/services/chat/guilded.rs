//! Guilded webhooks (Discord-compatible). Ported from Apprise `guilded.py`.

use async_trait::async_trait;
use secrecy::SecretString;
use serde_json::{json, Value};
use url::Url;

use super::common::native;
use crate::format::{body_as, merged, title_text, truncate};
use crate::services::*;
use crate::transport::HttpRequest;
use crate::url::{enc, join, AppriseUrl};
use crate::{BodyFormat, Message, Transport};

pub(crate) static INFO: ServiceInfo = ServiceInfo {
    id: "guilded",
    name: "Guilded",
    schemas: &["guilded"],
    docs_url: "https://appriseit.com/services/guilded/",
    tier: 2,
    supports_markdown: true,
    supports_html: false,
    max_body_len: Some(2000),
    example: "guilded://{webhook_id}/{webhook_token}",
};

const API: &str = "https://media.guilded.gg/webhooks";

pub(crate) struct Guilded {
    id: String,
    token: SecretString,
    botname: Option<String>,
    avatar_url: Option<String>,
    tts: bool,
    embeds: bool,
    pub(crate) base: Url,
}

impl Guilded {
    pub(crate) fn from_url(url: &str) -> Result<Self, ParseError> {
        let u = AppriseUrl::parse(url)?;
        let id = token(Some(&u.host), "webhook_id", 1..=64, |c| c.is_ascii_hexdigit() || c == '-')?;
        let tok = token(u.path.first().map(String::as_str), "webhook_token", 1..=256, alnum_dash)?;
        let avatar_url = u.get("avatar_url").map(str::to_string);
        if avatar_url.as_deref().is_some_and(|a| !a.starts_with("https://")) {
            return Err(invalid("avatar_url", "must be an https URL"));
        }
        Ok(Self {
            id,
            token: secret(tok),
            botname: u.user.clone().or_else(|| u.get("botname").map(str::to_string)),
            avatar_url,
            tts: u.get_bool("tts", false),
            embeds: !matches!(u.get("format"), Some("text")),
            base: fixed_base(API),
        })
    }
}

pub(crate) fn parse(url: &str) -> Result<Box<dyn Notifier>, ParseError> {
    Ok(Box::new(Guilded::from_url(url)?))
}

/// `https://media.guilded.gg/webhooks/{id}/{token}`.
pub(crate) fn parse_native(url: &str) -> Option<Result<Box<dyn Notifier>, ParseError>> {
    let (segs, q) = native(url, &["media.guilded.gg", "guilded.gg"], &["webhooks"])?;
    match segs.as_slice() {
        [id, tok] => Some(parse(&format!("guilded://{id}/{tok}/{q}"))),
        _ => None,
    }
}

#[async_trait]
impl Notifier for Guilded {
    fn service(&self) -> &'static ServiceInfo {
        &INFO
    }

    fn redacted_url(&self) -> String {
        let bot = self.botname.as_deref().map(|b| format!("{}@", enc(b))).unwrap_or_default();
        format!("guilded://{bot}{}/{MASK}/", self.id)
    }

    fn target_hosts(&self) -> Vec<String> {
        vec![display_host(&self.base)]
    }

    async fn send(&self, transport: &Transport, message: &Message) -> Outcome {
        let mut payload = json!({ "tts": self.tts, "wait": true });
        if self.embeds {
            let mut embed = json!({
                "description": body_as(message, BodyFormat::Markdown, INFO.max_body_len),
                "color": color_int(message.notify_type),
            });
            let title = title_text(message);
            if !title.is_empty() {
                embed["title"] = Value::String(truncate(&title, 256));
            }
            payload["embeds"] = json!([embed]);
        } else {
            payload["content"] = Value::String(merged(message, BodyFormat::Markdown, INFO.max_body_len));
        }
        if let Some(b) = &self.botname {
            payload["username"] = Value::String(b.clone());
        }
        if let Some(a) = &self.avatar_url {
            payload["avatar_url"] = Value::String(a.clone());
        }
        let req = HttpRequest::post(join(&self.base, &[&self.id, expose(&self.token)]))
            .json(payload)
            .fixed(is_host(&self.base, "media.guilded.gg"))
            .secret(expose(&self.token));
        transport.send(req, |v| json_str(v, "id")).await
    }
}
