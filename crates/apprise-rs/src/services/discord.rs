//! Discord webhooks. Ported from Apprise `discord.py`.

use async_trait::async_trait;
use secrecy::SecretString;
use serde_json::{json, Value};
use url::Url;

use super::*;
use crate::format::{body_as, merged, title_text, truncate};
use crate::transport::HttpRequest;
use crate::url::{join, AppriseUrl};
use crate::{BodyFormat, Message, Transport};

pub(crate) static INFO: ServiceInfo = ServiceInfo {
    id: "discord",
    name: "Discord",
    schemas: &["discord"],
    docs_url: "https://appriseit.com/services/discord/",
    tier: 1,
    supports_markdown: true,
    supports_html: false,
    max_body_len: Some(2000),
    example: "discord://{webhook_id}/{webhook_token}",
};

const API: &str = "https://discord.com/api/webhooks";

pub(crate) struct Discord {
    id: String,
    token: SecretString,
    botname: Option<String>,
    avatar_url: Option<String>,
    thread: Option<String>,
    tts: bool,
    embeds: bool,
    pub(crate) base: Url,
}

impl Discord {
    pub(crate) fn from_url(url: &str) -> Result<Self, ParseError> {
        let u = AppriseUrl::parse(url)?;
        let id = token(Some(&u.host), "webhook_id", 1..=32, |c| c.is_ascii_digit())?;
        let tok = token(u.path.first().map(String::as_str), "webhook_token", 1..=128, alnum_dash)?;
        let avatar_url = u.get("avatar_url").map(str::to_string);
        if let Some(a) = &avatar_url {
            if !a.starts_with("https://") {
                return Err(invalid("avatar_url", "must be an https URL"));
            }
        }
        Ok(Self {
            id,
            token: secret(tok),
            botname: u.user.clone().or_else(|| u.get("botname").map(str::to_string)),
            avatar_url,
            thread: u.get("thread").map(str::to_string),
            tts: u.get_bool("tts", false),
            embeds: !matches!(u.get("format"), Some("text")),
            base: fixed_base(API),
        })
    }
}

pub(crate) fn parse(url: &str) -> Result<Box<dyn Notifier>, ParseError> {
    Ok(Box::new(Discord::from_url(url)?))
}

/// `https://discord.com/api/webhooks/{id}/{token}`.
pub(crate) fn parse_native(url: &str) -> Option<Result<Box<dyn Notifier>, ParseError>> {
    let rest = url.strip_prefix("https://")?;
    let (main, query) = rest.split_once('?').unwrap_or((rest, ""));
    let mut parts = main.split('/');
    let host = parts.next()?.to_ascii_lowercase();
    let known = ["discord.com", "discordapp.com", "canary.discord.com", "ptb.discord.com"];
    if !known.contains(&host.as_str()) || parts.next()? != "api" || parts.next()? != "webhooks" {
        return None;
    }
    let id = parts.next()?;
    let tok = parts.next()?;
    let q = if query.is_empty() { String::new() } else { format!("?{query}") };
    Some(parse(&format!("discord://{id}/{tok}{q}")))
}

#[async_trait]
impl Notifier for Discord {
    fn service(&self) -> &'static ServiceInfo {
        &INFO
    }

    fn redacted_url(&self) -> String {
        let bot = self.botname.as_deref().map(|b| format!("{}@", crate::url::enc(b)));
        format!("discord://{}{}/{MASK}/", bot.unwrap_or_default(), self.id)
    }

    fn target_hosts(&self) -> Vec<String> {
        vec![display_host(&self.base)]
    }

    async fn send(&self, transport: &Transport, message: &Message) -> Outcome {
        let mut url = join(&self.base, &[&self.id, expose(&self.token)]);
        url.query_pairs_mut().append_pair("wait", "true");
        if let Some(t) = &self.thread {
            url.query_pairs_mut().append_pair("thread_id", t);
        }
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
        let req =
            HttpRequest::post(url).json(payload).fixed(is_host(&self.base, "discord.com")).secret(expose(&self.token));
        transport.send(req, |v| json_str(v, "id")).await
    }
}
