//! Telegram Bot API. Ported from Apprise `telegram.py`.

use async_trait::async_trait;
use secrecy::SecretString;
use serde_json::{json, Value};
use url::Url;

use super::*;
use crate::format::{convert, escape_html, html_to_text, restrict_html, title_text, truncate};
use crate::transport::HttpRequest;
use crate::url::{decode, join, split_schema, AppriseUrl};
use crate::{BodyFormat, Message, Transport};

pub(crate) static INFO: ServiceInfo = ServiceInfo {
    id: "telegram",
    name: "Telegram",
    schemas: &["tgram"],
    docs_url: "https://appriseit.com/services/telegram/",
    tier: 1,
    supports_markdown: true,
    supports_html: true,
    max_body_len: Some(4096),
    example: "tgram://{bot_token}/{chat_id}",
};

const API: &str = "https://api.telegram.org";
const TAGS: &[&str] = &["b", "strong", "i", "em", "u", "ins", "s", "strike", "del", "a", "code", "pre", "blockquote"];

pub(crate) struct Telegram {
    bot_id: String,
    token: SecretString,
    chats: Vec<(String, Option<i64>)>,
    silent: bool,
    preview: bool,
    topic: Option<i64>,
    pub(crate) base: Url,
}

fn valid_bot_token(t: &str) -> bool {
    match t.split_once(':') {
        Some((id, key)) => {
            !id.is_empty()
                && id.chars().all(|c| c.is_ascii_digit())
                && !key.is_empty()
                && key.len() <= 128
                && key.chars().all(alnum_dash)
        }
        None => false,
    }
}

/// `-100123`, `123`, `@channel`, optionally with `:topic`.
fn parse_chat(s: &str) -> Result<(String, Option<i64>), ParseError> {
    let (chat, topic) = match s.rsplit_once(':') {
        Some((c, t)) if t.chars().all(|c| c.is_ascii_digit()) && !t.is_empty() => (c, t.parse::<i64>().ok()),
        _ => (s, None),
    };
    let numeric = chat.strip_prefix('-').unwrap_or(chat);
    let ok = (!numeric.is_empty() && numeric.len() <= 20 && numeric.chars().all(|c| c.is_ascii_digit()))
        || chat.strip_prefix('@').is_some_and(|n| (1..=64).contains(&n.len()) && n.chars().all(alnum_dash));
    if !ok {
        return Err(invalid("chat_id", "expected a numeric id or @channel"));
    }
    Ok((chat.to_string(), topic))
}

impl Telegram {
    pub(crate) fn from_url(url: &str) -> Result<Self, ParseError> {
        // Bot tokens contain `:`, so parse the token segment manually.
        let (schema, rest) = split_schema(url)?;
        let (main, query) = rest.split_once('?').unwrap_or((rest, ""));
        let mut segs = main.split('/').filter(|s| !s.is_empty());
        let raw = decode(segs.next().ok_or(ParseError::Missing("bot_token"))?)?;
        let tok = raw.strip_prefix("bot").unwrap_or(&raw).to_string();
        if !valid_bot_token(&tok) {
            return Err(invalid("bot_token", "expected `{id}:{key}`"));
        }
        let u = AppriseUrl::parse_rest(schema, &format!("x/?{query}"))?;
        let mut chats = Vec::new();
        for s in segs {
            chats.push(parse_chat(&decode(s)?)?);
        }
        for s in u.get_list("to") {
            chats.push(parse_chat(&s)?);
        }
        if chats.is_empty() {
            return Err(ParseError::Missing("chat_id"));
        }
        let topic = match u.get_any(&["topic", "thread"]) {
            Some(t) => Some(t.parse::<i64>().map_err(|_| invalid("topic", "must be numeric"))?),
            None => None,
        };
        let bot_id = tok.split(':').next().unwrap_or_default().to_string();
        Ok(Self {
            bot_id,
            token: secret(tok),
            chats,
            silent: u.get_bool("silent", false),
            preview: u.get_bool("preview", false),
            topic,
            base: fixed_base(API),
        })
    }

    fn text(message: &Message) -> String {
        let max = INFO.max_body_len.unwrap_or(4096);
        let title = title_text(message);
        let head = if title.is_empty() { String::new() } else { format!("<b>{}</b>\r\n", escape_html(&title)) };
        let body = match message.format {
            BodyFormat::Text => escape_html(&message.body),
            other => restrict_html(&convert(&message.body, other, BodyFormat::Html), TAGS),
        };
        let full = format!("{head}{body}");
        if full.chars().count() <= max {
            return full;
        }
        // Truncating markup could break tags; fall back to escaped plain text.
        let plain = match message.format {
            BodyFormat::Text => message.body.clone(),
            other => html_to_text(&convert(&message.body, other, BodyFormat::Html)),
        };
        let budget = max.saturating_sub(head.chars().count() + 64);
        format!("{head}{}", escape_html(&truncate(&plain, budget)))
    }
}

pub(crate) fn parse(url: &str) -> Result<Box<dyn Notifier>, ParseError> {
    Ok(Box::new(Telegram::from_url(url)?))
}

#[async_trait]
impl Notifier for Telegram {
    fn service(&self) -> &'static ServiceInfo {
        &INFO
    }

    fn redacted_url(&self) -> String {
        let chats: Vec<String> = self
            .chats
            .iter()
            .map(|(c, t)| match t {
                Some(t) => format!("{c}:{t}"),
                None => c.clone(),
            })
            .collect();
        format!("tgram://{}:{MASK}/{}", self.bot_id, chats.join("/"))
    }

    fn target_hosts(&self) -> Vec<String> {
        vec![display_host(&self.base)]
    }

    async fn send(&self, transport: &Transport, message: &Message) -> Outcome {
        let path = format!("bot{}", expose(&self.token));
        let url = join(&self.base, &[&path, "sendMessage"]);
        let text = Self::text(message);
        let mut outcomes = Vec::new();
        for (chat, topic) in &self.chats {
            let mut payload = json!({
                "chat_id": chat,
                "text": text,
                "parse_mode": "HTML",
                "disable_notification": self.silent,
                "disable_web_page_preview": !self.preview,
            });
            if let Some(t) = topic.or(self.topic) {
                payload["message_thread_id"] = Value::from(t);
            }
            let req = HttpRequest::post(url.clone())
                .json(payload)
                .fixed(is_host(&self.base, "api.telegram.org"))
                .secret(expose(&self.token));
            let o = transport.send(req, |v| v.get("result").and_then(|r| json_str(r, "message_id"))).await;
            outcomes.push(o);
        }
        combine(outcomes)
    }
}
