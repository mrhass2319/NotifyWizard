//! Slack incoming webhooks. Ported from Apprise `slack.py` (webhook mode).

use async_trait::async_trait;
use secrecy::SecretString;
use serde_json::{json, Value};
use url::Url;

use super::*;
use crate::format::{body_as, title_text};
use crate::transport::HttpRequest;
use crate::url::{join, AppriseUrl};
use crate::{BodyFormat, Message, Transport};

pub(crate) static INFO: ServiceInfo = ServiceInfo {
    id: "slack",
    name: "Slack",
    schemas: &["slack"],
    docs_url: "https://appriseit.com/services/slack/",
    tier: 1,
    supports_markdown: true,
    supports_html: false,
    max_body_len: Some(35000),
    example: "slack://{TokenA}/{TokenB}/{TokenC}/#{channel}",
};

const API: &str = "https://hooks.slack.com/services";

pub(crate) struct Slack {
    token_a: String,
    token_b: SecretString,
    token_c: SecretString,
    botname: Option<String>,
    channels: Vec<String>,
    pub(crate) base: Url,
}

fn upper_alnum(c: char) -> bool {
    c.is_ascii_alphanumeric()
}

fn channel(c: &str) -> String {
    match c.chars().next() {
        Some('#' | '@') => c.to_string(),
        Some('+') => format!("#{}", &c[1..]),
        _ => format!("#{c}"),
    }
}

/// Slack requires `&`, `<` and `>` to be escaped in message text.
fn slack_escape(s: &str) -> String {
    s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;")
}

impl Slack {
    pub(crate) fn from_url(url: &str) -> Result<Self, ParseError> {
        let u = AppriseUrl::parse(url)?;
        if u.host.starts_with("xox") {
            return Err(invalid("token", "Slack bot (OAuth) mode is not supported; use a webhook"));
        }
        let a = token(Some(&u.host), "token_a", 1..=32, upper_alnum)?;
        let b = token(u.path.first().map(String::as_str), "token_b", 1..=32, upper_alnum)?;
        let c = token(u.path.get(1).map(String::as_str), "token_c", 1..=64, upper_alnum)?;
        let mut channels: Vec<String> = u.path.iter().skip(2).map(|c| channel(c)).collect();
        channels.extend(u.get_list("to").iter().map(|c| channel(c)));
        Ok(Self {
            token_a: a,
            token_b: secret(b),
            token_c: secret(c),
            botname: u.user.clone().or_else(|| u.get("botname").map(str::to_string)),
            channels,
            base: fixed_base(API),
        })
    }

    fn payload(&self, message: &Message, channel: Option<&str>) -> Value {
        let body = body_as(message, BodyFormat::Markdown, INFO.max_body_len);
        let mut attachment = json!({
            "text": slack_escape(&body),
            "color": color(message.notify_type),
            "footer": APP_ID,
            "ts": chrono::Utc::now().timestamp(),
        });
        let title = title_text(message);
        if !title.is_empty() {
            attachment["title"] = Value::String(slack_escape(&title));
        }
        let mut p = json!({
            "username": self.botname.as_deref().unwrap_or(APP_ID),
            "mrkdwn": true,
            "attachments": [attachment],
        });
        if let Some(c) = channel {
            p["channel"] = Value::String(c.to_string());
        }
        p
    }
}

pub(crate) fn parse(url: &str) -> Result<Box<dyn Notifier>, ParseError> {
    Ok(Box::new(Slack::from_url(url)?))
}

/// `https://hooks.slack.com/services/A/B/C`.
pub(crate) fn parse_native(url: &str) -> Option<Result<Box<dyn Notifier>, ParseError>> {
    let rest = url.strip_prefix("https://")?;
    let (main, query) = rest.split_once('?').unwrap_or((rest, ""));
    let path = main
        .strip_prefix("hooks.slack.com/services/")
        .or_else(|| main.strip_prefix("hooks.slack.com:443/services/"))?;
    let q = if query.is_empty() { String::new() } else { format!("?{query}") };
    Some(parse(&format!("slack://{}{q}", path.trim_end_matches('/'))))
}

#[async_trait]
impl Notifier for Slack {
    fn service(&self) -> &'static ServiceInfo {
        &INFO
    }

    fn redacted_url(&self) -> String {
        let chans: Vec<String> = self.channels.iter().map(|c| crate::url::enc(c)).collect();
        format!("slack://{}/{MASK}/{MASK}/{}", self.token_a, chans.join("/"))
    }

    fn target_hosts(&self) -> Vec<String> {
        vec![display_host(&self.base)]
    }

    async fn send(&self, transport: &Transport, message: &Message) -> Outcome {
        let url = join(&self.base, &[&self.token_a, expose(&self.token_b), expose(&self.token_c)]);
        let targets: Vec<Option<&str>> = if self.channels.is_empty() {
            vec![None]
        } else {
            self.channels.iter().map(|c| Some(c.as_str())).collect()
        };
        let mut outcomes = Vec::new();
        for ch in targets {
            let req = HttpRequest::post(url.clone())
                .json(self.payload(message, ch))
                .fixed(is_host(&self.base, "hooks.slack.com"))
                .secret(expose(&self.token_b))
                .secret(expose(&self.token_c));
            outcomes.push(transport.send(req, |_| None).await);
        }
        combine(outcomes)
    }
}
