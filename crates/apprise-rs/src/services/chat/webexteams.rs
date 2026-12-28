//! Cisco Webex Teams incoming webhooks and bot messages. Ported from Apprise
//! `webexteams.py` (text path; bot file attachments are not supported).

use async_trait::async_trait;
use secrecy::SecretString;
use serde_json::json;
use url::Url;

use super::common::{native, opaque};
use crate::format::merged;
use crate::services::*;
use crate::transport::HttpRequest;
use crate::url::{enc, join, AppriseUrl};
use crate::{BodyFormat, Message, Transport};

pub(crate) static INFO: ServiceInfo = ServiceInfo {
    id: "webexteams",
    name: "Cisco Webex Teams",
    schemas: &["wxteams", "webex"],
    docs_url: "https://appriseit.com/services/wxteams/",
    tier: 2,
    supports_markdown: true,
    supports_html: false,
    max_body_len: Some(1000),
    example: "wxteams://{token}",
};

const WEBHOOK_API: &str = "https://api.ciscospark.com/v1/webhooks/incoming/";
const BOT_API: &str = "https://webexapis.com/v1/messages";

pub(crate) struct WebexTeams {
    token: SecretString,
    /// Bot mode room ids; `None` in webhook mode.
    rooms: Option<Vec<String>>,
    pub(crate) webhook_base: Url,
    pub(crate) bot_base: Url,
}

fn webhook_token(t: &str) -> bool {
    (80..=160).contains(&t.len()) && t.chars().all(|c| c.is_ascii_alphanumeric())
}

impl WebexTeams {
    pub(crate) fn from_url(url: &str) -> Result<Self, ParseError> {
        let u = AppriseUrl::parse(url)?;
        let mut entries = u.path.clone();
        for v in u.get_list("to") {
            entries.extend(v.split('/').filter(|s| !s.is_empty()).map(str::to_string));
        }
        let host = u.get("token").unwrap_or(&u.host).to_string();
        let mode = u.get("mode").map(str::to_ascii_lowercase);
        let bot = match mode.as_deref() {
            Some(m) if "bot".starts_with(m) => true,
            Some(m) if "webhook".starts_with(m) => false,
            Some(_) => return Err(invalid("mode", "expected webhook or bot")),
            None => !entries.is_empty() || (!host.is_empty() && !webhook_token(&host)),
        };
        if bot {
            let tok = opaque(Some(&host), "access_token")?;
            let mut rooms = Vec::new();
            for r in entries {
                rooms.push(token(Some(&r), "room_id", 1..=256, |c| alnum_dash(c) || c == '=')?);
            }
            if rooms.is_empty() {
                return Err(ParseError::Missing("targets"));
            }
            Ok(Self {
                token: secret(tok),
                rooms: Some(rooms),
                webhook_base: fixed_base(WEBHOOK_API),
                bot_base: fixed_base(BOT_API),
            })
        } else {
            if host.is_empty() {
                return Err(ParseError::Missing("token"));
            }
            if !webhook_token(&host) {
                return Err(invalid("token", "expected an 80-160 character webhook token"));
            }
            Ok(Self {
                token: secret(host),
                rooms: None,
                webhook_base: fixed_base(WEBHOOK_API),
                bot_base: fixed_base(BOT_API),
            })
        }
    }
}

pub(crate) fn parse(url: &str) -> Result<Box<dyn Notifier>, ParseError> {
    Ok(Box::new(WebexTeams::from_url(url)?))
}

/// `https://api.ciscospark.com/v1/webhooks/incoming/{token}` (or webexapis.com).
pub(crate) fn parse_native(url: &str) -> Option<Result<Box<dyn Notifier>, ParseError>> {
    let (segs, q) = native(url, &["api.ciscospark.com", "webexapis.com"], &[])?;
    match segs.as_slice() {
        [v, a, b, tok]
            if v.len() >= 2
                && v.starts_with('v')
                && v[1..].chars().all(|c| c.is_ascii_digit())
                && a == "webhooks"
                && b == "incoming" =>
        {
            Some(parse(&format!("wxteams://{tok}/{q}")))
        }
        _ => None,
    }
}

#[async_trait]
impl Notifier for WebexTeams {
    fn service(&self) -> &'static ServiceInfo {
        &INFO
    }

    fn redacted_url(&self) -> String {
        match &self.rooms {
            None => format!("wxteams://{MASK}/?mode=webhook"),
            Some(rooms) => {
                format!("wxteams://{MASK}/{}/?mode=bot", rooms.iter().map(|r| enc(r)).collect::<Vec<_>>().join("/"))
            }
        }
    }

    fn target_hosts(&self) -> Vec<String> {
        match self.rooms {
            None => vec![display_host(&self.webhook_base)],
            Some(_) => vec![display_host(&self.bot_base)],
        }
    }

    async fn send(&self, transport: &Transport, message: &Message) -> Outcome {
        let Some(rooms) = &self.rooms else {
            let body = merged(message, BodyFormat::Markdown, Some(1000));
            let req = HttpRequest::post(join(&self.webhook_base, &[expose(&self.token)]))
                .json(json!({ "markdown": body }))
                .fixed(is_host(&self.webhook_base, "api.ciscospark.com"))
                .secret(expose(&self.token));
            return transport.send(req, |_| None).await;
        };
        let body = merged(message, BodyFormat::Markdown, Some(7439));
        let mut outcomes = Vec::new();
        for room in rooms {
            let req = HttpRequest::post(self.bot_base.clone())
                .json(json!({ "roomId": room, "markdown": body }))
                .bearer(expose(&self.token))
                .fixed(is_host(&self.bot_base, "webexapis.com"));
            outcomes.push(transport.send(req, |v| json_str(v, "id")).await);
        }
        combine(outcomes)
    }
}
