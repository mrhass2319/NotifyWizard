//! Lark (Larksuite) bot webhooks. Ported from Apprise `lark.py`; also backs
//! Feishu (`feishu.py`), which shares the payload format.

use async_trait::async_trait;
use secrecy::SecretString;
use serde_json::json;
use url::Url;

use super::common::{native, send_checked};
use crate::format::{body_as, title_text};
use crate::services::*;
use crate::transport::HttpRequest;
use crate::url::{join, AppriseUrl};
use crate::{BodyFormat, Message, NotifyType, Transport};

pub(crate) static INFO: ServiceInfo = ServiceInfo {
    id: "lark",
    name: "Lark (Feishu)",
    schemas: &["lark"],
    docs_url: "https://appriseit.com/services/lark/",
    tier: 2,
    supports_markdown: true,
    supports_html: false,
    max_body_len: Some(19985),
    example: "lark://{token}",
};

pub(crate) struct Variant {
    pub info: &'static ServiceInfo,
    pub api: &'static str,
    pub host: &'static str,
    pub trailing_slash: bool,
    pub separator: &'static str,
    pub token_ok: fn(char) -> bool,
}

static LARK: Variant = Variant {
    info: &INFO,
    api: "https://open.larksuite.com/open-apis/bot/v2/hook/",
    host: "open.larksuite.com",
    trailing_slash: false,
    separator: "\n",
    token_ok: |c| c.is_ascii_alphanumeric() || c == '-',
};

pub(crate) struct Lark {
    v: &'static Variant,
    token: SecretString,
    pub(crate) base: Url,
}

impl Lark {
    pub(crate) fn with_variant(url: &str, v: &'static Variant) -> Result<Self, ParseError> {
        let u = AppriseUrl::parse(url)?;
        let tok = token(u.get("token").or(Some(&u.host)), "token", 1..=128, v.token_ok)?;
        Ok(Self { v, token: secret(tok), base: fixed_base(v.api) })
    }

    pub(crate) fn from_url(url: &str) -> Result<Self, ParseError> {
        Self::with_variant(url, &LARK)
    }
}

pub(crate) fn parse(url: &str) -> Result<Box<dyn Notifier>, ParseError> {
    Ok(Box::new(Lark::from_url(url)?))
}

/// `https://open.larksuite.com/open-apis/bot/v2/hook/{token}`.
pub(crate) fn parse_native(url: &str) -> Option<Result<Box<dyn Notifier>, ParseError>> {
    let (segs, q) = native(url, &["open.larksuite.com"], &["open-apis", "bot", "v2", "hook"])?;
    match segs.as_slice() {
        [tok] if q.is_empty() && url.starts_with("https://") => Some(parse(&format!("lark://{tok}"))),
        _ => None,
    }
}

fn card_color(t: NotifyType) -> &'static str {
    match t {
        NotifyType::Info => "blue",
        NotifyType::Success => "green",
        NotifyType::Warning => "orange",
        NotifyType::Failure => "red",
    }
}

#[async_trait]
impl Notifier for Lark {
    fn service(&self) -> &'static ServiceInfo {
        self.v.info
    }

    fn redacted_url(&self) -> String {
        format!("{}://{MASK}/", self.v.info.schemas[0])
    }

    fn target_hosts(&self) -> Vec<String> {
        vec![display_host(&self.base)]
    }

    async fn send(&self, transport: &Transport, message: &Message) -> Outcome {
        let title = title_text(message);
        let max = self.v.info.max_body_len;
        let payload = if message.format == BodyFormat::Markdown {
            json!({
                "msg_type": "interactive",
                "card": {
                    "config": { "wide_screen_mode": true },
                    "header": {
                        "title": { "tag": "plain_text", "content": if title.is_empty() { APP_ID } else { &title } },
                        "template": card_color(message.notify_type),
                    },
                    "elements": [{
                        "tag": "div",
                        "text": { "tag": "lark_md", "content": body_as(message, BodyFormat::Markdown, max) },
                    }],
                },
            })
        } else {
            let body = body_as(message, BodyFormat::Text, max);
            let text = if title.is_empty() { body } else { format!("{title}{}{body}", self.v.separator) };
            json!({ "msg_type": "text", "content": { "text": text } })
        };
        let mut url = join(&self.base, &[expose(&self.token)]);
        if self.v.trailing_slash {
            url.set_path(&format!("{}/", url.path()));
        }
        let req =
            HttpRequest::post(url).json(payload).fixed(is_host(&self.base, self.v.host)).secret(expose(&self.token));
        send_checked(transport, req, |v| match v.get("code").and_then(serde_json::Value::as_i64) {
            Some(c) if c != 0 => Err("provider rejected notification"),
            _ => Ok(None),
        })
        .await
    }
}
