//! Google Chat incoming webhooks. Ported from Apprise `google_chat.py`.

use async_trait::async_trait;
use secrecy::SecretString;
use serde_json::json;
use url::Url;

use super::*;
use crate::format::merged;
use crate::transport::HttpRequest;
use crate::url::{join, AppriseUrl};
use crate::{BodyFormat, Message, Transport};

pub(crate) static INFO: ServiceInfo = ServiceInfo {
    id: "gchat",
    name: "Google Chat",
    schemas: &["gchat"],
    docs_url: "https://appriseit.com/services/googlechat/",
    tier: 1,
    supports_markdown: true,
    supports_html: false,
    max_body_len: Some(4000),
    example: "gchat://{workspace}/{webhook_key}/{webhook_token}",
};

const API: &str = "https://chat.googleapis.com/v1/spaces";

pub(crate) struct GoogleChat {
    workspace: String,
    key: SecretString,
    token: SecretString,
    thread: Option<String>,
    pub(crate) base: Url,
}

fn tok_char(c: char) -> bool {
    alnum_dash(c) || c == '='
}

impl GoogleChat {
    pub(crate) fn from_url(url: &str) -> Result<Self, ParseError> {
        let u = AppriseUrl::parse(url)?;
        let workspace = token(u.get("workspace").or(Some(&u.host)), "workspace", 1..=64, alnum_dash)?;
        let key = token(u.get("key").or(u.path.first().map(String::as_str)), "webhook_key", 1..=128, tok_char)?;
        let tok = token(u.get("token").or(u.path.get(1).map(String::as_str)), "webhook_token", 1..=256, tok_char)?;
        let thread = u.get_any(&["thread", "threadkey"]).or(u.path.get(2).map(String::as_str));
        let thread = thread.map(|t| token(Some(t), "thread", 1..=128, |c| alnum_dash(c) || c == '.')).transpose()?;
        Ok(Self { workspace, key: secret(key), token: secret(tok), thread, base: fixed_base(API) })
    }
}

pub(crate) fn parse(url: &str) -> Result<Box<dyn Notifier>, ParseError> {
    Ok(Box::new(GoogleChat::from_url(url)?))
}

/// `https://chat.googleapis.com/v1/spaces/{ws}/messages?key=..&token=..`.
pub(crate) fn parse_native(url: &str) -> Option<Result<Box<dyn Notifier>, ParseError>> {
    let rest = url.strip_prefix("https://chat.googleapis.com/v1/spaces/")?;
    let (path, query) = rest.split_once('?')?;
    let ws = path.strip_suffix("/messages")?;
    let query = query.replace("threadKey=", "thread=");
    Some(parse(&format!("gchat://{ws}/?{query}")))
}

#[async_trait]
impl Notifier for GoogleChat {
    fn service(&self) -> &'static ServiceInfo {
        &INFO
    }

    fn redacted_url(&self) -> String {
        let thread = self.thread.as_deref().map(|t| format!("{t}/")).unwrap_or_default();
        format!("gchat://{}/{MASK}/{MASK}/{thread}", self.workspace)
    }

    fn target_hosts(&self) -> Vec<String> {
        vec![display_host(&self.base)]
    }

    async fn send(&self, transport: &Transport, message: &Message) -> Outcome {
        let mut url = join(&self.base, &[&self.workspace, "messages"]);
        url.query_pairs_mut().append_pair("key", expose(&self.key)).append_pair("token", expose(&self.token));
        if let Some(t) = &self.thread {
            url.query_pairs_mut()
                .append_pair("threadKey", t)
                .append_pair("messageReplyOption", "REPLY_MESSAGE_FALLBACK_TO_NEW_THREAD");
        }
        let payload = json!({ "text": merged(message, BodyFormat::Markdown, INFO.max_body_len) });
        let req = HttpRequest::post(url)
            .json(payload)
            .fixed(is_host(&self.base, "chat.googleapis.com"))
            .secret(expose(&self.key))
            .secret(expose(&self.token));
        transport.send(req, |v| json_str(v, "name")).await
    }
}
