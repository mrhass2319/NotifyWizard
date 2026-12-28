//! GroupMe bots. Ported from Apprise `groupme.py` (text path; image
//! attachments are not supported by this engine).

use async_trait::async_trait;
use secrecy::SecretString;
use serde_json::json;
use url::Url;

use super::common::opaque;
use crate::format::merged;
use crate::services::*;
use crate::transport::HttpRequest;
use crate::url::AppriseUrl;
use crate::{BodyFormat, Message, Transport};

pub(crate) static INFO: ServiceInfo = ServiceInfo {
    id: "groupme",
    name: "GroupMe",
    schemas: &["groupme"],
    docs_url: "https://appriseit.com/services/groupme/",
    tier: 2,
    supports_markdown: false,
    supports_html: false,
    max_body_len: Some(1000),
    example: "groupme://{bot_id}",
};

const API: &str = "https://api.groupme.com/v3/bots/post";

pub(crate) struct GroupMe {
    bot_id: SecretString,
    token: Option<SecretString>,
    pub(crate) base: Url,
}

impl GroupMe {
    pub(crate) fn from_url(url: &str) -> Result<Self, ParseError> {
        let u = AppriseUrl::parse(url)?;
        let bot_id = token(u.get("bot_id").or(Some(&u.host)), "bot_id", 1..=64, |c| c.is_ascii_alphanumeric())?;
        let tok =
            u.get("token").or(u.path.first().map(String::as_str)).map(|t| opaque(Some(t), "token")).transpose()?;
        Ok(Self { bot_id: secret(bot_id), token: tok.map(secret), base: fixed_base(API) })
    }
}

pub(crate) fn parse(url: &str) -> Result<Box<dyn Notifier>, ParseError> {
    Ok(Box::new(GroupMe::from_url(url)?))
}

#[async_trait]
impl Notifier for GroupMe {
    fn service(&self) -> &'static ServiceInfo {
        &INFO
    }

    fn redacted_url(&self) -> String {
        match self.token {
            Some(_) => format!("groupme://{MASK}/{MASK}/"),
            None => format!("groupme://{MASK}/"),
        }
    }

    fn target_hosts(&self) -> Vec<String> {
        vec![display_host(&self.base)]
    }

    async fn send(&self, transport: &Transport, message: &Message) -> Outcome {
        let payload = json!({
            "bot_id": expose(&self.bot_id),
            "text": merged(message, BodyFormat::Text, INFO.max_body_len),
        });
        let req = HttpRequest::post(self.base.clone())
            .json(payload)
            .fixed(is_host(&self.base, "api.groupme.com"))
            .secret(expose(&self.bot_id));
        transport.send(req, |_| None).await
    }
}
