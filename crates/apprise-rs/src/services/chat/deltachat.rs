//! Delta Chat (chat-over-email). Ported from Apprise `deltachat.py`, which
//! reuses the email plugin with a `Chat: <excerpt>` subject and text body.
//! The optional `Chat-Version` header is not emitted (the shared SMTP
//! transport has no custom header hook); Delta Chat still shows the message.

use async_trait::async_trait;

use crate::format::merged;
use crate::services::email::Email;
use crate::services::*;
use crate::url::split_schema;
use crate::{BodyFormat, Message, Transport};

pub(crate) static INFO: ServiceInfo = ServiceInfo {
    id: "deltachat",
    name: "Delta Chat",
    schemas: &["deltachat", "deltachats"],
    docs_url: "https://appriseit.com/services/deltachat/",
    tier: 2,
    supports_markdown: false,
    supports_html: false,
    max_body_len: None,
    example: "deltachats://{user}:{password}@{domain}?to={email}",
};

const SUBJECT_EXCERPT_LEN: usize = 50;

pub(crate) struct DeltaChat {
    email: Email,
    secure: bool,
}

impl DeltaChat {
    pub(crate) fn from_url(url: &str) -> Result<Self, ParseError> {
        let (schema, rest) = split_schema(url)?;
        let secure = match schema.as_str() {
            "deltachats" => true,
            "deltachat" => false,
            _ => return Err(ParseError::UnsupportedSchema(schema)),
        };
        let email = Email::from_url(&format!("{}://{rest}", if secure { "mailtos" } else { "mailto" }))?;
        Ok(Self { email, secure })
    }
}

pub(crate) fn parse(url: &str) -> Result<Box<dyn Notifier>, ParseError> {
    Ok(Box::new(DeltaChat::from_url(url)?))
}

fn subject(body: &str) -> String {
    let excerpt = body.split_whitespace().collect::<Vec<_>>().join(" ");
    if excerpt.is_empty() {
        return "Chat:".into();
    }
    if excerpt.chars().count() > SUBJECT_EXCERPT_LEN {
        let cut: String = excerpt.chars().take(SUBJECT_EXCERPT_LEN).collect();
        format!("Chat: {cut}...")
    } else {
        format!("Chat: {excerpt}")
    }
}

#[async_trait]
impl Notifier for DeltaChat {
    fn service(&self) -> &'static ServiceInfo {
        &INFO
    }

    fn redacted_url(&self) -> String {
        let red = self.email.redacted_url();
        let rest = red.split_once("://").map(|(_, r)| r).unwrap_or_default();
        format!("{}://{rest}", if self.secure { "deltachats" } else { "deltachat" })
    }

    fn target_hosts(&self) -> Vec<String> {
        self.email.target_hosts()
    }

    async fn send(&self, transport: &Transport, message: &Message) -> Outcome {
        let body = merged(message, BodyFormat::Text, None);
        let msg = Message {
            title: subject(&body),
            body,
            format: BodyFormat::Text,
            notify_type: message.notify_type,
            ..Default::default()
        };
        self.email.send(transport, &msg).await
    }
}
