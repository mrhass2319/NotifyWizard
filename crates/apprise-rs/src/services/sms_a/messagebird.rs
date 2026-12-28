//! MessageBird. Ported from Apprise `messagebird.py`.

use async_trait::async_trait;
use secrecy::SecretString;
use url::Url;

use super::common::{phone, phones, sms_body};
use crate::services::*;
use crate::transport::HttpRequest;
use crate::url::AppriseUrl;
use crate::{Message, Transport};

pub(crate) static INFO: ServiceInfo = ServiceInfo {
    id: "messagebird",
    name: "MessageBird",
    schemas: &["msgbird"],
    docs_url: "https://appriseit.com/services/messagebird/",
    tier: 2,
    supports_markdown: false,
    supports_html: false,
    max_body_len: Some(160),
    example: "msgbird://{apikey}/{from_phone}/{phone}",
};

const API: &str = "https://rest.messagebird.com/messages";

pub(crate) struct MessageBird {
    apikey: SecretString,
    source: String,
    targets: Vec<String>,
    pub(crate) base: Url,
}

impl MessageBird {
    pub(crate) fn from_url(url: &str) -> Result<Self, ParseError> {
        let u = AppriseUrl::parse(url)?;
        let apikey = token(Some(&u.host), "apikey", 25..=25, |c| c.is_ascii_alphanumeric())?;
        let mut entries = u.path.clone();
        let first = (!entries.is_empty()).then(|| entries.remove(0));
        let source = phone(u.get("from").or(first.as_deref()).ok_or(ParseError::Missing("source"))?)?;
        let mut targets = phones(entries.into_iter().chain(u.get_list("to")))?;
        if targets.is_empty() {
            targets.push(source.clone());
        }
        Ok(Self { apikey: secret(apikey), source, targets, base: fixed_base(API) })
    }
}

pub(crate) fn parse(url: &str) -> Result<Box<dyn Notifier>, ParseError> {
    Ok(Box::new(MessageBird::from_url(url)?))
}

#[async_trait]
impl Notifier for MessageBird {
    fn service(&self) -> &'static ServiceInfo {
        &INFO
    }

    fn redacted_url(&self) -> String {
        format!("msgbird://{MASK}/{}/{}", self.source, self.targets.join("/"))
    }

    fn target_hosts(&self) -> Vec<String> {
        vec![display_host(&self.base)]
    }

    async fn send(&self, transport: &Transport, message: &Message) -> Outcome {
        let body = sms_body(message, INFO.max_body_len);
        let fixed = is_host(&self.base, "rest.messagebird.com");
        let mut outcomes = Vec::new();
        for target in &self.targets {
            let form = vec![
                ("originator".to_string(), format!("+{}", self.source)),
                ("recipients".to_string(), format!("+{target}")),
                ("body".to_string(), body.clone()),
            ];
            let req = HttpRequest::post(self.base.clone())
                .header("Authorization", format!("AccessKey {}", expose(&self.apikey)))
                .secret(expose(&self.apikey))
                .fixed(fixed)
                .form(form);
            outcomes.push(transport.send(req, |v| json_str(v, "id")).await);
        }
        combine(outcomes)
    }
}
