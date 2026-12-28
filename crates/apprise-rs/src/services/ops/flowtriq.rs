//! Flowtriq. Ported from Apprise `flowtriq.py`.

use async_trait::async_trait;
use secrecy::SecretString;
use serde_json::json;
use url::Url;

use super::super::*;
use super::common::secret_token;
use crate::format::{body_as, title_text, truncate};
use crate::transport::HttpRequest;
use crate::url::AppriseUrl;
use crate::{BodyFormat, Message, NotifyType, Transport};

pub(crate) static INFO: ServiceInfo = ServiceInfo {
    id: "flowtriq",
    name: "Flowtriq",
    schemas: &["flowtriq", "flowtriqs"],
    docs_url: "https://appriseit.com/services/flowtriq/",
    tier: 2,
    supports_markdown: false,
    supports_html: false,
    max_body_len: None,
    example: "flowtriqs://{apikey}@{host}/{path}/",
};

pub(crate) struct Flowtriq {
    apikey: SecretString,
    secure: bool,
    pub(crate) base: Url,
}

impl Flowtriq {
    pub(crate) fn from_url(url: &str) -> Result<Self, ParseError> {
        let u = AppriseUrl::parse(url)?;
        let secure = u.schema == "flowtriqs";
        let key = secret_token(u.user.as_deref(), "apikey", 1..=256)?;
        if u.path.is_empty() {
            return Err(ParseError::Missing("webhook_path"));
        }
        Ok(Self { apikey: secret(key), secure, base: u.base_url(secure, &u.path)? })
    }
}

pub(crate) fn parse(url: &str) -> Result<Box<dyn Notifier>, ParseError> {
    Ok(Box::new(Flowtriq::from_url(url)?))
}

fn severity(t: NotifyType) -> &'static str {
    match t {
        NotifyType::Failure => "critical",
        other => type_str(other),
    }
}

#[async_trait]
impl Notifier for Flowtriq {
    fn service(&self) -> &'static ServiceInfo {
        &INFO
    }

    fn redacted_url(&self) -> String {
        let schema = if self.secure { "flowtriqs" } else { "flowtriq" };
        format!("{schema}://{MASK}@{}{}/", display_host(&self.base), display_path(&self.base))
    }

    fn target_hosts(&self) -> Vec<String> {
        vec![display_host(&self.base)]
    }

    async fn send(&self, transport: &Transport, message: &Message) -> Outcome {
        let payload = json!({
            "title": truncate(&title_text(message), 250),
            "body": body_as(message, BodyFormat::Text, None),
            "severity": severity(message.notify_type),
            "type": type_str(message.notify_type),
            "source": "apprise",
        });
        let key = expose(&self.apikey);
        let req = HttpRequest::post(self.base.clone()).header("X-API-Key", key).secret(key).json(payload);
        transport.send(req, |_| None).await
    }
}
