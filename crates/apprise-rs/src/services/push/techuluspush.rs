//! Techulus Push. Ported from Apprise `techuluspush.py`.

use async_trait::async_trait;
use secrecy::SecretString;
use serde_json::json;
use url::Url;

use super::common::*;
use crate::services::*;
use crate::transport::HttpRequest;
use crate::url::AppriseUrl;
use crate::{Message, Transport};

pub(crate) static INFO: ServiceInfo = ServiceInfo {
    id: "techuluspush",
    name: "Techulus Push",
    schemas: &["push"],
    docs_url: "https://github.com/caronc/apprise/wiki/Notify_techulus",
    tier: 2,
    supports_markdown: false,
    supports_html: false,
    max_body_len: Some(1000),
    example: "push://{apikey}",
};

const API: &str = "https://push.techulus.com/api/v1/notify";

pub(crate) struct TechulusPush {
    apikey: SecretString,
    pub(crate) base: Url,
}

impl TechulusPush {
    pub(crate) fn from_url(url: &str) -> Result<Self, ParseError> {
        let u = AppriseUrl::parse(url)?;
        let key = uuid_like(Some(&u.host), "apikey", true)?;
        Ok(Self { apikey: secret(key), base: fixed_base(API) })
    }
}

pub(crate) fn parse(url: &str) -> Result<Box<dyn Notifier>, ParseError> {
    Ok(Box::new(TechulusPush::from_url(url)?))
}

#[async_trait]
impl Notifier for TechulusPush {
    fn service(&self) -> &'static ServiceInfo {
        &INFO
    }

    fn redacted_url(&self) -> String {
        redacted("push", &[MASK], &[])
    }

    fn target_hosts(&self) -> Vec<String> {
        vec![display_host(&self.base)]
    }

    async fn send(&self, transport: &Transport, message: &Message) -> Outcome {
        let payload = json!({ "title": title(message, 250), "body": text(message, INFO.max_body_len) });
        let req = HttpRequest::post(self.base.clone())
            .header("x-api-key", expose(&self.apikey))
            .json(payload)
            .fixed(is_host(&self.base, "push.techulus.com"))
            .secret(expose(&self.apikey));
        transport.send(req, |_| None).await
    }
}
