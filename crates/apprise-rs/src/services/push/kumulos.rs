//! Kumulos. Ported from Apprise `kumulos.py`.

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
    id: "kumulos",
    name: "Kumulos",
    schemas: &["kumulos"],
    docs_url: "https://github.com/caronc/apprise/wiki/Notify_kumulos",
    tier: 2,
    supports_markdown: false,
    supports_html: false,
    max_body_len: Some(240),
    example: "kumulos://{apikey}/{serverkey}",
};

const API: &str = "https://messages.kumulos.com/v2/notifications";

pub(crate) struct Kumulos {
    apikey: SecretString,
    serverkey: SecretString,
    pub(crate) base: Url,
}

impl Kumulos {
    pub(crate) fn from_url(url: &str) -> Result<Self, ParseError> {
        let u = AppriseUrl::parse(url)?;
        let apikey = uuid_like(Some(&u.host), "apikey", true)?;
        let serverkey =
            token(u.path.first().map(String::as_str), "serverkey", 36..=36, |c| c.is_ascii_alphanumeric() || c == '+')?;
        Ok(Self { apikey: secret(apikey), serverkey: secret(serverkey), base: fixed_base(API) })
    }
}

pub(crate) fn parse(url: &str) -> Result<Box<dyn Notifier>, ParseError> {
    Ok(Box::new(Kumulos::from_url(url)?))
}

#[async_trait]
impl Notifier for Kumulos {
    fn service(&self) -> &'static ServiceInfo {
        &INFO
    }

    fn redacted_url(&self) -> String {
        redacted("kumulos", &[MASK, MASK], &[])
    }

    fn target_hosts(&self) -> Vec<String> {
        vec![display_host(&self.base)]
    }

    async fn send(&self, transport: &Transport, message: &Message) -> Outcome {
        let payload = json!({
            "target": { "broadcast": true },
            "content": { "title": title(message, 64), "message": text(message, INFO.max_body_len) },
        });
        let req = HttpRequest::post(self.base.clone())
            .header("Accept", "application/json")
            .json(payload)
            .basic(expose(&self.apikey), Some(expose(&self.serverkey)))
            .secret(expose(&self.apikey))
            .fixed(is_host(&self.base, "messages.kumulos.com"));
        transport.send(req, |_| None).await
    }
}
