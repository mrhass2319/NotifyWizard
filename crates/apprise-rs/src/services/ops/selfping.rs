//! SelfPing. Ported from Apprise `selfping.py`.

use async_trait::async_trait;
use secrecy::SecretString;
use serde_json::json;
use url::Url;

use super::super::*;
use crate::format::merged;
use crate::transport::HttpRequest;
use crate::url::AppriseUrl;
use crate::{BodyFormat, Message, Transport};

pub(crate) static INFO: ServiceInfo = ServiceInfo {
    id: "selfping",
    name: "SelfPing",
    schemas: &["selfping"],
    docs_url: "https://appriseit.com/services/selfping/",
    tier: 2,
    supports_markdown: false,
    supports_html: false,
    max_body_len: Some(1600),
    example: "selfping://{apikey}",
};

const API: &str = "https://www.selfping.com/api/sms";
const HOST: &str = "www.selfping.com";

pub(crate) struct SelfPing {
    apikey: SecretString,
    pub(crate) base: Url,
}

impl SelfPing {
    pub(crate) fn from_url(url: &str) -> Result<Self, ParseError> {
        let u = AppriseUrl::parse(url)?;
        let key = u.get_any(&["key", "apikey"]).or(Some(&u.host));
        let key = token(key, "apikey", 22..=24, |c| c.is_ascii_alphanumeric())?;
        Ok(Self { apikey: secret(key), base: fixed_base(API) })
    }
}

pub(crate) fn parse(url: &str) -> Result<Box<dyn Notifier>, ParseError> {
    Ok(Box::new(SelfPing::from_url(url)?))
}

#[async_trait]
impl Notifier for SelfPing {
    fn service(&self) -> &'static ServiceInfo {
        &INFO
    }

    fn redacted_url(&self) -> String {
        format!("selfping://{MASK}/")
    }

    fn target_hosts(&self) -> Vec<String> {
        vec![display_host(&self.base)]
    }

    async fn send(&self, transport: &Transport, message: &Message) -> Outcome {
        let payload = json!({ "message": merged(message, BodyFormat::Text, INFO.max_body_len) });
        let req = HttpRequest::post(self.base.clone())
            .bearer(expose(&self.apikey))
            .json(payload)
            .fixed(is_host(&self.base, HOST));
        transport.send(req, |_| None).await
    }
}
