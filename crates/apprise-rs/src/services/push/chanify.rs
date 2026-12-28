//! Chanify. Ported from Apprise `chanify.py`.

use async_trait::async_trait;
use secrecy::SecretString;
use url::Url;

use super::common::*;
use crate::format::merged;
use crate::services::*;
use crate::transport::HttpRequest;
use crate::url::{join, AppriseUrl};
use crate::{BodyFormat, Message, Transport};

pub(crate) static INFO: ServiceInfo = ServiceInfo {
    id: "chanify",
    name: "Chanify",
    schemas: &["chanify"],
    docs_url: "https://github.com/caronc/apprise/wiki/Notify_chanify",
    tier: 2,
    supports_markdown: false,
    supports_html: false,
    max_body_len: None,
    example: "chanify://{token}",
};

const API: &str = "https://api.chanify.net/v1/sender/";

pub(crate) struct Chanify {
    token: SecretString,
    pub(crate) base: Url,
}

impl Chanify {
    pub(crate) fn from_url(url: &str) -> Result<Self, ParseError> {
        let u = AppriseUrl::parse(url)?;
        let tok = token(arg_or_host(&u, &["token"]), "token", 1..=512, |c| alnum_dash(c) || c == '.')?;
        Ok(Self { token: secret(tok), base: fixed_base(API) })
    }
}

pub(crate) fn parse(url: &str) -> Result<Box<dyn Notifier>, ParseError> {
    Ok(Box::new(Chanify::from_url(url)?))
}

#[async_trait]
impl Notifier for Chanify {
    fn service(&self) -> &'static ServiceInfo {
        &INFO
    }

    fn redacted_url(&self) -> String {
        redacted("chanify", &[MASK], &[])
    }

    fn target_hosts(&self) -> Vec<String> {
        vec![display_host(&self.base)]
    }

    async fn send(&self, transport: &Transport, message: &Message) -> Outcome {
        let mut url = join(&self.base, &[expose(&self.token)]);
        url.set_path(&format!("{}/", url.path()));
        let req = HttpRequest::post(url)
            .form(vec![("text".into(), merged(message, BodyFormat::Text, None))])
            .fixed(is_host(&self.base, "api.chanify.net"))
            .secret(expose(&self.token));
        transport.send(req, |_| None).await
    }
}
