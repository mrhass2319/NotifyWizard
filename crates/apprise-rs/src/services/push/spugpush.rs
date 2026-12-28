//! SpugPush. Ported from Apprise `spugpush.py`.

use async_trait::async_trait;
use secrecy::SecretString;
use serde_json::json;
use url::Url;

use super::common::*;
use crate::format::title_text;
use crate::services::*;
use crate::transport::HttpRequest;
use crate::url::{join, AppriseUrl};
use crate::{Message, Transport};

pub(crate) static INFO: ServiceInfo = ServiceInfo {
    id: "spugpush",
    name: "SpugPush",
    schemas: &["spugpush"],
    docs_url: "https://github.com/caronc/apprise/wiki/Notify_spugpush",
    tier: 2,
    supports_markdown: false,
    supports_html: false,
    max_body_len: None,
    example: "spugpush://{token}",
};

const API: &str = "https://push.spug.dev/send/";

pub(crate) struct SpugPush {
    token: SecretString,
    pub(crate) base: Url,
}

impl SpugPush {
    pub(crate) fn from_url(url: &str) -> Result<Self, ParseError> {
        let u = AppriseUrl::parse(url)?;
        let tok = token(arg_or_host(&u, &["token"]), "token", 32..=64, alnum_dash)?;
        Ok(Self { token: secret(tok), base: fixed_base(API) })
    }
}

pub(crate) fn parse(url: &str) -> Result<Box<dyn Notifier>, ParseError> {
    Ok(Box::new(SpugPush::from_url(url)?))
}

/// `https://push.spug.dev/send/{token}`
pub(crate) fn parse_native(url: &str) -> Option<Result<Box<dyn Notifier>, ParseError>> {
    let (_, rest) = native(url, &["push.spug.dev"], &["send"], false)?;
    match rest.as_slice() {
        [tok] => Some(parse(&format!("spugpush://{tok}"))),
        _ => None,
    }
}

#[async_trait]
impl Notifier for SpugPush {
    fn service(&self) -> &'static ServiceInfo {
        &INFO
    }

    fn redacted_url(&self) -> String {
        redacted("spugpush", &[MASK], &[])
    }

    fn target_hosts(&self) -> Vec<String> {
        vec![display_host(&self.base)]
    }

    async fn send(&self, transport: &Transport, message: &Message) -> Outcome {
        let body = text(message, None);
        let t = title_text(message);
        let payload = json!({ "title": if t.is_empty() { body.clone() } else { t }, "content": body });
        let req = HttpRequest::post(join(&self.base, &[expose(&self.token)]))
            .json(payload)
            .fixed(is_host(&self.base, "push.spug.dev"))
            .secret(expose(&self.token));
        transport.send(req, |_| None).await
    }
}
