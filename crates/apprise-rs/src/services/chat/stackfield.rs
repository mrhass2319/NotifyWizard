//! Stackfield webhooks. Ported from Apprise `stackfield.py`.

use async_trait::async_trait;
use secrecy::SecretString;
use serde_json::json;
use url::Url;

use super::common::native;
use crate::format::merged;
use crate::services::*;
use crate::transport::HttpRequest;
use crate::url::{join, AppriseUrl};
use crate::{BodyFormat, Message, Transport};

pub(crate) static INFO: ServiceInfo = ServiceInfo {
    id: "stackfield",
    name: "Stackfield",
    schemas: &["stackfield"],
    docs_url: "https://appriseit.com/services/stackfield/",
    tier: 2,
    supports_markdown: false,
    supports_html: false,
    max_body_len: Some(4000),
    example: "stackfield://{token}",
};

const API: &str = "https://www.stackfield.com/apiwh/";

pub(crate) struct Stackfield {
    token: SecretString,
    pub(crate) base: Url,
}

/// Lowercase-insensitive UUID (`8-4-4-4-12` hex).
pub(super) fn is_uuid(s: &str) -> bool {
    let parts: Vec<&str> = s.split('-').collect();
    parts.len() == 5
        && parts.iter().zip([8, 4, 4, 4, 12]).all(|(p, n)| p.len() == n && p.chars().all(|c| c.is_ascii_hexdigit()))
}

impl Stackfield {
    pub(crate) fn from_url(url: &str) -> Result<Self, ParseError> {
        let u = AppriseUrl::parse(url)?;
        let tok = u.get("token").unwrap_or(&u.host).trim();
        if tok.is_empty() {
            return Err(ParseError::Missing("token"));
        }
        if !is_uuid(tok) {
            return Err(invalid("token", "expected a UUID webhook token"));
        }
        Ok(Self { token: secret(tok), base: fixed_base(API) })
    }
}

pub(crate) fn parse(url: &str) -> Result<Box<dyn Notifier>, ParseError> {
    Ok(Box::new(Stackfield::from_url(url)?))
}

/// `https://www.stackfield.com/apiwh/{token}`.
pub(crate) fn parse_native(url: &str) -> Option<Result<Box<dyn Notifier>, ParseError>> {
    let (segs, q) = native(url, &["www.stackfield.com", "stackfield.com"], &["apiwh"])?;
    match segs.as_slice() {
        [tok] if is_uuid(tok) => Some(parse(&format!("stackfield://{tok}/{q}"))),
        _ => None,
    }
}

#[async_trait]
impl Notifier for Stackfield {
    fn service(&self) -> &'static ServiceInfo {
        &INFO
    }

    fn redacted_url(&self) -> String {
        format!("stackfield://{MASK}/")
    }

    fn target_hosts(&self) -> Vec<String> {
        vec![display_host(&self.base)]
    }

    async fn send(&self, transport: &Transport, message: &Message) -> Outcome {
        let payload = json!({ "Title": merged(message, BodyFormat::Text, INFO.max_body_len) });
        let req = HttpRequest::post(join(&self.base, &[expose(&self.token)]))
            .json(payload)
            .fixed(is_host(&self.base, "www.stackfield.com"))
            .secret(expose(&self.token));
        transport.send(req, |_| None).await
    }
}
