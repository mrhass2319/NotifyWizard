//! Spike.sh. Ported from Apprise `spike.py`.

use async_trait::async_trait;
use secrecy::SecretString;
use serde_json::json;
use url::Url;

use super::super::*;
use crate::format::{body_as, title_text};
use crate::transport::HttpRequest;
use crate::url::{join, AppriseUrl};
use crate::{BodyFormat, Message, Transport};

pub(crate) static INFO: ServiceInfo = ServiceInfo {
    id: "spike",
    name: "Spike.sh",
    schemas: &["spike"],
    docs_url: "https://appriseit.com/services/spike/",
    tier: 2,
    supports_markdown: false,
    supports_html: false,
    max_body_len: None,
    example: "spike://{integration_key}",
};

const API: &str = "https://api.spike.sh/v1/alerts/";
const HOST: &str = "api.spike.sh";

pub(crate) struct Spike {
    token: SecretString,
    pub(crate) base: Url,
}

impl Spike {
    pub(crate) fn from_url(url: &str) -> Result<Self, ParseError> {
        let u = AppriseUrl::parse(url)?;
        let tok = token(u.get("token").or(Some(&u.host)), "token", 32..=32, |c| c.is_ascii_alphanumeric())?;
        Ok(Self { token: secret(tok), base: fixed_base(API) })
    }
}

pub(crate) fn parse(url: &str) -> Result<Box<dyn Notifier>, ParseError> {
    Ok(Box::new(Spike::from_url(url)?))
}

pub(crate) fn parse_native(url: &str) -> Option<Result<Box<dyn Notifier>, ParseError>> {
    let rest = url.get(..API.len()).filter(|p| p.eq_ignore_ascii_case(API)).map(|_| &url[API.len()..])?;
    let tok = rest.trim_end_matches('/');
    if tok.len() != 32 || !tok.chars().all(|c| c.is_ascii_alphanumeric()) {
        return None;
    }
    Some(parse(&format!("spike://{tok}")))
}

#[async_trait]
impl Notifier for Spike {
    fn service(&self) -> &'static ServiceInfo {
        &INFO
    }

    fn redacted_url(&self) -> String {
        format!("spike://{MASK}/")
    }

    fn target_hosts(&self) -> Vec<String> {
        vec![display_host(&self.base)]
    }

    async fn send(&self, transport: &Transport, message: &Message) -> Outcome {
        let title = title_text(message);
        let body = body_as(message, BodyFormat::Text, None);
        let payload = json!({
            "message": if title.is_empty() { body.clone() } else { title },
            "description": body,
        });
        let tok = expose(&self.token);
        let req =
            HttpRequest::post(join(&self.base, &[tok])).json(payload).fixed(is_host(&self.base, HOST)).secret(tok);
        transport.send(req, |_| None).await
    }
}
