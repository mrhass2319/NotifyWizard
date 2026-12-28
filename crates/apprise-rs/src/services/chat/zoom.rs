//! Zoom Team Chat incoming webhooks. Ported from Apprise `zoom.py`.

use async_trait::async_trait;
use secrecy::SecretString;
use serde_json::json;
use url::Url;

use super::common::{native, opaque};
use crate::format::{body_as, title_text, truncate};
use crate::services::*;
use crate::transport::HttpRequest;
use crate::url::{join, AppriseUrl};
use crate::{BodyFormat, Message, Transport};

pub(crate) static INFO: ServiceInfo = ServiceInfo {
    id: "zoom",
    name: "Zoom",
    schemas: &["zoom"],
    docs_url: "https://appriseit.com/services/zoom/",
    tier: 2,
    supports_markdown: false,
    supports_html: false,
    max_body_len: Some(4000),
    example: "zoom://{webhook_id}/{token}",
};

const API: &str = "https://inbots.zoom.us/incoming/hook/";

pub(crate) struct Zoom {
    webhook_id: SecretString,
    token: SecretString,
    full: bool,
    pub(crate) base: Url,
}

impl Zoom {
    pub(crate) fn from_url(url: &str) -> Result<Self, ParseError> {
        let u = AppriseUrl::parse(url)?;
        let id = token(Some(&u.host), "webhook_id", 1..=128, alnum_dash)?;
        let tok = opaque(u.get("token").or(u.path.first().map(String::as_str)), "token")?;
        let full = match u.get("mode").map(str::to_ascii_lowercase).as_deref() {
            None => true,
            Some(m) if "full".starts_with(m) => true,
            Some(m) if "simple".starts_with(m) => false,
            Some(_) => return Err(invalid("mode", "expected simple or full")),
        };
        Ok(Self { webhook_id: secret(id), token: secret(tok), full, base: fixed_base(API) })
    }
}

pub(crate) fn parse(url: &str) -> Result<Box<dyn Notifier>, ParseError> {
    Ok(Box::new(Zoom::from_url(url)?))
}

/// `https://inbots.zoom.us/incoming/hook/{webhook_id}?token=...`.
pub(crate) fn parse_native(url: &str) -> Option<Result<Box<dyn Notifier>, ParseError>> {
    let (segs, q) = native(url, &["inbots.zoom.us"], &["incoming", "hook"])?;
    match segs.as_slice() {
        [id] => Some(parse(&format!("zoom://{id}/{q}"))),
        _ => None,
    }
}

#[async_trait]
impl Notifier for Zoom {
    fn service(&self) -> &'static ServiceInfo {
        &INFO
    }

    fn redacted_url(&self) -> String {
        format!("zoom://{MASK}/{MASK}/?mode={}", if self.full { "full" } else { "simple" })
    }

    fn target_hosts(&self) -> Vec<String> {
        vec![display_host(&self.base)]
    }

    async fn send(&self, transport: &Transport, message: &Message) -> Outcome {
        let title = truncate(&title_text(message), 250);
        let body = body_as(message, BodyFormat::Text, INFO.max_body_len);
        let mut url = join(&self.base, &[expose(&self.webhook_id)]);
        let req = if self.full {
            url.query_pairs_mut().append_pair("format", "full");
            let mut content = json!({ "body": [{ "type": "message", "text": body }] });
            if !title.is_empty() {
                content["head"] = json!({ "text": title });
            }
            HttpRequest::post(url).json(json!({ "content": content }))
        } else {
            let text = if title.is_empty() { body } else { format!("{title}: {body}") };
            HttpRequest::post(url).raw("text/plain; charset=utf-8", text.into_bytes())
        };
        let req = req
            .header("Authorization", expose(&self.token))
            .fixed(is_host(&self.base, "inbots.zoom.us"))
            .secret(expose(&self.token))
            .secret(expose(&self.webhook_id));
        transport.send(req, |_| None).await
    }
}
