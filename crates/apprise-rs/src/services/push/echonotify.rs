//! EchoNotify. Ported from Apprise `echonotify.py`.

use async_trait::async_trait;
use hmac::{Hmac, KeyInit as _, Mac};
use secrecy::SecretString;
use serde_json::json;
use sha2::Sha256;
use url::Url;

use super::common::*;
use crate::format::title_text;
use crate::services::*;
use crate::transport::HttpRequest;
use crate::url::{join, AppriseUrl};
use crate::{Message, Transport};

pub(crate) static INFO: ServiceInfo = ServiceInfo {
    id: "echonotify",
    name: "EchoNotify",
    schemas: &["echonotify"],
    docs_url: "https://github.com/caronc/apprise/wiki/Notify_echonotify",
    tier: 2,
    supports_markdown: false,
    supports_html: false,
    max_body_len: Some(4000),
    example: "echonotify://{push_id}",
};

const API: &str = "https://echo.dorimu.cn/push/";

pub(crate) struct EchoNotify {
    push_id: SecretString,
    signing_key: Option<SecretString>,
    pub(crate) base: Url,
}

impl EchoNotify {
    pub(crate) fn from_url(url: &str) -> Result<Self, ParseError> {
        let u = AppriseUrl::parse(url)?;
        if u.user.is_some() || u.port.is_some() || !u.path.is_empty() {
            return Err(ParseError::InvalidUrl("expected echonotify://{push_id}".into()));
        }
        let push_id = token(Some(&u.host), "push_id", 1..=128, alnum_dash)?;
        let signing_key = u.get("secret").map(|s| token(Some(s), "secret", 64..=64, is_hex)).transpose()?;
        Ok(Self { push_id: secret(push_id), signing_key: signing_key.map(secret), base: fixed_base(API) })
    }
}

pub(crate) fn parse(url: &str) -> Result<Box<dyn Notifier>, ParseError> {
    Ok(Box::new(EchoNotify::from_url(url)?))
}

#[async_trait]
impl Notifier for EchoNotify {
    fn service(&self) -> &'static ServiceInfo {
        &INFO
    }

    fn redacted_url(&self) -> String {
        let s = if self.signing_key.is_some() { MASK } else { "" };
        redacted("echonotify", &[MASK], &[("secret", s.into())])
    }

    fn target_hosts(&self) -> Vec<String> {
        vec![display_host(&self.base)]
    }

    async fn send(&self, transport: &Transport, message: &Message) -> Outcome {
        let t = crate::format::truncate(title_text(message).trim(), 120);
        let body = text(message, INFO.max_body_len);
        let content = if body.trim().is_empty() { t.clone() } else { body };
        if content.is_empty() {
            return Outcome::Rejected { reason: "nothing to send".into() };
        }
        let data = json!({ "title": if t.is_empty() { APP_ID.to_string() } else { t }, "content": content })
            .to_string()
            .into_bytes();
        let mut req = HttpRequest::post(join(&self.base, &[expose(&self.push_id)]))
            .fixed(is_host(&self.base, "echo.dorimu.cn"))
            .secret(expose(&self.push_id));
        if let Some(key) = &self.signing_key {
            let Ok(key) = hex::decode(expose(key)) else {
                return Outcome::Rejected { reason: "invalid signing key".into() };
            };
            let Ok(mut mac) = Hmac::<Sha256>::new_from_slice(&key) else {
                return Outcome::Rejected { reason: "invalid signing key".into() };
            };
            let ts = chrono::Utc::now().timestamp().to_string();
            mac.update(ts.as_bytes());
            mac.update(b".");
            mac.update(&data);
            let sig = hex::encode(mac.finalize().into_bytes());
            req = req.header("X-Timestamp", ts).header("X-Signature-256", format!("sha256={sig}"));
        }
        send_check(transport, req.raw("application/json", data), |r| {
            let v = json_code(r, "code", &["200"])?;
            v.get("result")
                .and_then(|res| json_str(res, "message_id"))
                .filter(|id| !id.is_empty())
                .map(Some)
                .ok_or_else(|| format!("EchoNotify did not return a message id: {}", r.snippet()))
        })
        .await
    }
}
