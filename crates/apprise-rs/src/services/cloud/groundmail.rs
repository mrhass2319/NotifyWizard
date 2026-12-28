//! Groundmail transactional email. Ported from Apprise `groundmail.py`.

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
    id: "groundmail",
    name: "Groundmail",
    schemas: &["groundmail"],
    docs_url: "https://appriseit.com/services/groundmail/",
    tier: 2,
    supports_markdown: true,
    supports_html: true,
    max_body_len: None,
    example: "groundmail://{apikey}:{from_user}@{domain}/{to_email}",
};

const API: &str = "https://api.groundmail.dev/emails";

pub(crate) struct Groundmail {
    apikey: SecretString,
    from: Addr,
    rcpt: Recipients,
    pub(crate) base: Url,
}

pub(crate) fn parse(url: &str) -> Result<Box<dyn Notifier>, ParseError> {
    from_url(url).map(|n| Box::new(n) as Box<dyn Notifier>)
}

pub(crate) fn from_url(url: &str) -> Result<Groundmail, ParseError> {
    let u = AppriseUrl::parse(url)?;
    let p = parse_key_from(&u, |v| api_key(v, "apikey"), "reply")?;
    Ok(Groundmail { apikey: secret(p.apikey), from: p.from, rcpt: p.rcpt, base: fixed_base(API) })
}

#[async_trait]
impl Notifier for Groundmail {
    fn service(&self) -> &'static ServiceInfo {
        &INFO
    }

    fn redacted_url(&self) -> String {
        redacted_key_from("groundmail", &self.from, &self.rcpt, "reply")
    }

    fn target_hosts(&self) -> Vec<String> {
        vec![display_host(&self.base)]
    }

    async fn send(&self, transport: &Transport, message: &Message) -> Outcome {
        let c = Content::new(message, true, EMPTY_SUBJECT);
        let build = |to: &Addr| {
            let t = [to.email.as_str()];
            let mut p = json!({
                "from": self.from.formatted(),
                "subject": c.subject,
                "html": c.html,
                "text": c.text,
                "to": to.email,
            });
            let cc = self.rcpt.cc_for(&t);
            if !cc.is_empty() {
                p["cc"] = json!(formatted(&cc));
            }
            let bcc = self.rcpt.bcc_for(&t);
            if !bcc.is_empty() {
                p["bcc"] = json!(bcc.iter().map(|a| a.email.as_str()).collect::<Vec<_>>());
            }
            let reply = self.rcpt.reply_for(&t);
            if !reply.is_empty() {
                p["reply_to"] = json!(formatted(&reply));
            }
            HttpRequest::post(self.base.clone())
                .fixed(is_host(&self.base, "api.groundmail.dev"))
                .bearer(expose(&self.apikey))
                .header("Idempotency-Key", uuid::Uuid::new_v4().to_string())
                .json(p)
        };
        per_target(transport, &self.rcpt.to, build, &[200, 201, 202]).await
    }
}
