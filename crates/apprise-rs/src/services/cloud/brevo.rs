//! Brevo (Sendinblue) transactional email. Ported from Apprise `brevo.py`.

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
    id: "brevo",
    name: "Brevo",
    schemas: &["brevo"],
    docs_url: "https://appriseit.com/services/brevo/",
    tier: 2,
    supports_markdown: true,
    supports_html: true,
    max_body_len: None,
    example: "brevo://{apikey}:{from_user}@{domain}/{to_email}",
};

const API: &str = "https://api.brevo.com/v3/smtp/email";

pub(crate) struct Brevo {
    apikey: SecretString,
    from: Addr,
    rcpt: Recipients,
    pub(crate) base: Url,
}

pub(crate) fn parse(url: &str) -> Result<Box<dyn Notifier>, ParseError> {
    from_url(url).map(|n| Box::new(n) as Box<dyn Notifier>)
}

pub(crate) fn from_url(url: &str) -> Result<Brevo, ParseError> {
    let u = AppriseUrl::parse(url)?;
    let p = parse_key_from(&u, |v| api_key(v, "apikey"), "reply")?;
    Ok(Brevo { apikey: secret(p.apikey), from: p.from, rcpt: p.rcpt, base: fixed_base(API) })
}

#[async_trait]
impl Notifier for Brevo {
    fn service(&self) -> &'static ServiceInfo {
        &INFO
    }

    fn redacted_url(&self) -> String {
        redacted_key_from("brevo", &self.from, &self.rcpt, "reply")
    }

    fn target_hosts(&self) -> Vec<String> {
        vec![display_host(&self.base)]
    }

    async fn send(&self, transport: &Transport, message: &Message) -> Outcome {
        let c = Content::new(message, true, EMPTY_SUBJECT);
        let build = |to: &Addr| {
            let t = [to.email.as_str()];
            let mut sender = json!({"email": self.from.email});
            if let Some(n) = &self.from.name {
                sender["name"] = json!(n);
            }
            let mut p = json!({
                "sender": sender,
                "to": email_objs(&[to]),
                "subject": c.subject,
                "htmlContent": c.html,
                "textContent": c.text,
            });
            if let Some(r) = self.rcpt.reply_for(&[]).first() {
                p["replyTo"] = json!({"email": r.email});
            }
            let cc = self.rcpt.cc_for(&t);
            if !cc.is_empty() {
                p["cc"] = email_objs(&cc);
            }
            let bcc = self.rcpt.bcc_for(&t);
            if !bcc.is_empty() {
                p["bcc"] = email_objs(&bcc);
            }
            HttpRequest::post(self.base.clone())
                .fixed(is_host(&self.base, "api.brevo.com"))
                .header("api-key", expose(&self.apikey))
                .header("Accept", "application/json")
                .secret(expose(&self.apikey))
                .json(p)
        };
        per_target(transport, &self.rcpt.to, build, &[200, 201, 202]).await
    }
}
