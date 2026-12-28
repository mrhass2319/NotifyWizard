//! MailerSend transactional email. Ported from Apprise `mailersend.py`.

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
    id: "mailersend",
    name: "MailerSend",
    schemas: &["mailersend"],
    docs_url: "https://appriseit.com/services/mailersend/",
    tier: 2,
    supports_markdown: true,
    supports_html: true,
    max_body_len: None,
    example: "mailersend://{apikey}:{from_user}@{domain}/{to_email}",
};

const API: &str = "https://api.mailersend.com/v1/email";

pub(crate) struct MailerSend {
    apikey: SecretString,
    from: Addr,
    rcpt: Recipients,
    pub(crate) base: Url,
}

pub(crate) fn parse(url: &str) -> Result<Box<dyn Notifier>, ParseError> {
    from_url(url).map(|n| Box::new(n) as Box<dyn Notifier>)
}

pub(crate) fn from_url(url: &str) -> Result<MailerSend, ParseError> {
    let u = AppriseUrl::parse(url)?;
    let p = parse_key_from(&u, |v| api_key(v, "apikey"), "reply")?;
    Ok(MailerSend { apikey: secret(p.apikey), from: p.from, rcpt: p.rcpt, base: fixed_base(API) })
}

#[async_trait]
impl Notifier for MailerSend {
    fn service(&self) -> &'static ServiceInfo {
        &INFO
    }

    fn redacted_url(&self) -> String {
        redacted_key_from("mailersend", &self.from, &self.rcpt, "reply")
    }

    fn target_hosts(&self) -> Vec<String> {
        vec![display_host(&self.base)]
    }

    async fn send(&self, transport: &Transport, message: &Message) -> Outcome {
        let c = Content::new(message, true, EMPTY_SUBJECT);
        let build = |to: &Addr| {
            let t = [to.email.as_str()];
            let mut p = json!({
                "from": email_objs(&[&self.from])[0],
                "to": email_objs(&[to]),
                "subject": c.subject,
                "html": c.html,
                "text": c.text,
            });
            if let Some(r) = self.rcpt.reply_for(&[]).first() {
                p["reply_to"] = json!({"email": r.email});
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
                .fixed(is_host(&self.base, "api.mailersend.com"))
                .bearer(expose(&self.apikey))
                .json(p)
        };
        per_target(transport, &self.rcpt.to, build, &[200, 202]).await
    }
}
