//! SendGrid transactional email. Ported from Apprise `sendgrid.py`.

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
    id: "sendgrid",
    name: "SendGrid",
    schemas: &["sendgrid"],
    docs_url: "https://appriseit.com/services/sendgrid/",
    tier: 2,
    supports_markdown: true,
    supports_html: true,
    max_body_len: None,
    example: "sendgrid://{apikey}:{from_user}@{domain}/{to_email}",
};

const API: &str = "https://api.sendgrid.com/v3/mail/send";

pub(crate) struct SendGrid {
    apikey: SecretString,
    from: Addr,
    rcpt: Recipients,
    html: bool,
    template: Option<String>,
    template_data: serde_json::Map<String, serde_json::Value>,
    pub(crate) base: Url,
}

pub(crate) fn parse(url: &str) -> Result<Box<dyn Notifier>, ParseError> {
    from_url(url).map(|n| Box::new(n) as Box<dyn Notifier>)
}

pub(crate) fn from_url(url: &str) -> Result<SendGrid, ParseError> {
    let u = AppriseUrl::parse(url)?;
    let p = parse_key_from(&u, |v| api_key(v, "apikey"), "reply")?;
    let template =
        u.get("template").map(|t| token(Some(t), "template", 1..=128, |c| alnum_dash(c) || c == '.')).transpose()?;
    let template_data = u.headers.iter().map(|(k, v)| (k.clone(), json!(v))).collect();
    Ok(SendGrid {
        apikey: secret(p.apikey),
        from: p.from,
        rcpt: p.rcpt,
        html: wants_html(&u)?,
        template,
        template_data,
        base: fixed_base(API),
    })
}

#[async_trait]
impl Notifier for SendGrid {
    fn service(&self) -> &'static ServiceInfo {
        &INFO
    }

    fn redacted_url(&self) -> String {
        let mut r = redacted_key_from("sendgrid", &self.from, &self.rcpt, "reply");
        if let Some(t) = &self.template {
            r = format!("{r}{}template={}", if r.contains('?') { "&" } else { "?" }, crate::url::enc(t));
        }
        if self.html {
            r
        } else {
            format!("{r}{}format=text", if r.contains('?') { "&" } else { "?" })
        }
    }

    fn target_hosts(&self) -> Vec<String> {
        vec![display_host(&self.base)]
    }

    async fn send(&self, transport: &Transport, message: &Message) -> Outcome {
        let c = Content::new(message, self.html, EMPTY_SUBJECT);
        let build = |to: &Addr| {
            let t = [to.email.as_str()];
            let mut pers = json!({"to": email_objs(&[to])});
            let cc = self.rcpt.cc_for(&t);
            if !cc.is_empty() {
                pers["cc"] = email_objs(&cc);
            }
            let bcc = self.rcpt.bcc_for(&t);
            if !bcc.is_empty() {
                pers["bcc"] = email_objs(&bcc);
            }
            let mut p = json!({
                "from": {"email": self.from.email},
                "subject": c.subject,
                "content": [{"type": if c.is_html { "text/html" } else { "text/plain" }, "value": c.body()}],
            });
            if let Some(tpl) = &self.template {
                p["template_id"] = json!(tpl);
                if !self.template_data.is_empty() {
                    pers["dynamic_template_data"] = json!(self.template_data);
                }
            }
            if let Some(r) = self.rcpt.reply_for(&t).first() {
                p["reply_to"] = email_objs(&[r])[0].clone();
            }
            p["personalizations"] = json!([pers]);
            HttpRequest::post(self.base.clone())
                .fixed(is_host(&self.base, "api.sendgrid.com"))
                .bearer(expose(&self.apikey))
                .json(p)
        };
        per_target(transport, &self.rcpt.to, build, &[200, 202]).await
    }
}
