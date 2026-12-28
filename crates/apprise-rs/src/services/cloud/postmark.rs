//! Postmark transactional email. Ported from Apprise `postmark.py`.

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
    id: "postmark",
    name: "Postmark",
    schemas: &["postmark"],
    docs_url: "https://appriseit.com/services/postmark/",
    tier: 2,
    supports_markdown: true,
    supports_html: true,
    max_body_len: None,
    example: "postmark://{apikey}:{from_user}@{domain}/{to_email}",
};

const API: &str = "https://api.postmarkapp.com/email";

pub(crate) struct Postmark {
    apikey: SecretString,
    from: Addr,
    rcpt: Recipients,
    html: bool,
    pub(crate) base: Url,
}

pub(crate) fn parse(url: &str) -> Result<Box<dyn Notifier>, ParseError> {
    from_url(url).map(|n| Box::new(n) as Box<dyn Notifier>)
}

pub(crate) fn from_url(url: &str) -> Result<Postmark, ParseError> {
    let u = AppriseUrl::parse(url)?;
    let p = parse_key_from(&u, |v| api_key(v, "apikey"), "reply")?;
    Ok(Postmark { apikey: secret(p.apikey), from: p.from, rcpt: p.rcpt, html: wants_html(&u)?, base: fixed_base(API) })
}

#[async_trait]
impl Notifier for Postmark {
    fn service(&self) -> &'static ServiceInfo {
        &INFO
    }

    fn redacted_url(&self) -> String {
        let r = redacted_key_from("postmark", &self.from, &self.rcpt, "reply");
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
            let mut p = json!({"From": self.from.formatted(), "Subject": c.subject, "To": to.email});
            p[if c.is_html { "HtmlBody" } else { "TextBody" }] = json!(c.body());
            let cc = self.rcpt.cc_for(&t);
            if !cc.is_empty() {
                p["Cc"] = json!(formatted(&cc).join(","));
            }
            let bcc = self.rcpt.bcc_for(&t);
            if !bcc.is_empty() {
                p["Bcc"] = json!(bcc.iter().map(|a| a.email.as_str()).collect::<Vec<_>>().join(","));
            }
            let reply = self.rcpt.reply_for(&t);
            if !reply.is_empty() {
                p["ReplyTo"] = json!(formatted(&reply).join(","));
            }
            HttpRequest::post(self.base.clone())
                .fixed(is_host(&self.base, "api.postmarkapp.com"))
                .header("X-Postmark-Server-Token", expose(&self.apikey))
                .header("Accept", "application/json")
                .secret(expose(&self.apikey))
                .json(p)
        };
        per_target(transport, &self.rcpt.to, build, &[200]).await
    }
}
