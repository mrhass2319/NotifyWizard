//! SMTP2Go email API. Ported from Apprise `smtp2go.py`.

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
    id: "smtp2go",
    name: "SMTP2Go",
    schemas: &["smtp2go"],
    docs_url: "https://appriseit.com/services/smtp2go/",
    tier: 2,
    supports_markdown: true,
    supports_html: true,
    max_body_len: None,
    example: "smtp2go://{user}@{domain}/{apikey}/{to_email}",
};

const API: &str = "https://api.smtp2go.com/v3/email/send";
const BATCH: usize = 100;

pub(crate) struct Smtp2Go {
    apikey: SecretString,
    p: DomainKeyUrl,
    html: bool,
    pub(crate) base: Url,
}

pub(crate) fn parse(url: &str) -> Result<Box<dyn Notifier>, ParseError> {
    from_url(url).map(|n| Box::new(n) as Box<dyn Notifier>)
}

pub(crate) fn from_url(url: &str) -> Result<Smtp2Go, ParseError> {
    let u = AppriseUrl::parse(url)?;
    let mut p = parse_domain_key(&u, false)?;
    let apikey = secret(std::mem::take(&mut p.apikey));
    Ok(Smtp2Go { apikey, p, html: wants_html(&u)?, base: fixed_base(API) })
}

#[async_trait]
impl Notifier for Smtp2Go {
    fn service(&self) -> &'static ServiceInfo {
        &INFO
    }

    fn redacted_url(&self) -> String {
        let extra = if self.html { vec![] } else { vec![("format", "text".to_string())] };
        redacted_domain_key("smtp2go", &self.p, &extra)
    }

    fn target_hosts(&self) -> Vec<String> {
        vec![display_host(&self.base)]
    }

    async fn send(&self, transport: &Transport, message: &Message) -> Outcome {
        let c = Content::new(message, self.html, "");
        let mut outs = Vec::new();
        for chunk in batches(&self.p.rcpt.to, self.p.batch, BATCH) {
            let t: Vec<&str> = chunk.iter().map(|a| a.email.as_str()).collect();
            let mut p = json!({
                "api_key": expose(&self.apikey),
                "sender": self.p.from.formatted(),
                "subject": c.subject,
                "to": chunk.iter().map(Addr::formatted).collect::<Vec<_>>(),
            });
            p[if c.is_html { "html_body" } else { "text_body" }] = json!(c.body());
            let cc = self.p.rcpt.cc_for(&t);
            if !cc.is_empty() {
                p["cc"] = json!(formatted(&cc));
            }
            let bcc = self.p.rcpt.bcc_for(&t);
            if !bcc.is_empty() {
                p["bcc"] = json!(bcc.iter().map(|a| a.email.as_str()).collect::<Vec<_>>());
            }
            if !self.p.headers.is_empty() {
                p["custom_headers"] = self.p.headers.iter().map(|(k, v)| json!({"header": k, "value": v})).collect();
            }
            let req = HttpRequest::post(self.base.clone())
                .fixed(is_host(&self.base, "api.smtp2go.com"))
                .header("Accept", "application/json")
                .secret(expose(&self.apikey))
                .json(p);
            outs.push(send_ok(transport, req, &[200], |_| None).await);
        }
        combine(outs)
    }
}
