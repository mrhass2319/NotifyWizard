//! Mailgun email. Ported from Apprise `mailgun.py`.

use async_trait::async_trait;
use secrecy::SecretString;
use url::Url;

use super::common::*;
use crate::services::*;
use crate::transport::HttpRequest;
use crate::url::AppriseUrl;
use crate::{Message, Transport};

pub(crate) static INFO: ServiceInfo = ServiceInfo {
    id: "mailgun",
    name: "Mailgun",
    schemas: &["mailgun"],
    docs_url: "https://appriseit.com/services/mailgun/",
    tier: 2,
    supports_markdown: true,
    supports_html: true,
    max_body_len: None,
    example: "mailgun://{user}@{domain}/{apikey}/{to_email}",
};

const BATCH: usize = 2000;

pub(crate) struct Mailgun {
    apikey: SecretString,
    p: DomainKeyUrl,
    domain: String,
    eu: bool,
    html: bool,
    /// API root; the sending domain and `/messages` are appended.
    pub(crate) base: Url,
}

pub(crate) fn parse(url: &str) -> Result<Box<dyn Notifier>, ParseError> {
    from_url(url).map(|n| Box::new(n) as Box<dyn Notifier>)
}

pub(crate) fn from_url(url: &str) -> Result<Mailgun, ParseError> {
    let u = AppriseUrl::parse(url)?;
    let mut p = parse_domain_key(&u, true)?;
    if p.from.name.is_none() {
        p.from.name = Some(APP_ID.to_string());
    }
    let eu = region_eu(&u)?;
    let api = if eu { "https://api.eu.mailgun.net/v3/" } else { "https://api.mailgun.net/v3/" };
    let apikey = secret(std::mem::take(&mut p.apikey));
    let domain = crate::url::validate_hostname(&u.host)?;
    Ok(Mailgun { apikey, p, domain, eu, html: wants_html(&u)?, base: fixed_base(api) })
}

#[async_trait]
impl Notifier for Mailgun {
    fn service(&self) -> &'static ServiceInfo {
        &INFO
    }

    fn redacted_url(&self) -> String {
        let mut extra = vec![("region", if self.eu { "eu" } else { "us" }.to_string())];
        if !self.html {
            extra.push(("format", "text".into()));
        }
        redacted_domain_key("mailgun", &self.p, &extra)
    }

    fn target_hosts(&self) -> Vec<String> {
        vec![display_host(&self.base)]
    }

    async fn send(&self, transport: &Transport, message: &Message) -> Outcome {
        let c = Content::new(message, self.html, "");
        let url = crate::url::join(&self.base, &[&self.domain, "messages"]);
        let fixed = is_host(&self.base, "api.mailgun.net") || is_host(&self.base, "api.eu.mailgun.net");
        let mut outs = Vec::new();
        for chunk in batches(&self.p.rcpt.to, self.p.batch, BATCH) {
            let t: Vec<&str> = chunk.iter().map(|a| a.email.as_str()).collect();
            let mut form = vec![
                ("o:skip-verification".to_string(), "false".to_string()),
                ("from".into(), self.p.from.formatted()),
                ("subject".into(), c.subject.clone()),
                (if c.is_html { "html" } else { "text" }.into(), c.body().to_string()),
                ("to".into(), chunk.iter().map(Addr::formatted).collect::<Vec<_>>().join(",")),
            ];
            let cc = self.p.rcpt.cc_for(&t);
            if !cc.is_empty() {
                form.push(("cc".into(), formatted(&cc).join(",")));
            }
            let bcc = self.p.rcpt.bcc_for(&t);
            if !bcc.is_empty() {
                form.push(("bcc".into(), bcc.iter().map(|a| a.email.as_str()).collect::<Vec<_>>().join(",")));
            }
            form.extend(self.p.tokens.iter().map(|(k, v)| (format!("v:{k}"), v.clone())));
            form.extend(self.p.headers.iter().map(|(k, v)| (format!("h:{k}"), v.clone())));
            let req = HttpRequest::post(url.clone())
                .fixed(fixed)
                .basic("api", Some(expose(&self.apikey)))
                .header("Accept", "application/json")
                .form(form);
            outs.push(send_ok(transport, req, &[200], |v| json_str(v, "id")).await);
        }
        combine(outs)
    }
}
