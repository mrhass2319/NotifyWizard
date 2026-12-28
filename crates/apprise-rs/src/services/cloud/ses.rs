//! AWS Simple Email Service (SendRawEmail, SigV4). Ported from Apprise
//! `ses.py`.

use async_trait::async_trait;
use url::Url;

use super::common::*;
use super::sigv4::*;
use crate::services::*;
use crate::url::AppriseUrl;
use crate::{Message, Transport};

pub(crate) static INFO: ServiceInfo = ServiceInfo {
    id: "ses",
    name: "AWS Simple Email Service (SES)",
    schemas: &["ses"],
    docs_url: "https://appriseit.com/services/ses/",
    tier: 2,
    supports_markdown: true,
    supports_html: true,
    max_body_len: None,
    example: "ses://{from_user}@{domain}/{access_key}/{secret_key}/{region}/{to_email}",
};

pub(crate) struct Ses {
    creds: AwsCreds,
    from: Addr,
    rcpt: Recipients,
    html: bool,
    pub(crate) base: Url,
}

pub(crate) fn parse(url: &str) -> Result<Box<dyn Notifier>, ParseError> {
    from_url(url).map(|n| Box::new(n) as Box<dyn Notifier>)
}

pub(crate) fn from_url(url: &str) -> Result<Ses, ParseError> {
    let u = AppriseUrl::parse(url)?;
    let mut entries = u.path.clone();
    let access = if entries.is_empty() { None } else { Some(entries.remove(0)) };
    let (secret_key, region_name, idx) = split_secret(&entries, |e| parse_addr(e).is_some());
    let creds = creds(&u, access, secret_key, region_name, u.password.clone())?;
    let from = match u.get("from") {
        Some(f) => addr(f, "from")?,
        None => {
            let user = u.user.as_deref().ok_or(ParseError::Missing("from"))?;
            addr(&format!("{user}@{}", u.host), "from")?
        }
    }
    .with_name(u.get("name"));
    let mut targets: Vec<String> = entries[idx..].to_vec();
    targets.extend(query_emails(&u, "to"));
    let mut rcpt = Recipients::from_query(&u, "reply")?;
    rcpt.to = addrs(targets, "to")?;
    if rcpt.to.is_empty() {
        rcpt.to.push(from.clone());
    }
    let base = endpoint("email", &creds.region, "/")?;
    Ok(Ses { creds, from, rcpt, html: wants_html(&u)?, base })
}

/// Base64 body wrapped at 76 columns.
fn b64_lines(data: &[u8]) -> String {
    let enc = b64(data);
    enc.as_bytes().chunks(76).map(|c| String::from_utf8_lossy(c).into_owned()).collect::<Vec<_>>().join("\r\n")
}

fn encode_header(s: &str) -> String {
    if s.is_ascii() && !s.chars().any(char::is_control) {
        s.to_string()
    } else {
        format!("=?utf-8?b?{}?=", b64(s.as_bytes()))
    }
}

impl Ses {
    fn mime(&self, to: &Addr, c: &Content) -> String {
        let t = [to.email.as_str()];
        let from_name = self
            .from
            .name
            .clone()
            .or_else(|| self.rcpt.reply.first().and_then(|r| r.name.clone()))
            .unwrap_or_else(|| APP_ID.to_string());
        let from = Addr { name: Some(from_name), email: self.from.email.clone() };
        let mut h = vec![
            format!("Subject: {}", encode_header(&c.subject)),
            format!("From: {}", from.formatted()),
            format!("To: {}", to.formatted()),
        ];
        if let Some(r) = self.rcpt.reply.first().filter(|r| !r.email.eq_ignore_ascii_case(&self.from.email)) {
            h.push(format!("Reply-To: {}", r.formatted()));
        }
        let cc = self.rcpt.cc_for(&t);
        if !cc.is_empty() {
            h.push(format!("Cc: {}", formatted(&cc).join(",")));
        }
        h.push(format!("Date: {}", chrono::Utc::now().format("%a, %d %b %Y %H:%M:%S +0000")));
        h.push(format!("X-Application: {APP_ID}"));
        h.push("MIME-Version: 1.0".into());
        h.push(format!("Content-Type: text/{}; charset=\"utf-8\"", if c.is_html { "html" } else { "plain" }));
        h.push("Content-Transfer-Encoding: base64".into());
        format!("{}\r\n\r\n{}\r\n", h.join("\r\n"), b64_lines(c.body().as_bytes()))
    }
}

#[async_trait]
impl Notifier for Ses {
    fn service(&self) -> &'static ServiceInfo {
        &INFO
    }

    fn redacted_url(&self) -> String {
        let mut q = vec![("from", self.from.email.clone())];
        if let Some(n) = &self.from.name {
            q.push(("name", n.clone()));
        }
        if !self.html {
            q.push(("format", "text".into()));
        }
        let key = crate::url::enc(&self.creds.access_key);
        let base = redacted("ses", &[&key, MASK, &self.creds.region, &self.rcpt.display_to()], &q);
        let extra = self.rcpt.display_query("reply");
        if extra.is_empty() {
            base
        } else {
            format!("{base}&{extra}")
        }
    }

    fn target_hosts(&self) -> Vec<String> {
        vec![display_host(&self.base)]
    }

    async fn send(&self, transport: &Transport, message: &Message) -> Outcome {
        let c = Content::new(message, self.html, "");
        let source = Addr {
            name: Some(self.from.name.clone().unwrap_or_else(|| APP_ID.to_string())),
            email: self.from.email.clone(),
        };
        let fixed = self.base.host_str().is_some_and(|h| h.ends_with(".amazonaws.com"));
        let mut outs = Vec::new();
        for to in &self.rcpt.to {
            let t = [to.email.as_str()];
            let mut form = vec![
                ("Action".to_string(), "SendRawEmail".to_string()),
                ("Version".into(), "2010-12-01".into()),
                ("RawMessage.Data".into(), b64(self.mime(to, &c).as_bytes())),
            ];
            let dests = std::iter::once(to.email.as_str())
                .chain(self.rcpt.bcc_for(&t).into_iter().map(|a| a.email.as_str()))
                .chain(self.rcpt.cc_for(&t).into_iter().map(|a| a.email.as_str()));
            for (i, d) in dests.enumerate() {
                form.push((format!("Destinations.member.{}", i + 1), d.to_string()));
            }
            form.push(("Source".into(), source.formatted()));
            let req = signed_post(&self.creds, "ses", self.base.clone(), FORM, form_body(&form), fixed);
            outs.push(match transport.execute(req).await {
                Ok(r) if r.status == 200 => Outcome::Accepted { provider_id: xml_tag(&r.body, "MessageId") },
                Ok(r) if r.ok() => crate::transport::rejected(&format!("unexpected HTTP {}", r.status)),
                Ok(r) => r.outcome(None),
                Err(o) => o,
            });
        }
        combine(outs)
    }
}
