//! Sequenzy (transactional email). Ported from Apprise `sequenzy.py`.

use async_trait::async_trait;
use secrecy::SecretString;
use serde_json::{json, Value};
use url::Url;

use super::common::{email, email_required, send_checked, text_arg};
use crate::format::{body_as, title_text, truncate};
use crate::services::{combine, display_host, expose, fixed_base, invalid, is_host, secret, token, MASK};
use crate::transport::HttpRequest;
use crate::url::{enc, AppriseUrl};
use crate::{BodyFormat, Message, Notifier, Outcome, ParseError, ServiceInfo, Transport};

pub(crate) static INFO: ServiceInfo = ServiceInfo {
    id: "sequenzy",
    name: "Sequenzy",
    schemas: &["sequenzy"],
    docs_url: "https://appriseit.com/services/sequenzy/",
    tier: 2,
    supports_markdown: false,
    supports_html: true,
    max_body_len: None,
    example: "sequenzy://{apikey}:{from_user}@{from_domain}/{email}",
};

const API: &str = "https://api.sequenzy.com/api/v1/transactional/send";
const HOST: &str = "api.sequenzy.com";
const NO_SUBJECT: &str = "<no subject>";

fn emails(items: Vec<String>, field: &'static str) -> Result<Vec<String>, ParseError> {
    let mut out: Vec<String> = Vec::new();
    for i in items {
        let e = email(&i).ok_or_else(|| invalid(field, format!("`{i}` is not a valid email address")))?;
        if !out.contains(&e) {
            out.push(e);
        }
    }
    Ok(out)
}

/// RFC 5322 display form `"Name" <addr>`.
fn format_addr(name: Option<&str>, addr: &str) -> String {
    match name {
        Some(n) => format!("\"{}\" <{addr}>", n.replace('\\', "\\\\").replace('"', "\\\"")),
        None => addr.to_string(),
    }
}

pub(crate) struct Sequenzy {
    apikey: SecretString,
    from: String,
    name: Option<String>,
    targets: Vec<String>,
    cc: Vec<String>,
    bcc: Vec<String>,
    reply: Vec<String>,
    pub(crate) base: Url,
}

impl Sequenzy {
    pub(crate) fn from_url(url: &str) -> Result<Self, ParseError> {
        let u = AppriseUrl::parse(url)?;
        let key = u.get("apikey").map(str::to_string).or_else(|| u.user.clone());
        let apikey = token(key.as_deref(), "apikey", 1..=255, |c| c.is_ascii_alphanumeric() || "._-".contains(c))?;
        let mut raw = Vec::new();
        let from = match u.get("from") {
            Some(f) => {
                if !u.host.is_empty() {
                    raw.push(u.host.clone());
                }
                f.to_string()
            }
            None => {
                let local = u.password.as_deref().or(u.user.as_deref()).unwrap_or_default();
                format!("{local}@{}", u.host)
            }
        };
        let from = email_required(Some(&from), "from")?;
        raw.extend(u.path.iter().cloned());
        raw.extend(u.get_list("to"));
        let mut targets = emails(raw, "targets")?;
        if targets.is_empty() {
            targets.push(from.clone());
        }
        Ok(Self {
            apikey: secret(apikey),
            from,
            name: text_arg(u.get("name"), "name", 128)?,
            targets,
            cc: emails(u.get_list("cc"), "cc")?,
            bcc: emails(u.get_list("bcc"), "bcc")?,
            reply: emails(u.get_list("reply"), "reply")?,
            base: fixed_base(API),
        })
    }
}

pub(crate) fn parse(url: &str) -> Result<Box<dyn Notifier>, ParseError> {
    Ok(Box::new(Sequenzy::from_url(url)?))
}

#[async_trait]
impl Notifier for Sequenzy {
    fn service(&self) -> &'static ServiceInfo {
        &INFO
    }

    fn redacted_url(&self) -> String {
        let (user, domain) = self.from.split_once('@').unwrap_or((&self.from, ""));
        let mut q = Vec::new();
        if let Some(n) = &self.name {
            q.push(format!("name={}", enc(n)));
        }
        for (k, v) in [("cc", &self.cc), ("bcc", &self.bcc), ("reply", &self.reply)] {
            if !v.is_empty() {
                q.push(format!("{k}={}", v.iter().map(|e| enc(e)).collect::<Vec<_>>().join(",")));
            }
        }
        let q = if q.is_empty() { String::new() } else { format!("?{}", q.join("&")) };
        let targets: Vec<String> = self.targets.iter().map(|t| enc(t)).collect();
        format!("sequenzy://{MASK}:{}@{domain}/{}{q}", enc(user), targets.join("/"))
    }

    fn target_hosts(&self) -> Vec<String> {
        vec![display_host(&self.base)]
    }

    async fn send(&self, transport: &Transport, message: &Message) -> Outcome {
        let title = truncate(&title_text(message), 250);
        let body = body_as(message, BodyFormat::Html, None);
        let from = format_addr(self.name.as_deref(), &self.from);
        let mut outcomes = Vec::new();
        for target in &self.targets {
            let mut payload = json!({
                "from": from,
                "subject": if title.is_empty() { NO_SUBJECT } else { title.as_str() },
                "body": body,
                "to": target,
            });
            let cc: Vec<&String> = self.cc.iter().filter(|e| *e != target && !self.bcc.contains(e)).collect();
            let bcc: Vec<&String> = self.bcc.iter().filter(|e| *e != target).collect();
            let reply: Vec<&String> = self.reply.iter().filter(|e| *e != target).collect();
            if !cc.is_empty() {
                payload["cc"] = json!(cc);
            }
            if !bcc.is_empty() {
                payload["bcc"] = json!(bcc);
            }
            if !reply.is_empty() {
                payload["replyTo"] = json!(reply);
            }
            let req = HttpRequest::post(self.base.clone())
                .header("Accept", "application/json")
                .bearer(expose(&self.apikey))
                .fixed(is_host(&self.base, HOST))
                .json(payload);
            outcomes.push(
                send_checked(transport, req, &[200, 202], |v| {
                    if v.get("success").and_then(Value::as_bool) == Some(false) {
                        Err("Sequenzy reported failure".into())
                    } else {
                        Ok(None)
                    }
                })
                .await,
            );
        }
        combine(outcomes)
    }
}
