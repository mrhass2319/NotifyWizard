//! Unlimited Messaging (SMS and email). Ported from Apprise `unlimitedmessaging.py`.

use async_trait::async_trait;
use secrecy::SecretString;
use serde_json::{json, Value};
use url::Url;

use super::common::{any_ok, email, send_checked, text_arg};
use super::phone;
use crate::format::{body_as, title_text, truncate};
use crate::services::{
    combine, display_host, expose, fixed_base, invalid, is_host, secret, token, token_char, APP_ID, MASK,
};
use crate::transport::HttpRequest;
use crate::url::{enc, AppriseUrl};
use crate::{BodyFormat, Message, Notifier, Outcome, ParseError, ServiceInfo, Transport};

pub(crate) static INFO: ServiceInfo = ServiceInfo {
    id: "unlimitedmessaging",
    name: "Unlimited Messaging",
    schemas: &["umsg", "unlimitedmessaging"],
    docs_url: "https://appriseit.com/services/unlimitedmessaging/",
    tier: 2,
    supports_markdown: false,
    supports_html: true,
    max_body_len: Some(1600),
    example: "umsg://{token}/{phone_or_email}",
};

const API: &str = "https://api.unlimitedmessaging.app/message";
const HOST: &str = "api.unlimitedmessaging.app";
const TITLE_MAXLEN: usize = 250;

#[derive(Debug, Clone, PartialEq, Eq)]
enum Target {
    Email(String),
    Phone(String),
}

pub(crate) struct UnlimitedMessaging {
    token: SecretString,
    account: Option<String>,
    targets: Vec<Target>,
    pub(crate) base: Url,
}

impl UnlimitedMessaging {
    pub(crate) fn from_url(url: &str) -> Result<Self, ParseError> {
        let u = AppriseUrl::parse(url)?;
        let tok = u.get("token").map(str::to_string).unwrap_or_else(|| u.host.clone());
        let tok = token(Some(&tok), "token", 1..=512, token_char)?;
        let account = text_arg(u.get("account").or(u.user.as_deref()), "account", 128)?;
        let mut targets = Vec::new();
        for t in u.path.iter().cloned().chain(u.get_list("to")) {
            if let Some(e) = email(&t) {
                targets.push(Target::Email(e));
            } else if let Some(p) = phone::parse(&t, 10) {
                targets.push(Target::Phone(p.e164()));
            } else {
                return Err(invalid("targets", format!("`{t}` is not a phone number or email address")));
            }
        }
        if targets.is_empty() {
            return Err(ParseError::Missing("targets"));
        }
        Ok(Self { token: secret(tok), account, targets, base: fixed_base(API) })
    }
}

pub(crate) fn parse(url: &str) -> Result<Box<dyn Notifier>, ParseError> {
    Ok(Box::new(UnlimitedMessaging::from_url(url)?))
}

#[async_trait]
impl Notifier for UnlimitedMessaging {
    fn service(&self) -> &'static ServiceInfo {
        &INFO
    }

    fn redacted_url(&self) -> String {
        let account = self.account.as_deref().map(|a| format!("{}@", enc(a))).unwrap_or_default();
        let targets: Vec<String> = self
            .targets
            .iter()
            .map(|t| match t {
                Target::Email(e) | Target::Phone(e) => enc(e),
            })
            .collect();
        format!("umsg://{account}{MASK}/{}", targets.join("/"))
    }

    fn target_hosts(&self) -> Vec<String> {
        vec![display_host(&self.base)]
    }

    async fn send(&self, transport: &Transport, message: &Message) -> Outcome {
        let title = truncate(&title_text(message), TITLE_MAXLEN);
        let text = body_as(message, BodyFormat::Text, INFO.max_body_len);
        let html = (message.format != BodyFormat::Text).then(|| body_as(message, BodyFormat::Html, None));
        let mut outcomes = Vec::new();
        for target in &self.targets {
            let mut payload = match target {
                Target::Email(e) => {
                    let mut p = json!({
                        "recipient": e,
                        "subject": if title.is_empty() { APP_ID } else { title.as_str() },
                        "text": text,
                    });
                    if let Some(h) = &html {
                        p["html"] = json!(h);
                    }
                    p
                }
                Target::Phone(p) => {
                    let t = if title.is_empty() { text.clone() } else { format!("{title}\r\n{text}") };
                    json!({ "recipient": p, "text": t })
                }
            };
            if let Some(a) = &self.account {
                payload["accountId"] = Value::String(a.clone());
            }
            let req = HttpRequest::post(self.base.clone())
                .header("Accept", "application/json")
                .header("X-UM-Client", "apprise")
                .header("X-UM-Language", "rust")
                .bearer(expose(&self.token))
                .fixed(is_host(&self.base, HOST))
                .json(payload);
            outcomes.push(send_checked(transport, req, &[200, 201, 202], any_ok).await);
        }
        combine(outcomes)
    }
}
