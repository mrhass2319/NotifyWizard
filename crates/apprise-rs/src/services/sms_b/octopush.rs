//! Octopush. Ported from Apprise `octopush.py`.

use async_trait::async_trait;
use secrecy::SecretString;
use serde_json::json;
use url::Url;

use super::common::{any_ok, bool_arg, choice, email_required, send_checked, sms_body, text_arg};
use super::phone;
use crate::services::{
    combine, display_host, expose, fixed_base, invalid, is_host, secret, token, token_char, APP_ID, MASK,
};
use crate::transport::HttpRequest;
use crate::url::AppriseUrl;
use crate::{Message, Notifier, Outcome, ParseError, ServiceInfo, Transport};

pub(crate) static INFO: ServiceInfo = ServiceInfo {
    id: "octopush",
    name: "Octopush",
    schemas: &["octopush"],
    docs_url: "https://appriseit.com/services/octopush/",
    tier: 2,
    supports_markdown: false,
    supports_html: false,
    max_body_len: Some(1224),
    example: "octopush://{login_user}@{login_domain}/{api_key}/{phone}",
};

const API: &str = "https://api.octopush.com/v1/public/sms-campaign/send";
const HOST: &str = "api.octopush.com";
const BATCH: usize = 500;

const TYPE_MAP: &[(&str, &str)] = &[
    ("p", "sms_premium"),
    ("sms_p", "sms_premium"),
    ("smsp", "sms_premium"),
    ("+", "sms_premium"),
    ("l", "sms_low_cost"),
    ("sms_l", "sms_low_cost"),
    ("smsl", "sms_low_cost"),
    ("-", "sms_low_cost"),
];

pub(crate) struct Octopush {
    login: String,
    api_key: SecretString,
    sender: Option<String>,
    targets: Vec<String>,
    batch: bool,
    replies: bool,
    purpose: &'static str,
    mtype: &'static str,
    pub(crate) base: Url,
}

impl Octopush {
    pub(crate) fn from_url(url: &str) -> Result<Self, ParseError> {
        let u = AppriseUrl::parse(url)?;
        let mut path = u.path.clone();
        let key = match u.get("key") {
            Some(k) => Some(k.to_string()),
            None if !path.is_empty() => Some(path.remove(0)),
            None => None,
        };
        let api_key = token(key.as_deref(), "api_key", 1..=256, token_char)?;
        let login = match u.get("login") {
            Some(l) => l.to_string(),
            None => {
                let local = u.password.as_deref().or(u.user.as_deref()).ok_or(ParseError::Missing("api_login"))?;
                format!("{local}@{}", u.host)
            }
        };
        let login = email_required(Some(&login), "api_login")?;
        let sender = match u.get("sender") {
            Some(s) => Some(s.to_string()),
            None if u.password.is_some() => u.user.clone(),
            None => None,
        };
        let mtype = match u.get("type") {
            None => "sms_premium",
            Some(t) => {
                let t = t.trim().to_ascii_lowercase();
                TYPE_MAP
                    .iter()
                    .find(|(k, _)| t.starts_with(k))
                    .map(|(_, v)| *v)
                    .ok_or_else(|| invalid("type", "expected premium or low_cost"))?
            }
        };
        let purpose = match u.get("purpose") {
            None => "alert",
            Some(p) => choice(p, &["alert", "wholesale"], "purpose")?,
        };
        let targets: Vec<String> =
            phone::list(path.into_iter().chain(u.get_list("to")), 10)?.iter().map(|p| p.e164()).collect();
        if targets.is_empty() {
            return Err(ParseError::Missing("targets"));
        }
        Ok(Self {
            login,
            api_key: secret(api_key),
            sender: text_arg(sender.as_deref(), "sender", 64)?,
            targets,
            batch: bool_arg(&u, "batch", false)?,
            replies: bool_arg(&u, "replies", false)?,
            purpose,
            mtype,
            base: fixed_base(API),
        })
    }
}

pub(crate) fn parse(url: &str) -> Result<Box<dyn Notifier>, ParseError> {
    Ok(Box::new(Octopush::from_url(url)?))
}

#[async_trait]
impl Notifier for Octopush {
    fn service(&self) -> &'static ServiceInfo {
        &INFO
    }

    fn redacted_url(&self) -> String {
        let (user, domain) = self.login.split_once('@').unwrap_or((&self.login, ""));
        let sender = self.sender.as_deref().map(|s| format!("{}:", crate::url::enc(s))).unwrap_or_default();
        format!(
            "octopush://{sender}{user}@{domain}/{MASK}/{}?batch={}&replies={}&type={}&purpose={}",
            self.targets.join("/"),
            if self.batch { "yes" } else { "no" },
            if self.replies { "yes" } else { "no" },
            self.mtype,
            self.purpose
        )
    }

    fn target_hosts(&self) -> Vec<String> {
        vec![display_host(&self.base)]
    }

    async fn send(&self, transport: &Transport, message: &Message) -> Outcome {
        let body = sms_body(message, INFO.max_body_len);
        let size = if self.batch { BATCH } else { 1 };
        let mut outcomes = Vec::new();
        for chunk in self.targets.chunks(size) {
            let recipients: Vec<_> = chunk.iter().map(|p| json!({ "phone_number": p })).collect();
            let payload = json!({
                "recipients": recipients,
                "text": body,
                "type": self.mtype,
                "purpose": self.purpose,
                "sender": self.sender.as_deref().unwrap_or(APP_ID),
                "with_replies": self.replies,
            });
            let req = HttpRequest::post(self.base.clone())
                .header("api-key", expose(&self.api_key))
                .header("api-login", self.login.as_str())
                .header("cache-control", "no-cache")
                .secret(expose(&self.api_key))
                .fixed(is_host(&self.base, HOST))
                .json(payload);
            outcomes.push(send_checked(transport, req, &[201], any_ok).await);
        }
        combine(outcomes)
    }
}
