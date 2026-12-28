//! Telesign. Ported from Apprise `telesign.py`.

use async_trait::async_trait;
use secrecy::SecretString;
use url::Url;

use super::common::{any_ok, send_checked, sms_body, text_arg};
use super::phone;
use crate::services::{combine, display_host, expose, fixed_base, invalid, is_host, secret, token, token_char, MASK};
use crate::transport::HttpRequest;
use crate::url::{enc, AppriseUrl};
use crate::{Message, Notifier, Outcome, ParseError, ServiceInfo, Transport};

pub(crate) static INFO: ServiceInfo = ServiceInfo {
    id: "telesign",
    name: "Telesign",
    schemas: &["telesign"],
    docs_url: "https://appriseit.com/services/telesign/",
    tier: 2,
    supports_markdown: false,
    supports_html: false,
    max_body_len: Some(1600),
    example: "telesign://{customer_id}:{apikey}@{phone}",
};

const API: &str = "https://rest-ww.telesign.com/v1/messaging";
const HOST: &str = "rest-ww.telesign.com";
const TYPES: &[&str] = &["ARN", "OTP", "MKT"];

pub(crate) struct Telesign {
    customer_id: String,
    apikey: SecretString,
    targets: Vec<String>,
    source: Option<String>,
    message_type: &'static str,
    pub(crate) base: Url,
}

impl Telesign {
    pub(crate) fn from_url(url: &str) -> Result<Self, ParseError> {
        let u = AppriseUrl::parse(url)?;
        let customer_id = token(u.user.as_deref(), "customer_id", 1..=128, token_char)?;
        let key = u.get("key").map(str::to_string).or_else(|| u.password.clone());
        let apikey = token(key.as_deref(), "apikey", 1..=512, |c| c.is_ascii_graphic())?;
        let message_type = match u.get("type") {
            None => "ARN",
            Some(t) => {
                let t = t.trim().to_ascii_uppercase();
                TYPES.iter().find(|x| **x == t).copied().ok_or_else(|| invalid("type", "expected ARN, OTP or MKT"))?
            }
        };
        let host = (!u.host.is_empty()).then(|| u.host.clone());
        let targets: Vec<String> =
            phone::list(host.into_iter().chain(u.path.iter().cloned()).chain(u.get_list("to")), 10)?
                .iter()
                .map(|p| p.full.clone())
                .collect();
        if targets.is_empty() {
            return Err(ParseError::Missing("targets"));
        }
        Ok(Self {
            customer_id,
            apikey: secret(apikey),
            targets,
            source: text_arg(u.get("from"), "from", 32)?,
            message_type,
            base: fixed_base(API),
        })
    }
}

pub(crate) fn parse(url: &str) -> Result<Box<dyn Notifier>, ParseError> {
    Ok(Box::new(Telesign::from_url(url)?))
}

#[async_trait]
impl Notifier for Telesign {
    fn service(&self) -> &'static ServiceInfo {
        &INFO
    }

    fn redacted_url(&self) -> String {
        let mut q = format!("type={}", self.message_type);
        if let Some(s) = &self.source {
            q.push_str(&format!("&from={}", enc(s)));
        }
        format!("telesign://{}:{MASK}@{}?{q}", enc(&self.customer_id), self.targets.join("/"))
    }

    fn target_hosts(&self) -> Vec<String> {
        vec![display_host(&self.base)]
    }

    async fn send(&self, transport: &Transport, message: &Message) -> Outcome {
        let body = sms_body(message, INFO.max_body_len);
        let mut outcomes = Vec::new();
        for target in &self.targets {
            let mut form = vec![
                ("phone_number".to_string(), target.clone()),
                ("message".to_string(), body.clone()),
                ("message_type".to_string(), self.message_type.to_string()),
            ];
            if let Some(s) = &self.source {
                form.push(("sender_id".into(), s.clone()));
            }
            let req = HttpRequest::post(self.base.clone())
                .header("Accept", "application/json")
                .basic(&self.customer_id, Some(expose(&self.apikey)))
                .fixed(is_host(&self.base, HOST))
                .form(form);
            outcomes.push(send_checked(transport, req, &[200], any_ok).await);
        }
        combine(outcomes)
    }
}
