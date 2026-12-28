//! Vonage (formerly Nexmo). Ported from Apprise `vonage.py`.

use async_trait::async_trait;
use secrecy::SecretString;
use serde_json::Value;
use url::Url;

use super::common::{send_checked, sms_body};
use super::phone;
use crate::services::{combine, display_host, expose, fixed_base, invalid, is_host, json_str, secret, token, MASK};
use crate::transport::HttpRequest;
use crate::url::AppriseUrl;
use crate::{Message, Notifier, Outcome, ParseError, ServiceInfo, Transport};

pub(crate) static INFO: ServiceInfo = ServiceInfo {
    id: "vonage",
    name: "Vonage",
    schemas: &["vonage", "nexmo"],
    docs_url: "https://appriseit.com/services/vonage/",
    tier: 2,
    supports_markdown: false,
    supports_html: false,
    max_body_len: Some(160),
    example: "vonage://{apikey}:{secret}@{from_phone}/{phone}",
};

const API: &str = "https://rest.nexmo.com/sms/json";
const HOST: &str = "rest.nexmo.com";
const TTL: std::ops::RangeInclusive<u64> = 20_000..=604_800_000;

pub(crate) struct Vonage {
    apikey: SecretString,
    secret: SecretString,
    source: String,
    targets: Vec<String>,
    ttl: u64,
    pub(crate) base: Url,
}

impl Vonage {
    pub(crate) fn from_url(url: &str) -> Result<Self, ParseError> {
        let u = AppriseUrl::parse(url)?;
        let alnum = |c: char| c.is_ascii_alphanumeric();
        let key = u.get("key").map(str::to_string).or_else(|| u.user.clone());
        let apikey = token(key.as_deref(), "apikey", 1..=128, alnum)?;
        let sec = u.get("secret").map(str::to_string).or_else(|| u.password.clone());
        let sec = token(sec.as_deref(), "secret", 1..=128, alnum)?;
        let src = u.get_any(&["source", "from"]).map(str::to_string).unwrap_or_else(|| u.host.clone());
        let source = phone::require(Some(&src), 10, "from_phone")?.full;
        let ttl = match u.get("ttl") {
            None => 900_000,
            Some(t) => t.trim().parse::<u64>().ok().filter(|t| TTL.contains(t)).ok_or_else(|| {
                invalid("ttl", format!("expected milliseconds between {} and {}", TTL.start(), TTL.end()))
            })?,
        };
        let mut targets: Vec<String> =
            phone::list(u.path.iter().cloned().chain(u.get_list("to")), 10)?.iter().map(|p| p.full.clone()).collect();
        if targets.is_empty() {
            targets.push(source.clone());
        }
        Ok(Self { apikey: secret(apikey), secret: secret(sec), source, targets, ttl, base: fixed_base(API) })
    }
}

pub(crate) fn parse(url: &str) -> Result<Box<dyn Notifier>, ParseError> {
    Ok(Box::new(Vonage::from_url(url)?))
}

fn check(v: &Value) -> Result<Option<String>, String> {
    let messages = v.get("messages").and_then(Value::as_array).cloned().unwrap_or_default();
    let failed = messages.iter().find(|m| match m.get("status") {
        None | Some(Value::Null) => false,
        Some(Value::Number(n)) => n.as_i64() != Some(0),
        Some(Value::String(s)) => s != "0",
        Some(_) => true,
    });
    match failed {
        Some(m) => Err(format!(
            "Vonage status {}: {}",
            m.get("status").map(Value::to_string).unwrap_or_default(),
            m.get("error-text").and_then(Value::as_str).unwrap_or("message refused")
        )),
        None => Ok(messages.first().and_then(|m| json_str(m, "message-id"))),
    }
}

#[async_trait]
impl Notifier for Vonage {
    fn service(&self) -> &'static ServiceInfo {
        &INFO
    }

    fn redacted_url(&self) -> String {
        format!("vonage://{MASK}:{MASK}@{}/{}?ttl={}", self.source, self.targets.join("/"), self.ttl)
    }

    fn target_hosts(&self) -> Vec<String> {
        vec![display_host(&self.base)]
    }

    async fn send(&self, transport: &Transport, message: &Message) -> Outcome {
        let body = sms_body(message, INFO.max_body_len);
        let mut outcomes = Vec::new();
        for target in &self.targets {
            let form = vec![
                ("api_key".to_string(), expose(&self.apikey).to_string()),
                ("api_secret".to_string(), expose(&self.secret).to_string()),
                ("ttl".to_string(), self.ttl.to_string()),
                ("from".to_string(), self.source.clone()),
                ("text".to_string(), body.clone()),
                ("to".to_string(), target.clone()),
            ];
            let req = HttpRequest::post(self.base.clone())
                .header("Accept", "application/json")
                .secret(expose(&self.apikey))
                .secret(expose(&self.secret))
                .fixed(is_host(&self.base, HOST))
                .form(form);
            outcomes.push(send_checked(transport, req, &[200], check).await);
        }
        combine(outcomes)
    }
}
