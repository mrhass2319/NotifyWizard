//! CM.com. Ported from Apprise `cm.py`.

use async_trait::async_trait;
use secrecy::SecretString;
use serde_json::{json, Value};
use url::Url;

use super::common::{chunks, label, path_and_to, phones, sms_body};
use crate::services::*;
use crate::transport::{rejected, HttpRequest};
use crate::url::{enc, split_list, AppriseUrl};
use crate::{Message, Transport};

pub(crate) static INFO: ServiceInfo = ServiceInfo {
    id: "cm",
    name: "CM.com",
    schemas: &["cm"],
    docs_url: "https://appriseit.com/services/cm/",
    tier: 2,
    supports_markdown: false,
    supports_html: false,
    max_body_len: Some(1224),
    example: "cm://{token}/{phone}",
};

const API: &str = "https://gw.messaging.cm.com/v1.0/message";
const CHANNELS: &[(&str, &str)] = &[("sms", "SMS"), ("whatsapp", "WhatsApp"), ("viber", "Viber"), ("rcs", "RCS")];
const BATCH: usize = 1000;
const MAX_PARTS: u32 = 8;

pub(crate) struct Cm {
    token: SecretString,
    source: Option<String>,
    channels: Vec<&'static str>,
    batch: bool,
    targets: Vec<String>,
    pub(crate) base: Url,
}

fn is_uuid(v: &str) -> bool {
    let parts: Vec<&str> = v.split('-').collect();
    parts.len() == 5
        && parts.iter().zip([8, 4, 4, 4, 12]).all(|(p, n)| p.len() == n && p.chars().all(|c| c.is_ascii_hexdigit()))
}

impl Cm {
    pub(crate) fn from_url(url: &str) -> Result<Self, ParseError> {
        let u = AppriseUrl::parse(url)?;
        let tok = u.get("token").unwrap_or(&u.host).trim().to_string();
        if !is_uuid(&tok) {
            return Err(invalid("token", "expected a UUID product token"));
        }
        let source = u.get("from").or(u.user.as_deref()).map(|s| label(s, "from", 64)).transpose()?;
        let mut channels = Vec::new();
        for c in u.get("channels").map(split_list).unwrap_or_default() {
            let c = c.to_ascii_lowercase();
            let (_, name) = CHANNELS
                .iter()
                .find(|(k, _)| *k == c)
                .ok_or_else(|| invalid("channels", "expected sms|whatsapp|viber|rcs"))?;
            if !channels.contains(name) {
                channels.push(*name);
            }
        }
        if channels.is_empty() {
            channels.push("SMS");
        }
        let targets = phones(path_and_to(&u))?;
        if targets.is_empty() {
            return Err(ParseError::Missing("targets"));
        }
        Ok(Self {
            token: secret(tok),
            source,
            channels,
            batch: u.get_bool("batch", false),
            targets,
            base: fixed_base(API),
        })
    }
}

pub(crate) fn parse(url: &str) -> Result<Box<dyn Notifier>, ParseError> {
    Ok(Box::new(Cm::from_url(url)?))
}

fn message_errors(v: &Value) -> Option<String> {
    if v.get("errorCode").is_none_or(|c| c.is_null() || c == &json!(0)) {
        return None;
    }
    let details = v
        .get("messages")
        .and_then(Value::as_array)
        .map(|m| {
            m.iter()
                .filter(|m| m.get("messageErrorCode") != Some(&json!(0)))
                .filter_map(|m| m.get("messageDetails").and_then(Value::as_str))
                .collect::<Vec<_>>()
                .join("; ")
        })
        .unwrap_or_default();
    let detail = if details.is_empty() { v.get("details").and_then(Value::as_str).unwrap_or("") } else { &details };
    Some(format!("CM error {}: {detail}", v.get("errorCode").map(Value::to_string).unwrap_or_default()))
}

#[async_trait]
impl Notifier for Cm {
    fn service(&self) -> &'static ServiceInfo {
        &INFO
    }

    fn redacted_url(&self) -> String {
        let src = self.source.as_ref().map(|s| format!("{}@", enc(s))).unwrap_or_default();
        let ch: Vec<String> = self.channels.iter().map(|c| c.to_ascii_lowercase()).collect();
        format!(
            "cm://{src}{MASK}/{}?channels={}&batch={}",
            self.targets.join("/"),
            ch.join(","),
            if self.batch { "yes" } else { "no" }
        )
    }

    fn target_hosts(&self) -> Vec<String> {
        vec![display_host(&self.base)]
    }

    async fn send(&self, transport: &Transport, message: &Message) -> Outcome {
        let body = sms_body(message, INFO.max_body_len);
        let fixed = is_host(&self.base, "gw.messaging.cm.com");
        let mut outcomes = Vec::new();
        for batch in chunks(&self.targets, self.batch, BATCH) {
            let to: Vec<Value> = batch.iter().map(|t| json!({ "number": format!("00{t}") })).collect();
            let payload = json!({ "messages": { "msg": [{
                "allowedChannels": self.channels,
                "from": self.source.as_deref().unwrap_or(APP_ID),
                "to": to,
                "body": { "type": "auto", "content": body },
                "minimumNumberOfMessageParts": 1,
                "maximumNumberOfMessageParts": MAX_PARTS,
            }]}});
            let req = HttpRequest::post(self.base.clone())
                .header("Accept", "application/json")
                .header("X-CM-PRODUCTTOKEN", expose(&self.token))
                .secret(expose(&self.token))
                .fixed(fixed)
                .json(payload);
            let outcome = match transport.execute(req).await {
                Ok(resp) if resp.ok() => match resp.json().as_ref().and_then(message_errors) {
                    Some(reason) => rejected(&reason),
                    None => resp.outcome(None),
                },
                Ok(resp) => resp.outcome(None),
                Err(o) => o,
            };
            outcomes.push(outcome);
        }
        combine(outcomes)
    }
}
