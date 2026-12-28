//! EasySendSMS. Ported from Apprise `easysendsms.py`.

use async_trait::async_trait;
use secrecy::SecretString;
use serde_json::{json, Value};
use url::Url;

use super::common::{chunks, key, phone_min, sms_body};
use crate::services::*;
use crate::transport::{rejected, HttpRequest};
use crate::url::{enc, AppriseUrl};
use crate::{Message, Transport};

pub(crate) static INFO: ServiceInfo = ServiceInfo {
    id: "easysendsms",
    name: "EasySendSMS",
    schemas: &["easysendsms"],
    docs_url: "https://appriseit.com/services/easysendsms/",
    tier: 2,
    supports_markdown: false,
    supports_html: false,
    max_body_len: Some(765),
    example: "easysendsms://{apikey}/{sender}/{phone}",
};

const API: &str = "https://restapi.easysendsms.app/v1/rest/sms/send";
const UNICODE_MAXLEN: usize = 335;
const BATCH: usize = 30;
const GSM: &str = "@£$¥èéùìòÇ\nØø\rÅåΔ_ΦΓΛΩΠΨΣΘΞÆæßÉ !\"#¤%&'()*+,-./0123456789:;<=>?\
¡ABCDEFGHIJKLMNOPQRSTUVWXYZÄÖÑÜ§¿abcdefghijklmnopqrstuvwxyzäöñüà\x0c^{}\\[~]|€";

pub(crate) struct EasySendSms {
    apikey: SecretString,
    sender: String,
    unicode: bool,
    batch: bool,
    targets: Vec<String>,
    pub(crate) base: Url,
}

fn sender_id(v: &str) -> Result<String, ParseError> {
    let digits = v.strip_prefix('+').unwrap_or(v);
    let numeric = (1..=15).contains(&digits.len()) && digits.chars().all(|c| c.is_ascii_digit());
    let alpha = (1..=11).contains(&v.chars().count()) && !v.chars().any(char::is_control);
    if numeric || alpha {
        Ok(v.to_string())
    } else {
        Err(invalid("sender", "expected up to 15 digits or 11 characters"))
    }
}

impl EasySendSms {
    pub(crate) fn from_url(url: &str) -> Result<Self, ParseError> {
        let u = AppriseUrl::parse(url)?;
        let mut entries = u.path.clone();
        let apikey = match u.get("key") {
            Some(k) => {
                if !u.host.is_empty() {
                    entries.insert(0, u.host.clone());
                }
                k.to_string()
            }
            None => u.host.clone(),
        };
        let apikey = key(Some(&apikey), "apikey")?;
        if apikey.len() > 128 {
            return Err(invalid("apikey", "too long"));
        }
        let sender = match u.get("from") {
            Some(f) => f.to_string(),
            None if !entries.is_empty() => entries.remove(0),
            None => return Err(ParseError::Missing("sender")),
        };
        let sender = sender_id(&sender)?;
        let mut targets: Vec<String> = Vec::new();
        for t in entries.into_iter().chain(u.get_list("to")) {
            let p = phone_min(&t, 7)?;
            if !targets.contains(&p) {
                targets.push(p);
            }
        }
        if targets.is_empty() {
            return Err(ParseError::Missing("targets"));
        }
        Ok(Self {
            apikey: secret(apikey),
            sender,
            unicode: u.get_bool("unicode", false),
            batch: u.get_bool("batch", false),
            targets,
            base: fixed_base(API),
        })
    }
}

pub(crate) fn parse(url: &str) -> Result<Box<dyn Notifier>, ParseError> {
    Ok(Box::new(EasySendSms::from_url(url)?))
}

/// Success requires `status: OK` and one `OK...` message id per recipient.
fn check(v: Option<Value>, count: usize) -> Result<Option<String>, String> {
    let v = v.ok_or("unparseable response")?;
    let ids = v.get("messageIds").and_then(Value::as_array);
    match ids {
        Some(ids) if v.get("status").and_then(Value::as_str) == Some("OK") && ids.len() == count => {
            let ids: Vec<String> = ids.iter().map(|i| i.as_str().unwrap_or_default().to_string()).collect();
            if let Some(bad) = ids.iter().find(|i| !i.starts_with("OK")) {
                return Err(format!("recipient rejected: {bad}"));
            }
            Ok(Some(ids.join(",")))
        }
        _ => Err(v.get("description").and_then(Value::as_str).unwrap_or("unexpected response").to_string()),
    }
}

#[async_trait]
impl Notifier for EasySendSms {
    fn service(&self) -> &'static ServiceInfo {
        &INFO
    }

    fn redacted_url(&self) -> String {
        format!(
            "easysendsms://{MASK}/{}/{}?unicode={}&batch={}",
            enc(&self.sender),
            self.targets.join("/"),
            if self.unicode { "yes" } else { "no" },
            if self.batch { "yes" } else { "no" }
        )
    }

    fn target_hosts(&self) -> Vec<String> {
        vec![display_host(&self.base)]
    }

    async fn send(&self, transport: &Transport, message: &Message) -> Outcome {
        let max = if self.unicode { UNICODE_MAXLEN } else { INFO.max_body_len.unwrap_or(765) };
        let body = sms_body(message, Some(max));
        let kind = if self.unicode || !body.chars().all(|c| GSM.contains(c)) { "1" } else { "0" };
        let fixed = is_host(&self.base, "restapi.easysendsms.app");
        let mut outcomes = Vec::new();
        for batch in chunks(&self.targets, self.batch, BATCH) {
            let payload = json!({ "from": self.sender, "to": batch.join(","), "text": body, "type": kind });
            let req = HttpRequest::post(self.base.clone())
                .header("Accept", "application/json")
                .header("apikey", expose(&self.apikey))
                .secret(expose(&self.apikey))
                .fixed(fixed)
                .json(payload);
            let outcome = match transport.execute(req).await {
                Ok(resp) if resp.ok() => match check(resp.json(), batch.len()) {
                    Ok(id) => resp.outcome(id),
                    Err(reason) => rejected(&reason),
                },
                Ok(resp) => resp.outcome(None),
                Err(o) => o,
            };
            outcomes.push(outcome);
        }
        combine(outcomes)
    }
}
