//! Faraz SMS (IranPayamak). Ported from Apprise `farazsms.py`.

use async_trait::async_trait;
use secrecy::SecretString;
use serde_json::{json, Value};
use url::Url;

use super::common::{choice, chunks, key, phone, phone_min, sms_body};
use crate::services::*;
use crate::transport::{rejected, HttpRequest};
use crate::url::AppriseUrl;
use crate::{Message, Transport};

pub(crate) static INFO: ServiceInfo = ServiceInfo {
    id: "farazsms",
    name: "Faraz SMS",
    schemas: &["farazsms"],
    docs_url: "https://appriseit.com/services/farazsms/",
    tier: 2,
    supports_markdown: false,
    supports_html: false,
    max_body_len: Some(160),
    example: "farazsms://{apikey}/{from_phone}/{phone}",
};

const API: &str = "https://api.iranpayamak.com/ws/v1/sms/simple";
const FORMATS: &[&str] = &["english", "persian"];
const FAILED: &[&str] = &["insufficient-balance", "cancelled", "rejected"];
const BATCH: usize = 100;

pub(crate) struct FarazSms {
    apikey: SecretString,
    source: String,
    batch: bool,
    number_format: &'static str,
    targets: Vec<String>,
    pub(crate) base: Url,
}

/// Iranian mobile number normalised to `09xxxxxxxxx`.
fn iran_mobile(v: &str) -> Result<String, ParseError> {
    phone(v)?;
    let s: String = v.chars().filter(|c| c.is_ascii_digit() || *c == '+').collect();
    let s = s.strip_prefix('+').or_else(|| s.strip_prefix("00")).unwrap_or(&s);
    let s = s.strip_prefix("98").filter(|r| r.len() >= 10).unwrap_or(s);
    let s = s.strip_prefix('0').unwrap_or(s);
    if s.len() == 10 && s.starts_with('9') && s.chars().all(|c| c.is_ascii_digit()) {
        Ok(format!("0{s}"))
    } else {
        Err(invalid("targets", format!("`{v}` is not an Iranian mobile number")))
    }
}

impl FarazSms {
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
        let source = match u.get("from") {
            Some(f) => f.to_string(),
            None if !entries.is_empty() => entries.remove(0),
            None => return Err(ParseError::Missing("from_phone")),
        };
        let source = phone_min(&source, 3)?;
        let mut targets: Vec<String> = Vec::new();
        for t in entries.into_iter().chain(u.get_list("to")) {
            let m = iran_mobile(&t)?;
            if !targets.contains(&m) {
                targets.push(m);
            }
        }
        if targets.is_empty() {
            return Err(ParseError::Missing("targets"));
        }
        Ok(Self {
            apikey: secret(apikey),
            source,
            batch: u.get_bool("batch", false),
            number_format: choice(u.get("number_format"), "number_format", FORMATS, "english")?,
            targets,
            base: fixed_base(API),
        })
    }
}

pub(crate) fn parse(url: &str) -> Result<Box<dyn Notifier>, ParseError> {
    Ok(Box::new(FarazSms::from_url(url)?))
}

fn api_error(v: Option<Value>) -> Option<String> {
    let Some(v) = v else { return Some("unparseable response".into()) };
    let state = v.get("data").and_then(|d| d.get("status")).and_then(Value::as_str);
    if v.get("status").and_then(Value::as_str) != Some("success") || state.is_some_and(|s| FAILED.contains(&s)) {
        let msg = v.get("message").and_then(Value::as_str).or(state).unwrap_or("API error");
        return Some(msg.to_string());
    }
    None
}

#[async_trait]
impl Notifier for FarazSms {
    fn service(&self) -> &'static ServiceInfo {
        &INFO
    }

    fn redacted_url(&self) -> String {
        format!(
            "farazsms://{MASK}/{}/{}?batch={}&number_format={}",
            self.source,
            self.targets.join("/"),
            if self.batch { "yes" } else { "no" },
            self.number_format
        )
    }

    fn target_hosts(&self) -> Vec<String> {
        vec![display_host(&self.base)]
    }

    async fn send(&self, transport: &Transport, message: &Message) -> Outcome {
        let body = sms_body(message, INFO.max_body_len);
        let fixed = is_host(&self.base, "api.iranpayamak.com");
        let mut outcomes = Vec::new();
        for batch in chunks(&self.targets, self.batch, BATCH) {
            let payload = json!({
                "text": body,
                "line_number": self.source,
                "number_format": self.number_format,
                "recipients": batch,
            });
            let req = HttpRequest::post(self.base.clone())
                .header("Accept", "application/json")
                .header("Api-Key", expose(&self.apikey))
                .header("Idempotency-Key", uuid::Uuid::new_v4().to_string())
                .secret(expose(&self.apikey))
                .fixed(fixed)
                .json(payload);
            let outcome = match transport.execute(req).await {
                Ok(resp) if resp.ok() => match api_error(resp.json()) {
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
