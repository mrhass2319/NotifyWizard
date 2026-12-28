//! Mobile Message (Australia). Ported from Apprise `mobilemessage.py`.

use async_trait::async_trait;
use secrecy::SecretString;
use serde_json::{json, Value};
use url::Url;

use super::common::{chunks, host_entry, ident, num, path_and_to, phone_min, sms_body};
use crate::services::*;
use crate::transport::{rejected, HttpRequest};
use crate::url::{enc, split_list, AppriseUrl};
use crate::{Message, Transport};

pub(crate) static INFO: ServiceInfo = ServiceInfo {
    id: "mobilemessage",
    name: "Mobile Message",
    schemas: &["mobilemessage", "mobilemsg"],
    docs_url: "https://appriseit.com/services/mobilemessage/",
    tier: 2,
    supports_markdown: false,
    supports_html: false,
    max_body_len: Some(MAX_PARTS_DEFAULT * GSM7_PART),
    example: "mobilemessage://{user}:{password}@{sender}/{phone}",
};

const API: &str = "https://api.mobilemessage.com.au/v1/messages";
const GSM7_PART: usize = 153;
const UCS2_PART: usize = 67;
const MAX_PARTS_DEFAULT: usize = 10;
const BATCH: usize = 10_000;

pub(crate) struct MobileMessage {
    user: String,
    password: SecretString,
    source: String,
    unicode: bool,
    max_parts: usize,
    reference: Option<String>,
    batch: bool,
    targets: Vec<String>,
    pub(crate) base: Url,
}

fn sender(s: &str) -> Result<String, ParseError> {
    let s = s.trim();
    let rest = s.strip_prefix('+').unwrap_or(s);
    let mut chars = rest.chars();
    let ok = chars.next().is_some_and(|c| c.is_ascii_alphanumeric())
        && (2..=20).contains(&rest.chars().count())
        && chars.all(|c| c.is_ascii_alphanumeric() || " ()_.-".contains(c));
    if !ok {
        return Err(invalid("sender", "expected 2-20 alphanumeric characters"));
    }
    if s.chars().all(|c| c.is_ascii_digit() || "+ ()-".contains(c)) {
        return Ok(s.chars().filter(char::is_ascii_digit).collect());
    }
    Ok(s.to_string())
}

/// Normalise to an Australian mobile in `614XXXXXXXX` form.
fn au_mobile(s: &str) -> Result<String, ParseError> {
    let mut no = phone_min(s, 9)?;
    if let Some(rest) = no.strip_prefix('0') {
        no = format!("61{rest}");
    } else if no.len() == 9 {
        no = format!("61{no}");
    }
    if no.len() == 11 && no.starts_with("614") {
        Ok(no)
    } else {
        Err(invalid("targets", format!("{s} is not an Australian mobile number")))
    }
}

impl MobileMessage {
    pub(crate) fn from_url(url: &str) -> Result<Self, ParseError> {
        let u = AppriseUrl::parse(url)?;
        let user = ident(u.user.as_deref(), "user", 128)?;
        let password = u.password.clone().filter(|p| !p.is_empty()).ok_or(ParseError::Missing("password"))?;
        let (source, mut raw) = match u.get("from") {
            Some(f) => (f.to_string(), split_list(&u.host)),
            None => (host_entry(&u).ok_or(ParseError::Missing("sender"))?, Vec::new()),
        };
        let source = sender(&source)?;
        raw.extend(path_and_to(&u));
        let targets = raw.iter().map(|t| au_mobile(t)).collect::<Result<Vec<_>, _>>()?;
        if targets.is_empty() {
            return Err(ParseError::Missing("targets"));
        }
        let max_parts = num::<usize>(&u, &["max_parts"], "max_parts")?.unwrap_or(MAX_PARTS_DEFAULT);
        if !(1..=99).contains(&max_parts) {
            return Err(invalid("max_parts", "must be between 1 and 99"));
        }
        let reference = u.get("ref").map(|r| ident(Some(r), "ref", 128)).transpose()?;
        Ok(Self {
            user,
            password: secret(password),
            source,
            unicode: u.get_bool("unicode", false),
            max_parts,
            reference,
            batch: u.get_bool("batch", true),
            targets,
            base: fixed_base(API),
        })
    }

    fn body_max(&self) -> usize {
        self.max_parts * if self.unicode { UCS2_PART } else { GSM7_PART }
    }
}

pub(crate) fn parse(url: &str) -> Result<Box<dyn Notifier>, ParseError> {
    Ok(Box::new(MobileMessage::from_url(url)?))
}

fn check(v: Option<&Value>, expected: usize) -> Result<(), String> {
    let v = v.ok_or("invalid JSON response")?;
    if v.get("status").and_then(Value::as_str) != Some("complete") {
        return Err("request was not completed".into());
    }
    let results = v.get("results").and_then(Value::as_array).ok_or("missing results")?;
    if results.len() != expected {
        return Err("unexpected result count".into());
    }
    let failed = results.iter().filter(|r| r.get("status").and_then(Value::as_str) != Some("success")).count();
    if failed > 0 {
        return Err(format!("{failed} of {expected} messages were not accepted"));
    }
    Ok(())
}

#[async_trait]
impl Notifier for MobileMessage {
    fn service(&self) -> &'static ServiceInfo {
        &INFO
    }

    fn redacted_url(&self) -> String {
        let mut q = format!(
            "unicode={}&batch={}&max_parts={}",
            if self.unicode { "yes" } else { "no" },
            if self.batch { "yes" } else { "no" },
            self.max_parts
        );
        if let Some(r) = &self.reference {
            q.push_str(&format!("&ref={}", enc(r)));
        }
        format!("mobilemessage://{}:{MASK}@{}/{}?{q}", enc(&self.user), enc(&self.source), self.targets.join("/"))
    }

    fn target_hosts(&self) -> Vec<String> {
        vec![display_host(&self.base)]
    }

    async fn send(&self, transport: &Transport, message: &Message) -> Outcome {
        let body = sms_body(message, Some(self.body_max()));
        let fixed = is_host(&self.base, "api.mobilemessage.com.au");
        let mut outcomes = Vec::new();
        for batch in chunks(&self.targets, self.batch, BATCH) {
            let messages: Vec<Value> = batch
                .iter()
                .map(|t| {
                    let mut m = json!({ "to": t, "message": body, "sender": self.source });
                    if let Some(r) = &self.reference {
                        m["custom_ref"] = json!(r);
                    }
                    m
                })
                .collect();
            let payload = json!({ "messages": messages, "enable_unicode": self.unicode, "max_parts": self.max_parts });
            let req = HttpRequest::post(self.base.clone())
                .header("Accept", "application/json")
                .header("Idempotency-Key", uuid::Uuid::new_v4().to_string())
                .basic(&self.user, Some(expose(&self.password)))
                .fixed(fixed)
                .json(payload);
            let outcome = match transport.execute(req).await {
                Ok(resp) if resp.ok() => match check(resp.json().as_ref(), batch.len()) {
                    Ok(()) => resp.outcome(None),
                    Err(e) => rejected(&e),
                },
                Ok(resp) => resp.outcome(None),
                Err(o) => o,
            };
            outcomes.push(outcome);
        }
        combine(outcomes)
    }
}
