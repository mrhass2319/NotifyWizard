//! Africa's Talking SMS. Ported from Apprise `africas_talking.py`.

use async_trait::async_trait;
use secrecy::SecretString;
use url::Url;

use super::common::{choice, chunks, host_entry, label, path_and_to, phone, sms_body};
use crate::services::*;
use crate::transport::HttpRequest;
use crate::url::{enc, AppriseUrl};
use crate::{Message, Transport};

pub(crate) static INFO: ServiceInfo = ServiceInfo {
    id: "africas_talking",
    name: "Africas Talking",
    schemas: &["atalk"],
    docs_url: "https://appriseit.com/services/africas_talking/",
    tier: 2,
    supports_markdown: false,
    supports_html: false,
    max_body_len: Some(160),
    example: "atalk://{appuser}@{apikey}/{phone}",
};

const MODES: &[&str] = &["bulksms", "premium", "sandbox"];
const HOSTS: &[&str] = &["api.africastalking.com", "content.africastalking.com", "api.sandbox.africastalking.com"];
const BATCH: usize = 50;

pub(crate) struct AfricasTalking {
    appuser: String,
    apikey: SecretString,
    sender: String,
    mode: &'static str,
    batch: bool,
    targets: Vec<String>,
    pub(crate) base: Url,
}

impl AfricasTalking {
    pub(crate) fn from_url(url: &str) -> Result<Self, ParseError> {
        let u = AppriseUrl::parse(url)?;
        let appuser = token(u.user.as_deref(), "appuser", 1..=128, alnum_dash)?;
        let mut raw = Vec::new();
        let apikey = match u.get("apikey") {
            Some(k) => {
                raw.extend(host_entry(&u));
                k.to_string()
            }
            None => u.host.clone(),
        };
        let apikey = token(Some(&apikey), "apikey", 1..=256, alnum_dash)?;
        raw.extend(path_and_to(&u));
        let mut targets = Vec::new();
        for t in raw {
            let full = phone(&t)?;
            targets.push(if t.trim_start().starts_with('+') { format!("+{full}") } else { full });
        }
        if targets.is_empty() {
            return Err(ParseError::Missing("targets"));
        }
        let mode = choice(u.get("mode"), "mode", MODES, MODES[0])?;
        let idx = MODES.iter().position(|m| *m == mode).unwrap_or(0);
        Ok(Self {
            appuser,
            apikey: secret(apikey),
            sender: label(u.get("from").unwrap_or("AFRICASTKNG"), "from", 64)?,
            mode,
            batch: u.get_bool("batch", false),
            targets,
            base: fixed_base(&format!("https://{}/version1/messaging", HOSTS[idx])),
        })
    }
}

pub(crate) fn parse(url: &str) -> Result<Box<dyn Notifier>, ParseError> {
    Ok(Box::new(AfricasTalking::from_url(url)?))
}

/// Recipient status codes 100 (Processed), 101 (Sent), 102 (Queued) are OK.
fn recipient_failure(v: &serde_json::Value) -> Option<String> {
    let recipients = v.get("SMSMessageData")?.get("Recipients")?.as_array()?;
    recipients.iter().find_map(|r| {
        let code = r.get("statusCode").and_then(|c| c.as_i64().or_else(|| c.as_str()?.parse().ok()));
        match code {
            Some(100..=102) => None,
            _ => Some(format!(
                "recipient {} status {}",
                r.get("number").and_then(|n| n.as_str()).unwrap_or("?"),
                r.get("status").and_then(|n| n.as_str()).unwrap_or("unknown")
            )),
        }
    })
}

#[async_trait]
impl Notifier for AfricasTalking {
    fn service(&self) -> &'static ServiceInfo {
        &INFO
    }

    fn redacted_url(&self) -> String {
        let t: Vec<String> = self.targets.iter().map(|t| enc(t)).collect();
        format!(
            "atalk://{}@{MASK}/{}?mode={}&from={}&batch={}",
            self.appuser,
            t.join("/"),
            self.mode,
            enc(&self.sender),
            if self.batch { "yes" } else { "no" }
        )
    }

    fn target_hosts(&self) -> Vec<String> {
        vec![display_host(&self.base)]
    }

    async fn send(&self, transport: &Transport, message: &Message) -> Outcome {
        let body = sms_body(message, INFO.max_body_len);
        let fixed = HOSTS.iter().any(|h| is_host(&self.base, h));
        let mut outcomes = Vec::new();
        for batch in chunks(&self.targets, self.batch, BATCH) {
            let form = vec![
                ("username".to_string(), self.appuser.clone()),
                ("to".to_string(), batch.join(",")),
                ("from".to_string(), self.sender.clone()),
                ("message".to_string(), body.clone()),
            ];
            let req = HttpRequest::post(self.base.clone())
                .header("Accept", "application/json")
                .header("apiKey", expose(&self.apikey))
                .secret(expose(&self.apikey))
                .fixed(fixed)
                .form(form);
            let outcome = match transport.execute(req).await {
                Ok(resp) if resp.ok() => match resp.json().as_ref().and_then(recipient_failure) {
                    Some(reason) => Outcome::Rejected { reason },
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
