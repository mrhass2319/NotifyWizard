//! Notifly. Ported from Apprise `notifly.py`.

use async_trait::async_trait;
use secrecy::SecretString;
use serde_json::{json, Value};
use url::Url;

use super::common::*;
use crate::format::title_text;
use crate::services::*;
use crate::transport::HttpRequest;
use crate::url::{enc, AppriseUrl};
use crate::{Message, Transport};

pub(crate) static INFO: ServiceInfo = ServiceInfo {
    id: "notifly",
    name: "Notifly",
    schemas: &["notifly"],
    docs_url: "https://github.com/caronc/apprise/wiki/Notify_notifly",
    tier: 2,
    supports_markdown: false,
    supports_html: false,
    max_body_len: None,
    example: "notifly://{apikey}/{workflow}/{subscriber_id}",
};

const API: &str = "https://api.notifly.io/v1/events/trigger";

pub(crate) struct Notifly {
    apikey: SecretString,
    workflow: String,
    targets: Vec<String>,
    extras: Vec<(String, String)>,
    pub(crate) base: Url,
}

impl Notifly {
    pub(crate) fn from_url(url: &str) -> Result<Self, ParseError> {
        let u = AppriseUrl::parse(url)?;
        let apikey = token(Some(&u.host), "apikey", 1..=256, token_char)?;
        let workflow = token(u.path.first().map(String::as_str), "workflow", 1..=128, token_char)?;
        let mut targets = Vec::new();
        for t in u.path.iter().skip(1).cloned().chain(u.get_list("to")) {
            targets.push(token(Some(&t), "subscriber", 1..=256, token_char)?);
        }
        if targets.is_empty() {
            return Err(ParseError::Missing("subscriber"));
        }
        if u.payload_map.iter().any(|(k, v)| k.is_empty() || k.chars().chain(v.chars()).any(char::is_control)) {
            return Err(invalid("payload", "invalid payload extra"));
        }
        Ok(Self { apikey: secret(apikey), workflow, targets, extras: u.payload_map.clone(), base: fixed_base(API) })
    }
}

pub(crate) fn parse(url: &str) -> Result<Box<dyn Notifier>, ParseError> {
    Ok(Box::new(Notifly::from_url(url)?))
}

#[async_trait]
impl Notifier for Notifly {
    fn service(&self) -> &'static ServiceInfo {
        &INFO
    }

    fn redacted_url(&self) -> String {
        let mut parts = vec![MASK.to_string(), enc(&self.workflow)];
        parts.extend(self.targets.iter().map(|t| enc(t)));
        let parts: Vec<&str> = parts.iter().map(String::as_str).collect();
        let extras: Vec<(&str, String)> = self.extras.iter().map(|(k, v)| (k.as_str(), v.clone())).collect();
        let mut out = redacted("notifly", &parts, &[]);
        let q: Vec<String> = extras.iter().map(|(k, v)| format!(":{}={}", enc(k), enc(v))).collect();
        if !q.is_empty() {
            out.push('?');
            out.push_str(&q.join("&"));
        }
        out
    }

    fn target_hosts(&self) -> Vec<String> {
        vec![display_host(&self.base)]
    }

    async fn send(&self, transport: &Transport, message: &Message) -> Outcome {
        let mut inner = json!({
            "title": title_text(message),
            "body": text(message, None),
            "type": type_str(message.notify_type),
        });
        for (k, v) in &self.extras {
            inner[k] = json!(v);
        }
        let mut outcomes = Vec::new();
        for target in &self.targets {
            let payload = json!({ "name": self.workflow, "to": { "subscriberId": target }, "payload": inner });
            let req = HttpRequest::post(self.base.clone())
                .header("Accept", "application/json")
                .header("Authorization", format!("ApiKey {}", expose(&self.apikey)))
                .header("Idempotency-Key", uuid::Uuid::new_v4().to_string())
                .json(payload)
                .fixed(is_host(&self.base, "api.notifly.io"))
                .secret(expose(&self.apikey));
            outcomes.push(
                send_check(transport, req, |r| {
                    let data = r.json().and_then(|v| v.get("data").cloned());
                    match data {
                        Some(Value::Object(d)) => {
                            let ok = d.get("acknowledged") == Some(&Value::Bool(true))
                                && d.get("status").and_then(Value::as_str) == Some("processed");
                            if ok {
                                Ok(d.get("transactionId").and_then(Value::as_str).map(str::to_string))
                            } else {
                                Err(format!("Notifly did not process the event: {}", r.snippet()))
                            }
                        }
                        _ => Ok(None),
                    }
                })
                .await,
            );
        }
        combine(outcomes)
    }
}
