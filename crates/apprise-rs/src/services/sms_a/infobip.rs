//! Infobip SMS. Ported from Apprise `infobip.py`.

use async_trait::async_trait;
use secrecy::SecretString;
use serde_json::{json, Value};
use url::Url;

use super::common::{key, label, path_and_to, phones, sms_body};
use crate::services::*;
use crate::transport::{rejected, HttpRequest};
use crate::url::{base_url, enc, validate_hostname, AppriseUrl};
use crate::{Message, Transport};

pub(crate) static INFO: ServiceInfo = ServiceInfo {
    id: "infobip",
    name: "Infobip",
    schemas: &["infobip"],
    docs_url: "https://appriseit.com/services/infobip/",
    tier: 2,
    supports_markdown: false,
    supports_html: false,
    max_body_len: Some(160),
    example: "infobip://{apikey}@{host}/{phone}",
};

const DOMAIN: &str = "api.infobip.com";
const FAILED: &[&str] = &["UNDELIVERABLE", "EXPIRED", "REJECTED"];

pub(crate) struct Infobip {
    apikey: SecretString,
    source: Option<String>,
    targets: Vec<String>,
    pub(crate) base: Url,
}

impl Infobip {
    pub(crate) fn from_url(url: &str) -> Result<Self, ParseError> {
        let u = AppriseUrl::parse(url)?;
        let apikey = key(u.get("key").or(u.user.as_deref()), "apikey")?;
        let mut host = u.hostname()?;
        if !host.contains('.') {
            host = validate_hostname(&format!("{host}.{DOMAIN}"))?;
        }
        let source = u.get("from").map(|s| label(s, "from", 64)).transpose()?;
        let targets = phones(path_and_to(&u))?;
        if targets.is_empty() {
            return Err(ParseError::Missing("targets"));
        }
        Ok(Self { apikey: secret(apikey), source, targets, base: base_url(true, &host, u.port, &[])? })
    }
}

pub(crate) fn parse(url: &str) -> Result<Box<dyn Notifier>, ParseError> {
    Ok(Box::new(Infobip::from_url(url)?))
}

fn failure(v: &Value) -> Option<String> {
    v.get("messages")?.as_array()?.iter().find_map(|m| {
        let st = m.get("status")?;
        let group = st.get("groupName")?.as_str()?;
        FAILED.contains(&group).then(|| st.get("description").and_then(Value::as_str).unwrap_or(group).to_string())
    })
}

#[async_trait]
impl Notifier for Infobip {
    fn service(&self) -> &'static ServiceInfo {
        &INFO
    }

    fn redacted_url(&self) -> String {
        let from = self.source.as_ref().map(|s| format!("?from={}", enc(s))).unwrap_or_default();
        format!("infobip://{MASK}@{}/{}{from}", display_host(&self.base), self.targets.join("/"))
    }

    fn target_hosts(&self) -> Vec<String> {
        vec![display_host(&self.base)]
    }

    async fn send(&self, transport: &Transport, message: &Message) -> Outcome {
        let body = sms_body(message, INFO.max_body_len);
        let mut url = self.base.clone();
        url.set_path("/sms/3/messages");
        let fixed = self.base.host_str().is_some_and(|h| h.ends_with(&format!(".{DOMAIN}")) || h == DOMAIN);
        let mut outcomes = Vec::new();
        for target in &self.targets {
            let mut msg = json!({ "destinations": [{ "to": target }], "content": { "text": body } });
            if let Some(s) = &self.source {
                msg["sender"] = json!(s);
            }
            let req = HttpRequest::post(url.clone())
                .header("Accept", "application/json")
                .header("Authorization", format!("App {}", expose(&self.apikey)))
                .secret(expose(&self.apikey))
                .fixed(fixed)
                .json(json!({ "messages": [msg] }));
            let outcome = match transport.execute(req).await {
                Ok(resp) if resp.ok() => match resp.json().as_ref().and_then(failure) {
                    Some(reason) => rejected(&reason),
                    None => resp.outcome(resp.json().as_ref().and_then(|v| json_str(v, "bulkId"))),
                },
                Ok(resp) => resp.outcome(None),
                Err(o) => o,
            };
            outcomes.push(outcome);
        }
        combine(outcomes)
    }
}
