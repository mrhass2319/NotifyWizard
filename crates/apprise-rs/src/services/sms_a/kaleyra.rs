//! Kaleyra. Ported from Apprise `kaleyra.py`.

use async_trait::async_trait;
use secrecy::SecretString;
use serde_json::{json, Value};
use url::Url;

use super::common::{chunks, ident, key, label, path_and_to, phones, sms_body};
use crate::services::*;
use crate::transport::{rejected, HttpRequest};
use crate::url::{enc, join, AppriseUrl};
use crate::{Message, Transport};

pub(crate) static INFO: ServiceInfo = ServiceInfo {
    id: "kaleyra",
    name: "Kaleyra",
    schemas: &["kaleyra", "klr"],
    docs_url: "https://appriseit.com/services/kaleyra/",
    tier: 2,
    supports_markdown: false,
    supports_html: false,
    max_body_len: Some(4000),
    example: "kaleyra://{sid}:{apikey}@{sender}/{phone}",
};

const REGIONS: &[(&str, &str)] = &[("in", "api.in.kaleyra.io"), ("sg", "api.kaleyra.io"), ("eu", "api.eu.kaleyra.io")];
const TYPES: &[&str] = &["DEFAULT", "TXN", "TXND", "MKT", "OTP"];
const BATCH: usize = 100;

pub(crate) struct Kaleyra {
    sid: String,
    apikey: SecretString,
    sender: String,
    region: &'static str,
    message_type: Option<&'static str>,
    template: Option<String>,
    flash: bool,
    batch: bool,
    targets: Vec<String>,
    pub(crate) base: Url,
}

fn region_host(region: &str) -> &'static str {
    REGIONS.iter().find(|(r, _)| *r == region).map_or("api.kaleyra.io", |(_, h)| h)
}

impl Kaleyra {
    pub(crate) fn from_url(url: &str) -> Result<Self, ParseError> {
        let u = AppriseUrl::parse(url)?;
        let sid = ident(u.get("sid").or(u.user.as_deref()), "sid", 128)?;
        let apikey = key(u.get("key").or(u.password.as_deref()), "apikey")?;
        let sender = label(u.get_any(&["sender", "from"]).unwrap_or(&u.host), "sender", 64)?;
        let region = match u.get("region").map(|r| r.trim().to_ascii_lowercase()) {
            None => "sg",
            Some(r) => REGIONS
                .iter()
                .find(|(k, _)| *k == r)
                .map(|(k, _)| *k)
                .ok_or_else(|| invalid("region", "expected in|sg|eu"))?,
        };
        let message_type = match u.get("type").map(|t| t.trim().to_ascii_uppercase()) {
            None => None,
            Some(t) => Some(*TYPES.iter().find(|k| **k == t).ok_or_else(|| invalid("type", TYPES.join("|")))?),
        };
        let template = u.get("template").map(|t| ident(Some(t), "template", 128)).transpose()?;
        let targets = phones(path_and_to(&u))?;
        if targets.is_empty() {
            return Err(ParseError::Missing("targets"));
        }
        Ok(Self {
            sid,
            apikey: secret(apikey),
            sender,
            region,
            message_type,
            template,
            flash: u.get_bool("flash", false),
            batch: u.get_bool("batch", false),
            targets,
            base: fixed_base(&format!("https://{}/v1", region_host(region))),
        })
    }
}

pub(crate) fn parse(url: &str) -> Result<Box<dyn Notifier>, ParseError> {
    Ok(Box::new(Kaleyra::from_url(url)?))
}

#[async_trait]
impl Notifier for Kaleyra {
    fn service(&self) -> &'static ServiceInfo {
        &INFO
    }

    fn redacted_url(&self) -> String {
        let mut q = format!(
            "region={}&flash={}&batch={}",
            self.region,
            if self.flash { "yes" } else { "no" },
            if self.batch { "yes" } else { "no" }
        );
        if let Some(t) = self.message_type {
            q.push_str(&format!("&type={t}"));
        }
        if let Some(t) = &self.template {
            q.push_str(&format!("&template={}", enc(t)));
        }
        format!("kaleyra://{}:{MASK}@{}/{}?{q}", enc(&self.sid), enc(&self.sender), self.targets.join("/"))
    }

    fn target_hosts(&self) -> Vec<String> {
        vec![display_host(&self.base)]
    }

    async fn send(&self, transport: &Transport, message: &Message) -> Outcome {
        let mut payload = json!({ "to": null, "sender": self.sender, "body": sms_body(message, INFO.max_body_len), "unicode": "AUTO" });
        if let Some(t) = self.message_type {
            payload["type"] = json!(t);
        }
        if let Some(t) = &self.template {
            payload["template_id"] = json!(t);
        }
        if self.flash {
            payload["flash"] = json!("1");
        }
        let url = join(&self.base, &[&self.sid, "messages"]);
        let fixed = is_host(&self.base, region_host(self.region));
        let mut outcomes = Vec::new();
        for batch in chunks(&self.targets, self.batch, BATCH) {
            let mut p = payload.clone();
            p["to"] = json!(batch.join(","));
            let req = HttpRequest::post(url.clone())
                .header("Accept", "application/json")
                .header("api-key", expose(&self.apikey))
                .secret(expose(&self.apikey))
                .fixed(fixed)
                .json(p);
            let outcome = match transport.execute(req).await {
                Ok(resp) => {
                    let v = resp.json();
                    let err = v.as_ref().and_then(|v| v.get("error")).is_some_and(|e| {
                        !(e.is_null() || e == &json!(false) || e == &json!({}) || e == &json!([]) || e == &json!(""))
                    });
                    if resp.ok() && err {
                        rejected(
                            v.as_ref().and_then(|v| v.get("message")).and_then(Value::as_str).unwrap_or("API error"),
                        )
                    } else {
                        resp.outcome(v.as_ref().and_then(|v| json_str(v, "id")))
                    }
                }
                Err(o) => o,
            };
            outcomes.push(outcome);
        }
        combine(outcomes)
    }
}
