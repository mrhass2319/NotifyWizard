//! Gupshup (WhatsApp). Ported from Apprise `gupshup.py`.

use std::collections::BTreeMap;

use async_trait::async_trait;
use secrecy::SecretString;
use serde_json::{json, Value};
use url::Url;

use super::common::{ident, key, path_and_to, phone, phones, sms_body};
use crate::services::*;
use crate::transport::{rejected, HttpRequest};
use crate::url::{enc, join, AppriseUrl};
use crate::{Message, Transport};

pub(crate) static INFO: ServiceInfo = ServiceInfo {
    id: "gupshup",
    name: "Gupshup",
    schemas: &["gupshup"],
    docs_url: "https://appriseit.com/services/gupshup/",
    tier: 2,
    supports_markdown: false,
    supports_html: false,
    max_body_len: Some(4096),
    example: "gupshup://{app}:{apikey}@{source}/{phone}",
};

const API: &str = "https://api.gupshup.io/wa/api/v1";

#[derive(Clone)]
enum Fill {
    Text(String),
    Body,
    Type,
}

pub(crate) struct Gupshup {
    app: String,
    apikey: SecretString,
    source: String,
    template: Option<String>,
    params: BTreeMap<u32, Fill>,
    targets: Vec<String>,
    pub(crate) base: Url,
}

fn index(v: &str) -> Option<u32> {
    let v = v.trim();
    (!v.starts_with('0') && !v.is_empty() && v.chars().all(|c| c.is_ascii_digit())).then(|| v.parse().ok()).flatten()
}

impl Gupshup {
    pub(crate) fn from_url(url: &str) -> Result<Self, ParseError> {
        let u = AppriseUrl::parse(url)?;
        let app = ident(u.get("app").or(u.user.as_deref()), "app", 128)?;
        let apikey = key(u.get("key").or(u.password.as_deref()), "apikey")?;
        let source = phone(u.get_any(&["source", "from"]).unwrap_or(&u.host))?;
        let template = u.get("template").map(|t| ident(Some(t), "template", 128)).transpose()?;
        let mut params = BTreeMap::new();
        for (k, v) in &u.payload_map {
            let (idx, fill) = match (index(k), k.trim().to_ascii_lowercase().as_str()) {
                (Some(i), _) => {
                    if v.chars().any(char::is_control) {
                        return Err(invalid("template_mapping", "control characters not allowed"));
                    }
                    (i, Fill::Text(v.clone()))
                }
                (None, "body") => {
                    (index(v).ok_or_else(|| invalid("template_mapping", "expected :body=<n>"))?, Fill::Body)
                }
                (None, "type") => {
                    (index(v).ok_or_else(|| invalid("template_mapping", "expected :type=<n>"))?, Fill::Type)
                }
                _ => return Err(invalid("template_mapping", format!("invalid placeholder `:{k}`"))),
            };
            if params.insert(idx, fill).is_some() {
                return Err(invalid("template_mapping", format!("placeholder {idx} assigned twice")));
            }
        }
        let targets = phones(path_and_to(&u))?;
        if targets.is_empty() {
            return Err(ParseError::Missing("targets"));
        }
        Ok(Self { app, apikey: secret(apikey), source, template, params, targets, base: fixed_base(API) })
    }
}

pub(crate) fn parse(url: &str) -> Result<Box<dyn Notifier>, ParseError> {
    Ok(Box::new(Gupshup::from_url(url)?))
}

#[async_trait]
impl Notifier for Gupshup {
    fn service(&self) -> &'static ServiceInfo {
        &INFO
    }

    fn redacted_url(&self) -> String {
        let tpl = self.template.as_ref().map(|t| format!("?template={}", enc(t))).unwrap_or_default();
        format!("gupshup://{}:{MASK}@{}/{}{tpl}", enc(&self.app), self.source, self.targets.join("/"))
    }

    fn target_hosts(&self) -> Vec<String> {
        vec![display_host(&self.base)]
    }

    async fn send(&self, transport: &Transport, message: &Message) -> Outcome {
        let body = sms_body(message, INFO.max_body_len);
        let (url, extra) = match &self.template {
            Some(id) => {
                let params: Vec<String> = self
                    .params
                    .values()
                    .map(|f| match f {
                        Fill::Text(t) => t.clone(),
                        Fill::Body => body.clone(),
                        Fill::Type => type_str(message.notify_type).to_string(),
                    })
                    .collect();
                (
                    join(&self.base, &["template", "msg"]),
                    vec![("template".to_string(), json!({ "id": id, "params": params }).to_string())],
                )
            }
            None => (
                join(&self.base, &["msg"]),
                vec![
                    ("channel".to_string(), "whatsapp".to_string()),
                    ("message".to_string(), json!({ "type": "text", "text": body }).to_string()),
                ],
            ),
        };
        let fixed = is_host(&self.base, "api.gupshup.io");
        let mut outcomes = Vec::new();
        for target in &self.targets {
            let mut form = vec![
                ("source".to_string(), self.source.clone()),
                ("src.name".to_string(), self.app.clone()),
                ("destination".to_string(), target.clone()),
            ];
            form.extend(extra.iter().cloned());
            let req = HttpRequest::post(url.clone())
                .header("Accept", "application/json")
                .header("apikey", expose(&self.apikey))
                .secret(expose(&self.apikey))
                .fixed(fixed)
                .form(form);
            let outcome = match transport.execute(req).await {
                Ok(resp) => {
                    let v = resp.json();
                    if resp.ok() && v.as_ref().and_then(|v| v.get("status")).and_then(Value::as_str) == Some("error") {
                        rejected(
                            v.as_ref().and_then(|v| v.get("message")).and_then(Value::as_str).unwrap_or("API error"),
                        )
                    } else {
                        resp.outcome(v.as_ref().and_then(|v| json_str(v, "messageId")))
                    }
                }
                Err(o) => o,
            };
            outcomes.push(outcome);
        }
        combine(outcomes)
    }
}
