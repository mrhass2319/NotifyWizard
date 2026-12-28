//! ArabyBot (WhatsApp). Ported from Apprise `arabybot.py`.

use std::collections::BTreeMap;

use async_trait::async_trait;
use secrecy::SecretString;
use serde_json::{json, Value};
use url::Url;

use super::common::{host_entry, path_and_to, phone, phones, sms_body};
use crate::services::*;
use crate::transport::HttpRequest;
use crate::url::{enc, join, AppriseUrl};
use crate::{Message, Transport};

pub(crate) static INFO: ServiceInfo = ServiceInfo {
    id: "arabybot",
    name: "ArabyBot",
    schemas: &["arabybot"],
    docs_url: "https://appriseit.com/services/arabybot/",
    tier: 2,
    supports_markdown: false,
    supports_html: false,
    max_body_len: Some(4096),
    example: "arabybot://{apikey}/{phone}",
};

const API: &str = "https://app.arabybot.com/api/v1/messages";
const TEMPLATE_MAXLEN: usize = 1024;

pub(crate) struct ArabyBot {
    apikey: SecretString,
    targets: Vec<String>,
    source: Option<String>,
    template: Option<String>,
    language: Option<String>,
    variables: BTreeMap<String, String>,
    body_variable: Option<String>,
    type_variable: Option<String>,
    pub(crate) base: Url,
}

fn var_ok(v: &str) -> bool {
    (1..=64).contains(&v.len()) && v.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
}

impl ArabyBot {
    pub(crate) fn from_url(url: &str) -> Result<Self, ParseError> {
        let u = AppriseUrl::parse(url)?;
        let mut raw = Vec::new();
        let apikey = match u.get("key") {
            Some(k) => {
                raw.extend(host_entry(&u));
                k.to_string()
            }
            None => u.host.clone(),
        };
        let apikey = apikey.trim().to_ascii_lowercase();
        let ok = apikey.strip_prefix("abk_").is_some_and(|h| h.len() == 48 && h.chars().all(|c| c.is_ascii_hexdigit()));
        if !ok {
            return Err(invalid("apikey", "expected abk_ followed by 48 hex characters"));
        }
        raw.extend(path_and_to(&u));
        let targets = phones(raw)?;
        if targets.is_empty() {
            return Err(ParseError::Missing("targets"));
        }
        let source = u.get("from").map(phone).transpose()?;
        let template = u
            .get("template")
            .map(|t| token(Some(t), "template", 1..=512, |c| c.is_ascii_alphanumeric() || c == '_'))
            .transpose()?;
        let language = match u.get("lang") {
            None => None,
            Some(l) => {
                let (a, b) = l.split_once('_').map_or((l, None), |(a, b)| (a, Some(b)));
                let ok = (2..=3).contains(&a.len())
                    && a.chars().all(|c| c.is_ascii_alphabetic())
                    && b.is_none_or(|b| (2..=4).contains(&b.len()) && b.chars().all(|c| c.is_ascii_alphabetic()));
                if !ok {
                    return Err(invalid("lang", "unexpected format"));
                }
                Some(l.to_string())
            }
        };
        let (mut variables, mut body_variable, mut type_variable) = (BTreeMap::new(), None, None);
        for (k, v) in &u.payload_map {
            let role = k.to_ascii_lowercase();
            let variable = if role == "body" || role == "type" { v.clone() } else { k.clone() };
            if !var_ok(&variable) {
                return Err(invalid("template_mapping", format!("invalid variable `{variable}`")));
            }
            if variables.contains_key(&variable)
                || body_variable.as_ref() == Some(&variable)
                || type_variable.as_ref() == Some(&variable)
            {
                return Err(invalid("template_mapping", format!("variable `{variable}` assigned twice")));
            }
            if v.chars().any(char::is_control) {
                return Err(invalid("template_mapping", "control characters not allowed"));
            }
            match role.as_str() {
                "body" => body_variable = Some(variable),
                "type" => type_variable = Some(variable),
                _ => {
                    variables.insert(variable, v.clone());
                }
            }
        }
        Ok(Self {
            apikey: secret(apikey),
            targets,
            source,
            template,
            language,
            variables,
            body_variable,
            type_variable,
            base: fixed_base(API),
        })
    }
}

pub(crate) fn parse(url: &str) -> Result<Box<dyn Notifier>, ParseError> {
    Ok(Box::new(ArabyBot::from_url(url)?))
}

#[async_trait]
impl Notifier for ArabyBot {
    fn service(&self) -> &'static ServiceInfo {
        &INFO
    }

    fn redacted_url(&self) -> String {
        let mut out = format!("arabybot://{MASK}/{}", self.targets.join("/"));
        let mut q = Vec::new();
        if let Some(s) = &self.source {
            q.push(format!("from={s}"));
        }
        if let Some(t) = &self.template {
            q.push(format!("template={t}"));
        }
        if let Some(l) = &self.language {
            q.push(format!("lang={}", enc(l)));
        }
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
        let mut payload = json!({});
        if let Some(t) = &self.template {
            let body = sms_body(message, Some(TEMPLATE_MAXLEN));
            payload["template"] = json!(t);
            if let Some(l) = &self.language {
                payload["language"] = json!(l);
            }
            let mut vars: serde_json::Map<String, Value> =
                self.variables.iter().map(|(k, v)| (k.clone(), json!(v))).collect();
            if let Some(b) = &self.body_variable {
                vars.insert(b.clone(), json!(body.split_whitespace().collect::<Vec<_>>().join(" ")));
            }
            if let Some(ty) = &self.type_variable {
                vars.insert(ty.clone(), json!(type_str(message.notify_type)));
            }
            if !vars.is_empty() {
                payload["variables"] = Value::Object(vars);
            }
        } else {
            payload["text"] = json!(sms_body(message, INFO.max_body_len));
        }
        if let Some(s) = &self.source {
            payload["from"] = json!(format!("+{s}"));
        }
        let url = join(&self.base, &[if self.template.is_some() { "template" } else { "text" }]);
        let fixed = is_host(&self.base, "app.arabybot.com");
        let mut outcomes = Vec::new();
        for target in &self.targets {
            let mut p = payload.clone();
            p["to"] = json!(format!("+{target}"));
            p["reference"] = json!(format!("apprise-{}", uuid::Uuid::new_v4()));
            let req = HttpRequest::post(url.clone())
                .header("Accept", "application/json")
                .bearer(expose(&self.apikey))
                .fixed(fixed)
                .json(p);
            outcomes.push(transport.send(req, |v| json_str(v, "id")).await);
        }
        combine(outcomes)
    }
}
