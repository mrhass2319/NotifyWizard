//! WhatsApp Cloud API (Meta Graph). Ported from Apprise `whatsapp.py`.

use async_trait::async_trait;
use secrecy::SecretString;
use serde_json::{json, Value};
use url::Url;

use super::common::{each, phone};
use crate::format::merged;
use crate::services::*;
use crate::transport::HttpRequest;
use crate::url::{enc, join, AppriseUrl};
use crate::{BodyFormat, Message, Transport};

pub(crate) static INFO: ServiceInfo = ServiceInfo {
    id: "whatsapp",
    name: "WhatsApp",
    schemas: &["whatsapp"],
    docs_url: "https://appriseit.com/services/whatsapp/",
    tier: 2,
    supports_markdown: false,
    supports_html: false,
    max_body_len: Some(1024),
    example: "whatsapp://{token}@{from_phone_id}/{phone}",
};

const API: &str = "https://graph.facebook.com/v21.0/";

enum Component {
    Text(String),
    Body,
    Type,
}

pub(crate) struct WhatsApp {
    token: SecretString,
    from_phone_id: String,
    template: Option<(String, String)>,
    components: Vec<Component>,
    targets: Vec<String>,
    pub(crate) base: Url,
}

fn component_id(s: &str) -> Option<u32> {
    s.parse::<u32>().ok().filter(|n| *n >= 1 && !s.starts_with('0'))
}

impl WhatsApp {
    pub(crate) fn from_url(url: &str) -> Result<Self, ParseError> {
        let u = AppriseUrl::parse(url)?;
        let (tpl, tok) = match &u.password {
            Some(p) => (u.user.clone(), Some(p.clone())),
            None => (None, u.user.clone()),
        };
        let tok = u.get("token").map(str::to_string).or(tok);
        let tok = token(tok.as_deref(), "token", 1..=1024, |c| c.is_ascii_alphanumeric())?;
        let from = u.get_any(&["source", "from"]).unwrap_or(&u.host);
        let from_phone_id = token(Some(from), "from_phone_id", 1..=32, |c| c.is_ascii_digit())?;
        let tpl = u.get("template").map(str::to_string).or(tpl);
        let template = match tpl {
            Some(t) => {
                let t = token(Some(&t), "template", 1..=512, |c| c.is_ascii_graphic())?;
                let lang = u.get_any(&["language", "lang"]).unwrap_or("en_US");
                let lang = token(Some(lang), "language", 1..=16, |c| c.is_ascii_alphabetic() || c == '_' || c == '-')?;
                Some((t, lang))
            }
            None => None,
        };
        let mut seen = Vec::new();
        let mut components = Vec::new();
        for (k, v) in &u.payload_map {
            let (idx, comp) = if let Some(n) = component_id(k) {
                (n, Component::Text(v.clone()))
            } else {
                let n = component_id(v).ok_or_else(|| invalid("template_mapping", format!(":{k}={v}")))?;
                match k.to_ascii_lowercase().as_str() {
                    "body" => (n, Component::Body),
                    "type" => (n, Component::Type),
                    _ => return Err(invalid("template_mapping", format!("unknown component `{k}`"))),
                }
            };
            if seen.contains(&idx) {
                return Err(invalid("template_mapping", format!("component {idx} assigned twice")));
            }
            seen.push(idx);
            components.push(comp);
        }
        let mut targets = Vec::new();
        for t in u.path.iter().cloned().chain(u.get_list("to")) {
            if let Some(p) = phone(&t) {
                targets.push(format!("+{p}"));
                continue;
            }
            let lower = t.to_ascii_lowercase();
            let gid = lower.strip_suffix("@g.us").unwrap_or(&lower).trim_start_matches('#');
            if gid.len() >= 16 && gid.chars().all(|c| c.is_ascii_digit()) {
                targets.push(format!("#{gid}"));
                continue;
            }
            return Err(invalid("target", format!("`{t}` is not a phone number or group id")));
        }
        if targets.is_empty() {
            return Err(ParseError::Missing("targets"));
        }
        Ok(Self { token: secret(tok), from_phone_id, template, components, targets, base: fixed_base(API) })
    }
}

pub(crate) fn parse(url: &str) -> Result<Box<dyn Notifier>, ParseError> {
    Ok(Box::new(WhatsApp::from_url(url)?))
}

#[async_trait]
impl Notifier for WhatsApp {
    fn service(&self) -> &'static ServiceInfo {
        &INFO
    }

    fn redacted_url(&self) -> String {
        let tpl = self.template.as_ref().map(|(t, _)| format!("{}:", enc(t))).unwrap_or_default();
        let t: Vec<String> = self.targets.iter().map(|t| enc(t)).collect();
        format!("whatsapp://{tpl}{MASK}@{}/{}", self.from_phone_id, t.join("/"))
    }

    fn target_hosts(&self) -> Vec<String> {
        vec![display_host(&self.base)]
    }

    async fn send(&self, transport: &Transport, message: &Message) -> Outcome {
        let body = merged(message, BodyFormat::Text, INFO.max_body_len);
        let mut base = json!({ "messaging_product": "whatsapp" });
        match &self.template {
            None => base["text"] = json!({ "body": body }),
            Some((name, lang)) => {
                base["template"] = json!({ "name": name, "language": { "code": lang } });
                if !self.components.is_empty() {
                    let params: Vec<Value> = self
                        .components
                        .iter()
                        .map(|c| {
                            let text = match c {
                                Component::Text(t) => t.as_str(),
                                Component::Body => body.as_str(),
                                Component::Type => type_str(message.notify_type),
                            };
                            json!({ "type": "text", "text": text })
                        })
                        .collect();
                    base["template"]["components"] = json!([{ "type": "body", "parameters": params }]);
                }
            }
        }
        let url = join(&self.base, &[&self.from_phone_id, "messages"]);
        each(&self.targets, |target| {
            let mut payload = base.clone();
            if let Some(g) = target.strip_prefix('#') {
                payload["to"] = json!(format!("{g}@g.us"));
                payload["recipient_type"] = json!("group");
            } else {
                payload["to"] = json!(target);
                payload["recipient_type"] = json!("individual");
            }
            let req = HttpRequest::post(url.clone())
                .header("Accept", "application/json")
                .bearer(expose(&self.token))
                .fixed(is_host(&self.base, "graph.facebook.com"))
                .json(payload);
            async move {
                transport.send(req, |v| v.get("messages").and_then(|m| m.get(0)).and_then(|m| json_str(m, "id"))).await
            }
        })
        .await
    }
}
