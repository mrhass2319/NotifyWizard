//! AWS End User Messaging Social (WhatsApp), SigV4. Ported from Apprise
//! `awswhatsapp.py` (text and template messages; attachments unsupported).

use async_trait::async_trait;
use serde_json::{json, Value};
use url::Url;

use super::common::*;
use super::sigv4::*;
use crate::format::merged;
use crate::services::*;
use crate::url::AppriseUrl;
use crate::{BodyFormat, Message, Transport};

pub(crate) static INFO: ServiceInfo = ServiceInfo {
    id: "awswhatsapp",
    name: "AWS WhatsApp",
    schemas: &["awswhatsapp"],
    docs_url: "https://appriseit.com/services/awswhatsapp/",
    tier: 2,
    supports_markdown: false,
    supports_html: false,
    max_body_len: Some(BODY_MAX),
    example: "awswhatsapp://{access_key}/{secret_key}/{region}/{from_phone_id}/{to_phone}",
};

const BODY_MAX: usize = 1024;
const META_API_VERSION: &str = "v23.0";

#[derive(Debug, Clone, PartialEq, Eq)]
enum Component {
    Body,
    Type,
    Text(String),
}

pub(crate) struct AwsWhatsApp {
    creds: AwsCreds,
    from_phone_id: String,
    targets: Vec<String>,
    template: Option<String>,
    language: String,
    /// Sorted template components; `named` when keys are parameter names.
    components: Vec<(String, Component)>,
    named: bool,
    pub(crate) base: Url,
}

fn component_key(k: &str) -> bool {
    let mut c = k.chars();
    match c.next() {
        Some('1'..='9') => c.all(|x| x.is_ascii_digit()),
        Some(f) if f.is_ascii_lowercase() || f == '_' => {
            c.all(|x| x.is_ascii_lowercase() || x.is_ascii_digit() || x == '_')
        }
        _ => false,
    }
}

fn phone_id(s: &str) -> bool {
    s.len() > 16
        && s.len() <= 128
        && s[..16].eq_ignore_ascii_case("phone-number-id-")
        && s[16..].chars().all(|c| c.is_ascii_alphanumeric())
}

pub(crate) fn parse(url: &str) -> Result<Box<dyn Notifier>, ParseError> {
    from_url(url).map(|n| Box::new(n) as Box<dyn Notifier>)
}

pub(crate) fn from_url(url: &str) -> Result<AwsWhatsApp, ParseError> {
    let u = AppriseUrl::parse(url)?;
    let (secret_key, region_name, idx) = split_secret(&u.path, |_| false);
    let creds = creds(&u, Some(u.host.clone()), secret_key, region_name, u.user.clone())?;
    let rest = if idx > 0 { &u.path[idx..] } else { &[][..] };
    let from_phone_id = rest.first().cloned().ok_or(ParseError::Missing("from_phone_id"))?;
    if !phone_id(&from_phone_id) {
        return Err(invalid("from_phone_id", "expected phone-number-id-..."));
    }
    let mut targets = Vec::new();
    for t in rest[1..].iter().cloned().chain(u.get_list("to")) {
        targets.push(phone(&t).ok_or_else(|| invalid("targets", format!("invalid phone number `{t}`")))?);
    }
    if targets.is_empty() {
        return Err(ParseError::Missing("targets"));
    }
    let template = u
        .get("template")
        .map(|t| {
            if t.len() <= 512 && !t.chars().any(|c| c.is_whitespace() || c.is_control()) {
                Ok(t.to_string())
            } else {
                Err(invalid("template", "invalid template name"))
            }
        })
        .transpose()?;
    let language = u.get("lang").unwrap_or("en_US").to_string();
    if language.len() > 32 || language.chars().any(|c| c.is_ascii_digit() || c.is_whitespace() || c.is_control()) {
        return Err(invalid("lang", "invalid language code"));
    }
    let mut components: Vec<(String, Component)> = Vec::new();
    for (k, v) in &u.payload_map {
        let (index, map_to) = match k.to_ascii_lowercase().as_str() {
            "body" => (v.clone(), Component::Body),
            "type" => (v.clone(), Component::Type),
            _ => (k.clone(), Component::Text(v.clone())),
        };
        if !component_key(&index) {
            return Err(invalid("template", format!("invalid template component id `{index}`")));
        }
        if components.iter().any(|(i, _)| *i == index) {
            return Err(invalid("template", format!("template component `{index}` assigned twice")));
        }
        components.push((index, map_to));
    }
    let positional = components.iter().filter(|(i, _)| i.chars().all(|c| c.is_ascii_digit())).count();
    if positional > 0 && positional < components.len() {
        return Err(invalid("template", "named and positional template components cannot be mixed"));
    }
    let named = !components.is_empty() && positional == 0;
    if named {
        components.sort_by(|a, b| a.0.cmp(&b.0));
    } else {
        components.sort_by_key(|(i, _)| i.parse::<u64>().unwrap_or(u64::MAX));
    }
    let base = endpoint("social-messaging", &creds.region, "/v1/whatsapp/send")?;
    Ok(AwsWhatsApp { creds, from_phone_id, targets, template, language, components, named, base })
}

impl AwsWhatsApp {
    fn message(&self, message: &Message) -> Value {
        let body = merged(message, BodyFormat::Text, Some(BODY_MAX));
        let Some(name) = &self.template else {
            return json!({"type": "text", "text": {"body": body}});
        };
        let mut template = json!({"name": name, "language": {"code": self.language}});
        if !self.components.is_empty() {
            let params: Vec<Value> = self
                .components
                .iter()
                .map(|(k, c)| {
                    let text = match c {
                        Component::Body => body.clone(),
                        Component::Type => type_str(message.notify_type).to_string(),
                        Component::Text(t) => t.clone(),
                    };
                    let mut p = json!({"type": "text", "text": text});
                    if self.named {
                        p["parameter_name"] = json!(k);
                    }
                    p
                })
                .collect();
            template["components"] = json!([{"type": "body", "parameters": params}]);
        }
        json!({"type": "template", "template": template})
    }
}

#[async_trait]
impl Notifier for AwsWhatsApp {
    fn service(&self) -> &'static ServiceInfo {
        &INFO
    }

    fn redacted_url(&self) -> String {
        let key = crate::url::enc(&self.creds.access_key);
        let targets: Vec<String> = self.targets.iter().map(|t| crate::url::enc(t)).collect();
        let mut q = vec![("lang", self.language.clone())];
        if let Some(t) = &self.template {
            q.push(("template", t.clone()));
        }
        redacted(
            "awswhatsapp",
            &[&key, MASK, &self.creds.region, &crate::url::enc(&self.from_phone_id), &targets.join("/")],
            &q,
        )
    }

    fn target_hosts(&self) -> Vec<String> {
        vec![display_host(&self.base)]
    }

    async fn send(&self, transport: &Transport, message: &Message) -> Outcome {
        let msg = self.message(message);
        let fixed = self.base.host_str().is_some_and(|h| h.ends_with(".amazonaws.com"));
        let mut outs = Vec::new();
        for to in &self.targets {
            let mut content = json!({"messaging_product": "whatsapp", "to": to});
            if let (Some(c), Some(m)) = (content.as_object_mut(), msg.as_object()) {
                c.extend(m.clone());
            }
            let payload = json!({
                "originationPhoneNumberId": self.from_phone_id,
                "metaApiVersion": META_API_VERSION,
                "message": b64(content.to_string().as_bytes()),
            });
            let body = payload.to_string().into_bytes();
            let req = signed_post(&self.creds, "social-messaging", self.base.clone(), "application/json", body, fixed);
            outs.push(send_ok(transport, req, &[200], |v| json_str(v, "messageId")).await);
        }
        combine(outs)
    }
}
