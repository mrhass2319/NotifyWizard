//! Viber (Public Account bot). Ported from Apprise `viber.py`.

use async_trait::async_trait;
use secrecy::SecretString;
use serde_json::json;
use url::Url;

use super::common::{each, opaque, send_checked, targets};
use crate::format::merged;
use crate::services::*;
use crate::transport::HttpRequest;
use crate::url::{enc, AppriseUrl};
use crate::{BodyFormat, Message, Transport};

pub(crate) static INFO: ServiceInfo = ServiceInfo {
    id: "viber",
    name: "Viber",
    schemas: &["viber"],
    docs_url: "https://appriseit.com/services/viber/",
    tier: 2,
    supports_markdown: false,
    supports_html: false,
    max_body_len: Some(30000),
    example: "viber://{token}/{receiver_id}",
};

const API: &str = "https://chatapi.viber.com/pa/send_message";
const SENDER_MAX: usize = 28;

pub(crate) struct Viber {
    token: SecretString,
    targets: Vec<String>,
    source: Option<String>,
    avatar: Option<String>,
    pub(crate) base: Url,
}

impl Viber {
    pub(crate) fn from_url(url: &str) -> Result<Self, ParseError> {
        let u = AppriseUrl::parse(url)?;
        let mut entries: Vec<String> = Some(u.host.clone()).filter(|h| !h.is_empty()).into_iter().collect();
        entries.extend(u.path.iter().cloned());
        let tok = match u.get("token") {
            Some(t) => t.to_string(),
            None if !entries.is_empty() => entries.remove(0),
            None => return Err(ParseError::Missing("token")),
        };
        let tok = opaque(Some(&tok), "token", 256)?;
        let mut list = Vec::new();
        for t in targets(&u, &entries) {
            list.push(opaque(Some(&t), "receiver", 128)?);
        }
        if list.is_empty() {
            return Err(ParseError::Missing("targets"));
        }
        let source = u.get("from").map(|s| s.trim().chars().take(SENDER_MAX).collect::<String>());
        let avatar = u.get("avatar").map(str::to_string);
        if let Some(a) = &avatar {
            Url::parse(a).map_err(|_| invalid("avatar", "must be a URL"))?;
        }
        Ok(Self { token: secret(tok), targets: list, source, avatar, base: fixed_base(API) })
    }
}

pub(crate) fn parse(url: &str) -> Result<Box<dyn Notifier>, ParseError> {
    Ok(Box::new(Viber::from_url(url)?))
}

#[async_trait]
impl Notifier for Viber {
    fn service(&self) -> &'static ServiceInfo {
        &INFO
    }

    fn redacted_url(&self) -> String {
        let t: Vec<String> = self.targets.iter().map(|t| enc(t)).collect();
        format!("viber://{MASK}/{}", t.join("/"))
    }

    fn target_hosts(&self) -> Vec<String> {
        vec![display_host(&self.base)]
    }

    async fn send(&self, transport: &Transport, message: &Message) -> Outcome {
        let text = merged(message, BodyFormat::Text, INFO.max_body_len);
        let name = self.source.clone().unwrap_or_else(|| APP_ID.chars().take(SENDER_MAX).collect());
        let mut sender = json!({ "name": name });
        if let Some(a) = &self.avatar {
            sender["avatar"] = json!(a);
        }
        each(&self.targets, |dest| {
            let payload = json!({ "type": "text", "text": text, "sender": sender, "receiver": dest });
            let req = HttpRequest::post(self.base.clone())
                .header("X-Viber-Auth-Token", expose(&self.token))
                .secret(expose(&self.token))
                .fixed(is_host(&self.base, "chatapi.viber.com"))
                .json(payload);
            async move {
                send_checked(transport, req, |r| {
                    let v = r.json().ok_or(())?;
                    match v.get("status").and_then(serde_json::Value::as_i64) {
                        Some(0) => Ok(json_str(&v, "message_token")),
                        _ => Err(()),
                    }
                })
                .await
            }
        })
        .await
    }
}
