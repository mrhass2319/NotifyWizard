//! WAHA (WhatsApp HTTP API, self-hosted). Ported from Apprise `waha.py`.

use async_trait::async_trait;
use secrecy::SecretString;
use serde_json::json;
use url::Url;

use super::common::{each, opaque, targets, wa_target, whatsapp_body};
use crate::services::*;
use crate::transport::HttpRequest;
use crate::url::{enc, join, AppriseUrl};
use crate::{Message, Transport};

pub(crate) static INFO: ServiceInfo = ServiceInfo {
    id: "waha",
    name: "WAHA",
    schemas: &["waha", "wahas"],
    docs_url: "https://appriseit.com/services/waha/",
    tier: 2,
    supports_markdown: true,
    supports_html: false,
    max_body_len: Some(4096),
    example: "wahas://{apikey}@{host}/{phone}",
};

pub(crate) struct Waha {
    apikey: Option<SecretString>,
    session: String,
    preview: bool,
    targets: Vec<String>,
    secure: bool,
    pub(crate) base: Url,
}

impl Waha {
    pub(crate) fn from_url(url: &str) -> Result<Self, ParseError> {
        let u = AppriseUrl::parse(url)?;
        let secure = u.schema == "wahas";
        let apikey = u.get("apikey").or(u.user.as_deref()).map(|k| opaque(Some(k), "apikey", 256)).transpose()?;
        let session = match u.get("session") {
            Some(s) => token(Some(s), "session", 1..=128, token_char)?,
            None => "default".to_string(),
        };
        let mut list = Vec::new();
        for t in targets(&u, &u.path) {
            list.push(wa_target(&t, "@c.us").ok_or_else(|| invalid("target", format!("`{t}` is not a valid chat")))?);
        }
        if list.is_empty() {
            return Err(ParseError::Missing("targets"));
        }
        Ok(Self {
            apikey: apikey.map(secret),
            session,
            preview: u.get_bool("preview", true),
            targets: list,
            secure,
            base: u.base_url(secure, &["api".to_string()])?,
        })
    }
}

pub(crate) fn parse(url: &str) -> Result<Box<dyn Notifier>, ParseError> {
    Ok(Box::new(Waha::from_url(url)?))
}

#[async_trait]
impl Notifier for Waha {
    fn service(&self) -> &'static ServiceInfo {
        &INFO
    }

    fn redacted_url(&self) -> String {
        let schema = if self.secure { "wahas" } else { "waha" };
        let key = if self.apikey.is_some() { format!("{MASK}@") } else { String::new() };
        let t: Vec<String> = self.targets.iter().map(|t| enc(t)).collect();
        format!("{schema}://{key}{}/{}?session={}", display_host(&self.base), t.join("/"), enc(&self.session))
    }

    fn target_hosts(&self) -> Vec<String> {
        vec![display_host(&self.base)]
    }

    async fn send(&self, transport: &Transport, message: &Message) -> Outcome {
        let text = whatsapp_body(message, INFO.max_body_len);
        let url = join(&self.base, &["sendText"]);
        each(&self.targets, |chat| {
            let payload = json!({ "session": self.session, "chatId": chat, "text": text, "linkPreview": self.preview });
            let mut req = HttpRequest::post(url.clone()).header("Accept", "application/json").json(payload);
            if let Some(k) = &self.apikey {
                req = req.header("X-Api-Key", expose(k)).secret(expose(k));
            }
            async move { transport.send(req, |v| v.get("id").and_then(|i| json_str(i, "_serialized"))).await }
        })
        .await
    }
}
