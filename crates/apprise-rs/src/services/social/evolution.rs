//! Evolution API (WhatsApp, self-hosted). Ported from Apprise `evolution.py`.

use async_trait::async_trait;
use secrecy::SecretString;
use serde_json::json;
use url::Url;

use super::common::{each, opaque, phone, whatsapp_body};
use crate::services::*;
use crate::transport::HttpRequest;
use crate::url::{enc, join, AppriseUrl};
use crate::{Message, Transport};

pub(crate) static INFO: ServiceInfo = ServiceInfo {
    id: "evolution",
    name: "Evolution API",
    schemas: &["evolution", "evolutions"],
    docs_url: "https://appriseit.com/services/evolution/",
    tier: 2,
    supports_markdown: true,
    supports_html: false,
    max_body_len: None,
    example: "evolutions://{apikey}@{host}/{instance}/{phone}",
};

pub(crate) struct Evolution {
    apikey: SecretString,
    instance: String,
    phones: Vec<String>,
    secure: bool,
    pub(crate) base: Url,
}

impl Evolution {
    pub(crate) fn from_url(url: &str) -> Result<Self, ParseError> {
        let u = AppriseUrl::parse(url)?;
        let secure = u.schema == "evolutions";
        let key = opaque(u.user.as_deref(), "apikey", 256)?;
        let mut path = u.path.clone();
        if path.is_empty() {
            return Err(ParseError::Missing("instance"));
        }
        let instance = token(Some(&path.remove(0)), "instance", 1..=128, token_char)?;
        let mut phones = Vec::new();
        for t in path.into_iter().chain(u.get_list("to")) {
            phones.push(phone(&t).ok_or_else(|| invalid("target", format!("`{t}` is not a phone number")))?);
        }
        if phones.is_empty() {
            return Err(ParseError::Missing("targets"));
        }
        Ok(Self { apikey: secret(key), instance, phones, secure, base: u.base_url(secure, &[])? })
    }
}

pub(crate) fn parse(url: &str) -> Result<Box<dyn Notifier>, ParseError> {
    Ok(Box::new(Evolution::from_url(url)?))
}

#[async_trait]
impl Notifier for Evolution {
    fn service(&self) -> &'static ServiceInfo {
        &INFO
    }

    fn redacted_url(&self) -> String {
        let schema = if self.secure { "evolutions" } else { "evolution" };
        format!("{schema}://{MASK}@{}/{}/{}", display_host(&self.base), enc(&self.instance), self.phones.join("/"))
    }

    fn target_hosts(&self) -> Vec<String> {
        vec![display_host(&self.base)]
    }

    async fn send(&self, transport: &Transport, message: &Message) -> Outcome {
        let text = whatsapp_body(message, INFO.max_body_len);
        let url = join(&self.base, &["message", "sendText", &self.instance]);
        each(&self.phones, |number| {
            let req = HttpRequest::post(url.clone())
                .header("apikey", expose(&self.apikey))
                .secret(expose(&self.apikey))
                .json(json!({ "number": number, "text": text }));
            async move { transport.send(req, |v| v.get("key").and_then(|k| json_str(k, "id"))).await }
        })
        .await
    }
}
