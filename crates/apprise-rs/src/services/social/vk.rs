//! VK (VKontakte) messages.send. Ported from Apprise `vk.py`.

use async_trait::async_trait;
use rand::Rng;
use secrecy::SecretString;
use serde_json::Value;
use url::Url;

use super::common::targets;
use crate::format::merged;
use crate::services::*;
use crate::transport::HttpRequest;
use crate::url::{join, AppriseUrl};
use crate::{BodyFormat, Message, Transport};

pub(crate) static INFO: ServiceInfo = ServiceInfo {
    id: "vk",
    name: "VK (Vkontakte)",
    schemas: &["vk"],
    docs_url: "https://appriseit.com/services/vk/",
    tier: 2,
    supports_markdown: false,
    supports_html: false,
    max_body_len: Some(9000),
    example: "vk://{token}/{peer_id}",
};

const API_VERSION: &str = "5.199";

pub(crate) struct Vk {
    token: SecretString,
    targets: Vec<String>,
    preview: bool,
    pub(crate) base: Url,
}

impl Vk {
    pub(crate) fn from_url(url: &str) -> Result<Self, ParseError> {
        let u = AppriseUrl::parse(url)?;
        let tok =
            token(Some(&u.host), "token", 8..=512, |c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))?;
        let mut ids = Vec::new();
        for t in targets(&u, &u.path) {
            let digits = t.strip_prefix('-').unwrap_or(&t);
            if digits.is_empty() || digits.len() > 20 || !digits.chars().all(|c| c.is_ascii_digit()) {
                return Err(invalid("target", format!("`{t}` is not a numeric peer id")));
            }
            ids.push(t);
        }
        if ids.is_empty() {
            return Err(ParseError::Missing("target"));
        }
        Ok(Self {
            token: secret(tok),
            targets: ids,
            preview: u.get_bool("preview", true),
            base: fixed_base("https://api.vk.ru/method/"),
        })
    }
}

pub(crate) fn parse(url: &str) -> Result<Box<dyn Notifier>, ParseError> {
    Ok(Box::new(Vk::from_url(url)?))
}

#[async_trait]
impl Notifier for Vk {
    fn service(&self) -> &'static ServiceInfo {
        &INFO
    }

    fn redacted_url(&self) -> String {
        format!("vk://{MASK}/{}?preview={}", self.targets.join("/"), if self.preview { "yes" } else { "no" })
    }

    fn target_hosts(&self) -> Vec<String> {
        vec![display_host(&self.base)]
    }

    async fn send(&self, transport: &Transport, message: &Message) -> Outcome {
        let text = merged(message, BodyFormat::Text, INFO.max_body_len);
        let url = join(&self.base, &["messages.send"]);
        let mut out = Vec::with_capacity(self.targets.len());
        for t in &self.targets {
            let rid: u32 = rand::thread_rng().gen_range(1..i32::MAX as u32);
            let mut form = vec![
                ("peer_id".to_string(), t.clone()),
                ("random_id".to_string(), rid.to_string()),
                ("message".to_string(), text.clone()),
                ("v".to_string(), API_VERSION.to_string()),
            ];
            if !self.preview {
                form.push(("dont_parse_links".into(), "1".into()));
            }
            let req = HttpRequest::post(url.clone())
                .fixed(true)
                .header("Accept", "application/json")
                .bearer(expose(&self.token))
                .form(form);
            out.push(
                super::common::send_checked(transport, req, |r| {
                    let v = r.json().unwrap_or(Value::Null);
                    if v.get("error").is_some() || v.get("response").is_none() {
                        Err(())
                    } else {
                        Ok(json_str(&v, "response"))
                    }
                })
                .await,
            );
        }
        combine(out)
    }
}
