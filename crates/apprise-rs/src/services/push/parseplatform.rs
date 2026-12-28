//! Parse Platform (self-hosted). Ported from Apprise `parseplatform.py`.

use async_trait::async_trait;
use secrecy::SecretString;
use serde_json::json;
use url::Url;

use super::common::*;
use crate::format::title_text;
use crate::services::*;
use crate::transport::HttpRequest;
use crate::url::{join, AppriseUrl};
use crate::{Message, Transport};

pub(crate) static INFO: ServiceInfo = ServiceInfo {
    id: "parseplatform",
    name: "Parse Platform",
    schemas: &["parsep", "parseps"],
    docs_url: "https://github.com/caronc/apprise/wiki/Notify_parseplatform",
    tier: 2,
    supports_markdown: false,
    supports_html: false,
    max_body_len: None,
    example: "parseps://{app_id}:{master_key}@{host}",
};

pub(crate) struct ParsePlatform {
    app_id: SecretString,
    master_key: SecretString,
    device: &'static str,
    secure: bool,
    pub(crate) base: Url,
}

impl ParsePlatform {
    pub(crate) fn from_url(url: &str) -> Result<Self, ParseError> {
        let u = AppriseUrl::parse(url)?;
        let secure = u.schema == "parseps";
        let app = token(u.get("app_id").or(u.user.as_deref()), "app_id", 1..=256, token_char)?;
        let key = token(u.get("master_key").or(u.password.as_deref()), "master_key", 1..=256, token_char)?;
        let device = match u.get("device").map(str::to_ascii_lowercase) {
            None => "all",
            Some(d) => ["all", "ios", "android"]
                .into_iter()
                .find(|v| v.starts_with(d.as_str()))
                .ok_or_else(|| invalid("device", "expected all|ios|android"))?,
        };
        Ok(Self { app_id: secret(app), master_key: secret(key), device, secure, base: u.base_url(secure, &u.path)? })
    }
}

pub(crate) fn parse(url: &str) -> Result<Box<dyn Notifier>, ParseError> {
    Ok(Box::new(ParsePlatform::from_url(url)?))
}

#[async_trait]
impl Notifier for ParsePlatform {
    fn service(&self) -> &'static ServiceInfo {
        &INFO
    }

    fn redacted_url(&self) -> String {
        let schema = if self.secure { "parseps" } else { "parsep" };
        let host = format!("{MASK}:{MASK}@{}{}", display_host(&self.base), display_path(&self.base));
        redacted(schema, &[&host], &[("device", self.device.into())])
    }

    fn target_hosts(&self) -> Vec<String> {
        vec![display_host(&self.base)]
    }

    async fn send(&self, transport: &Transport, message: &Message) -> Outcome {
        let devices: Vec<&str> = if self.device == "all" { vec!["ios", "android"] } else { vec![self.device] };
        let payload = json!({
            "where": { "deviceType": { "$in": devices } },
            "data": { "title": title_text(message), "alert": text(message, None) },
        });
        let req = HttpRequest::post(join(&self.base, &["parse", "push", ""]))
            .header("X-Parse-Application-Id", expose(&self.app_id))
            .header("X-Parse-Master-Key", expose(&self.master_key))
            .json(payload)
            .secret(expose(&self.app_id))
            .secret(expose(&self.master_key));
        transport.send(req, |_| None).await
    }
}
