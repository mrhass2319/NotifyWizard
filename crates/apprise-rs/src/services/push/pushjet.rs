//! Pushjet (self-hosted). Ported from Apprise `pushjet.py`.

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
    id: "pushjet",
    name: "Pushjet",
    schemas: &["pjet", "pjets"],
    docs_url: "https://github.com/caronc/apprise/wiki/Notify_pushjet",
    tier: 2,
    supports_markdown: false,
    supports_html: false,
    max_body_len: None,
    example: "pjets://{host}/{secret_key}",
};

pub(crate) struct Pushjet {
    secret_key: SecretString,
    user: Option<String>,
    password: Option<SecretString>,
    secure: bool,
    pub(crate) base: Url,
}

impl Pushjet {
    pub(crate) fn from_url(url: &str) -> Result<Self, ParseError> {
        let u = AppriseUrl::parse(url)?;
        let secure = u.schema == "pjets";
        let key = u.get("secret").or(u.path.first().map(String::as_str));
        let key = token(key, "secret_key", 1..=256, token_char)?;
        Ok(Self {
            secret_key: secret(key),
            user: u.user.clone(),
            password: u.password.as_deref().map(secret),
            secure,
            base: u.base_url(secure, &[])?,
        })
    }
}

pub(crate) fn parse(url: &str) -> Result<Box<dyn Notifier>, ParseError> {
    Ok(Box::new(Pushjet::from_url(url)?))
}

#[async_trait]
impl Notifier for Pushjet {
    fn service(&self) -> &'static ServiceInfo {
        &INFO
    }

    fn redacted_url(&self) -> String {
        let schema = if self.secure { "pjets" } else { "pjet" };
        let auth = match &self.user {
            Some(u) if self.password.is_some() => format!("{}:{MASK}@", crate::url::enc(u)),
            Some(u) => format!("{}@", crate::url::enc(u)),
            None => String::new(),
        };
        format!("{schema}://{auth}{}/{MASK}/", display_host(&self.base))
    }

    fn target_hosts(&self) -> Vec<String> {
        vec![display_host(&self.base)]
    }

    async fn send(&self, transport: &Transport, message: &Message) -> Outcome {
        let payload = json!({
            "message": text(message, None),
            "title": title_text(message),
            "link": null,
            "level": null,
        });
        let mut url = join(&self.base, &["message", ""]);
        url.query_pairs_mut().append_pair("secret", expose(&self.secret_key));
        // Upstream posts a JSON document with a form content type.
        let mut req = HttpRequest::post(url)
            .raw("application/x-www-form-urlencoded; charset=utf-8", payload.to_string().into_bytes())
            .secret(expose(&self.secret_key));
        if let Some(user) = &self.user {
            req = req.basic(user, self.password.as_ref().map(expose));
        }
        transport.send(req, |_| None).await
    }
}
