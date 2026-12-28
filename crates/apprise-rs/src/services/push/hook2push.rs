//! hook2push. Ported from Apprise `hook2push.py`.

use async_trait::async_trait;
use secrecy::SecretString;
use serde_json::json;
use url::Url;

use super::common::*;
use crate::services::*;
use crate::transport::HttpRequest;
use crate::url::{join, AppriseUrl};
use crate::{Message, Transport};

pub(crate) static INFO: ServiceInfo = ServiceInfo {
    id: "hook2push",
    name: "hook2push",
    schemas: &["hook2push"],
    docs_url: "https://github.com/caronc/apprise/wiki/Notify_hook2push",
    tier: 2,
    supports_markdown: false,
    supports_html: false,
    max_body_len: Some(1000),
    example: "hook2push://{token}",
};

const API: &str = "https://hook2push.com/h/";

pub(crate) struct Hook2Push {
    token: SecretString,
    auth: Option<SecretString>,
    click: Option<String>,
    urgent: bool,
    pub(crate) base: Url,
}

impl Hook2Push {
    pub(crate) fn from_url(url: &str) -> Result<Self, ParseError> {
        let u = AppriseUrl::parse(url)?;
        let tok = token(arg_or_host(&u, &["token"]), "token", 32..=32, is_hex)?.to_ascii_lowercase();
        let auth = u
            .get("secret")
            .or(u.user.as_deref())
            .map(|s| token(Some(s), "secret", 1..=128, |c| c.is_ascii_graphic()))
            .transpose()?;
        Ok(Self {
            token: secret(tok),
            auth: auth.map(secret),
            click: link(u.get("click"), "click")?,
            urgent: u.get_bool("urgent", false),
            base: fixed_base(API),
        })
    }
}

pub(crate) fn parse(url: &str) -> Result<Box<dyn Notifier>, ParseError> {
    Ok(Box::new(Hook2Push::from_url(url)?))
}

/// `https://hook2push.com/h/{token}`
pub(crate) fn parse_native(url: &str) -> Option<Result<Box<dyn Notifier>, ParseError>> {
    let (u, rest) = native(url, &["hook2push.com", "www.hook2push.com"], &["h"], true)?;
    match rest.as_slice() {
        [tok] => Some(parse(&format!("hook2push://{tok}/{}", native_query(&u)))),
        _ => None,
    }
}

#[async_trait]
impl Notifier for Hook2Push {
    fn service(&self) -> &'static ServiceInfo {
        &INFO
    }

    fn redacted_url(&self) -> String {
        let auth = if self.auth.is_some() { format!("{MASK}@{MASK}") } else { MASK.to_string() };
        redacted(
            "hook2push",
            &[&auth],
            &[
                ("urgent", if self.urgent { "yes" } else { "no" }.into()),
                ("click", self.click.clone().unwrap_or_default()),
            ],
        )
    }

    fn target_hosts(&self) -> Vec<String> {
        vec![display_host(&self.base)]
    }

    async fn send(&self, transport: &Transport, message: &Message) -> Outcome {
        let mut payload = json!({ "body": text(message, INFO.max_body_len) });
        let t = title(message, 120);
        if !t.is_empty() {
            payload["title"] = json!(t);
        }
        if let Some(c) = &self.click {
            payload["url"] = json!(c);
        }
        if self.urgent {
            payload["time_sensitive"] = json!(true);
        }
        let mut req = HttpRequest::post(join(&self.base, &[expose(&self.token)]))
            .header("Accept", "application/json")
            .json(payload)
            .fixed(is_host(&self.base, "hook2push.com"))
            .secret(expose(&self.token));
        if let Some(a) = &self.auth {
            req = req.bearer(expose(a));
        }
        transport.send(req, |v| json_str(v, "id")).await
    }
}
