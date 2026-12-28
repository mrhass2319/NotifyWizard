//! Home Assistant persistent notifications. Ported from Apprise
//! `home_assistant.py`.

use async_trait::async_trait;
use secrecy::SecretString;
use serde_json::{json, Value};
use url::Url;

use super::*;
use crate::format::{body_as, title_text};
use crate::transport::HttpRequest;
use crate::url::{join, AppriseUrl};
use crate::{BodyFormat, Message, Transport};

pub(crate) static INFO: ServiceInfo = ServiceInfo {
    id: "hassio",
    name: "Home Assistant",
    schemas: &["hassio", "hassios"],
    docs_url: "https://appriseit.com/services/homeassistant/",
    tier: 1,
    supports_markdown: true,
    supports_html: false,
    max_body_len: None,
    example: "hassios://{host}/{long_lived_access_token}",
};

pub(crate) struct HomeAssistant {
    token: SecretString,
    nid: Option<String>,
    secure: bool,
    pub(crate) base: Url,
}

impl HomeAssistant {
    pub(crate) fn from_url(url: &str) -> Result<Self, ParseError> {
        let mut u = AppriseUrl::parse(url)?;
        let secure = u.schema == "hassios";
        let mut path = u.path.clone();
        let tok = token(
            u.get("token").map(str::to_string).or_else(|| path.pop()).as_deref(),
            "access_token",
            16..=1024,
            |c| alnum_dash(c) || c == '.',
        )?;
        let nid = u.get("nid").map(|n| token(Some(n), "nid", 1..=128, |c| alnum_dash(c) || c == '.')).transpose()?;
        if !secure && u.port.is_none() {
            u.port = Some(8123);
        }
        Ok(Self { token: secret(tok), nid, secure, base: u.base_url(secure, &path)? })
    }
}

pub(crate) fn parse(url: &str) -> Result<Box<dyn Notifier>, ParseError> {
    Ok(Box::new(HomeAssistant::from_url(url)?))
}

#[async_trait]
impl Notifier for HomeAssistant {
    fn service(&self) -> &'static ServiceInfo {
        &INFO
    }

    fn redacted_url(&self) -> String {
        let schema = if self.secure { "hassios" } else { "hassio" };
        format!("{schema}://{}{}/{MASK}", display_host(&self.base), display_path(&self.base))
    }

    fn target_hosts(&self) -> Vec<String> {
        vec![display_host(&self.base)]
    }

    async fn send(&self, transport: &Transport, message: &Message) -> Outcome {
        let url = join(&self.base, &["api", "services", "persistent_notification", "create"]);
        let markdown = message.format == BodyFormat::Markdown;
        let target = if markdown { BodyFormat::Markdown } else { BodyFormat::Text };
        let mut payload = json!({
            "title": title_text(message),
            "message": body_as(message, target, INFO.max_body_len),
        });
        if let Some(n) = &self.nid {
            payload["notification_id"] = Value::String(n.clone());
        }
        let req = HttpRequest::post(url).json(payload).bearer(expose(&self.token));
        transport.send(req, |_| None).await
    }
}
