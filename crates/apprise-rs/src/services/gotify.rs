//! Gotify. Ported from Apprise `gotify.py`.

use async_trait::async_trait;
use secrecy::SecretString;
use serde_json::json;
use url::Url;

use super::*;
use crate::format::{body_as, title_text};
use crate::transport::HttpRequest;
use crate::url::{join, AppriseUrl};
use crate::{BodyFormat, Message, Transport};

pub(crate) static INFO: ServiceInfo = ServiceInfo {
    id: "gotify",
    name: "Gotify",
    schemas: &["gotify", "gotifys"],
    docs_url: "https://appriseit.com/services/gotify/",
    tier: 1,
    supports_markdown: true,
    supports_html: false,
    max_body_len: None,
    example: "gotifys://{host}/{token}",
};

pub(crate) struct Gotify {
    token: SecretString,
    priority: u8,
    secure: bool,
    pub(crate) base: Url,
}

impl Gotify {
    pub(crate) fn from_url(url: &str) -> Result<Self, ParseError> {
        let u = AppriseUrl::parse(url)?;
        let secure = u.schema == "gotifys";
        let mut path = u.path.clone();
        let tok = token(path.pop().as_deref(), "token", 1..=128, |c| alnum_dash(c) || c == '.')?;
        let priority = match u.get("priority").map(str::to_ascii_lowercase).as_deref() {
            None | Some("normal" | "n") => 5,
            Some("low" | "l") => 0,
            Some("moderate" | "m") => 3,
            Some("high" | "h") => 8,
            Some("emergency" | "e") => 10,
            Some(n) => n
                .parse::<u8>()
                .ok()
                .filter(|n| *n <= 10)
                .ok_or_else(|| invalid("priority", "expected low|moderate|normal|high|emergency or 0-10"))?,
        };
        Ok(Self { token: secret(tok), priority, secure, base: u.base_url(secure, &path)? })
    }
}

pub(crate) fn parse(url: &str) -> Result<Box<dyn Notifier>, ParseError> {
    Ok(Box::new(Gotify::from_url(url)?))
}

#[async_trait]
impl Notifier for Gotify {
    fn service(&self) -> &'static ServiceInfo {
        &INFO
    }

    fn redacted_url(&self) -> String {
        let schema = if self.secure { "gotifys" } else { "gotify" };
        format!(
            "{schema}://{}{}/{MASK}/?priority={}",
            display_host(&self.base),
            display_path(&self.base),
            self.priority
        )
    }

    fn target_hosts(&self) -> Vec<String> {
        vec![display_host(&self.base)]
    }

    async fn send(&self, transport: &Transport, message: &Message) -> Outcome {
        let markdown = message.format == BodyFormat::Markdown;
        let target = if markdown { BodyFormat::Markdown } else { BodyFormat::Text };
        let mut payload = json!({
            "title": title_text(message),
            "message": body_as(message, target, INFO.max_body_len),
            "priority": self.priority,
        });
        if markdown {
            payload["extras"] = json!({ "client::display": { "contentType": "text/markdown" } });
        }
        let req = HttpRequest::post(join(&self.base, &["message"]))
            .header("X-Gotify-Key", expose(&self.token))
            .secret(expose(&self.token))
            .json(payload);
        transport.send(req, |v| json_str(v, "id")).await
    }
}
