//! Mattermost incoming webhooks. Ported from Apprise `mattermost.py`.

use async_trait::async_trait;
use secrecy::SecretString;
use serde_json::{json, Value};
use url::Url;

use super::*;
use crate::format::merged;
use crate::transport::HttpRequest;
use crate::url::{join, AppriseUrl};
use crate::{BodyFormat, Message, Transport};

pub(crate) static INFO: ServiceInfo = ServiceInfo {
    id: "mattermost",
    name: "Mattermost",
    schemas: &["mmost", "mmosts"],
    docs_url: "https://appriseit.com/services/mattermost/",
    tier: 1,
    supports_markdown: true,
    supports_html: false,
    max_body_len: Some(4000),
    example: "mmosts://{host}/{webhook_token}",
};

pub(crate) struct Mattermost {
    token: SecretString,
    botname: Option<String>,
    channels: Vec<String>,
    secure: bool,
    pub(crate) base: Url,
}

impl Mattermost {
    pub(crate) fn from_url(url: &str) -> Result<Self, ParseError> {
        let u = AppriseUrl::parse(url)?;
        let secure = u.schema == "mmosts";
        let mut path = u.path.clone();
        let tok = token(path.pop().as_deref(), "webhook_token", 1..=128, alnum_dash)?;
        let mut channels = Vec::new();
        for key in ["to", "channel", "channels"] {
            for c in u.get_list(key) {
                let c = c.trim_start_matches('#').to_string();
                channels.push(token(Some(&c), "channel", 1..=64, |ch| alnum_dash(ch) || ch == '.')?);
            }
        }
        Ok(Self {
            token: secret(tok),
            botname: u.get("botname").map(str::to_string).or_else(|| u.user.clone()),
            channels,
            secure,
            base: u.base_url(secure, &path)?,
        })
    }
}

pub(crate) fn parse(url: &str) -> Result<Box<dyn Notifier>, ParseError> {
    Ok(Box::new(Mattermost::from_url(url)?))
}

#[async_trait]
impl Notifier for Mattermost {
    fn service(&self) -> &'static ServiceInfo {
        &INFO
    }

    fn redacted_url(&self) -> String {
        let schema = if self.secure { "mmosts" } else { "mmost" };
        let bot = self.botname.as_deref().map(|b| format!("{}@", crate::url::enc(b))).unwrap_or_default();
        let ch =
            if self.channels.is_empty() { String::new() } else { format!("?channels={}", self.channels.join(",")) };
        format!("{schema}://{bot}{}{}/{MASK}/{ch}", display_host(&self.base), display_path(&self.base))
    }

    fn target_hosts(&self) -> Vec<String> {
        vec![display_host(&self.base)]
    }

    async fn send(&self, transport: &Transport, message: &Message) -> Outcome {
        let url = join(&self.base, &["hooks", expose(&self.token)]);
        let mut payload = json!({
            "text": merged(message, BodyFormat::Markdown, INFO.max_body_len),
            "username": self.botname.as_deref().unwrap_or(APP_ID),
        });
        let targets: Vec<Option<&String>> =
            if self.channels.is_empty() { vec![None] } else { self.channels.iter().map(Some).collect() };
        let mut outcomes = Vec::new();
        for ch in targets {
            if let Some(c) = ch {
                payload["channel"] = Value::String(c.clone());
            }
            let req = HttpRequest::post(url.clone()).json(payload.clone()).secret(expose(&self.token));
            outcomes.push(transport.send(req, |_| None).await);
        }
        combine(outcomes)
    }
}
