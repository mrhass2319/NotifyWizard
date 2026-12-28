//! Signalgrid. Ported from Apprise `signalgrid.py`.

use async_trait::async_trait;
use secrecy::SecretString;
use url::Url;

use super::super::*;
use super::common::secret_token;
use crate::format::{body_as, title_text};
use crate::transport::HttpRequest;
use crate::url::{enc, AppriseUrl};
use crate::{BodyFormat, Message, NotifyType, Transport};

pub(crate) static INFO: ServiceInfo = ServiceInfo {
    id: "signalgrid",
    name: "Signalgrid",
    schemas: &["signalgrid"],
    docs_url: "https://docs.signalgrid.co/integrations/apprise/",
    tier: 2,
    supports_markdown: false,
    supports_html: false,
    max_body_len: None,
    example: "signalgrid://{client_key}/{channel}",
};

const API: &str = "https://api.signalgrid.co/v1/push";
const HOST: &str = "api.signalgrid.co";

pub(crate) struct Signalgrid {
    client_key: SecretString,
    channels: Vec<String>,
    critical: bool,
    pub(crate) base: Url,
}

impl Signalgrid {
    pub(crate) fn from_url(url: &str) -> Result<Self, ParseError> {
        let u = AppriseUrl::parse(url)?;
        let key = secret_token(u.get("client_key").or(Some(&u.host)), "client_key", 1..=256)?;
        let mut channels = Vec::new();
        for c in u.path.iter().cloned().chain(u.get_list("to")) {
            channels.push(token(Some(&c), "channel", 1..=128, token_char)?);
        }
        if channels.is_empty() {
            return Err(ParseError::Missing("channel"));
        }
        Ok(Self { client_key: secret(key), channels, critical: u.get_bool("critical", false), base: fixed_base(API) })
    }
}

pub(crate) fn parse(url: &str) -> Result<Box<dyn Notifier>, ParseError> {
    Ok(Box::new(Signalgrid::from_url(url)?))
}

fn kind(t: NotifyType) -> &'static str {
    match t {
        NotifyType::Info => "INFO",
        NotifyType::Success => "SUCCESS",
        NotifyType::Warning => "WARN",
        NotifyType::Failure => "CRIT",
    }
}

#[async_trait]
impl Notifier for Signalgrid {
    fn service(&self) -> &'static ServiceInfo {
        &INFO
    }

    fn redacted_url(&self) -> String {
        let ch: Vec<String> = self.channels.iter().map(|c| enc(c)).collect();
        format!("signalgrid://{MASK}/{}/?critical={}", ch.join("/"), if self.critical { "yes" } else { "no" })
    }

    fn target_hosts(&self) -> Vec<String> {
        vec![display_host(&self.base)]
    }

    async fn send(&self, transport: &Transport, message: &Message) -> Outcome {
        let key = expose(&self.client_key);
        let title = title_text(message);
        let body = body_as(message, BodyFormat::Text, None);
        let mut out = Vec::new();
        for channel in &self.channels {
            let form = vec![
                ("client_key".to_string(), key.to_string()),
                ("channel".into(), channel.clone()),
                ("title".into(), title.clone()),
                ("body".into(), body.clone()),
                ("type".into(), kind(message.notify_type).into()),
                ("critical".into(), if self.critical { "true" } else { "false" }.into()),
            ];
            let req = HttpRequest::post(self.base.clone()).form(form).fixed(is_host(&self.base, HOST)).secret(key);
            out.push(transport.send(req, |_| None).await);
        }
        combine(out)
    }
}
