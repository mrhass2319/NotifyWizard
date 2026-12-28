//! Kodi / XBMC JSON-RPC GUI notifications. Ported from Apprise `kodi.py`.

use async_trait::async_trait;
use secrecy::SecretString;
use serde_json::json;
use url::Url;

use crate::format::{body_as, title_text};
use crate::services::*;
use crate::transport::HttpRequest;
use crate::url::{base_url, enc, join, AppriseUrl};
use crate::{BodyFormat, Message, NotifyType, Transport};

pub(crate) static INFO: ServiceInfo = ServiceInfo {
    id: "kodi",
    name: "Kodi/XBMC",
    schemas: &["kodi", "xbmc", "kodis", "xbmcs"],
    docs_url: "https://appriseit.com/services/kodi/",
    tier: 2,
    supports_markdown: false,
    supports_html: false,
    max_body_len: None,
    example: "kodis://{user}:{password}@{host}",
};

const XBMC_DEFAULT_PORT: u16 = 8080;

pub(crate) struct Kodi {
    xbmc: bool,
    secure: bool,
    user: Option<String>,
    password: Option<SecretString>,
    duration: u64,
    pub(crate) base: Url,
}

impl Kodi {
    pub(crate) fn from_url(url: &str) -> Result<Self, ParseError> {
        let u = AppriseUrl::parse(url)?;
        let xbmc = u.schema.starts_with("xbmc");
        let secure = u.schema.ends_with('s');
        let port = if xbmc { Some(u.port.unwrap_or(XBMC_DEFAULT_PORT)) } else { u.port };
        let duration = match u.get("duration") {
            Some(d) => d
                .trim_start_matches('-')
                .parse::<u64>()
                .ok()
                .filter(|d| (1..=86400).contains(d))
                .ok_or_else(|| invalid("duration", "must be a positive number of seconds"))?,
            None => 12,
        };
        Ok(Self {
            xbmc,
            secure,
            user: u.user.clone(),
            password: u.password.clone().map(secret),
            duration,
            base: base_url(secure, &u.hostname()?, port, &[])?,
        })
    }
}

pub(crate) fn parse(url: &str) -> Result<Box<dyn Notifier>, ParseError> {
    Ok(Box::new(Kodi::from_url(url)?))
}

/// Apprise `body_max_line_count = 2`.
fn two_lines(s: &str) -> String {
    s.lines().take(2).collect::<Vec<_>>().join("\r\n")
}

#[async_trait]
impl Notifier for Kodi {
    fn service(&self) -> &'static ServiceInfo {
        &INFO
    }

    fn redacted_url(&self) -> String {
        let schema = match (self.xbmc, self.secure) {
            (false, false) => "kodi",
            (true, false) => "xbmc",
            (false, true) => "kodis",
            (true, true) => "xbmcs",
        };
        let auth = match (&self.user, &self.password) {
            (Some(u), Some(_)) => format!("{}:{MASK}@", enc(u)),
            (Some(u), None) => format!("{}@", enc(u)),
            _ => String::new(),
        };
        format!("{schema}://{auth}{}/?duration={}", display_host(&self.base), self.duration)
    }

    fn target_hosts(&self) -> Vec<String> {
        vec![display_host(&self.base)]
    }

    async fn send(&self, transport: &Transport, message: &Message) -> Outcome {
        let mut payload = json!({
            "jsonrpc": "2.0",
            "method": "GUI.ShowNotification",
            "params": {
                "title": title_text(message),
                "message": two_lines(&body_as(message, BodyFormat::Text, None)),
                "displaytime": self.duration * 1000,
            },
            "id": 1,
        });
        if !self.xbmc {
            payload["type"] = json!(match message.notify_type {
                NotifyType::Failure => "error",
                NotifyType::Warning => "warning",
                _ => "info",
            });
        }
        let mut req = HttpRequest::post(join(&self.base, &["jsonrpc"])).json(payload);
        if let Some(u) = &self.user {
            req = req.basic(u, self.password.as_ref().map(expose));
        }
        transport.send(req, |_| None).await
    }
}
