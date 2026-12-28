//! Enigma2 (OpenWebif) on-screen messages. Ported from Apprise `enigma2.py`.

use async_trait::async_trait;
use secrecy::SecretString;
use url::Url;

use super::common::{custom_headers, send_checked};
use crate::format::merged;
use crate::services::*;
use crate::transport::HttpRequest;
use crate::url::{enc, join, AppriseUrl};
use crate::{BodyFormat, Message, NotifyType, Transport};

pub(crate) static INFO: ServiceInfo = ServiceInfo {
    id: "enigma2",
    name: "Enigma2",
    schemas: &["enigma2", "enigma2s"],
    docs_url: "https://appriseit.com/services/enigma2/",
    tier: 2,
    supports_markdown: false,
    supports_html: false,
    max_body_len: Some(1000),
    example: "enigma2s://{user}:{password}@{host}",
};

pub(crate) struct Enigma2 {
    secure: bool,
    user: Option<String>,
    password: Option<SecretString>,
    timeout: i64,
    headers: Vec<(String, SecretString)>,
    pub(crate) base: Url,
}

impl Enigma2 {
    pub(crate) fn from_url(url: &str) -> Result<Self, ParseError> {
        let u = AppriseUrl::parse(url)?;
        let secure = u.schema == "enigma2s";
        let timeout = u.get("timeout").and_then(|t| t.parse::<i64>().ok()).map_or(13, |t| t.clamp(-1, 86400));
        Ok(Self {
            secure,
            user: u.user.clone(),
            password: u.password.clone().map(secret),
            timeout,
            headers: custom_headers(&u)?,
            base: u.base_url(secure, &u.path)?,
        })
    }
}

pub(crate) fn parse(url: &str) -> Result<Box<dyn Notifier>, ParseError> {
    Ok(Box::new(Enigma2::from_url(url)?))
}

#[async_trait]
impl Notifier for Enigma2 {
    fn service(&self) -> &'static ServiceInfo {
        &INFO
    }

    fn redacted_url(&self) -> String {
        let schema = if self.secure { "enigma2s" } else { "enigma2" };
        let auth = match (&self.user, &self.password) {
            (Some(u), Some(_)) => format!("{}:{MASK}@", enc(u)),
            (Some(u), None) => format!("{}@", enc(u)),
            _ => String::new(),
        };
        let mut q = vec![format!("timeout={}", self.timeout)];
        q.extend(self.headers.iter().map(|(k, _)| format!("+{}={MASK}", enc(k))));
        format!("{schema}://{auth}{}{}/?{}", display_host(&self.base), display_path(&self.base), q.join("&"))
    }

    fn target_hosts(&self) -> Vec<String> {
        vec![display_host(&self.base)]
    }

    async fn send(&self, transport: &Transport, message: &Message) -> Outcome {
        let kind = match message.notify_type {
            NotifyType::Warning => "2",
            NotifyType::Failure => "3",
            _ => "1",
        };
        let mut url = join(&self.base, &["api", "message"]);
        url.query_pairs_mut()
            .append_pair("text", &merged(message, BodyFormat::Text, INFO.max_body_len))
            .append_pair("type", kind)
            .append_pair("timeout", &self.timeout.to_string());
        let mut req = HttpRequest::new(reqwest::Method::GET, url);
        for (k, v) in &self.headers {
            req = req.header(k, expose(v)).secret(expose(v));
        }
        if let Some(u) = &self.user {
            req = req.basic(u, self.password.as_ref().map(expose));
        }
        send_checked(transport, req, |r| match r.json().and_then(|v| v.get("result").cloned()) {
            Some(serde_json::Value::Bool(true)) => Ok(None),
            _ => Err(()),
        })
        .await
    }
}
