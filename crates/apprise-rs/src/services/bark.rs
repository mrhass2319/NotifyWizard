//! Bark (iOS push). Ported from Apprise `bark.py`.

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
    id: "bark",
    name: "Bark",
    schemas: &["bark", "barks"],
    docs_url: "https://appriseit.com/services/bark/",
    tier: 1,
    supports_markdown: true,
    supports_html: false,
    max_body_len: None,
    example: "barks://{host}/{device_key}",
};

const LEVELS: &[&str] = &["active", "timeSensitive", "passive", "critical"];

pub(crate) struct Bark {
    devices: Vec<SecretString>,
    auth: Option<(String, Option<SecretString>)>,
    options: Vec<(&'static str, String)>,
    secure: bool,
    pub(crate) base: Url,
}

impl Bark {
    pub(crate) fn from_url(url: &str) -> Result<Self, ParseError> {
        let u = AppriseUrl::parse(url)?;
        let secure = u.schema == "barks";
        let mut devices = Vec::new();
        for d in u.path.iter().cloned().chain(u.get_list("to")) {
            devices.push(secret(token(Some(&d), "device_key", 1..=128, alnum_dash)?));
        }
        if devices.is_empty() {
            return Err(ParseError::Missing("device_key"));
        }
        let mut options = Vec::new();
        for key in ["sound", "group", "category", "badge"] {
            if let Some(v) = u.get(key) {
                options.push((key, v.to_string()));
            }
        }
        if let Some(c) = u.get_any(&["click", "url"]) {
            options.push(("url", c.to_string()));
        }
        if let Some(l) = u.get("level") {
            let l = LEVELS
                .iter()
                .find(|x| x.eq_ignore_ascii_case(&l.replace(['-', '_'], "")))
                .ok_or_else(|| invalid("level", "expected active|timeSensitive|passive|critical"))?;
            options.push(("level", l.to_string()));
        }
        Ok(Self {
            devices,
            auth: u.user.clone().map(|user| (user, u.password.clone().map(secret))),
            options,
            secure,
            base: u.base_url(secure, &[])?,
        })
    }
}

pub(crate) fn parse(url: &str) -> Result<Box<dyn Notifier>, ParseError> {
    Ok(Box::new(Bark::from_url(url)?))
}

#[async_trait]
impl Notifier for Bark {
    fn service(&self) -> &'static ServiceInfo {
        &INFO
    }

    fn redacted_url(&self) -> String {
        let schema = if self.secure { "barks" } else { "bark" };
        let auth = match &self.auth {
            Some((u, _)) => format!("{}:{MASK}@", crate::url::enc(u)),
            None => String::new(),
        };
        let devs = vec![MASK; self.devices.len()].join("/");
        format!("{schema}://{auth}{}/{devs}", display_host(&self.base))
    }

    fn target_hosts(&self) -> Vec<String> {
        vec![display_host(&self.base)]
    }

    async fn send(&self, transport: &Transport, message: &Message) -> Outcome {
        let url = join(&self.base, &["push"]);
        let title = title_text(message);
        let mut base = json!({ "title": if title.is_empty() { APP_ID.to_string() } else { title } });
        if message.format == BodyFormat::Markdown {
            base["markdown"] = Value::String(message.body.clone());
        } else {
            base["body"] = Value::String(body_as(message, BodyFormat::Text, None));
        }
        for (k, v) in &self.options {
            base[*k] = Value::String(v.clone());
        }
        let mut outcomes = Vec::new();
        for d in &self.devices {
            let mut p = base.clone();
            p["device_key"] = Value::String(expose(d).to_string());
            let mut req = HttpRequest::post(url.clone()).json(p).secret(expose(d));
            if let Some((u, pw)) = &self.auth {
                req = req.basic(u, pw.as_ref().map(expose));
            }
            outcomes.push(transport.send(req, |_| None).await);
        }
        combine(outcomes)
    }
}
