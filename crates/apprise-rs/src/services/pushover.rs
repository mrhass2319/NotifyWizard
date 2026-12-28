//! Pushover. Ported from Apprise `pushover.py`.

use async_trait::async_trait;
use secrecy::SecretString;
use url::Url;

use super::*;
use crate::format::{convert, restrict_html, title_text, truncate};
use crate::transport::HttpRequest;
use crate::url::AppriseUrl;
use crate::{BodyFormat, Message, Transport};

pub(crate) static INFO: ServiceInfo = ServiceInfo {
    id: "pushover",
    name: "Pushover",
    schemas: &["pover"],
    docs_url: "https://appriseit.com/services/pushover/",
    tier: 1,
    supports_markdown: false,
    supports_html: true,
    max_body_len: Some(1024),
    example: "pover://{user_key}@{app_token}",
};

const API: &str = "https://api.pushover.net/1/messages.json";
const TAGS: &[&str] = &["b", "i", "u", "a", "font"];

pub(crate) struct Pushover {
    user_key: SecretString,
    token: SecretString,
    devices: Vec<String>,
    priority: i8,
    sound: Option<String>,
    url: Option<String>,
    url_title: Option<String>,
    retry: u32,
    expire: u32,
    pub(crate) base: Url,
}

fn key(v: Option<&str>, field: &'static str) -> Result<String, ParseError> {
    token(v, field, 30..=30, |c| c.is_ascii_alphanumeric())
}

impl Pushover {
    pub(crate) fn from_url(url: &str) -> Result<Self, ParseError> {
        let u = AppriseUrl::parse(url)?;
        let user_key = key(u.user.as_deref(), "user_key")?;
        let tok = key(u.get("token").or(Some(&u.host)), "app_token")?;
        let mut devices = Vec::new();
        for d in u.path.iter().cloned().chain(u.get_list("to")) {
            devices.push(token(Some(&d), "device", 1..=25, alnum_dash)?);
        }
        let priority = match u.get("priority").map(str::to_ascii_lowercase).as_deref() {
            None | Some("normal" | "n" | "0") => 0,
            Some("lowest" | "-2") => -2,
            Some("low" | "-1") => -1,
            Some("high" | "h" | "1") => 1,
            Some("emergency" | "e" | "2") => 2,
            Some(_) => return Err(invalid("priority", "expected lowest|low|normal|high|emergency")),
        };
        let num = |k: &'static str, d: u32| -> Result<u32, ParseError> {
            u.get(k)
                .map(|v| v.parse::<u32>().map_err(|_| invalid(k, "must be a number")))
                .transpose()
                .map(|v| v.unwrap_or(d))
        };
        let retry = num("retry", 900)?.max(30);
        let expire = num("expire", 3600)?.min(10800);
        Ok(Self {
            user_key: secret(user_key),
            token: secret(tok),
            devices,
            priority,
            sound: u.get("sound").map(str::to_string),
            url: u.get("url").map(str::to_string),
            url_title: u.get("url_title").map(str::to_string),
            retry,
            expire,
            base: fixed_base(API),
        })
    }
}

pub(crate) fn parse(url: &str) -> Result<Box<dyn Notifier>, ParseError> {
    Ok(Box::new(Pushover::from_url(url)?))
}

#[async_trait]
impl Notifier for Pushover {
    fn service(&self) -> &'static ServiceInfo {
        &INFO
    }

    fn redacted_url(&self) -> String {
        format!("pover://{MASK}@{MASK}/{}?priority={}", self.devices.join("/"), self.priority)
    }

    fn target_hosts(&self) -> Vec<String> {
        vec![display_host(&self.base)]
    }

    async fn send(&self, transport: &Transport, message: &Message) -> Outcome {
        let max = INFO.max_body_len.unwrap_or(1024);
        let (body, html) = match message.format {
            BodyFormat::Text => (truncate(&message.body, max), false),
            other => {
                let h = restrict_html(&convert(&message.body, other, BodyFormat::Html), TAGS);
                if h.chars().count() <= max {
                    (h, true)
                } else {
                    (truncate(&convert(&message.body, other, BodyFormat::Text), max), false)
                }
            }
        };
        let mut form = vec![
            ("token".to_string(), expose(&self.token).to_string()),
            ("user".to_string(), expose(&self.user_key).to_string()),
            ("message".to_string(), body),
            ("priority".to_string(), self.priority.to_string()),
        ];
        let title = truncate(&title_text(message), 250);
        if !title.is_empty() {
            form.push(("title".into(), title));
        }
        if html {
            form.push(("html".into(), "1".into()));
        }
        if !self.devices.is_empty() {
            form.push(("device".into(), self.devices.join(",")));
        }
        if self.priority == 2 {
            form.push(("retry".into(), self.retry.to_string()));
            form.push(("expire".into(), self.expire.to_string()));
        }
        for (k, v) in [("sound", &self.sound), ("url", &self.url), ("url_title", &self.url_title)] {
            if let Some(v) = v {
                form.push((k.into(), v.clone()));
            }
        }
        let req = HttpRequest::post(self.base.clone())
            .form(form)
            .fixed(is_host(&self.base, "api.pushover.net"))
            .secret(expose(&self.token))
            .secret(expose(&self.user_key));
        transport.send(req, |v| json_str(v, "request")).await
    }
}
