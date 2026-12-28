//! Beepo webhooks. Ported from Apprise `beepo.py` (text path; file
//! attachments are not supported by this engine).

use async_trait::async_trait;
use secrecy::SecretString;
use url::Url;

use super::common::native;
use crate::format::{body_as, title_text, truncate};
use crate::services::*;
use crate::transport::HttpRequest;
use crate::url::{enc, join, AppriseUrl};
use crate::{BodyFormat, Message, NotifyType, Transport};

pub(crate) static INFO: ServiceInfo = ServiceInfo {
    id: "beepo",
    name: "Beepo",
    schemas: &["beepo"],
    docs_url: "https://appriseit.com/services/beepo/",
    tier: 2,
    supports_markdown: false,
    supports_html: false,
    max_body_len: Some(4096),
    example: "beepo://{key}",
};

const API: &str = "https://in.beepo.dev/h/apprise/";

pub(crate) struct Beepo {
    key: SecretString,
    priority: &'static str,
    click: Option<String>,
    group: Option<String>,
    topic: Option<String>,
    pub(crate) base: Url,
}

fn header_safe(v: &str) -> bool {
    v.chars().all(|c| c == ' ' || c.is_ascii_graphic())
}

fn key_ok(k: &str) -> bool {
    (16..=64).contains(&k.len()) && k.chars().all(alnum_dash) && !k.to_ascii_lowercase().starts_with("beepo_")
}

impl Beepo {
    pub(crate) fn from_url(url: &str) -> Result<Self, ParseError> {
        let u = AppriseUrl::parse(url)?;
        let key = u.get("key").unwrap_or(&u.host).trim();
        if key.is_empty() {
            return Err(ParseError::Missing("key"));
        }
        if !key_ok(key) {
            return Err(invalid("key", "unexpected format"));
        }
        let priority = match u.get("priority").map(|p| p.trim().to_ascii_lowercase()).as_deref() {
            None => "normal",
            Some(p) if !p.is_empty() && "low".starts_with(p) => "low",
            Some(p) if !p.is_empty() && "normal".starts_with(p) => "normal",
            Some(p) if !p.is_empty() && "high".starts_with(p) => "high",
            Some(_) => return Err(invalid("priority", "expected low|normal|high")),
        };
        let opt = |k: &'static str| -> Result<Option<String>, ParseError> {
            match u.get(k).map(str::trim).filter(|v| !v.is_empty()) {
                Some(v) if v.len() <= 512 && header_safe(v) => Ok(Some(v.to_string())),
                Some(_) => Err(invalid(k, "must be printable ASCII")),
                None => Ok(None),
            }
        };
        Ok(Self {
            key: secret(key),
            priority,
            click: opt("click")?,
            group: opt("group")?,
            topic: opt("topic")?,
            base: fixed_base(API),
        })
    }
}

pub(crate) fn parse(url: &str) -> Result<Box<dyn Notifier>, ParseError> {
    Ok(Box::new(Beepo::from_url(url)?))
}

/// `https://in.beepo.dev/h/[{app}/]{key}`.
pub(crate) fn parse_native(url: &str) -> Option<Result<Box<dyn Notifier>, ParseError>> {
    if !url.starts_with("https://") {
        return None;
    }
    let (segs, q) = native(url, &["in.beepo.dev"], &["h"])?;
    match segs.as_slice() {
        [key] | [_, key] if key_ok(key) => Some(parse(&format!("beepo://{key}/{q}"))),
        _ => None,
    }
}

#[async_trait]
impl Notifier for Beepo {
    fn service(&self) -> &'static ServiceInfo {
        &INFO
    }

    fn redacted_url(&self) -> String {
        let mut q = format!("priority={}", self.priority);
        for (k, v) in [("click", &self.click), ("group", &self.group), ("topic", &self.topic)] {
            if let Some(v) = v {
                q.push_str(&format!("&{k}={}", enc(v)));
            }
        }
        format!("beepo://{MASK}/?{q}")
    }

    fn target_hosts(&self) -> Vec<String> {
        vec![display_host(&self.base)]
    }

    async fn send(&self, transport: &Transport, message: &Message) -> Outcome {
        let title = truncate(&title_text(message).split_whitespace().collect::<Vec<_>>().join(" "), 120);
        let mut body = body_as(message, BodyFormat::Text, INFO.max_body_len);
        let mut req = HttpRequest::post(join(&self.base, &[expose(&self.key)]));
        if header_safe(&title) {
            if !title.is_empty() {
                req = req.header("Title", title);
            }
        } else {
            // HTTP headers cannot carry the non-ASCII title; prepend it instead.
            body = crate::format::truncate(&format!("{title}\n{body}"), INFO.max_body_len.unwrap_or(4096));
        }
        req = req.header("Priority", self.priority).header("Accept", "application/json");
        let status = match message.notify_type {
            NotifyType::Success => Some("success"),
            NotifyType::Warning => Some("warning"),
            NotifyType::Failure => Some("error"),
            NotifyType::Info => None,
        };
        if let Some(s) = status {
            req = req.header("Status", s);
        }
        for (k, v) in [("Click", &self.click), ("Group", &self.group), ("Topic", &self.topic)] {
            if let Some(v) = v {
                req = req.header(k, v.clone());
            }
        }
        let req = req
            .raw("text/plain; charset=utf-8", body.into_bytes())
            .fixed(is_host(&self.base, "in.beepo.dev"))
            .secret(expose(&self.key));
        transport.send(req, |_| None).await
    }
}
