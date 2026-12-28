//! YouLMK. Ported from Apprise `youlmk.py`.

use async_trait::async_trait;
use secrecy::SecretString;
use serde_json::json;
use url::Url;

use super::common::{choice, starts_ci};
use crate::format::{merged, title_text, truncate};
use crate::services::*;
use crate::transport::HttpRequest;
use crate::url::{enc, join, AppriseUrl};
use crate::{BodyFormat, Message, NotifyType, Transport};

pub(crate) static INFO: ServiceInfo = ServiceInfo {
    id: "youlmk",
    name: "YouLMK",
    schemas: &["youlmk"],
    docs_url: "https://appriseit.com/services/youlmk/",
    tier: 2,
    supports_markdown: false,
    supports_html: false,
    max_body_len: Some(2000),
    example: "youlmk://{token}",
};

const API: &str = "https://youlmk.com/";
const PRIORITIES: &[&str] = &["low", "normal", "high", "critical"];

pub(crate) struct YouLmk {
    token: SecretString,
    priority: Option<&'static str>,
    per_type: [&'static str; 4],
    link: Option<String>,
    url_label: Option<String>,
    group: Option<String>,
    pub(crate) base: Url,
}

fn valid_token(t: &str) -> bool {
    let tail = |p: &str, n: usize| {
        t.get(p.len()..).is_some_and(|r| r.len() == n && r.chars().all(|c| c.is_ascii_alphanumeric()))
            && starts_ci(t, p)
    };
    tail("ylk_", 32) || tail("k_", 14)
}

fn prio(v: &str) -> Result<&'static str, ParseError> {
    choice(v, PRIORITIES).ok_or_else(|| invalid("priority", "expected low|normal|high|critical"))
}

impl YouLmk {
    pub(crate) fn from_url(url: &str) -> Result<Self, ParseError> {
        let u = AppriseUrl::parse(url)?;
        let tok = u.get("token").unwrap_or(&u.host).to_string();
        Self::build(&u, tok)
    }

    fn build(u: &AppriseUrl, tok: String) -> Result<Self, ParseError> {
        if !valid_token(&tok) {
            return Err(invalid("token", "expected ylk_<32 chars> or k_<14 chars>"));
        }
        let priority = u.get("priority").map(prio).transpose()?;
        let mut per_type = ["normal", "normal", "high", "high"];
        for (i, k) in ["info", "success", "warning", "failure"].iter().enumerate() {
            if let Some(v) = u.get(k) {
                per_type[i] = prio(v)?;
            }
        }
        let link = u.get("url").map(str::to_string);
        if let Some(l) = &link {
            Url::parse(l).map_err(|_| invalid("url", "must be a URL"))?;
        }
        Ok(Self {
            token: secret(tok),
            priority,
            per_type,
            link,
            url_label: u.get("url_label").map(|l| l.chars().take(24).collect()),
            group: u.get("group").map(str::to_string),
            base: fixed_base(API),
        })
    }
}

pub(crate) fn parse(url: &str) -> Result<Box<dyn Notifier>, ParseError> {
    Ok(Box::new(YouLmk::from_url(url)?))
}

/// `https://youlmk.com/k/{key}` native URLs.
pub(crate) fn parse_native(url: &str) -> Option<Result<Box<dyn Notifier>, ParseError>> {
    let (_, rest) = crate::url::split_schema(url).ok()?;
    let u = AppriseUrl::parse_rest("youlmk".into(), rest).ok()?;
    let host = u.host.to_ascii_lowercase();
    if !(host == "youlmk.com" || host == "www.youlmk.com") || u.path.len() != 2 || u.path[0] != "k" {
        return None;
    }
    if !starts_ci(&u.path[1], "k_") {
        return None;
    }
    let tok = u.path[1].clone();
    Some(YouLmk::build(&u, tok).map(|n| Box::new(n) as Box<dyn Notifier>))
}

#[async_trait]
impl Notifier for YouLmk {
    fn service(&self) -> &'static ServiceInfo {
        &INFO
    }

    fn redacted_url(&self) -> String {
        let mut q = Vec::new();
        if let Some(p) = self.priority {
            q.push(format!("priority={p}"));
        }
        if let Some(g) = &self.group {
            q.push(format!("group={}", enc(g)));
        }
        format!("youlmk://{MASK}/?{}", q.join("&"))
    }

    fn target_hosts(&self) -> Vec<String> {
        vec![display_host(&self.base)]
    }

    async fn send(&self, transport: &Transport, message: &Message) -> Outcome {
        let idx = match message.notify_type {
            NotifyType::Info => 0,
            NotifyType::Success => 1,
            NotifyType::Warning => 2,
            NotifyType::Failure => 3,
        };
        let mut title = truncate(&title_text(message), 120);
        if title.is_empty() {
            title = APP_ID.to_string();
        }
        let plain = Message { title: String::new(), ..message.clone() };
        let mut payload = json!({
            "title": title,
            "body": merged(&plain, BodyFormat::Text, INFO.max_body_len),
            "priority": self.priority.unwrap_or(self.per_type[idx]),
        });
        if let Some(l) = &self.link {
            payload["url"] = json!(l);
            if let Some(lbl) = &self.url_label {
                payload["url_label"] = json!(lbl);
            }
        }
        if let Some(g) = &self.group {
            payload["group"] = json!(g);
        }
        let tok = expose(&self.token);
        let req = if starts_ci(tok, "ylk_") {
            HttpRequest::post(join(&self.base, &["v1", "notify"])).bearer(tok)
        } else {
            HttpRequest::post(join(&self.base, &["k", tok])).secret(tok)
        };
        let req = req.fixed(is_host(&self.base, "youlmk.com")).json(payload);
        transport.send(req, |_| None).await
    }
}
