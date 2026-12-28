//! Notify! (getnotifyapp.com). Ported from Apprise `notifyapp.py`.

use async_trait::async_trait;
use secrecy::SecretString;
use serde_json::json;
use url::Url;

use super::common::*;
use crate::services::*;
use crate::transport::HttpRequest;
use crate::url::{join, AppriseUrl};
use crate::{Message, Transport};

pub(crate) static INFO: ServiceInfo = ServiceInfo {
    id: "notifyapp",
    name: "Notify!",
    schemas: &["notifyapp"],
    docs_url: "https://github.com/caronc/apprise/wiki/Notify_notifyapp",
    tier: 2,
    supports_markdown: false,
    supports_html: false,
    max_body_len: Some(16384),
    example: "notifyapp://{device}/{token}",
};

const API: &str = "https://push.getnotifyapp.com/notify-json/";

pub(crate) struct NotifyApp {
    device: SecretString,
    token: SecretString,
    include_image: bool,
    thread: Option<String>,
    urgent: bool,
    pub(crate) base: Url,
}

impl NotifyApp {
    pub(crate) fn from_url(url: &str) -> Result<Self, ParseError> {
        let u = AppriseUrl::parse(url)?;
        let device = token(Some(&u.host), "device", 1..=128, alnum_dash)?;
        let tok = u.get("token").or(u.path.first().map(String::as_str));
        let tok = token(tok, "token", 1..=256, token_char)?;
        let thread = u.get("thread").map(|t| token(Some(t), "thread", 1..=128, |c| !c.is_control())).transpose()?;
        Ok(Self {
            device: secret(device),
            token: secret(tok),
            include_image: u.get_bool("image", true),
            thread,
            urgent: u.get_bool("urgent", false),
            base: fixed_base(API),
        })
    }
}

pub(crate) fn parse(url: &str) -> Result<Box<dyn Notifier>, ParseError> {
    Ok(Box::new(NotifyApp::from_url(url)?))
}

/// `https://push.getnotifyapp.com/notify[-json|-group]/{device}?token=...`
pub(crate) fn parse_native(url: &str) -> Option<Result<Box<dyn Notifier>, ParseError>> {
    let (u, rest) = native(url, &["push.getnotifyapp.com"], &[], true)?;
    match rest.as_slice() {
        [kind, dev] if matches!(kind.as_str(), "notify" | "notify-json" | "notify-group") => {
            Some(parse(&format!("notifyapp://{dev}/{}", native_query(&u))))
        }
        _ => None,
    }
}

#[async_trait]
impl Notifier for NotifyApp {
    fn service(&self) -> &'static ServiceInfo {
        &INFO
    }

    fn redacted_url(&self) -> String {
        let yn = |b: bool| if b { "yes" } else { "no" }.to_string();
        redacted(
            "notifyapp",
            &[MASK, MASK],
            &[
                ("image", yn(self.include_image)),
                ("urgent", yn(self.urgent)),
                ("thread", self.thread.clone().unwrap_or_default()),
            ],
        )
    }

    fn target_hosts(&self) -> Vec<String> {
        vec![display_host(&self.base)]
    }

    async fn send(&self, transport: &Transport, message: &Message) -> Outcome {
        let mut payload = json!({ "text": text(message, INFO.max_body_len) });
        let t = title(message, 2048);
        if !t.is_empty() {
            payload["title"] = json!(t);
        }
        if self.include_image {
            payload["iconUrl"] = json!(image_url(message.notify_type, "128x128"));
        }
        if let Some(th) = &self.thread {
            payload["groupType"] = json!(th);
        }
        if self.urgent {
            payload["timeSensitive"] = json!(true);
        }
        let mut url = join(&self.base, &[expose(&self.device)]);
        url.query_pairs_mut().append_pair("token", expose(&self.token));
        let req = HttpRequest::post(url)
            .header("Accept", "application/json")
            .json(payload)
            .fixed(is_host(&self.base, "push.getnotifyapp.com"))
            .secret(expose(&self.token))
            .secret(expose(&self.device));
        send_check(transport, req, |r| {
            let v = r.json().unwrap_or_default();
            let failures = v.get("failureCount").and_then(serde_json::Value::as_u64).unwrap_or(0);
            let successes = v.get("successCount").and_then(serde_json::Value::as_u64).unwrap_or(0);
            if failures > 0 && successes == 0 {
                Err(format!("Notify! failed to deliver to {failures} device(s)"))
            } else {
                Ok(None)
            }
        })
        .await
    }
}
