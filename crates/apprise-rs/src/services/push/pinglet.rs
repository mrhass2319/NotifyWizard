//! Pinglet (self-hosted capable). Ported from Apprise `pinglet.py`.

use async_trait::async_trait;
use secrecy::SecretString;
use serde_json::{json, Map, Value};
use url::Url;

use super::common::*;
use crate::format::truncate;
use crate::services::*;
use crate::transport::HttpRequest;
use crate::url::{enc, join, AppriseUrl};
use crate::{Message, NotifyType, Transport};

pub(crate) static INFO: ServiceInfo = ServiceInfo {
    id: "pinglet",
    name: "Pinglet",
    schemas: &["pinglet", "pinglets"],
    docs_url: "https://github.com/caronc/apprise/wiki/Notify_pinglet",
    tier: 2,
    supports_markdown: false,
    supports_html: false,
    max_body_len: Some(3000),
    example: "pinglets://{token}@{host}/{namespace}/{topic}",
};

pub(crate) struct Pinglet {
    token: SecretString,
    namespace: String,
    topic: String,
    priority: &'static str,
    badges: Vec<(String, String)>,
    data: Vec<(String, String)>,
    secure: bool,
    pub(crate) base: Url,
}

fn kv(list: &[(String, String)], max: Option<usize>, klen: usize, vlen: usize) -> Vec<(String, String)> {
    list.iter()
        .take(max.unwrap_or(usize::MAX))
        .map(|(k, v)| (k.chars().take(klen).collect(), v.chars().take(vlen).collect()))
        .collect()
}

impl Pinglet {
    pub(crate) fn from_url(url: &str) -> Result<Self, ParseError> {
        let mut u = AppriseUrl::parse(url)?;
        let secure = u.schema == "pinglets";
        let topic = token(u.path.pop().as_deref(), "topic", 1..=128, token_char)?;
        let namespace = token(u.path.pop().as_deref(), "namespace", 1..=128, token_char)?;
        let tok = token(u.get("token").or(u.user.as_deref()), "token", 1..=512, token_char)?;
        let priority = match u.get("priority").map(str::to_ascii_lowercase) {
            Some(p) if p.starts_with('s') => "silent",
            Some(p) if p.starts_with('u') => "urgent",
            _ => "normal",
        };
        if u.payload_map.iter().chain(&u.headers).any(|(k, v)| k.chars().chain(v.chars()).any(char::is_control)) {
            return Err(invalid("badges", "control characters are not allowed"));
        }
        Ok(Self {
            token: secret(tok),
            namespace,
            topic,
            priority,
            badges: kv(&u.payload_map, Some(3), 24, 32),
            data: kv(&u.headers, None, 64, 256),
            secure,
            base: u.base_url(secure, &u.path)?,
        })
    }
}

pub(crate) fn parse(url: &str) -> Result<Box<dyn Notifier>, ParseError> {
    Ok(Box::new(Pinglet::from_url(url)?))
}

#[async_trait]
impl Notifier for Pinglet {
    fn service(&self) -> &'static ServiceInfo {
        &INFO
    }

    fn redacted_url(&self) -> String {
        let schema = if self.secure { "pinglets" } else { "pinglet" };
        let mut q = vec![format!("priority={}", self.priority)];
        q.extend(self.badges.iter().map(|(k, v)| format!(":{}={}", enc(k), enc(v))));
        q.extend(self.data.iter().map(|(k, v)| format!("+{}={}", enc(k), enc(v))));
        format!(
            "{schema}://{MASK}@{}{}/{}/{}/?{}",
            display_host(&self.base),
            display_path(&self.base),
            enc(&self.namespace),
            enc(&self.topic),
            q.join("&")
        )
    }

    fn target_hosts(&self) -> Vec<String> {
        vec![display_host(&self.base)]
    }

    async fn send(&self, transport: &Transport, message: &Message) -> Outcome {
        let level = match message.notify_type {
            NotifyType::Info => "info",
            NotifyType::Success => "success",
            NotifyType::Warning => "warning",
            NotifyType::Failure => "error",
        };
        let mut payload =
            json!({ "message": text(message, INFO.max_body_len), "priority": self.priority, "level": level });
        let t = truncate(&title(message, 250), 250);
        if !t.is_empty() {
            payload["title"] = json!(t);
        }
        let obj =
            |l: &[(String, String)]| Value::Object(l.iter().map(|(k, v)| (k.clone(), json!(v))).collect::<Map<_, _>>());
        if !self.badges.is_empty() {
            payload["badges"] = obj(&self.badges);
        }
        if !self.data.is_empty() {
            payload["data"] = obj(&self.data);
        }
        let req = HttpRequest::post(join(&self.base, &[&self.namespace, &self.topic]))
            .bearer(expose(&self.token))
            .json(payload);
        transport.send(req, |_| None).await
    }
}
