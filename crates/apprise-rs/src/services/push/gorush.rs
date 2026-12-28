//! Gorush (self-hosted push gateway). Ported from Apprise `gorush.py`.

use async_trait::async_trait;
use secrecy::SecretString;
use serde_json::{json, Map, Value};
use url::Url;

use super::common::*;
use crate::services::*;
use crate::transport::HttpRequest;
use crate::url::{enc, join, AppriseUrl};
use crate::{Message, Transport};

pub(crate) static INFO: ServiceInfo = ServiceInfo {
    id: "gorush",
    name: "Gorush",
    schemas: &["gorush", "gorushs"],
    docs_url: "https://github.com/caronc/apprise/wiki/Notify_gorush",
    tier: 2,
    supports_markdown: false,
    supports_html: false,
    max_body_len: Some(4000),
    example: "gorushs://{host}/{device_token}",
};

pub(crate) struct Gorush {
    targets: Vec<SecretString>,
    platform: (&'static str, u8),
    priority: Option<&'static str>,
    topic: Option<String>,
    sound: Option<String>,
    badge: Option<u32>,
    data: Vec<(String, String)>,
    user: Option<String>,
    password: Option<SecretString>,
    secure: bool,
    pub(crate) base: Url,
}

impl Gorush {
    pub(crate) fn from_url(url: &str) -> Result<Self, ParseError> {
        let u = AppriseUrl::parse(url)?;
        let secure = u.schema == "gorushs";
        let mut targets = Vec::new();
        for t in u.path.iter().cloned().chain(u.get_list("to")) {
            targets.push(secret(token(Some(&t), "device_token", 1..=4096, token_char)?));
        }
        if targets.is_empty() {
            return Err(ParseError::Missing("device_token"));
        }
        let platform = match u.get_any(&["platform", "mode"]).map(|p| p.trim().to_ascii_lowercase()).as_deref() {
            None | Some("android" | "fcm" | "2") => ("android", 2),
            Some("ios" | "apns" | "1") => ("ios", 1),
            Some("huawei" | "hms" | "3") => ("huawei", 3),
            Some(_) => return Err(invalid("platform", "expected ios|android|huawei")),
        };
        let priority = match u.get("priority").map(str::to_ascii_lowercase) {
            None => None,
            Some(p) if "normal".starts_with(&p) => Some("normal"),
            Some(p) if "high".starts_with(&p) => Some("high"),
            Some(_) => return Err(invalid("priority", "expected normal|high")),
        };
        let badge = u.get("badge").map(|b| b.parse::<u32>().map_err(|_| invalid("badge", "must be >= 0")));
        let opt = |k: &'static str| -> Result<Option<String>, ParseError> {
            u.get(k).map(|v| token(Some(v), k, 1..=256, |c| !c.is_control())).transpose()
        };
        Ok(Self {
            targets,
            platform,
            priority,
            topic: opt("topic")?,
            sound: opt("sound")?,
            badge: badge.transpose()?,
            data: u.headers.clone(),
            user: u.user.clone(),
            password: u.password.as_deref().map(secret),
            secure,
            base: u.base_url(secure, &[])?,
        })
    }
}

pub(crate) fn parse(url: &str) -> Result<Box<dyn Notifier>, ParseError> {
    Ok(Box::new(Gorush::from_url(url)?))
}

#[async_trait]
impl Notifier for Gorush {
    fn service(&self) -> &'static ServiceInfo {
        &INFO
    }

    fn redacted_url(&self) -> String {
        let schema = if self.secure { "gorushs" } else { "gorush" };
        let auth = match &self.user {
            Some(u) if self.password.is_some() => format!("{}:{MASK}@", enc(u)),
            Some(u) => format!("{}@", enc(u)),
            None => String::new(),
        };
        let mut parts = vec![format!("{auth}{}", display_host(&self.base))];
        parts.extend(self.targets.iter().map(|_| MASK.to_string()));
        let parts: Vec<&str> = parts.iter().map(String::as_str).collect();
        redacted(
            schema,
            &parts,
            &[
                ("platform", self.platform.0.into()),
                ("priority", self.priority.unwrap_or_default().into()),
                ("topic", self.topic.clone().unwrap_or_default()),
                ("sound", self.sound.clone().unwrap_or_default()),
                ("badge", self.badge.map(|b| b.to_string()).unwrap_or_default()),
            ],
        )
    }

    fn target_hosts(&self) -> Vec<String> {
        vec![display_host(&self.base)]
    }

    async fn send(&self, transport: &Transport, message: &Message) -> Outcome {
        let tokens: Vec<&str> = self.targets.iter().map(expose).collect();
        let mut n = json!({
            "tokens": tokens,
            "platform": self.platform.1,
            "message": text(message, INFO.max_body_len),
        });
        let t = title(message, 250);
        if !t.is_empty() {
            n["title"] = json!(t);
        }
        if let Some(p) = self.priority {
            n["priority"] = json!(p);
        }
        if let Some(v) = &self.topic {
            n["topic"] = json!(v);
        }
        if let Some(v) = &self.sound {
            n["sound"] = json!(v);
        }
        if let Some(b) = self.badge {
            n["badge"] = json!(b);
        }
        if !self.data.is_empty() {
            let m: Map<String, Value> = self.data.iter().map(|(k, v)| (k.clone(), json!(v))).collect();
            n["data"] = Value::Object(m);
        }
        let mut req = HttpRequest::post(join(&self.base, &["api", "push"])).json(json!({ "notifications": [n] }));
        for t in &tokens {
            req = req.secret(t);
        }
        if let Some(user) = &self.user {
            req = req.basic(user, self.password.as_ref().map(expose));
        }
        send_check(transport, req, |r| {
            let failed = r
                .json()
                .and_then(|v| v.get("logs").and_then(Value::as_array).cloned())
                .unwrap_or_default()
                .iter()
                .filter(|e| e.get("type").and_then(Value::as_str) == Some("failed-push"))
                .count();
            if failed == 0 {
                Ok(None)
            } else {
                Err(format!("Gorush reported {failed}/{} failed push(es)", tokens.len()))
            }
        })
        .await
    }
}
