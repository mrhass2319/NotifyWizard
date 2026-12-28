//! GoAlert. Ported from Apprise `goalert.py`.

use async_trait::async_trait;
use secrecy::SecretString;
use serde_json::{json, Map, Value};
use url::Url;

use super::super::*;
use super::common::{choice_arg, text, uuid_str};
use crate::format::{body_as, title_text, truncate};
use crate::transport::HttpRequest;
use crate::url::{enc, join, split_list, AppriseUrl};
use crate::{BodyFormat, Message, NotifyType, Transport};

pub(crate) static INFO: ServiceInfo = ServiceInfo {
    id: "goalert",
    name: "GoAlert",
    schemas: &["goalert", "goalerts"],
    docs_url: "https://appriseit.com/services/goalert/",
    tier: 2,
    supports_markdown: true,
    supports_html: false,
    max_body_len: Some(6144),
    example: "goalerts://{host}/{integration_key}",
};

const ACTIONS: &[&str] = &["map", "trigger", "close"];

pub(crate) struct GoAlert {
    keys: Vec<SecretString>,
    action: &'static str,
    dedup: Option<String>,
    meta: Vec<(String, String)>,
    secure: bool,
    pub(crate) base: Url,
}

impl GoAlert {
    pub(crate) fn from_url(url: &str) -> Result<Self, ParseError> {
        let u = AppriseUrl::parse(url)?;
        let secure = u.schema == "goalerts";
        let mut keys = Vec::new();
        let mut prefix = Vec::new();
        for entry in &u.path {
            match uuid_str(entry) {
                Some(k) => keys.push(k),
                None => prefix.push(entry.clone()),
            }
        }
        for v in ["to", "token"].iter().filter_map(|k| u.get(k)).flat_map(split_list) {
            keys.push(uuid_str(&v).ok_or_else(|| invalid("integration_key", "expected a UUID"))?);
        }
        if keys.is_empty() {
            return Err(ParseError::Missing("integration_key"));
        }
        keys.dedup();
        let mut meta = Vec::new();
        for (k, v) in &u.headers {
            if k.is_empty() || k.chars().chain(v.chars()).any(char::is_control) {
                return Err(invalid("meta", "unexpected format"));
            }
            meta.push((k.clone(), v.clone()));
        }
        Ok(Self {
            keys: keys.into_iter().map(secret).collect(),
            action: choice_arg(&u, &["action"], "action", ACTIONS, "map")?,
            dedup: text(&u, &["dedup"], "dedup", 256)?,
            meta,
            secure,
            base: u.base_url(secure, &prefix)?,
        })
    }
}

pub(crate) fn parse(url: &str) -> Result<Box<dyn Notifier>, ParseError> {
    Ok(Box::new(GoAlert::from_url(url)?))
}

#[async_trait]
impl Notifier for GoAlert {
    fn service(&self) -> &'static ServiceInfo {
        &INFO
    }

    fn redacted_url(&self) -> String {
        let schema = if self.secure { "goalerts" } else { "goalert" };
        let keys = vec![MASK; self.keys.len()].join("/");
        let mut q = format!("action={}", self.action);
        if let Some(d) = &self.dedup {
            q.push_str(&format!("&dedup={}", enc(d)));
        }
        for (k, v) in &self.meta {
            q.push_str(&format!("&+{}={}", enc(k), enc(v)));
        }
        format!("{schema}://{}{}/{keys}/?{q}", display_host(&self.base), display_path(&self.base))
    }

    fn target_hosts(&self) -> Vec<String> {
        vec![display_host(&self.base)]
    }

    async fn send(&self, transport: &Transport, message: &Message) -> Outcome {
        let close = self.action == "close" || (self.action == "map" && message.notify_type == NotifyType::Success);
        let body = body_as(message, BodyFormat::Markdown, INFO.max_body_len);
        let title = title_text(message);
        let summary = if title.is_empty() {
            truncate(&body_as(message, BodyFormat::Text, None), 1024)
        } else {
            truncate(&title, 1024)
        };
        let mut payload = json!({ "summary": summary, "details": body });
        if close {
            payload["action"] = json!("close");
        }
        if let Some(d) = &self.dedup {
            payload["dedup"] = json!(d);
        }
        if !self.meta.is_empty() {
            let m: Map<String, Value> = self.meta.iter().map(|(k, v)| (k.clone(), json!(v))).collect();
            payload["meta"] = Value::Object(m);
        }
        let url = join(&self.base, &["api", "v2", "generic", "incoming"]);
        let mut out = Vec::new();
        for key in &self.keys {
            let req = HttpRequest::post(url.clone()).bearer(expose(key)).json(payload.clone());
            out.push(transport.send(req, |_| None).await);
        }
        combine(out)
    }
}
