//! ntfy (ntfy.sh or self-hosted). Ported from Apprise `ntfy.py`.

use async_trait::async_trait;
use secrecy::SecretString;
use serde_json::{json, Value};
use url::Url;

use super::*;
use crate::format::{body_as, title_text, truncate};
use crate::transport::HttpRequest;
use crate::url::{split_list, AppriseUrl};
use crate::{BodyFormat, Message, Transport};

pub(crate) static INFO: ServiceInfo = ServiceInfo {
    id: "ntfy",
    name: "ntfy",
    schemas: &["ntfy", "ntfys"],
    docs_url: "https://appriseit.com/services/ntfy/",
    tier: 1,
    supports_markdown: true,
    supports_html: false,
    max_body_len: Some(4096),
    example: "ntfys://{host}/{topic}",
};

const CLOUD: &str = "https://ntfy.sh/";

enum Auth {
    None,
    Basic(String, SecretString),
    Token(SecretString),
}

pub(crate) struct Ntfy {
    topics: Vec<String>,
    auth: Auth,
    priority: Option<u8>,
    tags: Vec<String>,
    click: Option<String>,
    delay: Option<String>,
    cloud: bool,
    secure: bool,
    pub(crate) base: Url,
}

fn priority(p: &str) -> Result<u8, ParseError> {
    Ok(match p.to_ascii_lowercase().as_str() {
        "1" | "min" => 1,
        "2" | "low" => 2,
        "3" | "default" | "normal" => 3,
        "4" | "high" => 4,
        "5" | "max" | "urgent" | "emergency" => 5,
        _ => return Err(invalid("priority", "expected min|low|default|high|max or 1-5")),
    })
}

fn topic(t: &str) -> Result<String, ParseError> {
    token(Some(t), "topic", 1..=64, alnum_dash)
}

impl Ntfy {
    pub(crate) fn from_url(url: &str) -> Result<Self, ParseError> {
        let u = AppriseUrl::parse(url)?;
        let secure = u.schema == "ntfys";
        let (cloud, topics, base) = if u.path.is_empty() && u.port.is_none() && !u.host.contains('.') {
            // `ntfy://topic` → ntfy.sh
            (true, vec![topic(&u.host)?], fixed_base(CLOUD))
        } else {
            let host = u.hostname()?;
            let topics = u.path.iter().map(|t| topic(t)).collect::<Result<Vec<_>, _>>()?;
            let base = u.base_url(secure, &[])?;
            (host == "ntfy.sh", topics, base)
        };
        let mut topics = topics;
        for t in u.get_list("to") {
            topics.push(topic(&t)?);
        }
        if topics.is_empty() {
            return Err(ParseError::Missing("topic"));
        }
        let auth = if let Some(t) = u.get_any(&["token", "auth"]) {
            Auth::Token(secret(token(Some(t), "token", 1..=256, token_char)?))
        } else if cloud && u.path.is_empty() {
            Auth::None
        } else {
            match (&u.user, &u.password) {
                (Some(user), Some(pw)) => Auth::Basic(user.clone(), secret(pw.clone())),
                (Some(t), None) if t.starts_with("tk_") => Auth::Token(secret(t.clone())),
                (Some(_), None) => return Err(ParseError::Missing("password")),
                _ => Auth::None,
            }
        };
        let click = u.get("click").map(str::to_string);
        if click.as_deref().is_some_and(|c| !(c.starts_with("https://") || c.starts_with("http://"))) {
            return Err(invalid("click", "must be an http(s) URL"));
        }
        Ok(Self {
            topics,
            auth,
            priority: u.get("priority").map(priority).transpose()?,
            tags: u.get("tags").map(split_list).unwrap_or_default(),
            click,
            delay: u.get("delay").map(str::to_string),
            cloud,
            secure: secure || cloud,
            base,
        })
    }
}

pub(crate) fn parse(url: &str) -> Result<Box<dyn Notifier>, ParseError> {
    Ok(Box::new(Ntfy::from_url(url)?))
}

#[async_trait]
impl Notifier for Ntfy {
    fn service(&self) -> &'static ServiceInfo {
        &INFO
    }

    fn redacted_url(&self) -> String {
        let schema = if self.secure { "ntfys" } else { "ntfy" };
        let auth = match &self.auth {
            Auth::None => String::new(),
            Auth::Basic(u, _) => format!("{}:{MASK}@", crate::url::enc(u)),
            Auth::Token(_) => String::new(),
        };
        let token = if matches!(self.auth, Auth::Token(_)) { format!("?token={MASK}") } else { String::new() };
        format!("{schema}://{auth}{}/{}{token}", display_host(&self.base), self.topics.join("/"))
    }

    fn target_hosts(&self) -> Vec<String> {
        vec![display_host(&self.base)]
    }

    async fn send(&self, transport: &Transport, message: &Message) -> Outcome {
        let markdown = message.format == BodyFormat::Markdown;
        let target = if markdown { BodyFormat::Markdown } else { BodyFormat::Text };
        let body = body_as(message, target, INFO.max_body_len);
        let title = truncate(&title_text(message), 250);
        let mut outcomes = Vec::new();
        for t in &self.topics {
            let mut p = json!({ "topic": t, "message": body });
            if !title.is_empty() {
                p["title"] = Value::String(title.clone());
            }
            if markdown {
                p["markdown"] = Value::Bool(true);
            }
            if let Some(pr) = self.priority {
                p["priority"] = Value::from(pr);
            }
            if !self.tags.is_empty() {
                p["tags"] = json!(self.tags);
            }
            if let Some(c) = &self.click {
                p["click"] = Value::String(c.clone());
            }
            if let Some(d) = &self.delay {
                p["delay"] = Value::String(d.clone());
            }
            let mut req =
                HttpRequest::post(self.base.clone()).json(p).fixed(self.cloud && is_host(&self.base, "ntfy.sh"));
            req = match &self.auth {
                Auth::None => req,
                Auth::Basic(u, pw) => req.basic(u, Some(expose(pw))),
                Auth::Token(t) => req.bearer(expose(t)),
            };
            outcomes.push(transport.send(req, |v| json_str(v, "id")).await);
        }
        combine(outcomes)
    }
}
