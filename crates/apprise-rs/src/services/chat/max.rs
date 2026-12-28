//! MAX messenger bots. Ported from Apprise `max.py`.

use async_trait::async_trait;
use secrecy::SecretString;
use serde_json::{json, Value};
use url::Url;

use super::common::send_checked;
use crate::format::merged;
use crate::services::*;
use crate::transport::HttpRequest;
use crate::url::{join, AppriseUrl};
use crate::{BodyFormat, Message, Transport};

pub(crate) static INFO: ServiceInfo = ServiceInfo {
    id: "max",
    name: "MAX",
    schemas: &["max"],
    docs_url: "https://appriseit.com/services/max/",
    tier: 2,
    supports_markdown: true,
    supports_html: true,
    max_body_len: Some(4000),
    example: "max://{token}/{targets}",
};

const HOSTS: [&str; 2] = ["platform-api.max.ru", "platform-api2.max.ru"];

pub(crate) struct Max {
    token: SecretString,
    version: u8,
    targets: Vec<String>,
    silent: bool,
    preview: bool,
    pub(crate) base: Url,
}

fn digits(s: &str) -> bool {
    !s.is_empty() && s.len() <= 20 && s.chars().all(|c| c.is_ascii_digit())
}

impl Max {
    pub(crate) fn from_url(url: &str) -> Result<Self, ParseError> {
        let u = AppriseUrl::parse(url)?;
        let tok = token(Some(&u.host), "token", 1..=256, alnum_dash)?;
        let version: u8 = match u.get_any(&["version", "v"]).map(str::trim) {
            None | Some("1") => 1,
            Some("2") => 2,
            Some(_) => return Err(invalid("version", "expected 1 or 2")),
        };
        let mut targets = Vec::new();
        for t in u.path.iter().cloned().chain(u.get_list("to")) {
            let ok = match t.strip_prefix('@') {
                Some(id) => digits(id),
                None => digits(t.strip_prefix('-').unwrap_or(&t)),
            };
            if !ok {
                return Err(invalid("target", "expected a chat id or @user_id"));
            }
            targets.push(t);
        }
        if targets.is_empty() {
            return Err(ParseError::Missing("targets"));
        }
        Ok(Self {
            token: secret(tok),
            version,
            targets,
            silent: u.get_bool("silent", false),
            preview: u.get_bool("preview", true),
            base: fixed_base(&format!("https://{}/", HOSTS[usize::from(version - 1)])),
        })
    }
}

pub(crate) fn parse(url: &str) -> Result<Box<dyn Notifier>, ParseError> {
    Ok(Box::new(Max::from_url(url)?))
}

fn check(v: &Value) -> Result<Option<String>, &'static str> {
    if v.get("success") == Some(&Value::Bool(false)) {
        return Err("MAX API error");
    }
    Ok(v.pointer("/message/body/mid").and_then(Value::as_str).map(str::to_string))
}

#[async_trait]
impl Notifier for Max {
    fn service(&self) -> &'static ServiceInfo {
        &INFO
    }

    fn redacted_url(&self) -> String {
        let yn = |b: bool| if b { "yes" } else { "no" };
        format!(
            "max://{MASK}/{}?version={}&silent={}&preview={}",
            self.targets.join("/"),
            self.version,
            yn(self.silent),
            yn(self.preview)
        )
    }

    fn target_hosts(&self) -> Vec<String> {
        vec![display_host(&self.base)]
    }

    async fn send(&self, transport: &Transport, message: &Message) -> Outcome {
        let text = merged(message, message.format, INFO.max_body_len);
        let mut payload = json!({ "text": text });
        match message.format {
            BodyFormat::Markdown => payload["format"] = json!("markdown"),
            BodyFormat::Html => payload["format"] = json!("html"),
            BodyFormat::Text => {}
        }
        if self.silent {
            payload["notify"] = json!(false);
        }
        let fixed = HOSTS.iter().any(|h| is_host(&self.base, h));
        let tok = expose(&self.token);
        let mut outcomes = Vec::new();
        for target in &self.targets {
            let mut url = join(&self.base, &["messages"]);
            {
                let mut q = url.query_pairs_mut();
                match target.strip_prefix('@') {
                    Some(id) => q.append_pair("user_id", id),
                    None => q.append_pair("chat_id", target),
                };
                if !self.preview {
                    q.append_pair("disable_link_preview", "true");
                }
            }
            let req = HttpRequest::post(url)
                .json(payload.clone())
                .header("Accept", "application/json")
                .header("Authorization", tok)
                .fixed(fixed)
                .secret(tok);
            outcomes.push(send_checked(transport, req, check).await);
        }
        combine(outcomes)
    }
}
