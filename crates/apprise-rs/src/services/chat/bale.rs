//! Bale messenger bots. Ported from Apprise `bale.py`.

use async_trait::async_trait;
use secrecy::SecretString;
use url::Url;

use super::common::send_checked;
use crate::format::merged;
use crate::services::*;
use crate::transport::HttpRequest;
use crate::url::{join, AppriseUrl};
use crate::{BodyFormat, Message, Transport};

pub(crate) static INFO: ServiceInfo = ServiceInfo {
    id: "bale",
    name: "Bale",
    schemas: &["bale"],
    docs_url: "https://appriseit.com/services/bale/",
    tier: 2,
    supports_markdown: false,
    supports_html: false,
    max_body_len: Some(4096),
    example: "bale://{bot_id}:{bot_secret}/{chat_id}",
};

const API: &str = "https://tapi.bale.ai/";

pub(crate) struct Bale {
    token: SecretString,
    targets: Vec<String>,
    pub(crate) base: Url,
}

fn valid_token(t: &str) -> bool {
    match t.split_once(':') {
        Some((id, sec)) => {
            !id.is_empty()
                && id.chars().all(|c| c.is_ascii_digit())
                && !sec.is_empty()
                && sec.len() <= 256
                && sec.chars().all(alnum_dash)
        }
        None => false,
    }
}

fn chat_id(t: &str) -> Option<String> {
    let digits = t.strip_prefix('-').unwrap_or(t);
    if !digits.is_empty() && digits.len() <= 32 && digits.chars().all(|c| c.is_ascii_digit()) {
        return Some(t.to_string());
    }
    let name = t.strip_prefix('@').unwrap_or(t);
    let mut cs = name.chars();
    let first_ok = cs.next().is_some_and(|c| c.is_ascii_alphabetic() || c == '_');
    (first_ok && name.len() >= 2 && name.len() <= 64 && cs.all(|c| c.is_ascii_alphanumeric() || c == '_'))
        .then(|| format!("@{name}"))
}

impl Bale {
    pub(crate) fn from_url(url: &str) -> Result<Self, ParseError> {
        let u = AppriseUrl::parse(url)?;
        let mut entries = u.path.clone();
        let tok = match u.get("token") {
            Some(t) => {
                if !u.host.is_empty() {
                    entries.insert(0, u.host.clone());
                }
                t.to_string()
            }
            None if u.host.contains(':') => u.host.clone(),
            None => match u.port {
                Some(p) => format!("{}:{p}", u.host),
                None if entries.is_empty() => u.host.clone(),
                None => format!("{}:{}", u.host, entries.remove(0)),
            },
        };
        if tok.is_empty() {
            return Err(ParseError::Missing("token"));
        }
        if !valid_token(&tok) {
            return Err(invalid("token", "expected {bot_id}:{secret}"));
        }
        let mut targets = Vec::new();
        for t in entries.into_iter().chain(u.get_list("to")) {
            targets.push(chat_id(&t).ok_or_else(|| invalid("target", "invalid chat id"))?);
        }
        if targets.is_empty() {
            return Err(ParseError::Missing("targets"));
        }
        Ok(Self { token: secret(tok), targets, base: fixed_base(API) })
    }
}

pub(crate) fn parse(url: &str) -> Result<Box<dyn Notifier>, ParseError> {
    Ok(Box::new(Bale::from_url(url)?))
}

#[async_trait]
impl Notifier for Bale {
    fn service(&self) -> &'static ServiceInfo {
        &INFO
    }

    fn redacted_url(&self) -> String {
        let id = expose(&self.token).split(':').next().unwrap_or_default();
        format!("bale://{id}:{MASK}/{}", self.targets.join("/"))
    }

    fn target_hosts(&self) -> Vec<String> {
        vec![display_host(&self.base)]
    }

    async fn send(&self, transport: &Transport, message: &Message) -> Outcome {
        let text = merged(message, BodyFormat::Text, INFO.max_body_len);
        let url = join(&self.base, &[&format!("bot{}", expose(&self.token)), "sendMessage"]);
        let mut outcomes = Vec::new();
        for target in &self.targets {
            let req = HttpRequest::post(url.clone())
                .form(vec![("chat_id".into(), target.clone()), ("text".into(), text.clone())])
                .fixed(is_host(&self.base, "tapi.bale.ai"))
                .secret(expose(&self.token));
            let o = send_checked(transport, req, |v| match v.get("ok") {
                Some(serde_json::Value::Bool(false)) => Err("Bale rejected the message"),
                _ => Ok(v.get("result").and_then(|r| json_str(r, "message_id"))),
            })
            .await;
            outcomes.push(o);
        }
        combine(outcomes)
    }
}
