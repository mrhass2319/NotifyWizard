//! LINE Messaging API push messages. Ported from Apprise `line.py`.

use async_trait::async_trait;
use secrecy::SecretString;
use serde_json::json;
use url::Url;

use super::common::image_url;
use crate::format::merged;
use crate::services::*;
use crate::transport::HttpRequest;
use crate::url::AppriseUrl;
use crate::{BodyFormat, Message, Transport};

pub(crate) static INFO: ServiceInfo = ServiceInfo {
    id: "line",
    name: "Line",
    schemas: &["line"],
    docs_url: "https://appriseit.com/services/line/",
    tier: 2,
    supports_markdown: false,
    supports_html: false,
    max_body_len: Some(5000),
    example: "line://{token}/{user_id}",
};

const API: &str = "https://api.line.me/v2/bot/message/push";

pub(crate) struct Line {
    token: SecretString,
    targets: Vec<String>,
    include_image: bool,
    pub(crate) base: Url,
}

fn token_ok(c: char) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, '+' | '/' | '=' | '-' | '_' | '.')
}

impl Line {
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
            None => {
                let mut t = u.host.clone();
                // Channel access tokens are base64 and may contain `/`.
                if !t.ends_with('=') {
                    if let Some(idx) = entries.iter().position(|e| e.ends_with('=')) {
                        let rest = entries.split_off(idx + 1);
                        t = format!("{t}/{}", entries.join("/"));
                        entries = rest;
                    }
                }
                t
            }
        };
        let tok = token(Some(&tok), "token", 1..=512, token_ok)?;
        let delim = |c: char| matches!(c, ' ' | '\t' | '\r' | '\n' | ',' | '#' | '\\' | '/');
        let extra: Vec<String> = u
            .query
            .iter()
            .filter(|(k, _)| k == "to")
            .flat_map(|(_, v)| v.split(delim).filter(|s| !s.is_empty()).map(str::to_string).collect::<Vec<_>>())
            .collect();
        let mut targets = Vec::new();
        for t in entries.into_iter().chain(extra) {
            targets.push(token(Some(&t), "target", 1..=64, alnum_dash)?);
        }
        if targets.is_empty() {
            return Err(ParseError::Missing("targets"));
        }
        Ok(Self { token: secret(tok), targets, include_image: u.get_bool("image", true), base: fixed_base(API) })
    }
}

pub(crate) fn parse(url: &str) -> Result<Box<dyn Notifier>, ParseError> {
    Ok(Box::new(Line::from_url(url)?))
}

#[async_trait]
impl Notifier for Line {
    fn service(&self) -> &'static ServiceInfo {
        &INFO
    }

    fn redacted_url(&self) -> String {
        format!("line://{MASK}/{}?image={}", self.targets.join("/"), if self.include_image { "yes" } else { "no" })
    }

    fn target_hosts(&self) -> Vec<String> {
        vec![display_host(&self.base)]
    }

    async fn send(&self, transport: &Transport, message: &Message) -> Outcome {
        let mut sender = json!({ "name": APP_ID });
        if self.include_image {
            sender["iconUrl"] = json!(image_url(message.notify_type, "128x128"));
        }
        let text = merged(message, BodyFormat::Text, INFO.max_body_len);
        let mut outcomes = Vec::new();
        for target in &self.targets {
            let payload = json!({
                "to": target,
                "messages": [{ "type": "text", "text": text, "sender": sender }],
            });
            let req = HttpRequest::post(self.base.clone())
                .json(payload)
                .bearer(expose(&self.token))
                .fixed(is_host(&self.base, "api.line.me"));
            outcomes.push(transport.send(req, |_| None).await);
        }
        combine(outcomes)
    }
}
