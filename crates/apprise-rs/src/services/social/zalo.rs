//! Zalo Bot. Ported from Apprise `zalo.py`.

use async_trait::async_trait;
use secrecy::SecretString;
use serde_json::json;
use url::Url;

use super::common::{each, send_checked, targets};
use crate::format::merged;
use crate::services::*;
use crate::transport::HttpRequest;
use crate::url::{enc, join, AppriseUrl};
use crate::{BodyFormat, Message, Transport};

pub(crate) static INFO: ServiceInfo = ServiceInfo {
    id: "zalo",
    name: "Zalo",
    schemas: &["zalo"],
    docs_url: "https://appriseit.com/services/zalo/",
    tier: 2,
    supports_markdown: true,
    supports_html: false,
    max_body_len: Some(2000),
    example: "zalo://{bot_id}:{bot_secret}/{chat_id}",
};

const API: &str = "https://bot-api.zaloplatforms.com/";

pub(crate) struct Zalo {
    token: SecretString,
    targets: Vec<String>,
    pub(crate) base: Url,
}

fn valid_token(t: &str) -> bool {
    t.split_once(':').is_some_and(|(id, s)| {
        !id.is_empty()
            && id.chars().all(|c| c.is_ascii_digit())
            && !s.is_empty()
            && s.len() <= 256
            && s.chars().all(alnum_dash)
    })
}

impl Zalo {
    pub(crate) fn from_url(url: &str) -> Result<Self, ParseError> {
        let u = AppriseUrl::parse(url)?;
        let mut path = u.path.clone();
        let host = match u.port {
            Some(p) => format!("{}:{p}", u.host),
            None => u.host.clone(),
        };
        let tok = match u.get("token") {
            Some(t) => {
                if !host.is_empty() {
                    path.insert(0, host);
                }
                t.to_string()
            }
            None if host.contains(':') => host,
            None if !path.is_empty() => format!("{host}:{}", path.remove(0)),
            None => return Err(ParseError::Missing("token")),
        };
        if !valid_token(&tok) {
            return Err(invalid("token", "expected {bot_id}:{secret}"));
        }
        let mut list = Vec::new();
        for t in targets(&u, &path) {
            list.push(token(Some(&t), "chat_id", 1..=128, |c| alnum_dash(c) || c == '.')?);
        }
        if list.is_empty() {
            return Err(ParseError::Missing("targets"));
        }
        Ok(Self { token: secret(tok), targets: list, base: fixed_base(API) })
    }
}

pub(crate) fn parse(url: &str) -> Result<Box<dyn Notifier>, ParseError> {
    Ok(Box::new(Zalo::from_url(url)?))
}

#[async_trait]
impl Notifier for Zalo {
    fn service(&self) -> &'static ServiceInfo {
        &INFO
    }

    fn redacted_url(&self) -> String {
        let id = expose(&self.token).split(':').next().unwrap_or_default();
        let t: Vec<String> = self.targets.iter().map(|t| enc(t)).collect();
        format!("zalo://{id}:{MASK}/{}", t.join("/"))
    }

    fn target_hosts(&self) -> Vec<String> {
        vec![display_host(&self.base)]
    }

    async fn send(&self, transport: &Transport, message: &Message) -> Outcome {
        let md = message.format == BodyFormat::Markdown;
        let text = merged(message, if md { BodyFormat::Markdown } else { BodyFormat::Text }, INFO.max_body_len);
        let tok = expose(&self.token);
        let url = join(&self.base, &[&format!("bot{tok}"), "sendMessage"]);
        each(&self.targets, |chat| {
            let mut payload = json!({ "text": text, "chat_id": chat });
            if md {
                payload["parse_mode"] = json!("markdown");
            }
            let req = HttpRequest::post(url.clone())
                .secret(tok)
                .fixed(is_host(&self.base, "bot-api.zaloplatforms.com"))
                .json(payload);
            async move {
                send_checked(transport, req, |r| match r.json() {
                    Some(v) if v.get("ok") == Some(&json!(false)) => Err(()),
                    _ => Ok(None),
                })
                .await
            }
        })
        .await
    }
}
