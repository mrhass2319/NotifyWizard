//! WAYVZ SMS. Ported from Apprise `wayvz.py`.

use async_trait::async_trait;
use secrecy::SecretString;
use serde_json::json;
use url::Url;

use super::common::{phone, send_checked};
use crate::format::merged;
use crate::services::*;
use crate::transport::HttpRequest;
use crate::url::{enc, AppriseUrl};
use crate::{BodyFormat, Message, Transport};

pub(crate) static INFO: ServiceInfo = ServiceInfo {
    id: "wayvz",
    name: "WAYVZ SMS",
    schemas: &["wayvz"],
    docs_url: "https://appriseit.com/services/wayvz/",
    tier: 2,
    supports_markdown: false,
    supports_html: false,
    max_body_len: Some(670),
    example: "wayvz://{sender}@{apikey}/{phone}",
};

const API: &str = "https://api.wayvzgroup.com/v1/messages";
const BATCH: usize = 1000;

pub(crate) struct Wayvz {
    apikey: SecretString,
    source: String,
    targets: Vec<String>,
    pub(crate) base: Url,
}

fn valid_key(k: &str) -> bool {
    let lower = k.to_ascii_lowercase();
    let Some(rest) = lower.strip_prefix("sk_") else { return false };
    let Some((env, tail)) = rest.split_once('_') else { return false };
    !env.is_empty() && env.chars().all(|c| c.is_ascii_lowercase()) && (1..=128).contains(&tail.len())
}

impl Wayvz {
    pub(crate) fn from_url(url: &str) -> Result<Self, ParseError> {
        let u = AppriseUrl::parse(url)?;
        let key = opaque_key(&u.host)?;
        let source = u
            .get_any(&["from", "source"])
            .or(u.user.as_deref())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or(ParseError::Missing("source"))?;
        if source.chars().count() > 64 || source.chars().any(char::is_control) {
            return Err(invalid("source", "unexpected format"));
        }
        let mut list = Vec::new();
        for t in u.path.iter().cloned().chain(u.get_list("to")) {
            list.push(phone(&t).ok_or_else(|| invalid("target", format!("`{t}` is not a phone number")))?);
        }
        if list.is_empty() {
            return Err(ParseError::Missing("targets"));
        }
        Ok(Self { apikey: secret(key), source: source.to_string(), targets: list, base: fixed_base(API) })
    }
}

fn opaque_key(k: &str) -> Result<String, ParseError> {
    let k = super::common::opaque(Some(k), "apikey", 140)?;
    if !valid_key(&k) {
        return Err(invalid("apikey", "expected sk_<env>_<key>"));
    }
    Ok(k)
}

pub(crate) fn parse(url: &str) -> Result<Box<dyn Notifier>, ParseError> {
    Ok(Box::new(Wayvz::from_url(url)?))
}

#[async_trait]
impl Notifier for Wayvz {
    fn service(&self) -> &'static ServiceInfo {
        &INFO
    }

    fn redacted_url(&self) -> String {
        format!("wayvz://{}@{MASK}/{}", enc(&self.source), self.targets.join("/"))
    }

    fn target_hosts(&self) -> Vec<String> {
        vec![display_host(&self.base)]
    }

    async fn send(&self, transport: &Transport, message: &Message) -> Outcome {
        let text = merged(message, BodyFormat::Text, INFO.max_body_len);
        let mut outcomes = Vec::new();
        for batch in self.targets.chunks(BATCH) {
            let payload = json!({
                "messages": [{
                    "sender": self.source,
                    "destinations": batch.iter().map(|t| json!({ "to": t })).collect::<Vec<_>>(),
                    "content": { "text": text },
                }],
                "options": { "type": "transactional" },
            });
            let req = HttpRequest::post(self.base.clone())
                .header("Accept", "application/json")
                .bearer(expose(&self.apikey))
                .fixed(is_host(&self.base, "api.wayvzgroup.com"))
                .json(payload);
            outcomes.push(
                send_checked(transport, req, |r| {
                    let rejected = r.json().is_some_and(|v| {
                        v.get("messages").and_then(|m| m.as_array()).is_some_and(|m| {
                            m.iter().any(|m| {
                                m.get("status").and_then(|s| s.get("groupName")).and_then(|g| g.as_str())
                                    == Some("REJECTED")
                            })
                        })
                    });
                    if rejected {
                        Err(())
                    } else {
                        Ok(None)
                    }
                })
                .await,
            );
        }
        combine(outcomes)
    }
}
