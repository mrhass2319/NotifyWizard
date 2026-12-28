//! Todoist Comms. Ported from Apprise `tdcomms.py`.

use async_trait::async_trait;
use secrecy::SecretString;
use serde_json::json;
use url::Url;

use super::common::{any_ok, send_checked};
use crate::format::{body_as, title_text, truncate};
use crate::services::{combine, display_host, expose, fixed_base, invalid, is_host, secret, token, APP_ID, MASK};
use crate::transport::HttpRequest;
use crate::url::{join, AppriseUrl};
use crate::{BodyFormat, Message, Notifier, Outcome, ParseError, ServiceInfo, Transport};

pub(crate) static INFO: ServiceInfo = ServiceInfo {
    id: "tdcomms",
    name: "Todoist Comms",
    schemas: &["tdcomms"],
    docs_url: "https://appriseit.com/services/tdcomms/",
    tier: 2,
    supports_markdown: true,
    supports_html: false,
    max_body_len: None,
    example: "tdcomms://{token}/{channel_id}",
};

const API: &str = "https://comms.todoist.com/api/v1.0/";
const HOST: &str = "comms.todoist.com";
const BASE58: &[u8] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

fn is_base58(c: char) -> bool {
    c.is_ascii() && BASE58.contains(&(c as u8))
}

/// Base58 encoding (Bitcoin alphabet) with a leading `1` per zero byte.
fn base58(bytes: &[u8]) -> String {
    let zeros = bytes.iter().take_while(|b| **b == 0).count();
    let mut digits: Vec<u8> = Vec::new();
    for &b in bytes {
        let mut carry = u32::from(b);
        for d in digits.iter_mut() {
            carry += u32::from(*d) << 8;
            *d = (carry % 58) as u8;
            carry /= 58;
        }
        while carry > 0 {
            digits.push((carry % 58) as u8);
            carry /= 58;
        }
    }
    let mut out = "1".repeat(zeros);
    out.extend(digits.iter().rev().map(|d| BASE58[*d as usize] as char));
    out
}

/// A new Todoist Comms id: a UUIDv7 written in base58.
fn new_id() -> String {
    base58(uuid::Uuid::now_v7().as_bytes())
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Target {
    Channel(String),
    Thread(String),
}

pub(crate) struct TodoistComms {
    token: SecretString,
    targets: Vec<Target>,
    pub(crate) base: Url,
}

impl TodoistComms {
    pub(crate) fn from_url(url: &str) -> Result<Self, ParseError> {
        let u = AppriseUrl::parse(url)?;
        let mut raw = Vec::new();
        let tok = match u.get("token") {
            Some(t) => {
                if !u.host.is_empty() {
                    raw.push(u.host.clone());
                }
                t.to_string()
            }
            None => u.host.clone(),
        };
        let tok = token(Some(&tok), "token", 8..=128, |c| c.is_ascii_alphanumeric() || "_.-".contains(c))?;
        raw.extend(u.path.iter().cloned());
        raw.extend(u.get_list("to"));
        let mut targets = Vec::new();
        for t in raw {
            let t = t.trim();
            let (thread, id) = match t.strip_prefix('+') {
                Some(id) => (true, id),
                None => (false, t.strip_prefix('#').unwrap_or(t)),
            };
            if !(16..=22).contains(&id.len()) || !id.chars().all(is_base58) {
                return Err(invalid("targets", format!("`{t}` is not a #channel or +thread id")));
            }
            targets.push(if thread { Target::Thread(id.into()) } else { Target::Channel(id.into()) });
        }
        if targets.is_empty() {
            return Err(ParseError::Missing("targets"));
        }
        Ok(Self { token: secret(tok), targets, base: fixed_base(API) })
    }
}

pub(crate) fn parse(url: &str) -> Result<Box<dyn Notifier>, ParseError> {
    Ok(Box::new(TodoistComms::from_url(url)?))
}

#[async_trait]
impl Notifier for TodoistComms {
    fn service(&self) -> &'static ServiceInfo {
        &INFO
    }

    fn redacted_url(&self) -> String {
        let targets: Vec<String> = self
            .targets
            .iter()
            .map(|t| match t {
                Target::Channel(c) => format!("%23{c}"),
                Target::Thread(t) => format!("+{t}"),
            })
            .collect();
        format!("tdcomms://{MASK}/{}", targets.join("/"))
    }

    fn target_hosts(&self) -> Vec<String> {
        vec![display_host(&self.base)]
    }

    async fn send(&self, transport: &Transport, message: &Message) -> Outcome {
        let title = truncate(&title_text(message), 250);
        let body = body_as(message, BodyFormat::Markdown, None);
        let comment = if title.is_empty() { body.clone() } else { format!("# {title}\r\n{body}") };
        let mut outcomes = Vec::new();
        for target in &self.targets {
            let (path, payload) = match target {
                Target::Channel(c) => (
                    "threads",
                    json!({
                        "id": new_id(),
                        "channel_id": c,
                        "title": if title.is_empty() { APP_ID } else { title.as_str() },
                        "content": body,
                    }),
                ),
                Target::Thread(t) => ("comments", json!({ "id": new_id(), "thread_id": t, "content": comment })),
            };
            let req = HttpRequest::post(join(&self.base, &[path, "add"]))
                .header("Accept", "application/json")
                .bearer(expose(&self.token))
                .fixed(is_host(&self.base, HOST))
                .json(payload);
            outcomes.push(send_checked(transport, req, &[200], any_ok).await);
        }
        combine(outcomes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base58_matches_reference() {
        assert_eq!(base58(b"hello world"), "StV1DL6CwTryKyV");
        assert_eq!(base58(&[0, 0, 1]), "112");
        let id = new_id();
        assert!((16..=22).contains(&id.len()) && id.chars().all(is_base58), "{id}");
    }
}
