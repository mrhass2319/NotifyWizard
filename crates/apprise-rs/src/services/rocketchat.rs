//! Rocket.Chat incoming webhooks. Ported from Apprise `rocketchat.py`
//! (webhook mode only).

use async_trait::async_trait;
use secrecy::SecretString;
use serde_json::{json, Value};
use url::Url;

use super::*;
use crate::format::merged;
use crate::transport::HttpRequest;
use crate::url::{join, split_schema, AppriseUrl};
use crate::{BodyFormat, Message, Transport};

pub(crate) static INFO: ServiceInfo = ServiceInfo {
    id: "rocketchat",
    name: "Rocket.Chat",
    schemas: &["rocket", "rockets"],
    docs_url: "https://appriseit.com/services/rocketchat/",
    tier: 1,
    supports_markdown: true,
    supports_html: false,
    max_body_len: Some(1000),
    example: "rockets://{webhook}@{host}/#{channel}",
};

pub(crate) struct RocketChat {
    hook_id: String,
    hook_token: SecretString,
    targets: Vec<String>,
    secure: bool,
    pub(crate) base: Url,
}

fn split_webhook(w: &str) -> Option<(String, String)> {
    let w = w.replace("%2F", "/").replace("%2f", "/");
    let (a, b) = w.split_once('/')?;
    let ok = |s: &str| !s.is_empty() && s.len() <= 128 && s.chars().all(|c| c.is_ascii_alphanumeric());
    (ok(a) && ok(b)).then(|| (a.to_string(), b.to_string()))
}

impl RocketChat {
    pub(crate) fn from_url(url: &str) -> Result<Self, ParseError> {
        let (schema, rest) = split_schema(url)?;
        // The webhook (`id/token`) contains a slash, so peel it off first.
        let mut hook = None;
        let mut rest = rest.to_string();
        if let Some((left, right)) = rest.split_once('@') {
            if let Some(h) = split_webhook(left) {
                hook = Some(h);
                rest = right.to_string();
            }
        }
        let u = AppriseUrl::parse_rest(schema, &rest)?;
        if let Some(w) = u.get("webhook") {
            hook = split_webhook(w);
        }
        let (hook_id, hook_token) =
            hook.ok_or_else(|| invalid("webhook", "expected `{id}/{token}@host` (webhook mode only)"))?;
        let mut targets = Vec::new();
        for t in u.path.iter().cloned().chain(u.get_list("to")) {
            let t = match t.chars().next() {
                Some('#' | '@') => t,
                _ => format!("#{t}"),
            };
            token(Some(&t[1..]), "target", 1..=128, |c| alnum_dash(c) || c == '.')?;
            targets.push(t);
        }
        let secure = u.schema == "rockets";
        Ok(Self { hook_id, hook_token: secret(hook_token), targets, secure, base: u.base_url(secure, &[])? })
    }
}

pub(crate) fn parse(url: &str) -> Result<Box<dyn Notifier>, ParseError> {
    Ok(Box::new(RocketChat::from_url(url)?))
}

#[async_trait]
impl Notifier for RocketChat {
    fn service(&self) -> &'static ServiceInfo {
        &INFO
    }

    fn redacted_url(&self) -> String {
        let schema = if self.secure { "rockets" } else { "rocket" };
        let t: Vec<String> = self.targets.iter().map(|t| crate::url::enc(t)).collect();
        format!("{schema}://{}%2F{MASK}@{}/{}", self.hook_id, display_host(&self.base), t.join("/"))
    }

    fn target_hosts(&self) -> Vec<String> {
        vec![display_host(&self.base)]
    }

    async fn send(&self, transport: &Transport, message: &Message) -> Outcome {
        let url = join(&self.base, &["hooks", &self.hook_id, expose(&self.hook_token)]);
        let mut payload = json!({ "text": merged(message, BodyFormat::Markdown, INFO.max_body_len) });
        let targets: Vec<Option<&String>> =
            if self.targets.is_empty() { vec![None] } else { self.targets.iter().map(Some).collect() };
        let mut outcomes = Vec::new();
        for t in targets {
            if let Some(t) = t {
                payload["channel"] = Value::String(t.clone());
            }
            let req = HttpRequest::post(url.clone()).json(payload.clone()).secret(expose(&self.hook_token));
            outcomes.push(transport.send(req, |_| None).await);
        }
        combine(outcomes)
    }
}
