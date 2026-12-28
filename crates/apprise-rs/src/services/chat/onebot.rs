//! OneBot v11 HTTP API (QQ bot frameworks). Ported from Apprise `onebot.py`
//! (text path; media attachments are not supported by this engine).

use async_trait::async_trait;
use secrecy::SecretString;
use serde_json::{json, Value};
use url::Url;

use super::common::{opaque, send_checked};
use crate::format::merged;
use crate::services::*;
use crate::transport::HttpRequest;
use crate::url::{join, AppriseUrl};
use crate::{BodyFormat, Message, Transport};

pub(crate) static INFO: ServiceInfo = ServiceInfo {
    id: "onebot",
    name: "OneBot",
    schemas: &["onebot", "onebots"],
    docs_url: "https://appriseit.com/services/onebot/",
    tier: 2,
    supports_markdown: false,
    supports_html: false,
    max_body_len: Some(4500),
    example: "onebots://{token}@{host}/@{user_id}/#{group_id}",
};

pub(crate) struct OneBot {
    token: Option<SecretString>,
    users: Vec<u64>,
    groups: Vec<u64>,
    secure: bool,
    pub(crate) base: Url,
}

impl OneBot {
    pub(crate) fn from_url(url: &str) -> Result<Self, ParseError> {
        let u = AppriseUrl::parse(url)?;
        let secure = u.schema == "onebots";
        let tok = u.get("token").or(u.user.as_deref()).map(|t| opaque(Some(t), "token")).transpose()?;
        let (mut users, mut groups) = (Vec::new(), Vec::new());
        for t in u.path.iter().cloned().chain(u.get_list("to")) {
            let (group, id) = match t.strip_prefix('#') {
                Some(id) => (true, id),
                None => (false, t.strip_prefix('@').unwrap_or(&t)),
            };
            if id.is_empty() || id.len() > 19 || !id.chars().all(|c| c.is_ascii_digit()) {
                return Err(invalid("target", "expected @user_id or #group_id"));
            }
            let n = id.parse::<u64>().map_err(|_| invalid("target", "id out of range"))?;
            if group {
                groups.push(n)
            } else {
                users.push(n)
            }
        }
        if users.is_empty() && groups.is_empty() {
            return Err(ParseError::Missing("targets"));
        }
        Ok(Self { token: tok.map(secret), users, groups, secure, base: u.base_url(secure, &[])? })
    }
}

pub(crate) fn parse(url: &str) -> Result<Box<dyn Notifier>, ParseError> {
    Ok(Box::new(OneBot::from_url(url)?))
}

#[async_trait]
impl Notifier for OneBot {
    fn service(&self) -> &'static ServiceInfo {
        &INFO
    }

    fn redacted_url(&self) -> String {
        let schema = if self.secure { "onebots" } else { "onebot" };
        let auth = if self.token.is_some() { format!("{MASK}@") } else { String::new() };
        let targets: Vec<String> =
            self.users.iter().map(|u| format!("@{u}")).chain(self.groups.iter().map(|g| format!("%23{g}"))).collect();
        format!("{schema}://{auth}{}/{}", display_host(&self.base), targets.join("/"))
    }

    fn target_hosts(&self) -> Vec<String> {
        vec![display_host(&self.base)]
    }

    async fn send(&self, transport: &Transport, message: &Message) -> Outcome {
        let text = merged(message, BodyFormat::Text, INFO.max_body_len);
        let targets = self
            .users
            .iter()
            .map(|id| ("send_private_msg", "user_id", *id))
            .chain(self.groups.iter().map(|id| ("send_group_msg", "group_id", *id)));
        let mut outcomes = Vec::new();
        for (action, field, id) in targets {
            let mut payload = json!({ "message": [{ "type": "text", "data": { "text": text } }] });
            payload[field] = json!(id);
            let mut req = HttpRequest::post(join(&self.base, &[action])).json(payload);
            if let Some(t) = &self.token {
                req = req.bearer(expose(t));
            }
            let o = send_checked(transport, req, |v| {
                let failed = v.get("status").and_then(Value::as_str) == Some("failed");
                let retcode = v.get("retcode").map_or(Some(0), Value::as_i64);
                if failed || !matches!(retcode, Some(0 | 1)) {
                    Err("OneBot reported failure")
                } else {
                    Ok(v.get("data").and_then(|d| json_str(d, "message_id")))
                }
            })
            .await;
            outcomes.push(o);
        }
        combine(outcomes)
    }
}
