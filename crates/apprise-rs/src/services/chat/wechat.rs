//! WeChat Work (WeCom) application messages. Ported from Apprise `wechat.py`
//! (an access token is fetched per send; no persistent cache).

use async_trait::async_trait;
use secrecy::SecretString;
use serde_json::{json, Value};
use url::Url;

use super::common::{opaque, send_checked, truncate_bytes};
use crate::format::merged;
use crate::services::*;
use crate::transport::{rejected, HttpRequest};
use crate::url::{enc, join, AppriseUrl};
use crate::{BodyFormat, Message, Transport};

pub(crate) static INFO: ServiceInfo = ServiceInfo {
    id: "wechat",
    name: "WeChat (WeCom)",
    schemas: &["wechat"],
    docs_url: "https://appriseit.com/services/wechat/",
    tier: 2,
    supports_markdown: false,
    supports_html: false,
    max_body_len: Some(2048),
    example: "wechat://{corpid}:{corpsecret}@{agentid}/{targets}",
};

const API: &str = "https://qyapi.weixin.qq.com/cgi-bin/";

pub(crate) struct WeChat {
    corpid: String,
    corpsecret: SecretString,
    agentid: u64,
    users: Vec<String>,
    departments: Vec<String>,
    tags: Vec<String>,
    pub(crate) base: Url,
}

fn numeric(s: &str) -> bool {
    !s.is_empty() && s.len() <= 20 && s.chars().all(|c| c.is_ascii_digit())
}

impl WeChat {
    pub(crate) fn from_url(url: &str) -> Result<Self, ParseError> {
        let u = AppriseUrl::parse(url)?;
        let corpid = token(u.user.as_deref(), "corpid", 1..=128, alnum_dash)?;
        let corpsecret = opaque(u.password.as_deref(), "corpsecret")?;
        if !numeric(&u.host) {
            return Err(invalid("agentid", "must be a non-negative integer"));
        }
        let agentid = u.host.parse::<u64>().map_err(|_| invalid("agentid", "out of range"))?;
        let (mut users, mut departments, mut tags) = (Vec::new(), Vec::new(), Vec::new());
        for t in u.path.iter().cloned().chain(u.get_list("to")) {
            if let Some(d) = t.strip_prefix('#') {
                if !numeric(d) {
                    return Err(invalid("target", "invalid department id"));
                }
                departments.push(d.to_string());
            } else if let Some(g) = t.strip_prefix('+') {
                if !numeric(g) {
                    return Err(invalid("target", "invalid tag id"));
                }
                tags.push(g.to_string());
            } else {
                let user = t.strip_prefix('@').unwrap_or(&t);
                let ok = user.len() <= 64
                    && user.chars().next().is_some_and(|c| c.is_ascii_alphanumeric())
                    && user.chars().all(|c| c.is_ascii_alphanumeric() || "_@.-".contains(c));
                if !ok {
                    return Err(invalid("target", "invalid user id"));
                }
                users.push(if user == "all" { "@all".to_string() } else { user.to_string() });
            }
        }
        if users.is_empty() && departments.is_empty() && tags.is_empty() {
            return Err(ParseError::Missing("targets"));
        }
        Ok(Self { corpid, corpsecret: secret(corpsecret), agentid, users, departments, tags, base: fixed_base(API) })
    }

    async fn access_token(&self, transport: &Transport) -> Result<String, Outcome> {
        let mut url = join(&self.base, &["gettoken"]);
        url.query_pairs_mut().append_pair("corpid", &self.corpid).append_pair("corpsecret", expose(&self.corpsecret));
        let req = HttpRequest::new(reqwest::Method::GET, url)
            .fixed(is_host(&self.base, "qyapi.weixin.qq.com"))
            .secret(expose(&self.corpsecret));
        let resp = transport.execute(req).await?;
        if !resp.ok() {
            return Err(resp.outcome(None));
        }
        let v = resp.json().unwrap_or(Value::Null);
        if v.get("errcode").and_then(Value::as_i64).unwrap_or(0) != 0 {
            return Err(rejected("WeChat access token request failed"));
        }
        match v.get("access_token").and_then(Value::as_str) {
            Some(t) if !t.is_empty() => Ok(t.to_string()),
            _ => Err(rejected("WeChat access token response contained no token")),
        }
    }
}

pub(crate) fn parse(url: &str) -> Result<Box<dyn Notifier>, ParseError> {
    Ok(Box::new(WeChat::from_url(url)?))
}

#[async_trait]
impl Notifier for WeChat {
    fn service(&self) -> &'static ServiceInfo {
        &INFO
    }

    fn redacted_url(&self) -> String {
        let targets: Vec<String> = self
            .users
            .iter()
            .map(|u| if u.starts_with('@') { u.clone() } else { format!("@{u}") })
            .chain(self.departments.iter().map(|d| format!("%23{d}")))
            .chain(self.tags.iter().map(|t| format!("+{t}")))
            .collect();
        format!("wechat://{}:{MASK}@{}/{}/", enc(&self.corpid), self.agentid, targets.join("/"))
    }

    fn target_hosts(&self) -> Vec<String> {
        vec![display_host(&self.base)]
    }

    async fn send(&self, transport: &Transport, message: &Message) -> Outcome {
        let access = match self.access_token(transport).await {
            Ok(t) => t,
            Err(o) => return o,
        };
        let text = truncate_bytes(&merged(message, BodyFormat::Text, None), 2048);
        let mut payload = json!({ "agentid": self.agentid, "msgtype": "text", "text": { "content": text } });
        if !self.users.is_empty() {
            payload["touser"] = json!(self.users.join("|"));
        }
        if !self.departments.is_empty() {
            payload["toparty"] = json!(self.departments.join("|"));
        }
        if !self.tags.is_empty() {
            payload["totag"] = json!(self.tags.join("|"));
        }
        let mut url = join(&self.base, &["message", "send"]);
        url.query_pairs_mut().append_pair("access_token", &access);
        let req = HttpRequest::post(url)
            .json(payload)
            .fixed(is_host(&self.base, "qyapi.weixin.qq.com"))
            .secret(&access)
            .secret(expose(&self.corpsecret));
        send_checked(transport, req, |v| match v.get("errcode").and_then(Value::as_i64).unwrap_or(0) {
            0 => Ok(json_str(v, "msgid")),
            _ => Err("WeChat API error"),
        })
        .await
    }
}
