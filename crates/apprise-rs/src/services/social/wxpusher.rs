//! WxPusher. Ported from Apprise `wxpusher.py`.

use async_trait::async_trait;
use secrecy::SecretString;
use serde_json::json;
use url::Url;

use super::common::{send_checked, starts_ci, targets};
use crate::format::{body_as, sanitize_html, title_text};
use crate::services::*;
use crate::transport::HttpRequest;
use crate::url::{join, AppriseUrl};
use crate::{BodyFormat, Message, Transport};

pub(crate) static INFO: ServiceInfo = ServiceInfo {
    id: "wxpusher",
    name: "WxPusher",
    schemas: &["wxpusher"],
    docs_url: "https://appriseit.com/services/wxpusher/",
    tier: 2,
    supports_markdown: true,
    supports_html: true,
    max_body_len: None,
    example: "wxpusher://{app_token}/{UID_user_or_topic_id}",
};

const API: &str = "https://wxpusher.zjiecode.com/api/send/message";
const SPT_BATCH: usize = 10;

pub(crate) struct WxPusher {
    token: SecretString,
    simple_push: bool,
    users: Vec<String>,
    topics: Vec<u64>,
    spts: Vec<SecretString>,
    pub(crate) base: Url,
}

fn is_spt(s: &str) -> bool {
    s.len() > 4 && starts_ci(s, "SPT_") && s.len() <= 128 && s.chars().all(alnum_dash)
}

fn is_at(s: &str) -> bool {
    s.len() > 3 && starts_ci(s, "AT_") && s.len() <= 128 && s.chars().all(token_char)
}

impl WxPusher {
    pub(crate) fn from_url(url: &str) -> Result<Self, ParseError> {
        let u = AppriseUrl::parse(url)?;
        let mut path = u.path.clone();
        let tok = match u.get("token") {
            Some(t) => {
                if !u.host.is_empty() {
                    path.insert(0, u.host.clone());
                }
                t.to_string()
            }
            None => u.host.clone(),
        };
        let simple_push = is_spt(&tok);
        if !simple_push && !is_at(&tok) {
            return Err(invalid("token", "expected an AT_ app token or SPT_ simple push token"));
        }
        let (mut users, mut topics, mut spts) = (Vec::new(), Vec::new(), Vec::<String>::new());
        if simple_push {
            spts.push(tok.clone());
        }
        for t in targets(&u, &path) {
            if simple_push && is_spt(&t) {
                if !spts.contains(&t) {
                    spts.push(t);
                }
            } else if !simple_push && t.len() > 4 && starts_ci(&t, "UID_") && t.chars().all(token_char) {
                users.push(t);
            } else if let Some(n) =
                (!simple_push && !t.starts_with('0') && t.len() <= 20).then(|| t.parse::<u64>().ok()).flatten()
            {
                topics.push(n);
            } else {
                return Err(invalid("target", format!("`{t}` is not a valid WxPusher target")));
            }
        }
        if !simple_push && users.is_empty() && topics.is_empty() {
            return Err(ParseError::Missing("targets"));
        }
        Ok(Self {
            token: secret(tok),
            simple_push,
            users,
            topics,
            spts: spts.into_iter().map(secret).collect(),
            base: fixed_base(API),
        })
    }
}

pub(crate) fn parse(url: &str) -> Result<Box<dyn Notifier>, ParseError> {
    Ok(Box::new(WxPusher::from_url(url)?))
}

fn check(r: &crate::transport::HttpResponse, rows: Option<usize>) -> Result<Option<String>, ()> {
    let v = r.json().ok_or(())?;
    if v.get("code").and_then(serde_json::Value::as_i64) != Some(1000) {
        return Err(());
    }
    if let Some(n) = rows {
        if v.get("success") == Some(&json!(false)) {
            return Err(());
        }
        let data = v.get("data").and_then(|d| d.as_array()).ok_or(())?;
        if data.len() != n || !data.iter().all(|d| d.get("code").and_then(serde_json::Value::as_i64) == Some(1000)) {
            return Err(());
        }
    }
    Ok(None)
}

#[async_trait]
impl Notifier for WxPusher {
    fn service(&self) -> &'static ServiceInfo {
        &INFO
    }

    fn redacted_url(&self) -> String {
        if self.simple_push {
            let t: Vec<&str> = self.spts.iter().map(|_| MASK).collect();
            return format!("wxpusher://{}/", t.join("/"));
        }
        let t: Vec<String> = self.topics.iter().map(u64::to_string).chain(self.users.iter().cloned()).collect();
        format!("wxpusher://{MASK}/{}", t.join("/"))
    }

    fn target_hosts(&self) -> Vec<String> {
        vec![display_host(&self.base)]
    }

    async fn send(&self, transport: &Transport, message: &Message) -> Outcome {
        let (content, kind) = match message.format {
            BodyFormat::Text => (message.body.clone(), 1),
            BodyFormat::Html => (sanitize_html(&message.body), 2),
            BodyFormat::Markdown => (body_as(message, BodyFormat::Markdown, None), 3),
        };
        let mut payload = json!({ "content": content, "summary": title_text(message), "contentType": kind });
        let fixed = is_host(&self.base, "wxpusher.zjiecode.com");
        if !self.simple_push {
            payload["appToken"] = json!(expose(&self.token));
            payload["topicIds"] = json!(self.topics);
            payload["uids"] = json!(self.users);
            payload["url"] = serde_json::Value::Null;
            let req = HttpRequest::post(self.base.clone())
                .header("Accept", "application/json")
                .secret(expose(&self.token))
                .fixed(fixed)
                .json(payload);
            return send_checked(transport, req, |r| check(r, None)).await;
        }
        let url = join(&self.base, &["simple-push"]);
        let mut outcomes = Vec::new();
        for batch in self.spts.chunks(SPT_BATCH) {
            let mut p = payload.clone();
            p["sptList"] = json!(batch.iter().map(expose).collect::<Vec<_>>());
            let mut req = HttpRequest::post(url.clone()).header("Accept", "application/json").fixed(fixed).json(p);
            for s in batch {
                req = req.secret(expose(s));
            }
            outcomes.push(send_checked(transport, req, |r| check(r, Some(batch.len()))).await);
        }
        combine(outcomes)
    }
}
