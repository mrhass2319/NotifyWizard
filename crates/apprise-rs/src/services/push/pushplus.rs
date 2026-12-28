//! Pushplus (also `wecom://`). Ported from Apprise `pushplus.py`.

use async_trait::async_trait;
use secrecy::SecretString;
use serde_json::json;
use url::Url;

use super::common::*;
use crate::format::{body_as, title_text, truncate};
use crate::services::*;
use crate::transport::HttpRequest;
use crate::url::{enc, join, AppriseUrl};
use crate::{BodyFormat, Message, Transport};

pub(crate) static INFO: ServiceInfo = ServiceInfo {
    id: "pushplus",
    name: "Pushplus",
    schemas: &["pushplus", "wecom"],
    docs_url: "https://github.com/caronc/apprise/wiki/Notify_pushplus",
    tier: 2,
    supports_markdown: false,
    supports_html: true,
    max_body_len: Some(20000),
    example: "pushplus://{token}",
};

const API: &str = "https://www.pushplus.plus/";
const CHANNELS: &[&str] =
    &["wechat", "app", "extension", "webhook", "clawbot", "cmcc", "qq", "cp", "mail", "sms", "voice"];
const TEMPLATES: &[&str] = &["json", "cloudMonitor", "jenkins", "route", "pay"];

pub(crate) struct Pushplus {
    token: SecretString,
    schema: &'static str,
    channel: String,
    topics: Vec<String>,
    friends: Vec<String>,
    option: Option<String>,
    template: Option<&'static str>,
    callback: Option<String>,
    pub(crate) base: Url,
}

fn ident(s: &str) -> bool {
    (1..=50).contains(&s.len()) && s.chars().all(alnum_dash)
}

impl Pushplus {
    pub(crate) fn from_url(url: &str) -> Result<Self, ParseError> {
        let u = AppriseUrl::parse(url)?;
        let schema = if u.schema == "wecom" { "wecom" } else { "pushplus" };
        let tok = token(arg_or_host(&u, &["token"]), "token", 32..=64, alnum_dash)?;
        let (mut topics, mut friends) = (Vec::new(), Vec::new());
        let raw = u.path.iter().cloned().chain(u.get_list("to")).chain(u.get_list("topic"));
        for t in raw {
            if let Some(f) = t.strip_prefix('@').map(str::trim).filter(|f| ident(f)) {
                friends.push(f.to_string());
            } else if let Some(tp) = Some(t.strip_prefix('#').unwrap_or(&t).trim()).filter(|f| ident(f)) {
                topics.push(tp.to_string());
            } else {
                return Err(invalid("target", format!("`{t}` is not a valid topic or user")));
            }
        }
        let option = u.get_any(&["option", "webhook", "name"]).or(u.user.as_deref()).map(str::trim);
        let option = option
            .filter(|o| !o.is_empty())
            .map(|o| token(Some(o), "option", 1..=128, |c| !c.is_control()))
            .transpose()?;
        let channel = match u.get_any(&["channel", "mode"]) {
            Some(c) => {
                let list: Vec<String> = crate::url::split_list(c)
                    .into_iter()
                    .map(|c| if c.eq_ignore_ascii_case("wecom") { "cp".into() } else { c.to_ascii_lowercase() })
                    .collect();
                if list.is_empty() || list.iter().any(|c| !CHANNELS.contains(&c.as_str())) {
                    return Err(invalid("channel", "unsupported Pushplus channel"));
                }
                list.join(",")
            }
            None if u.user.is_some() => "webhook".into(),
            None if schema == "wecom" => "cp".into(),
            None => "wechat".into(),
        };
        let template = u
            .get("template")
            .map(|t| {
                TEMPLATES
                    .iter()
                    .copied()
                    .find(|v| v.eq_ignore_ascii_case(t.trim()))
                    .ok_or_else(|| invalid("template", "unsupported Pushplus template"))
            })
            .transpose()?;
        Ok(Self {
            token: secret(tok),
            schema,
            channel,
            topics,
            friends,
            option,
            template,
            callback: link(u.get_any(&["callbackurl", "callback"]), "callback")?,
            base: fixed_base(API),
        })
    }
}

pub(crate) fn parse(url: &str) -> Result<Box<dyn Notifier>, ParseError> {
    Ok(Box::new(Pushplus::from_url(url)?))
}

/// `https://www.pushplus.plus/send[/{token}]?token=...`
pub(crate) fn parse_native(url: &str) -> Option<Result<Box<dyn Notifier>, ParseError>> {
    let (u, rest) = native(url, &["pushplus.plus", "www.pushplus.plus"], &[], true)?;
    let q = native_query(&u);
    match rest.as_slice() {
        [ep] if ep == "send" || ep == "batchSend" => {
            let tok = u.query_pairs().find(|(k, _)| k == "token").map(|(_, v)| v.into_owned())?;
            Some(parse(&format!("pushplus://{}/{q}", enc(&tok))))
        }
        [ep, tok] if ep == "send" || ep == "batchSend" => Some(parse(&format!("pushplus://{tok}/{q}"))),
        _ => None,
    }
}

#[async_trait]
impl Notifier for Pushplus {
    fn service(&self) -> &'static ServiceInfo {
        &INFO
    }

    fn redacted_url(&self) -> String {
        let mut parts = vec![MASK.to_string()];
        parts.extend(self.topics.iter().map(|t| format!("%23{t}")));
        parts.extend(self.friends.iter().map(|t| format!("@{t}")));
        let parts: Vec<&str> = parts.iter().map(String::as_str).collect();
        redacted(
            self.schema,
            &parts,
            &[
                ("channel", self.channel.clone()),
                ("option", self.option.clone().unwrap_or_default()),
                ("template", self.template.unwrap_or_default().into()),
                ("callback", self.callback.clone().unwrap_or_default()),
            ],
        )
    }

    fn target_hosts(&self) -> Vec<String> {
        vec![display_host(&self.base)]
    }

    async fn send(&self, transport: &Transport, message: &Message) -> Outcome {
        let body = body_as(message, BodyFormat::Html, INFO.max_body_len);
        let t = title_text(message);
        let t = truncate(if t.is_empty() { &body } else { &t }, 100);
        let mut base = json!({
            "token": expose(&self.token),
            "title": t,
            "content": body,
            "template": self.template.unwrap_or("html"),
            "channel": self.channel,
        });
        if let Some(o) = &self.option {
            base["option"] = json!(o);
            if self.channel == "webhook" {
                base["webhook"] = json!(o);
            }
        }
        if let Some(c) = &self.callback {
            base["callbackUrl"] = json!(c);
        }
        let mut payloads = Vec::new();
        for topic in &self.topics {
            let mut p = base.clone();
            p["topic"] = json!(topic);
            payloads.push(p);
        }
        for chunk in self.friends.chunks(10) {
            let mut p = base.clone();
            p["to"] = json!(chunk.join(","));
            payloads.push(p);
        }
        if payloads.is_empty() {
            payloads.push(base);
        }
        let url = join(&self.base, &[if self.channel.contains(',') { "batchSend" } else { "send" }]);
        let fixed = is_host(&self.base, "www.pushplus.plus");
        let mut outcomes = Vec::new();
        for p in payloads {
            let req = HttpRequest::post(url.clone()).json(p).fixed(fixed).secret(expose(&self.token));
            outcomes.push(
                send_check(transport, req, |r| json_code(r, "code", &["200"]).map(|v| json_str(&v, "data"))).await,
            );
        }
        combine(outcomes)
    }
}
