//! DingTalk custom robots. Ported from Apprise `dingtalk.py`.

use async_trait::async_trait;
use base64::Engine as _;
use hmac::{Hmac, KeyInit as _, Mac};
use secrecy::SecretString;
use serde_json::json;
use sha2::Sha256;
use url::Url;

use super::common::send_checked;
use crate::format::{body_as, title_text};
use crate::services::*;
use crate::transport::HttpRequest;
use crate::url::AppriseUrl;
use crate::{BodyFormat, Message, Transport};

pub(crate) static INFO: ServiceInfo = ServiceInfo {
    id: "dingtalk",
    name: "DingTalk",
    schemas: &["dingtalk"],
    docs_url: "https://appriseit.com/services/dingtalk/",
    tier: 2,
    supports_markdown: true,
    supports_html: false,
    max_body_len: Some(19985),
    example: "dingtalk://{token}/",
};

const API: &str = "https://oapi.dingtalk.com/robot/send";

pub(crate) struct DingTalk {
    token: SecretString,
    secret: Option<SecretString>,
    targets: Vec<String>,
    pub(crate) base: Url,
}

fn phone(t: &str) -> Option<String> {
    let t = t.trim();
    if t.is_empty() || !t.chars().all(|c| c.is_ascii_digit() || matches!(c, '+' | '(' | ')' | '-' | ' ')) {
        return None;
    }
    let digits: String = t.chars().filter(char::is_ascii_digit).collect();
    (11..=14).contains(&digits.len()).then_some(digits)
}

impl DingTalk {
    pub(crate) fn from_url(url: &str) -> Result<Self, ParseError> {
        let u = AppriseUrl::parse(url)?;
        let alnum = |c: char| c.is_ascii_alphanumeric();
        let tok = token(u.get("token").or(Some(&u.host)), "token", 1..=128, alnum)?;
        let sec =
            u.get("secret").or(u.user.as_deref()).map(|s| token(Some(s), "secret", 1..=128, alnum)).transpose()?;
        let mut targets = Vec::new();
        for t in u.path.iter().cloned().chain(u.get_list("to")) {
            targets.push(phone(&t).ok_or_else(|| invalid("target", "expected a phone number"))?);
        }
        Ok(Self { token: secret(tok), secret: sec.map(secret), targets, base: fixed_base(API) })
    }
}

pub(crate) fn parse(url: &str) -> Result<Box<dyn Notifier>, ParseError> {
    Ok(Box::new(DingTalk::from_url(url)?))
}

pub(super) fn sign(secret: &str, timestamp: i64) -> Option<String> {
    let mut mac = Hmac::<Sha256>::new_from_slice(secret.as_bytes()).ok()?;
    mac.update(format!("{timestamp}\n{secret}").as_bytes());
    Some(base64::engine::general_purpose::STANDARD.encode(mac.finalize().into_bytes()))
}

#[async_trait]
impl Notifier for DingTalk {
    fn service(&self) -> &'static ServiceInfo {
        &INFO
    }

    fn redacted_url(&self) -> String {
        let sec = if self.secret.is_some() { format!("{MASK}@") } else { String::new() };
        format!("dingtalk://{sec}{MASK}/{}/", self.targets.join("/"))
    }

    fn target_hosts(&self) -> Vec<String> {
        vec![display_host(&self.base)]
    }

    async fn send(&self, transport: &Transport, message: &Message) -> Outcome {
        let title = title_text(message);
        let mut payload = json!({ "at": { "atMobiles": self.targets, "isAtAll": false } });
        if message.format == BodyFormat::Markdown {
            let body = body_as(message, BodyFormat::Markdown, INFO.max_body_len);
            let t = title.split_whitespace().collect::<Vec<_>>().join(" ");
            let t = t.trim_start_matches(['#', '-', ' ']);
            payload["msgtype"] = json!("markdown");
            payload["markdown"] = json!({
                "title": if t.is_empty() { APP_ID } else { t },
                "text": if t.is_empty() { body } else { format!("# {t}\n{body}") },
            });
        } else {
            let body = body_as(message, BodyFormat::Text, INFO.max_body_len);
            payload["msgtype"] = json!("text");
            payload["text"] = json!({ "content": if title.is_empty() { body } else { format!("{title}\r\n{body}") } });
        }
        let mut url = self.base.clone();
        // The robot API only accepts the access token as a query parameter.
        url.query_pairs_mut().append_pair("access_token", expose(&self.token));
        let mut sig = None;
        if let Some(s) = &self.secret {
            let ts = chrono::Utc::now().timestamp_millis();
            let Some(signature) = sign(expose(s), ts) else {
                return crate::transport::rejected("cannot compute signature");
            };
            url.query_pairs_mut().append_pair("timestamp", &ts.to_string()).append_pair("sign", &signature);
            sig = Some(signature);
        }
        let mut req = HttpRequest::post(url)
            .json(payload)
            .fixed(is_host(&self.base, "oapi.dingtalk.com"))
            .secret(expose(&self.token));
        if let Some(s) = &self.secret {
            req = req.secret(expose(s));
        }
        if let Some(s) = &sig {
            req = req.secret(s);
        }
        send_checked(transport, req, |v| match v.get("errcode") {
            Some(serde_json::Value::Number(n)) if n.as_i64() == Some(0) => Ok(None),
            Some(serde_json::Value::String(s)) if s == "0" => Ok(None),
            _ => Err("DingTalk refused the notification"),
        })
        .await
    }
}
