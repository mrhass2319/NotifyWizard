//! WeCom (WeChat Work) group bot webhooks. Ported from Apprise `wecombot.py`.

use async_trait::async_trait;
use secrecy::SecretString;
use serde_json::json;
use url::Url;

use super::common::{native, send_checked, truncate_bytes};
use crate::format::merged;
use crate::services::*;
use crate::transport::HttpRequest;
use crate::url::AppriseUrl;
use crate::{BodyFormat, Message, Transport};

pub(crate) static INFO: ServiceInfo = ServiceInfo {
    id: "wecombot",
    name: "WeCom Bot",
    schemas: &["wecombot"],
    docs_url: "https://appriseit.com/services/wecombot/",
    tier: 2,
    supports_markdown: false,
    supports_html: false,
    max_body_len: Some(2048),
    example: "wecombot://{key}",
};

const API: &str = "https://qyapi.weixin.qq.com/cgi-bin/webhook/send";

pub(crate) struct WeComBot {
    key: SecretString,
    pub(crate) base: Url,
}

impl WeComBot {
    pub(crate) fn from_url(url: &str) -> Result<Self, ParseError> {
        let u = AppriseUrl::parse(url)?;
        let key = token(u.get("key").or(Some(&u.host)), "key", 1..=128, alnum_dash)?;
        Ok(Self { key: secret(key), base: fixed_base(API) })
    }
}

pub(crate) fn parse(url: &str) -> Result<Box<dyn Notifier>, ParseError> {
    Ok(Box::new(WeComBot::from_url(url)?))
}

/// `https://qyapi.weixin.qq.com/cgi-bin/webhook/send?key={key}`.
pub(crate) fn parse_native(url: &str) -> Option<Result<Box<dyn Notifier>, ParseError>> {
    let (segs, q) = native(url, &["qyapi.weixin.qq.com"], &["cgi-bin", "webhook", "send"])?;
    if !segs.is_empty() || !q.contains("key=") {
        return None;
    }
    Some(parse(&format!("wecombot://_/{q}")))
}

#[async_trait]
impl Notifier for WeComBot {
    fn service(&self) -> &'static ServiceInfo {
        &INFO
    }

    fn redacted_url(&self) -> String {
        format!("wecombot://{MASK}/")
    }

    fn target_hosts(&self) -> Vec<String> {
        vec![display_host(&self.base)]
    }

    async fn send(&self, transport: &Transport, message: &Message) -> Outcome {
        let body = truncate_bytes(&merged(message, BodyFormat::Text, None), INFO.max_body_len.unwrap_or(2048));
        let payload = json!({ "msgtype": "text", "text": { "content": body } });
        let mut url = self.base.clone();
        // The webhook API only accepts the key as a query parameter.
        url.query_pairs_mut().append_pair("key", expose(&self.key));
        let req = HttpRequest::post(url)
            .json(payload)
            .fixed(is_host(&self.base, "qyapi.weixin.qq.com"))
            .secret(expose(&self.key));
        send_checked(transport, req, |v| match v.get("errcode").and_then(serde_json::Value::as_i64) {
            Some(c) if c != 0 => Err("WeCom Bot refused the notification"),
            _ => Ok(None),
        })
        .await
    }
}
