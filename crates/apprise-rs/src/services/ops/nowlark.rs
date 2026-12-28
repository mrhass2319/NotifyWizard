//! Nowlark. Ported from Apprise `nowlark.py`.

use async_trait::async_trait;
use secrecy::SecretString;
use serde_json::json;
use url::Url;

use super::super::*;
use super::common::text;
use crate::format::{body_as, title_text, truncate};
use crate::transport::HttpRequest;
use crate::url::{enc, AppriseUrl};
use crate::{BodyFormat, Message, Transport};

pub(crate) static INFO: ServiceInfo = ServiceInfo {
    id: "nowlark",
    name: "Nowlark",
    schemas: &["nowlark"],
    docs_url: "https://appriseit.com/services/nowlark/",
    tier: 2,
    supports_markdown: false,
    supports_html: false,
    max_body_len: Some(10000),
    example: "nowlark://{apikey}/{source}",
};

const API: &str = "https://nowlark.com/v1/notify";
const HOST: &str = "nowlark.com";

pub(crate) struct Nowlark {
    apikey: SecretString,
    source: String,
    priority: i8,
    click: Option<String>,
    pub(crate) base: Url,
}

impl Nowlark {
    pub(crate) fn from_url(url: &str) -> Result<Self, ParseError> {
        let u = AppriseUrl::parse(url)?;
        let key = u.get("key").unwrap_or(&u.host);
        let key = token(Some(key), "apikey", 24..=132, alnum_dash)?;
        if !key.starts_with("nlk_") {
            return Err(invalid("apikey", "expected an `nlk_` key"));
        }
        let source = match text(&u, &["source"], "source", 256)? {
            Some(s) => s,
            None => match u.path.first() {
                Some(s) if s.chars().count() > 256 || s.chars().any(char::is_control) => {
                    return Err(invalid("source", "unexpected format"))
                }
                Some(s) => s.clone(),
                None => APP_ID.to_string(),
            },
        };
        let priority = match u.get("priority").map(str::to_ascii_lowercase) {
            None => 0,
            Some(p) => [
                ("l", -2),
                ("m", -1),
                ("n", 0),
                ("h", 1),
                ("e", 2),
                ("-2", -2),
                ("-1", -1),
                ("0", 0),
                ("1", 1),
                ("2", 2),
            ]
            .iter()
            .find(|(k, _)| p.starts_with(k))
            .map_or(0, |(_, v)| *v),
        };
        let click = text(&u, &["url"], "url", 512)?;
        Ok(Self { apikey: secret(key), source, priority, click, base: fixed_base(API) })
    }
}

pub(crate) fn parse(url: &str) -> Result<Box<dyn Notifier>, ParseError> {
    Ok(Box::new(Nowlark::from_url(url)?))
}

#[async_trait]
impl Notifier for Nowlark {
    fn service(&self) -> &'static ServiceInfo {
        &INFO
    }

    fn redacted_url(&self) -> String {
        format!("nowlark://{MASK}/{}/?priority={}", enc(&self.source), self.priority)
    }

    fn target_hosts(&self) -> Vec<String> {
        vec![display_host(&self.base)]
    }

    async fn send(&self, transport: &Transport, message: &Message) -> Outcome {
        let mut payload = json!({ "source": self.source, "priority": self.priority });
        let title = truncate(&title_text(message), 1024);
        if !title.is_empty() {
            payload["title"] = json!(title);
        }
        let body = body_as(message, BodyFormat::Text, INFO.max_body_len);
        if !body.is_empty() {
            payload["body"] = json!(body);
        }
        if let Some(c) = &self.click {
            payload["url"] = json!(c);
        }
        let req = HttpRequest::post(self.base.clone())
            .bearer(expose(&self.apikey))
            .json(payload)
            .fixed(is_host(&self.base, HOST));
        transport.send(req, |_| None).await
    }
}
