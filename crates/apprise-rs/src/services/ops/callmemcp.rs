//! CallMeMCP. Ported from Apprise `callmemcp.py`.

use async_trait::async_trait;
use secrecy::SecretString;
use serde_json::json;
use url::Url;

use super::super::*;
use super::common::send_check;
use crate::format::merged;
use crate::transport::HttpRequest;
use crate::url::AppriseUrl;
use crate::{BodyFormat, Message, Transport};

pub(crate) static INFO: ServiceInfo = ServiceInfo {
    id: "callmemcp",
    name: "CallMeMCP",
    schemas: &["callmemcp"],
    docs_url: "https://appriseit.com/services/callmemcp/",
    tier: 2,
    supports_markdown: false,
    supports_html: false,
    max_body_len: Some(2000),
    example: "callmemcp://{number}",
};

const API: &str = "https://callmemcp.com/text";
const HOST: &str = "callmemcp.com";

pub(crate) struct CallMeMcp {
    number: SecretString,
    pub(crate) base: Url,
}

impl CallMeMcp {
    pub(crate) fn from_url(url: &str) -> Result<Self, ParseError> {
        let u = AppriseUrl::parse(url)?;
        let raw = u.get("to").unwrap_or(&u.host);
        let digits: String =
            raw.chars().filter(|c| !(c.is_whitespace() || matches!(c, '(' | ')' | '.' | '-'))).collect();
        if digits.is_empty() {
            return Err(ParseError::Missing("number"));
        }
        let ok = digits.len() == 10 && digits.chars().all(|c| c.is_ascii_digit()) && !digits.starts_with('0');
        if !ok {
            return Err(invalid("number", "must be exactly 10 digits"));
        }
        Ok(Self { number: secret(digits), base: fixed_base(API) })
    }
}

pub(crate) fn parse(url: &str) -> Result<Box<dyn Notifier>, ParseError> {
    Ok(Box::new(CallMeMcp::from_url(url)?))
}

#[async_trait]
impl Notifier for CallMeMcp {
    fn service(&self) -> &'static ServiceInfo {
        &INFO
    }

    fn redacted_url(&self) -> String {
        format!("callmemcp://{MASK}/")
    }

    fn target_hosts(&self) -> Vec<String> {
        vec![display_host(&self.base)]
    }

    async fn send(&self, transport: &Transport, message: &Message) -> Outcome {
        let number = expose(&self.number);
        let payload = json!({
            "to": number,
            "body": merged(message, BodyFormat::Text, INFO.max_body_len),
            "from": APP_ID.chars().take(80).collect::<String>(),
        });
        let req = HttpRequest::post(self.base.clone())
            .header("Accept", "application/json")
            .json(payload)
            .fixed(is_host(&self.base, HOST))
            .secret(number);
        send_check(transport, req, |v| {
            if v.get("delivered").is_some_and(|d| d.as_bool().unwrap_or(false) || d.is_string() || d.is_number()) {
                Ok(None)
            } else {
                let notice = v.get("notice").and_then(|n| n.as_str()).unwrap_or("message was not delivered");
                Err(notice.chars().take(200).collect())
            }
        })
        .await
    }
}
