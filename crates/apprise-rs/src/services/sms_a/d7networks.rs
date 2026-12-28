//! D7 Networks. Ported from Apprise `d7networks.py`.

use async_trait::async_trait;
use secrecy::SecretString;
use serde_json::json;
use url::Url;

use super::common::{chunks, host_entry, key, label, path_and_to, phones, sms_body};
use crate::services::*;
use crate::transport::HttpRequest;
use crate::url::{enc, AppriseUrl};
use crate::{Message, Transport};

pub(crate) static INFO: ServiceInfo = ServiceInfo {
    id: "d7networks",
    name: "D7 Networks",
    schemas: &["d7sms"],
    docs_url: "https://appriseit.com/services/d7networks/",
    tier: 2,
    supports_markdown: false,
    supports_html: false,
    max_body_len: Some(160),
    example: "d7sms://{token}@{phone}",
};

const API: &str = "https://api.d7networks.com/messages/v1/send";

pub(crate) struct D7Networks {
    token: SecretString,
    source: Option<String>,
    unicode: bool,
    batch: bool,
    targets: Vec<String>,
    pub(crate) base: Url,
}

impl D7Networks {
    pub(crate) fn from_url(url: &str) -> Result<Self, ParseError> {
        let u = AppriseUrl::parse(url)?;
        let tok = match (u.get("token"), u.user.as_deref(), u.password.as_deref()) {
            (Some(t), _, _) => Some(t.to_string()),
            (None, Some(user), Some(pw)) => Some(format!("{user}:{pw}")),
            (None, Some(user), None) => Some(user.to_string()),
            (None, None, Some(pw)) => Some(format!(":{pw}")),
            _ => None,
        };
        let tok = key(tok.as_deref(), "token")?;
        let targets = phones(host_entry(&u).into_iter().chain(path_and_to(&u)))?;
        if targets.is_empty() {
            return Err(ParseError::Missing("targets"));
        }
        let source = u.get_any(&["from", "source"]).map(|s| label(s, "from", 64)).transpose()?;
        Ok(Self {
            token: secret(tok),
            source,
            unicode: u.get_bool("unicode", false),
            batch: u.get_bool("batch", false),
            targets,
            base: fixed_base(API),
        })
    }
}

pub(crate) fn parse(url: &str) -> Result<Box<dyn Notifier>, ParseError> {
    Ok(Box::new(D7Networks::from_url(url)?))
}

#[async_trait]
impl Notifier for D7Networks {
    fn service(&self) -> &'static ServiceInfo {
        &INFO
    }

    fn redacted_url(&self) -> String {
        let from = self.source.as_ref().map(|s| format!("&from={}", enc(s))).unwrap_or_default();
        format!(
            "d7sms://{MASK}@{}?unicode={}&batch={}{from}",
            self.targets.join("/"),
            if self.unicode { "yes" } else { "no" },
            if self.batch { "yes" } else { "no" }
        )
    }

    fn target_hosts(&self) -> Vec<String> {
        vec![display_host(&self.base)]
    }

    async fn send(&self, transport: &Transport, message: &Message) -> Outcome {
        let body = sms_body(message, INFO.max_body_len);
        let mut globals = json!({ "channel": "sms" });
        if let Some(s) = &self.source {
            globals["originator"] = json!(s);
        }
        let fixed = is_host(&self.base, "api.d7networks.com");
        let mut outcomes = Vec::new();
        for batch in chunks(&self.targets, self.batch, self.targets.len()) {
            let payload = json!({
                "message_globals": globals,
                "messages": [{
                    "recipients": batch,
                    "content": body,
                    "data_coding": if self.unicode { "unicode" } else { "auto" },
                }],
            });
            let req = HttpRequest::post(self.base.clone())
                .header("Accept", "application/json")
                .bearer(expose(&self.token))
                .fixed(fixed)
                .json(payload);
            outcomes.push(transport.send(req, |v| json_str(v, "request_id")).await);
        }
        combine(outcomes)
    }
}
