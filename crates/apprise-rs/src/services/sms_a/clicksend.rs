//! ClickSend. Ported from Apprise `clicksend.py`.

use async_trait::async_trait;
use secrecy::SecretString;
use serde_json::json;
use url::Url;

use super::common::{chunks, host_entry, key, path_and_to, phones, sms_body};
use crate::services::*;
use crate::transport::HttpRequest;
use crate::url::AppriseUrl;
use crate::{Message, Transport};

pub(crate) static INFO: ServiceInfo = ServiceInfo {
    id: "clicksend",
    name: "ClickSend",
    schemas: &["clicksend"],
    docs_url: "https://appriseit.com/services/clicksend/",
    tier: 2,
    supports_markdown: false,
    supports_html: false,
    max_body_len: Some(160),
    example: "clicksend://{user}:{apikey}@{phone}",
};

const API: &str = "https://rest.clicksend.com/v3/sms/send";
const BATCH: usize = 1000;

pub(crate) struct ClickSend {
    user: String,
    apikey: SecretString,
    batch: bool,
    targets: Vec<String>,
    pub(crate) base: Url,
}

impl ClickSend {
    pub(crate) fn from_url(url: &str) -> Result<Self, ParseError> {
        let u = AppriseUrl::parse(url)?;
        let user = key(u.user.as_deref(), "user")?;
        let apikey = key(u.get("key").or(u.password.as_deref()), "apikey")?;
        let targets = phones(host_entry(&u).into_iter().chain(path_and_to(&u)))?;
        if targets.is_empty() {
            return Err(ParseError::Missing("targets"));
        }
        Ok(Self { user, apikey: secret(apikey), batch: u.get_bool("batch", false), targets, base: fixed_base(API) })
    }
}

pub(crate) fn parse(url: &str) -> Result<Box<dyn Notifier>, ParseError> {
    Ok(Box::new(ClickSend::from_url(url)?))
}

#[async_trait]
impl Notifier for ClickSend {
    fn service(&self) -> &'static ServiceInfo {
        &INFO
    }

    fn redacted_url(&self) -> String {
        format!(
            "clicksend://{}:{MASK}@{}?batch={}",
            self.user,
            self.targets.join("/"),
            if self.batch { "yes" } else { "no" }
        )
    }

    fn target_hosts(&self) -> Vec<String> {
        vec![display_host(&self.base)]
    }

    async fn send(&self, transport: &Transport, message: &Message) -> Outcome {
        let body = sms_body(message, INFO.max_body_len);
        let fixed = is_host(&self.base, "rest.clicksend.com");
        let mut outcomes = Vec::new();
        for batch in chunks(&self.targets, self.batch, BATCH) {
            let messages: Vec<_> =
                batch.iter().map(|to| json!({ "source": "php", "body": body, "to": format!("+{to}") })).collect();
            let req = HttpRequest::post(self.base.clone())
                .basic(&self.user, Some(expose(&self.apikey)))
                .fixed(fixed)
                .json(json!({ "messages": messages }));
            outcomes.push(transport.send(req, |_| None).await);
        }
        combine(outcomes)
    }
}
