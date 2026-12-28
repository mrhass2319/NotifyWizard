//! httpSMS. Ported from Apprise `httpsms.py`.

use async_trait::async_trait;
use secrecy::SecretString;
use serde_json::json;
use url::Url;

use super::common::{key, path_and_to, phone, phones, sms_body};
use crate::services::*;
use crate::transport::HttpRequest;
use crate::url::{split_list, AppriseUrl};
use crate::{Message, Transport};

pub(crate) static INFO: ServiceInfo = ServiceInfo {
    id: "httpsms",
    name: "httpSMS",
    schemas: &["httpsms"],
    docs_url: "https://appriseit.com/services/httpsms/",
    tier: 2,
    supports_markdown: false,
    supports_html: false,
    max_body_len: Some(160),
    example: "httpsms://{apikey}@{from_phone}/{phone}",
};

const API: &str = "https://api.httpsms.com/v1/messages/send";

pub(crate) struct HttpSms {
    apikey: SecretString,
    source: String,
    targets: Vec<String>,
    pub(crate) base: Url,
}

impl HttpSms {
    pub(crate) fn from_url(url: &str) -> Result<Self, ParseError> {
        let u = AppriseUrl::parse(url)?;
        let apikey = key(u.get("key").or(u.user.as_deref()), "apikey")?;
        let (source, mut raw) = match u.get("from") {
            Some(f) => (f.to_string(), split_list(&u.host)),
            None => (u.host.clone(), Vec::new()),
        };
        let source = phone(&source)?;
        raw.extend(path_and_to(&u));
        let mut targets = phones(raw)?;
        if targets.is_empty() {
            targets.push(source.clone());
        }
        Ok(Self { apikey: secret(apikey), source, targets, base: fixed_base(API) })
    }
}

pub(crate) fn parse(url: &str) -> Result<Box<dyn Notifier>, ParseError> {
    Ok(Box::new(HttpSms::from_url(url)?))
}

#[async_trait]
impl Notifier for HttpSms {
    fn service(&self) -> &'static ServiceInfo {
        &INFO
    }

    fn redacted_url(&self) -> String {
        format!("httpsms://{MASK}@{}/{}", self.source, self.targets.join("/"))
    }

    fn target_hosts(&self) -> Vec<String> {
        vec![display_host(&self.base)]
    }

    async fn send(&self, transport: &Transport, message: &Message) -> Outcome {
        let body = sms_body(message, INFO.max_body_len);
        let fixed = is_host(&self.base, "api.httpsms.com");
        let mut outcomes = Vec::new();
        for target in &self.targets {
            let payload = json!({ "from": format!("+{}", self.source), "to": format!("+{target}"), "content": body });
            let req = HttpRequest::post(self.base.clone())
                .header("x-api-key", expose(&self.apikey))
                .secret(expose(&self.apikey))
                .fixed(fixed)
                .json(payload);
            outcomes.push(transport.send(req, |v| v.get("data").and_then(|d| json_str(d, "id"))).await);
        }
        combine(outcomes)
    }
}
