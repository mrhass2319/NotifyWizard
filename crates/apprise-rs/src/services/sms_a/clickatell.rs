//! Clickatell. Ported from Apprise `clickatell.py`.

use async_trait::async_trait;
use reqwest::Method;
use secrecy::SecretString;
use url::Url;

use super::common::{key, path_and_to, phone, phones, sms_body};
use crate::services::*;
use crate::transport::HttpRequest;
use crate::url::AppriseUrl;
use crate::{Message, Transport};

pub(crate) static INFO: ServiceInfo = ServiceInfo {
    id: "clickatell",
    name: "Clickatell",
    schemas: &["clickatell"],
    docs_url: "https://appriseit.com/services/clickatell/",
    tier: 2,
    supports_markdown: false,
    supports_html: false,
    max_body_len: Some(160),
    example: "clickatell://{apikey}/{phone}",
};

const API: &str = "https://platform.clickatell.com/messages/http/send";

pub(crate) struct Clickatell {
    apikey: SecretString,
    source: Option<String>,
    targets: Vec<String>,
    pub(crate) base: Url,
}

impl Clickatell {
    pub(crate) fn from_url(url: &str) -> Result<Self, ParseError> {
        let u = AppriseUrl::parse(url)?;
        let apikey = key(u.get("apikey").or(Some(&u.host)), "apikey")?;
        let source = u.get("from").or(u.user.as_deref()).map(phone).transpose()?;
        let targets = phones(path_and_to(&u))?;
        if targets.is_empty() {
            return Err(ParseError::Missing("targets"));
        }
        Ok(Self { apikey: secret(apikey), source, targets, base: fixed_base(API) })
    }
}

pub(crate) fn parse(url: &str) -> Result<Box<dyn Notifier>, ParseError> {
    Ok(Box::new(Clickatell::from_url(url)?))
}

#[async_trait]
impl Notifier for Clickatell {
    fn service(&self) -> &'static ServiceInfo {
        &INFO
    }

    fn redacted_url(&self) -> String {
        let src = self.source.as_ref().map(|s| format!("{s}@")).unwrap_or_default();
        format!("clickatell://{src}{MASK}/{}", self.targets.join("/"))
    }

    fn target_hosts(&self) -> Vec<String> {
        vec![display_host(&self.base)]
    }

    async fn send(&self, transport: &Transport, message: &Message) -> Outcome {
        let body = sms_body(message, INFO.max_body_len);
        let fixed = is_host(&self.base, "platform.clickatell.com");
        let mut outcomes = Vec::new();
        for target in &self.targets {
            let mut url = self.base.clone();
            {
                // The Clickatell HTTP API requires the key as a query parameter.
                let mut q = url.query_pairs_mut();
                q.append_pair("apiKey", expose(&self.apikey));
                if let Some(s) = &self.source {
                    q.append_pair("from", s);
                }
                q.append_pair("content", &body);
                q.append_pair("to", target);
            }
            let req = HttpRequest::new(Method::GET, url)
                .header("Accept", "application/json")
                .secret(expose(&self.apikey))
                .fixed(fixed);
            outcomes.push(transport.send(req, |_| None).await);
        }
        combine(outcomes)
    }
}
