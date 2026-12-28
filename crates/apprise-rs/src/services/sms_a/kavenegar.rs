//! Kavenegar. Ported from Apprise `kavenegar.py`.

use async_trait::async_trait;
use secrecy::SecretString;
use url::Url;

use super::common::{path_and_to, phone, phones, sms_body};
use crate::services::*;
use crate::transport::HttpRequest;
use crate::url::{join, AppriseUrl};
use crate::{Message, Transport};

pub(crate) static INFO: ServiceInfo = ServiceInfo {
    id: "kavenegar",
    name: "Kavenegar",
    schemas: &["kavenegar"],
    docs_url: "https://appriseit.com/services/kavenegar/",
    tier: 2,
    supports_markdown: false,
    supports_html: false,
    max_body_len: Some(160),
    example: "kavenegar://{apikey}/{phone}",
};

// Upstream uses plain http; the API is also served over https, which we use.
const API: &str = "https://api.kavenegar.com/v1";

pub(crate) struct Kavenegar {
    apikey: SecretString,
    source: Option<String>,
    targets: Vec<String>,
    pub(crate) base: Url,
}

impl Kavenegar {
    pub(crate) fn from_url(url: &str) -> Result<Self, ParseError> {
        let u = AppriseUrl::parse(url)?;
        let apikey = token(Some(&u.host), "apikey", 1..=256, |c| c.is_ascii_alphanumeric())?;
        let source = u.get("from").or(u.user.as_deref()).map(phone).transpose()?;
        let targets = phones(path_and_to(&u))?;
        if targets.is_empty() {
            return Err(ParseError::Missing("targets"));
        }
        Ok(Self { apikey: secret(apikey), source, targets, base: fixed_base(API) })
    }
}

pub(crate) fn parse(url: &str) -> Result<Box<dyn Notifier>, ParseError> {
    Ok(Box::new(Kavenegar::from_url(url)?))
}

#[async_trait]
impl Notifier for Kavenegar {
    fn service(&self) -> &'static ServiceInfo {
        &INFO
    }

    fn redacted_url(&self) -> String {
        let src = self.source.as_ref().map(|s| format!("{s}@")).unwrap_or_default();
        format!("kavenegar://{src}{MASK}/{}", self.targets.join("/"))
    }

    fn target_hosts(&self) -> Vec<String> {
        vec![display_host(&self.base)]
    }

    async fn send(&self, transport: &Transport, message: &Message) -> Outcome {
        let body = sms_body(message, INFO.max_body_len);
        // The Kavenegar API requires the key as a path segment.
        let url = join(&self.base, &[expose(&self.apikey), "sms", "send.json"]);
        let fixed = is_host(&self.base, "api.kavenegar.com");
        let mut outcomes = Vec::new();
        for target in &self.targets {
            let mut u = url.clone();
            {
                let mut q = u.query_pairs_mut();
                q.append_pair("receptor", target);
                q.append_pair("message", &body);
                if let Some(s) = &self.source {
                    q.append_pair("sender", s);
                }
            }
            let req =
                HttpRequest::post(u).header("Accept", "application/json").secret(expose(&self.apikey)).fixed(fixed);
            outcomes.push(transport.send(req, |_| None).await);
        }
        combine(outcomes)
    }
}
