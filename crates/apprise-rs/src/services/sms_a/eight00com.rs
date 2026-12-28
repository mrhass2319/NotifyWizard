//! 800.com. Ported from Apprise `eight00com.py` (SMS path; MMS attachments
//! are not supported by this crate).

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
    id: "eight00com",
    name: "800.com",
    schemas: &["eight00com"],
    docs_url: "https://appriseit.com/services/eight00com/",
    tier: 2,
    supports_markdown: false,
    supports_html: false,
    max_body_len: Some(600),
    example: "eight00com://{token}@{from_phone}/{phone}",
};

const API: &str = "https://api.800.com/message";

pub(crate) struct Eight00com {
    token: SecretString,
    source: String,
    targets: Vec<String>,
    pub(crate) base: Url,
}

impl Eight00com {
    pub(crate) fn from_url(url: &str) -> Result<Self, ParseError> {
        let u = AppriseUrl::parse(url)?;
        let (source, mut raw) = match u.get("from") {
            Some(f) => (f.to_string(), split_list(&u.host)),
            None => (u.host.clone(), Vec::new()),
        };
        let source = phone(&source)?;
        let tok = key(u.get("token").or(u.user.as_deref()), "token")?;
        raw.extend(path_and_to(&u));
        let mut targets = phones(raw)?;
        if targets.is_empty() {
            targets.push(source.clone());
        }
        Ok(Self { token: secret(tok), source, targets, base: fixed_base(API) })
    }
}

pub(crate) fn parse(url: &str) -> Result<Box<dyn Notifier>, ParseError> {
    Ok(Box::new(Eight00com::from_url(url)?))
}

#[async_trait]
impl Notifier for Eight00com {
    fn service(&self) -> &'static ServiceInfo {
        &INFO
    }

    fn redacted_url(&self) -> String {
        format!("eight00com://{MASK}@{}/{}", self.source, self.targets.join("/"))
    }

    fn target_hosts(&self) -> Vec<String> {
        vec![display_host(&self.base)]
    }

    async fn send(&self, transport: &Transport, message: &Message) -> Outcome {
        let body = sms_body(message, INFO.max_body_len);
        let fixed = is_host(&self.base, "api.800.com");
        let mut outcomes = Vec::new();
        for target in &self.targets {
            let payload =
                json!({ "sender": format!("+{}", self.source), "recipient": format!("+{target}"), "message": body });
            let req = HttpRequest::post(self.base.clone()).bearer(expose(&self.token)).fixed(fixed).json(payload);
            outcomes.push(transport.send(req, |v| json_str(v, "id")).await);
        }
        combine(outcomes)
    }
}
