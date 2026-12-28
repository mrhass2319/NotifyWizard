//! BulkVS. Ported from Apprise `bulkvs.py`.

use async_trait::async_trait;
use secrecy::SecretString;
use serde_json::json;
use url::Url;

use super::common::{chunks, key, path_and_to, phone, phones, sms_body};
use crate::services::*;
use crate::transport::HttpRequest;
use crate::url::{split_list, AppriseUrl};
use crate::{Message, Transport};

pub(crate) static INFO: ServiceInfo = ServiceInfo {
    id: "bulkvs",
    name: "BulkVS",
    schemas: &["bulkvs"],
    docs_url: "https://appriseit.com/services/bulkvs/",
    tier: 2,
    supports_markdown: false,
    supports_html: false,
    max_body_len: Some(160),
    example: "bulkvs://{user}:{password}@{from_phone}/{phone}",
};

const API: &str = "https://portal.bulkvs.com/api/v1.0/messageSend";
const BATCH: usize = 4000;

pub(crate) struct BulkVs {
    user: String,
    password: SecretString,
    source: String,
    batch: bool,
    targets: Vec<String>,
    pub(crate) base: Url,
}

impl BulkVs {
    pub(crate) fn from_url(url: &str) -> Result<Self, ParseError> {
        let u = AppriseUrl::parse(url)?;
        let user = key(u.user.as_deref(), "user")?;
        let password = key(u.password.as_deref(), "password")?;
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
        Ok(Self {
            user,
            password: secret(password),
            source,
            batch: u.get_bool("batch", false),
            targets,
            base: fixed_base(API),
        })
    }
}

pub(crate) fn parse(url: &str) -> Result<Box<dyn Notifier>, ParseError> {
    Ok(Box::new(BulkVs::from_url(url)?))
}

#[async_trait]
impl Notifier for BulkVs {
    fn service(&self) -> &'static ServiceInfo {
        &INFO
    }

    fn redacted_url(&self) -> String {
        format!(
            "bulkvs://{}:{MASK}@{}/{}?batch={}",
            self.user,
            self.source,
            self.targets.join("/"),
            if self.batch { "yes" } else { "no" }
        )
    }

    fn target_hosts(&self) -> Vec<String> {
        vec![display_host(&self.base)]
    }

    async fn send(&self, transport: &Transport, message: &Message) -> Outcome {
        let body = sms_body(message, INFO.max_body_len);
        let fixed = is_host(&self.base, "portal.bulkvs.com");
        let mut outcomes = Vec::new();
        for batch in chunks(&self.targets, self.batch, BATCH) {
            let to = if self.batch { json!(batch) } else { json!(batch.first()) };
            let req = HttpRequest::post(self.base.clone())
                .header("Accept", "application/json")
                .basic(&self.user, Some(expose(&self.password)))
                .fixed(fixed)
                .json(json!({ "From": self.source, "To": to, "Message": body }));
            outcomes.push(transport.send(req, |_| None).await);
        }
        combine(outcomes)
    }
}
