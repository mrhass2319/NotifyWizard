//! Plivo. Ported from Apprise `plivo.py`.

use async_trait::async_trait;
use secrecy::SecretString;
use serde_json::json;
use url::Url;

use super::common::{any_ok, bool_arg, send_checked, sms_body};
use super::phone;
use crate::services::{combine, display_host, expose, fixed_base, is_host, secret, token, MASK};
use crate::transport::HttpRequest;
use crate::url::{join, AppriseUrl};
use crate::{Message, Notifier, Outcome, ParseError, ServiceInfo, Transport};

pub(crate) static INFO: ServiceInfo = ServiceInfo {
    id: "plivo",
    name: "Plivo",
    schemas: &["plivo"],
    docs_url: "https://appriseit.com/services/plivo/",
    tier: 2,
    supports_markdown: false,
    supports_html: false,
    max_body_len: Some(140),
    example: "plivo://{auth_id}@{token}/{from_phone}/{phone}",
};

const API: &str = "https://api.plivo.com/v1/Account/";
const HOST: &str = "api.plivo.com";
const BATCH: usize = 20;

pub(crate) struct Plivo {
    auth_id: SecretString,
    token: SecretString,
    source: String,
    targets: Vec<String>,
    batch: bool,
    pub(crate) base: Url,
}

impl Plivo {
    pub(crate) fn from_url(url: &str) -> Result<Self, ParseError> {
        let u = AppriseUrl::parse(url)?;
        let mut path = u.path.clone();
        let auth_id = u.get("id").map(str::to_string).or_else(|| u.user.clone());
        let auth_id = token(auth_id.as_deref(), "auth_id", 20..=30, |c| c.is_ascii_alphanumeric())?;
        let tok = match u.get("token") {
            Some(t) => {
                if !u.host.is_empty() {
                    path.insert(0, u.host.clone());
                }
                t.to_string()
            }
            None => u.host.clone(),
        };
        let tok = token(Some(&tok), "token", 30..=50, |c| c.is_ascii_alphanumeric())?;
        let source = match u.get("from") {
            Some(f) => Some(f.to_string()),
            None if !path.is_empty() => Some(path.remove(0)),
            None => None,
        };
        let source = phone::require(source.as_deref(), 10, "from_phone")?.e164();
        let mut targets: Vec<String> =
            phone::list(path.into_iter().chain(u.get_list("to")), 10)?.iter().map(|p| p.e164()).collect();
        if targets.is_empty() {
            targets.push(source.clone());
        }
        Ok(Self {
            auth_id: secret(auth_id),
            token: secret(tok),
            source,
            targets,
            batch: bool_arg(&u, "batch", false)?,
            base: fixed_base(API),
        })
    }
}

pub(crate) fn parse(url: &str) -> Result<Box<dyn Notifier>, ParseError> {
    Ok(Box::new(Plivo::from_url(url)?))
}

#[async_trait]
impl Notifier for Plivo {
    fn service(&self) -> &'static ServiceInfo {
        &INFO
    }

    fn redacted_url(&self) -> String {
        format!(
            "plivo://{MASK}@{MASK}/{}/{}?batch={}",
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
        let url = join(&self.base, &[expose(&self.auth_id), "Message", ""]);
        let size = if self.batch { BATCH } else { 1 };
        let mut outcomes = Vec::new();
        for chunk in self.targets.chunks(size) {
            let payload = json!({ "src": self.source, "dst": chunk.join("<"), "text": body });
            let req = HttpRequest::post(url.clone())
                .basic(expose(&self.auth_id), Some(expose(&self.token)))
                .secret(expose(&self.auth_id))
                .fixed(is_host(&self.base, HOST))
                .json(payload);
            outcomes.push(send_checked(transport, req, &[200, 201, 202], any_ok).await);
        }
        combine(outcomes)
    }
}
