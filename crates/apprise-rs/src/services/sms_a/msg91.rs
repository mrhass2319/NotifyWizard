//! MSG91 (flow API). Ported from Apprise `msg91.py`.

use async_trait::async_trait;
use secrecy::SecretString;
use serde_json::{json, Map, Value};
use url::Url;

use super::common::{path_and_to, phones, sms_body};
use crate::services::*;
use crate::transport::HttpRequest;
use crate::url::{enc, AppriseUrl};
use crate::{Message, Transport};

pub(crate) static INFO: ServiceInfo = ServiceInfo {
    id: "msg91",
    name: "MSG91",
    schemas: &["msg91"],
    docs_url: "https://appriseit.com/services/msg91/",
    tier: 2,
    supports_markdown: false,
    supports_html: false,
    max_body_len: Some(160),
    example: "msg91://{template}@{authkey}/{phone}",
};

const API: &str = "https://control.msg91.com/api/v5/flow/";

pub(crate) struct Msg91 {
    template: String,
    authkey: SecretString,
    short_url: bool,
    mapping: Vec<(String, String)>,
    targets: Vec<String>,
    pub(crate) base: Url,
}

impl Msg91 {
    pub(crate) fn from_url(url: &str) -> Result<Self, ParseError> {
        let u = AppriseUrl::parse(url)?;
        let authkey = token(Some(&u.host), "authkey", 1..=256, |c| c.is_ascii_alphanumeric())?;
        let template =
            token(u.user.as_deref(), "template", 1..=128, |c| c.is_ascii_alphanumeric() || " _-".contains(c))?;
        let targets = phones(path_and_to(&u))?;
        if targets.is_empty() {
            return Err(ParseError::Missing("targets"));
        }
        Ok(Self {
            template,
            authkey: secret(authkey),
            short_url: u.get_bool("short_url", false),
            mapping: u.payload_map.clone(),
            targets,
            base: fixed_base(API),
        })
    }
}

pub(crate) fn parse(url: &str) -> Result<Box<dyn Notifier>, ParseError> {
    Ok(Box::new(Msg91::from_url(url)?))
}

#[async_trait]
impl Notifier for Msg91 {
    fn service(&self) -> &'static ServiceInfo {
        &INFO
    }

    fn redacted_url(&self) -> String {
        let mut q = format!("short_url={}", if self.short_url { "yes" } else { "no" });
        for (k, v) in &self.mapping {
            q.push_str(&format!("&:{}={}", enc(k), enc(v)));
        }
        format!("msg91://{}@{MASK}/{}?{q}", enc(&self.template), self.targets.join("/"))
    }

    fn target_hosts(&self) -> Vec<String> {
        vec![display_host(&self.base)]
    }

    async fn send(&self, transport: &Transport, message: &Message) -> Outcome {
        let mut base = Map::new();
        base.insert("body".into(), json!(sms_body(message, INFO.max_body_len)));
        base.insert("type".into(), json!(type_str(message.notify_type)));
        for (k, v) in &self.mapping {
            if k == "mobiles" {
                continue;
            }
            if let Some(existing) = base.remove(k) {
                if !v.is_empty() {
                    base.insert(v.clone(), existing);
                }
            } else {
                base.insert(k.clone(), json!(v));
            }
        }
        let recipients: Vec<Value> = self
            .targets
            .iter()
            .map(|t| {
                let mut r = base.clone();
                r.insert("mobiles".into(), json!(t));
                Value::Object(r)
            })
            .collect();
        let payload = json!({
            "template_id": self.template,
            "short_url": i32::from(self.short_url),
            "recipients": recipients,
        });
        let req = HttpRequest::post(self.base.clone())
            .header("authkey", expose(&self.authkey))
            .secret(expose(&self.authkey))
            .fixed(is_host(&self.base, "control.msg91.com"))
            .json(payload);
        transport.send(req, |_| None).await
    }
}
