//! Whapi.Cloud (WhatsApp). Ported from Apprise `whapi.py`.

use async_trait::async_trait;
use secrecy::SecretString;
use serde_json::json;
use url::Url;

use super::common::{each, send_checked, targets, wa_target, whatsapp_body};
use crate::services::*;
use crate::transport::HttpRequest;
use crate::url::{enc, AppriseUrl};
use crate::{Message, Transport};

pub(crate) static INFO: ServiceInfo = ServiceInfo {
    id: "whapi",
    name: "Whapi.Cloud",
    schemas: &["whapi"],
    docs_url: "https://appriseit.com/services/whapi/",
    tier: 2,
    supports_markdown: true,
    supports_html: false,
    max_body_len: Some(4096),
    example: "whapi://{token}/{phone}",
};

const API: &str = "https://gate.whapi.cloud/messages/text";

pub(crate) struct Whapi {
    token: SecretString,
    targets: Vec<String>,
    preview: bool,
    pub(crate) base: Url,
}

impl Whapi {
    pub(crate) fn from_url(url: &str) -> Result<Self, ParseError> {
        let u = AppriseUrl::parse(url)?;
        let tok = token(u.get("token").or(Some(&u.host)), "token", 1..=256, alnum_dash)?;
        let mut list = Vec::new();
        for t in targets(&u, &u.path) {
            list.push(wa_target(&t, "").ok_or_else(|| invalid("target", format!("`{t}` is not a valid chat")))?);
        }
        if list.is_empty() {
            return Err(ParseError::Missing("targets"));
        }
        Ok(Self { token: secret(tok), targets: list, preview: u.get_bool("preview", true), base: fixed_base(API) })
    }
}

pub(crate) fn parse(url: &str) -> Result<Box<dyn Notifier>, ParseError> {
    Ok(Box::new(Whapi::from_url(url)?))
}

#[async_trait]
impl Notifier for Whapi {
    fn service(&self) -> &'static ServiceInfo {
        &INFO
    }

    fn redacted_url(&self) -> String {
        let t: Vec<String> = self.targets.iter().map(|t| enc(t)).collect();
        format!("whapi://{MASK}/{}?preview={}", t.join("/"), if self.preview { "yes" } else { "no" })
    }

    fn target_hosts(&self) -> Vec<String> {
        vec![display_host(&self.base)]
    }

    async fn send(&self, transport: &Transport, message: &Message) -> Outcome {
        let body = whatsapp_body(message, INFO.max_body_len);
        each(&self.targets, |to| {
            let mut payload = json!({ "to": to, "body": body });
            if !self.preview {
                payload["no_link_preview"] = json!(true);
            }
            let req = HttpRequest::post(self.base.clone())
                .header("Accept", "application/json")
                .bearer(expose(&self.token))
                .fixed(is_host(&self.base, "gate.whapi.cloud"))
                .json(payload);
            async move {
                send_checked(transport, req, |r| {
                    let v = r.json().ok_or(())?;
                    if v.get("sent") == Some(&json!(true)) {
                        Ok(v.get("message").and_then(|m| json_str(m, "id")))
                    } else {
                        Err(())
                    }
                })
                .await
            }
        })
        .await
    }
}
