//! Telnyx. Ported from Apprise `telnyx.py`.

use async_trait::async_trait;
use secrecy::SecretString;
use serde_json::json;
use url::Url;

use super::common::{send_checked, sms_body};
use super::phone;
use crate::services::{combine, display_host, expose, fixed_base, is_host, json_str, secret, token, token_char, MASK};
use crate::transport::HttpRequest;
use crate::url::{enc, AppriseUrl};
use crate::{Message, Notifier, Outcome, ParseError, ServiceInfo, Transport};

pub(crate) static INFO: ServiceInfo = ServiceInfo {
    id: "telnyx",
    name: "Telnyx",
    schemas: &["telnyx"],
    docs_url: "https://appriseit.com/services/telnyx/",
    tier: 2,
    supports_markdown: false,
    supports_html: false,
    max_body_len: Some(160),
    example: "telnyx://{apikey}@{from_phone}/{phone}",
};

const API: &str = "https://api.telnyx.com/v2/messages";
const HOST: &str = "api.telnyx.com";

pub(crate) struct Telnyx {
    apikey: SecretString,
    source: String,
    targets: Vec<String>,
    profile: Option<String>,
    pub(crate) base: Url,
}

impl Telnyx {
    pub(crate) fn from_url(url: &str) -> Result<Self, ParseError> {
        let u = AppriseUrl::parse(url)?;
        let key = u.get("key").map(str::to_string).or_else(|| u.user.clone());
        let apikey = token(key.as_deref(), "apikey", 1..=512, token_char)?;
        let mut raw = Vec::new();
        let source = match u.get("from") {
            Some(f) => {
                if !u.host.is_empty() {
                    raw.push(u.host.clone());
                }
                f.to_string()
            }
            None => u.host.clone(),
        };
        let source = phone::require(Some(&source), 10, "from_phone")?.e164();
        raw.extend(u.path.iter().cloned());
        raw.extend(u.get_list("to"));
        let mut targets: Vec<String> = phone::list(&raw, 10)?.iter().map(|p| p.e164()).collect();
        if targets.is_empty() {
            targets.push(source.clone());
        }
        let profile = u.get("profile").map(|p| token(Some(p), "profile", 1..=128, token_char)).transpose()?;
        Ok(Self { apikey: secret(apikey), source, targets, profile, base: fixed_base(API) })
    }
}

pub(crate) fn parse(url: &str) -> Result<Box<dyn Notifier>, ParseError> {
    Ok(Box::new(Telnyx::from_url(url)?))
}

#[async_trait]
impl Notifier for Telnyx {
    fn service(&self) -> &'static ServiceInfo {
        &INFO
    }

    fn redacted_url(&self) -> String {
        let q = self.profile.as_deref().map(|p| format!("?profile={}", enc(p))).unwrap_or_default();
        format!("telnyx://{MASK}@{}/{}{q}", self.source, self.targets.join("/"))
    }

    fn target_hosts(&self) -> Vec<String> {
        vec![display_host(&self.base)]
    }

    async fn send(&self, transport: &Transport, message: &Message) -> Outcome {
        let body = sms_body(message, INFO.max_body_len);
        let mut outcomes = Vec::new();
        for target in &self.targets {
            let mut payload = json!({ "from": self.source, "to": target, "text": body });
            if let Some(p) = &self.profile {
                payload["messaging_profile_id"] = json!(p);
            }
            let req = HttpRequest::post(self.base.clone())
                .header("Accept", "application/json")
                .bearer(expose(&self.apikey))
                .fixed(is_host(&self.base, HOST))
                .json(payload);
            outcomes.push(
                send_checked(transport, req, &[200], |v| Ok(v.get("data").and_then(|d| json_str(d, "id")))).await,
            );
        }
        combine(outcomes)
    }
}
