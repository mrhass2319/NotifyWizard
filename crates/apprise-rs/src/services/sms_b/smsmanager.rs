//! SMS Manager (smsmanager.cz). Ported from Apprise `smsmgr.py`.

use async_trait::async_trait;
use secrecy::SecretString;
use url::Url;

use super::common::{any_ok, bool_arg, choice, form_encoded, send_checked, sms_body, text_arg};
use super::phone;
use crate::services::{combine, display_host, expose, fixed_base, is_host, secret, token, token_char, MASK};
use crate::transport::HttpRequest;
use crate::url::{enc, AppriseUrl};
use crate::{Message, Notifier, Outcome, ParseError, ServiceInfo, Transport};

pub(crate) static INFO: ServiceInfo = ServiceInfo {
    id: "smsmanager",
    name: "SMS Manager",
    schemas: &["smsmgr", "smsmanager"],
    docs_url: "https://appriseit.com/services/smsmanager/",
    tier: 2,
    supports_markdown: false,
    supports_html: false,
    max_body_len: Some(160),
    example: "smsmgr://{apikey}@{phone}",
};

const API: &str = "https://http-api.smsmanager.cz/Send";
const HOST: &str = "http-api.smsmanager.cz";
const BATCH: usize = 4000;

pub(crate) struct SmsManager {
    apikey: SecretString,
    targets: Vec<String>,
    gateway: &'static str,
    sender: Option<String>,
    batch: bool,
    pub(crate) base: Url,
}

impl SmsManager {
    pub(crate) fn from_url(url: &str) -> Result<Self, ParseError> {
        let u = AppriseUrl::parse(url)?;
        let key = u.get("key").map(str::to_string).or_else(|| u.user.clone());
        let apikey = token(key.as_deref(), "apikey", 1..=256, token_char)?;
        let host = (!u.host.is_empty()).then(|| u.host.clone());
        let targets: Vec<String> =
            phone::list(host.into_iter().chain(u.path.iter().cloned()).chain(u.get_list("to")), 9)?
                .iter()
                .map(|p| p.as_written())
                .collect();
        if targets.is_empty() {
            return Err(ParseError::Missing("targets"));
        }
        let gateway = match u.get("gateway") {
            None => "high",
            Some(g) => choice(g, &["high", "economy", "low", "direct"], "gateway")?,
        };
        let sender =
            text_arg(u.get_any(&["from", "sender"]), "sender", 256)?.map(|s| s.chars().take(11).collect::<String>());
        Ok(Self {
            apikey: secret(apikey),
            targets,
            gateway,
            sender,
            batch: bool_arg(&u, "batch", false)?,
            base: fixed_base(API),
        })
    }
}

pub(crate) fn parse(url: &str) -> Result<Box<dyn Notifier>, ParseError> {
    Ok(Box::new(SmsManager::from_url(url)?))
}

#[async_trait]
impl Notifier for SmsManager {
    fn service(&self) -> &'static ServiceInfo {
        &INFO
    }

    fn redacted_url(&self) -> String {
        let mut q = format!("gateway={}&batch={}", self.gateway, if self.batch { "yes" } else { "no" });
        if let Some(s) = &self.sender {
            q.push_str(&format!("&from={}", enc(s)));
        }
        format!("smsmgr://{MASK}@{}?{q}", self.targets.iter().map(|t| enc(t)).collect::<Vec<_>>().join("/"))
    }

    fn target_hosts(&self) -> Vec<String> {
        vec![display_host(&self.base)]
    }

    async fn send(&self, transport: &Transport, message: &Message) -> Outcome {
        let body = sms_body(message, INFO.max_body_len);
        let key = expose(&self.apikey);
        let size = if self.batch { BATCH } else { 1 };
        let mut outcomes = Vec::new();
        for chunk in self.targets.chunks(size) {
            let mut url = self.base.clone();
            {
                // The SMS Manager HTTP API only accepts the key as a query parameter.
                let mut q = url.query_pairs_mut();
                q.append_pair("apikey", key)
                    .append_pair("gateway", self.gateway)
                    .append_pair("number", &chunk.join(";"))
                    .append_pair("message", &body);
                if let Some(s) = &self.sender {
                    q.append_pair("sender", s);
                }
            }
            let req = HttpRequest::new(reqwest::Method::GET, url)
                .secret(key)
                .secret(&form_encoded(key))
                .fixed(is_host(&self.base, HOST));
            outcomes.push(send_checked(transport, req, &[200], any_ok).await);
        }
        combine(outcomes)
    }
}
