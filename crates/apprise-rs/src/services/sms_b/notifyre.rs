//! Notifyre (SMS and fax). Ported from Apprise `notifyre.py`.

use async_trait::async_trait;
use base64::Engine as _;
use secrecy::SecretString;
use serde_json::json;
use url::Url;

use super::common::{bool_arg, choice, send_checked, sms_body, text_arg};
use super::phone;
use crate::services::{display_host, expose, fixed_base, is_host, secret, token, token_char, APP_ID, MASK};
use crate::transport::HttpRequest;
use crate::url::{join, AppriseUrl};
use crate::{Message, Notifier, Outcome, ParseError, ServiceInfo, Transport};

pub(crate) static INFO: ServiceInfo = ServiceInfo {
    id: "notifyre",
    name: "Notifyre",
    schemas: &["notifyre"],
    docs_url: "https://appriseit.com/services/notifyre/",
    tier: 2,
    supports_markdown: false,
    supports_html: false,
    max_body_len: Some(160),
    example: "notifyre://{apikey}/{phone}",
};

const API: &str = "https://api.notifyre.com/20220711/";
const HOST: &str = "api.notifyre.com";
const FAX_MAXLEN: usize = 32768;

pub(crate) struct Notifyre {
    apikey: SecretString,
    targets: Vec<String>,
    fax: bool,
    source: Option<String>,
    campaign: Option<String>,
    template: Option<String>,
    reference: Option<String>,
    hq: bool,
    header: Option<String>,
    pub(crate) base: Url,
}

impl Notifyre {
    pub(crate) fn from_url(url: &str) -> Result<Self, ParseError> {
        let u = AppriseUrl::parse(url)?;
        let apikey = token(Some(&u.host), "apikey", 1..=256, token_char)?;
        let targets: Vec<String> =
            phone::list(u.path.iter().cloned().chain(u.get_list("to")), 10)?.iter().map(|p| p.e164()).collect();
        if targets.is_empty() {
            return Err(ParseError::Missing("targets"));
        }
        let fax = match u.get("mode") {
            None => false,
            Some(m) => choice(m, &["sms", "fax"], "mode")? == "fax",
        };
        let source = u.get("from").map(|s| phone::require(Some(s), 10, "from")).transpose()?.map(|p| p.e164());
        Ok(Self {
            apikey: secret(apikey),
            targets,
            fax,
            source,
            campaign: text_arg(u.get("campaign"), "campaign", 128)?,
            template: text_arg(u.get("template"), "template", 128)?,
            reference: text_arg(u.get("ref"), "ref", 128)?,
            hq: bool_arg(&u, "hq", true)?,
            header: text_arg(u.get("header"), "header", 128)?,
            base: fixed_base(API),
        })
    }
}

pub(crate) fn parse(url: &str) -> Result<Box<dyn Notifier>, ParseError> {
    Ok(Box::new(Notifyre::from_url(url)?))
}

#[async_trait]
impl Notifier for Notifyre {
    fn service(&self) -> &'static ServiceInfo {
        &INFO
    }

    fn redacted_url(&self) -> String {
        format!("notifyre://{MASK}/{}?mode={}", self.targets.join("/"), if self.fax { "fax" } else { "sms" })
    }

    fn target_hosts(&self) -> Vec<String> {
        vec![display_host(&self.base)]
    }

    async fn send(&self, transport: &Transport, message: &Message) -> Outcome {
        let campaign = self.campaign.clone().unwrap_or_else(|| APP_ID.to_string());
        let (url, payload) = if self.fax {
            let body = sms_body(message, Some(FAX_MAXLEN));
            let recipients: Vec<_> = self.targets.iter().map(|t| json!({ "type": "fax_number", "value": t })).collect();
            let doc = base64::engine::general_purpose::STANDARD.encode(body.as_bytes());
            let payload = json!({
                "templateName": self.template.clone().unwrap_or_default(),
                "recipients": recipients,
                "sendFrom": self.source.clone().unwrap_or_default(),
                "isHighQuality": self.hq,
                "clientReference": self.reference.clone().unwrap_or_default(),
                "documents": [{ "base64Str": doc, "contentType": "text/plain" }],
                "header": self.header.clone().unwrap_or_default(),
                "subject": body,
                "campaignName": campaign,
                "scheduledDate": null,
            });
            (join(&self.base, &["fax", "send"]), payload)
        } else {
            let recipients: Vec<_> =
                self.targets.iter().map(|t| json!({ "type": "mobile_number", "value": t })).collect();
            let payload = json!({
                "body": sms_body(message, INFO.max_body_len),
                "recipients": recipients,
                "from": self.source.clone().unwrap_or_default(),
                "campaignName": campaign,
            });
            (join(&self.base, &["sms", "send"]), payload)
        };
        let req = HttpRequest::post(url)
            .header("x-api-token", expose(&self.apikey))
            .secret(expose(&self.apikey))
            .fixed(is_host(&self.base, HOST))
            .json(payload);
        send_checked(transport, req, &[200], |v| {
            if v.get("success").and_then(|s| s.as_bool()) == Some(false) {
                Err("Notifyre reported failure".into())
            } else {
                Ok(None)
            }
        })
        .await
    }
}
