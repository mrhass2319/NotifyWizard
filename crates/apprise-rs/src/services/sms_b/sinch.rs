//! Sinch. Ported from Apprise `sinch.py`.

use async_trait::async_trait;
use secrecy::SecretString;
use serde_json::json;
use url::Url;

use super::common::{any_ok, choice, send_checked, sms_body};
use super::phone;
use crate::services::{combine, display_host, expose, invalid, secret, token, MASK};
use crate::transport::HttpRequest;
use crate::url::{join, AppriseUrl};
use crate::{Message, Notifier, Outcome, ParseError, ServiceInfo, Transport};

pub(crate) static INFO: ServiceInfo = ServiceInfo {
    id: "sinch",
    name: "Sinch",
    schemas: &["sinch"],
    docs_url: "https://appriseit.com/services/sinch/",
    tier: 2,
    supports_markdown: false,
    supports_html: false,
    max_body_len: Some(160),
    example: "sinch://{service_plan_id}:{api_token}@{from_phone}/{phone}",
};

/// Validate a Sinch/Twilio style source: an E.164 number (11-14 digits) or
/// a 5-6 digit short code. Returns (value, is_short_code).
pub(super) fn source_number(s: Option<&str>) -> Result<(String, bool), ParseError> {
    let p = phone::require(s, 5, "from_phone")?;
    match p.full.len() {
        5 | 6 => Ok((p.full, true)),
        11..=14 => Ok((p.e164(), false)),
        _ => Err(invalid("from_phone", "expected an E.164 number with country code or a 5-6 digit short code")),
    }
}

pub(crate) struct Sinch {
    spi: SecretString,
    token: SecretString,
    source: String,
    targets: Vec<String>,
    region: &'static str,
    pub(crate) base: Url,
}

impl Sinch {
    pub(crate) fn from_url(url: &str) -> Result<Self, ParseError> {
        let u = AppriseUrl::parse(url)?;
        let hex = |c: char| c.is_ascii_hexdigit();
        let spi = u.get("spi").map(str::to_string).or_else(|| u.user.clone());
        let spi = token(spi.as_deref(), "service_plan_id", 1..=128, hex)?;
        let tok = u.get("token").map(str::to_string).or_else(|| u.password.clone());
        let tok = token(tok.as_deref(), "api_token", 1..=128, hex)?;
        let mut path = u.path.clone();
        let src = match u.get_any(&["from", "source"]) {
            Some(f) => {
                if !u.host.is_empty() {
                    path.insert(0, u.host.clone());
                }
                f.to_string()
            }
            None => u.host.clone(),
        };
        let (source, short) = source_number(Some(&src))?;
        let region = match u.get("region") {
            None => "us",
            Some(r) => choice(r, &["us", "eu"], "region")?,
        };
        let mut targets: Vec<String> =
            phone::list(path.into_iter().chain(u.get_list("to")), 10)?.iter().map(|p| p.e164()).collect();
        if targets.is_empty() {
            if short {
                return Err(ParseError::Missing("targets"));
            }
            targets.push(source.clone());
        }
        let base = Url::parse(&format!("https://{region}.sms.api.sinch.com/xms/v1/"))
            .map_err(|e| ParseError::InvalidUrl(e.to_string()))?;
        Ok(Self { spi: secret(spi), token: secret(tok), source, targets, region, base })
    }
}

pub(crate) fn parse(url: &str) -> Result<Box<dyn Notifier>, ParseError> {
    Ok(Box::new(Sinch::from_url(url)?))
}

#[async_trait]
impl Notifier for Sinch {
    fn service(&self) -> &'static ServiceInfo {
        &INFO
    }

    fn redacted_url(&self) -> String {
        format!("sinch://{MASK}:{MASK}@{}/{}?region={}", self.source, self.targets.join("/"), self.region)
    }

    fn target_hosts(&self) -> Vec<String> {
        vec![display_host(&self.base)]
    }

    async fn send(&self, transport: &Transport, message: &Message) -> Outcome {
        let body = sms_body(message, INFO.max_body_len);
        let url = join(&self.base, &[expose(&self.spi), "batches"]);
        let fixed = self.base.host_str() == Some(&format!("{}.sms.api.sinch.com", self.region));
        let mut outcomes = Vec::new();
        for target in &self.targets {
            let payload = json!({ "body": body, "from": self.source, "to": [target] });
            let req = HttpRequest::post(url.clone())
                .bearer(expose(&self.token))
                .secret(expose(&self.spi))
                .fixed(fixed)
                .json(payload);
            outcomes.push(send_checked(transport, req, &[200, 201], any_ok).await);
        }
        combine(outcomes)
    }
}
