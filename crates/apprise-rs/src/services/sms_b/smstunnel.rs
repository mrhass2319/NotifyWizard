//! SMSTunnel. Ported from Apprise `smstunnel.py`.

use async_trait::async_trait;
use secrecy::SecretString;
use serde_json::json;
use url::Url;

use super::common::{send_checked, sms_body};
use super::phone;
use crate::services::{alnum_dash, combine, display_host, expose, fixed_base, invalid, is_host, secret, token, MASK};
use crate::transport::HttpRequest;
use crate::url::{enc, AppriseUrl};
use crate::{Message, Notifier, Outcome, ParseError, ServiceInfo, Transport};

pub(crate) static INFO: ServiceInfo = ServiceInfo {
    id: "smstunnel",
    name: "SMSTunnel",
    schemas: &["smstunnel"],
    docs_url: "https://appriseit.com/services/smstunnel/",
    tier: 2,
    supports_markdown: false,
    supports_html: false,
    max_body_len: Some(1600),
    example: "smstunnel://{apikey}/{phone}",
};

const API: &str = "https://smstunnel.io/api/v1/sms/send";
const HOST: &str = "smstunnel.io";

fn country_code(s: &str) -> Option<String> {
    let s = s.trim();
    let s = s.strip_prefix('+').or_else(|| s.strip_prefix("00")).unwrap_or(s);
    let ok = (1..=3).contains(&s.len()) && s.chars().all(|c| c.is_ascii_digit()) && !s.starts_with('0');
    ok.then(|| s.to_string())
}

pub(crate) struct SmsTunnel {
    apikey: SecretString,
    targets: Vec<String>,
    device: Option<String>,
    country: Option<String>,
    pub(crate) base: Url,
}

impl SmsTunnel {
    pub(crate) fn from_url(url: &str) -> Result<Self, ParseError> {
        let u = AppriseUrl::parse(url)?;
        let mut raw: Vec<String> = Vec::new();
        let key = match u.get("key") {
            Some(k) => {
                if !u.host.is_empty() {
                    raw.push(u.host.clone());
                }
                k.to_string()
            }
            None => u.host.clone(),
        };
        let apikey = token(Some(&key), "apikey", 1..=256, alnum_dash)?;
        let device = u.get("device").map(|d| token(Some(d), "device", 1..=128, alnum_dash)).transpose()?;
        let country = match u.get("country") {
            None => None,
            Some(c) => Some(country_code(c).ok_or_else(|| invalid("country", "expected a 1-3 digit country code"))?),
        };
        raw.extend(u.path.iter().cloned());
        raw.extend(u.get_list("to"));
        let mut targets = Vec::new();
        for p in phone::list(&raw, 10)? {
            let mut full = p.full.clone();
            if !p.intl {
                if let Some(rest) = full.strip_prefix("00") {
                    full = rest.to_string();
                } else if let Some(cc) = &country {
                    full = format!("{cc}{}", full.strip_prefix('0').unwrap_or(&full));
                } else if full.starts_with('0') {
                    return Err(invalid("targets", format!("`{full}` needs a country code (or set ?country=)")));
                }
            }
            if full.len() > phone::MAX_DIGITS {
                return Err(invalid("targets", format!("`{full}` is too long")));
            }
            targets.push(full);
        }
        if targets.is_empty() {
            return Err(ParseError::Missing("targets"));
        }
        Ok(Self { apikey: secret(apikey), targets, device, country, base: fixed_base(API) })
    }
}

pub(crate) fn parse(url: &str) -> Result<Box<dyn Notifier>, ParseError> {
    Ok(Box::new(SmsTunnel::from_url(url)?))
}

#[async_trait]
impl Notifier for SmsTunnel {
    fn service(&self) -> &'static ServiceInfo {
        &INFO
    }

    fn redacted_url(&self) -> String {
        let mut q = Vec::new();
        if let Some(d) = &self.device {
            q.push(format!("device={}", enc(d)));
        }
        if let Some(c) = &self.country {
            q.push(format!("country={c}"));
        }
        let targets: Vec<String> = self.targets.iter().map(|t| format!("+{t}")).collect();
        let q = if q.is_empty() { String::new() } else { format!("?{}", q.join("&")) };
        format!("smstunnel://{MASK}/{}{q}", targets.join("/"))
    }

    fn target_hosts(&self) -> Vec<String> {
        vec![display_host(&self.base)]
    }

    async fn send(&self, transport: &Transport, message: &Message) -> Outcome {
        let body = sms_body(message, INFO.max_body_len);
        let mut outcomes = Vec::new();
        for target in &self.targets {
            let mut payload = json!({ "to": format!("+{target}"), "message": body });
            if let Some(d) = &self.device {
                payload["deviceId"] = json!(d);
            }
            let req = HttpRequest::post(self.base.clone())
                .header("Accept", "application/json")
                .header("X-API-Key", expose(&self.apikey))
                .secret(expose(&self.apikey))
                .fixed(is_host(&self.base, HOST))
                .json(payload);
            outcomes.push(
                send_checked(transport, req, &[200], |v| {
                    if v.get("success").and_then(|s| s.as_bool()) == Some(false) {
                        Err("SMSTunnel reported failure".into())
                    } else {
                        Ok(None)
                    }
                })
                .await,
            );
        }
        combine(outcomes)
    }
}
