//! seven (formerly sms77). Ported from Apprise `seven.py`.

use async_trait::async_trait;
use secrecy::SecretString;
use serde_json::{json, Value};
use url::Url;

use super::common::{bool_arg, send_checked, sms_body, text_arg};
use super::phone;
use crate::services::{combine, display_host, expose, fixed_base, is_host, secret, token, token_char, MASK};
use crate::transport::HttpRequest;
use crate::url::{enc, AppriseUrl};
use crate::{Message, Notifier, Outcome, ParseError, ServiceInfo, Transport};

pub(crate) static INFO: ServiceInfo = ServiceInfo {
    id: "seven",
    name: "seven",
    schemas: &["seven"],
    docs_url: "https://appriseit.com/services/seven/",
    tier: 2,
    supports_markdown: false,
    supports_html: false,
    max_body_len: Some(160),
    example: "seven://{apikey}/{phone}",
};

const API: &str = "https://gateway.seven.io/api/sms";
const HOST: &str = "gateway.seven.io";

pub(crate) struct Seven {
    apikey: SecretString,
    targets: Vec<String>,
    source: Option<String>,
    flash: bool,
    label: Option<String>,
    pub(crate) base: Url,
}

impl Seven {
    pub(crate) fn from_url(url: &str) -> Result<Self, ParseError> {
        let u = AppriseUrl::parse(url)?;
        let apikey = token(Some(&u.host), "apikey", 1..=256, token_char)?;
        let targets: Vec<String> =
            phone::list(u.path.iter().cloned().chain(u.get_list("to")), 10)?.iter().map(|p| p.e164()).collect();
        if targets.is_empty() {
            return Err(ParseError::Missing("targets"));
        }
        Ok(Self {
            apikey: secret(apikey),
            targets,
            source: text_arg(u.get_any(&["from", "source"]), "from", 16)?,
            flash: bool_arg(&u, "flash", false)?,
            label: text_arg(u.get("label"), "label", 100)?,
            base: fixed_base(API),
        })
    }
}

pub(crate) fn parse(url: &str) -> Result<Box<dyn Notifier>, ParseError> {
    Ok(Box::new(Seven::from_url(url)?))
}

fn is_100(v: &Value) -> bool {
    v.as_i64() == Some(100) || v.as_str() == Some("100")
}

#[async_trait]
impl Notifier for Seven {
    fn service(&self) -> &'static ServiceInfo {
        &INFO
    }

    fn redacted_url(&self) -> String {
        let mut q = vec![format!("flash={}", if self.flash { "yes" } else { "no" })];
        if let Some(s) = &self.source {
            q.push(format!("from={}", enc(s)));
        }
        if let Some(l) = &self.label {
            q.push(format!("label={}", enc(l)));
        }
        format!("seven://{MASK}/{}?{}", self.targets.join("/"), q.join("&"))
    }

    fn target_hosts(&self) -> Vec<String> {
        vec![display_host(&self.base)]
    }

    async fn send(&self, transport: &Transport, message: &Message) -> Outcome {
        let body = sms_body(message, INFO.max_body_len);
        let mut outcomes = Vec::new();
        for target in &self.targets {
            let mut payload = json!({ "to": target, "text": body });
            if let Some(s) = &self.source {
                payload["from"] = json!(s);
            }
            if self.flash {
                payload["flash"] = json!(true);
            }
            if let Some(l) = &self.label {
                payload["label"] = json!(l);
            }
            let req = HttpRequest::post(self.base.clone())
                .header("Accept", "application/json")
                .header("SentWith", "Apprise")
                .header("X-Api-Key", expose(&self.apikey))
                .secret(expose(&self.apikey))
                .fixed(is_host(&self.base, HOST))
                .json(payload);
            outcomes.push(
                send_checked(transport, req, &[200, 201], |v| {
                    let code = v.get("success").unwrap_or(v);
                    if is_100(code) {
                        Ok(None)
                    } else {
                        Err("seven did not return success code 100".into())
                    }
                })
                .await,
            );
        }
        combine(outcomes)
    }
}
