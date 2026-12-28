//! Prowl. Ported from Apprise `prowl.py`.

use async_trait::async_trait;
use secrecy::SecretString;
use url::Url;

use super::common::*;
use crate::services::*;
use crate::transport::HttpRequest;
use crate::url::AppriseUrl;
use crate::{Message, Transport};

pub(crate) static INFO: ServiceInfo = ServiceInfo {
    id: "prowl",
    name: "Prowl",
    schemas: &["prowl"],
    docs_url: "https://github.com/caronc/apprise/wiki/Notify_prowl",
    tier: 2,
    supports_markdown: false,
    supports_html: false,
    max_body_len: Some(10000),
    example: "prowl://{apikey}",
};

const API: &str = "https://api.prowlapp.com/publicapi/add";
const PRIORITIES: &[(&str, i8)] =
    &[("l", -2), ("m", -1), ("n", 0), ("h", 1), ("e", 2), ("-2", -2), ("-1", -1), ("0", 0), ("1", 1), ("2", 2)];

pub(crate) struct Prowl {
    apikey: SecretString,
    providerkey: Option<SecretString>,
    priority: i8,
    pub(crate) base: Url,
}

fn key(v: Option<&str>, field: &'static str) -> Result<String, ParseError> {
    token(v, field, 40..=40, |c| c.is_ascii_alphanumeric())
}

fn priority_name(p: i8) -> &'static str {
    match p {
        -2 => "low",
        -1 => "moderate",
        1 => "high",
        2 => "emergency",
        _ => "normal",
    }
}

impl Prowl {
    pub(crate) fn from_url(url: &str) -> Result<Self, ParseError> {
        let u = AppriseUrl::parse(url)?;
        let apikey = key(Some(&u.host), "apikey")?;
        let providerkey = u.path.first().map(|p| key(Some(p), "providerkey")).transpose()?;
        let priority = u
            .get("priority")
            .map(str::to_ascii_lowercase)
            .and_then(|p| PRIORITIES.iter().find(|(k, _)| p.starts_with(k)).map(|(_, v)| *v))
            .unwrap_or(0);
        Ok(Self { apikey: secret(apikey), providerkey: providerkey.map(secret), priority, base: fixed_base(API) })
    }
}

pub(crate) fn parse(url: &str) -> Result<Box<dyn Notifier>, ParseError> {
    Ok(Box::new(Prowl::from_url(url)?))
}

#[async_trait]
impl Notifier for Prowl {
    fn service(&self) -> &'static ServiceInfo {
        &INFO
    }

    fn redacted_url(&self) -> String {
        let parts: &[&str] = if self.providerkey.is_some() { &[MASK, MASK] } else { &[MASK] };
        redacted("prowl", parts, &[("priority", priority_name(self.priority).into())])
    }

    fn target_hosts(&self) -> Vec<String> {
        vec![display_host(&self.base)]
    }

    async fn send(&self, transport: &Transport, message: &Message) -> Outcome {
        let mut form = vec![
            ("apikey".to_string(), expose(&self.apikey).to_string()),
            ("application".into(), APP_ID.into()),
            ("event".into(), title(message, 1024)),
            ("description".into(), text(message, INFO.max_body_len)),
            ("priority".into(), self.priority.to_string()),
        ];
        let mut req = HttpRequest::post(self.base.clone())
            .fixed(is_host(&self.base, "api.prowlapp.com"))
            .secret(expose(&self.apikey));
        if let Some(p) = &self.providerkey {
            form.push(("providerkey".into(), expose(p).to_string()));
            req = req.secret(expose(p));
        }
        transport.send(req.form(form), |_| None).await
    }
}
