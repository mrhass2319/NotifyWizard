//! Streamlabs alerts and donations. Ported from Apprise `streamlabs.py`.

use async_trait::async_trait;
use secrecy::SecretString;
use url::Url;

use super::common::*;
use crate::format::{merged, title_text, truncate};
use crate::services::*;
use crate::transport::HttpRequest;
use crate::url::{join, AppriseUrl};
use crate::{BodyFormat, Message, Transport};

pub(crate) static INFO: ServiceInfo = ServiceInfo {
    id: "streamlabs",
    name: "Streamlabs",
    schemas: &["strmlabs"],
    docs_url: "https://github.com/caronc/apprise/wiki/Notify_streamlabs",
    tier: 2,
    supports_markdown: false,
    supports_html: false,
    max_body_len: None,
    example: "strmlabs://{access_token}/",
};

const API: &str = "https://streamlabs.com/api/v1.0/";
const ALERTS: &[&str] = &["follow", "subscription", "donation", "host"];

pub(crate) struct Streamlabs {
    token: SecretString,
    donation: bool,
    alert_type: &'static str,
    image_href: Option<String>,
    sound_href: Option<String>,
    duration: u64,
    color: String,
    amount: f64,
    currency: String,
    name: String,
    identifier: String,
    pub(crate) base: Url,
}

fn choice(
    v: Option<&str>,
    opts: &[&'static str],
    def: &'static str,
    field: &'static str,
) -> Result<&'static str, ParseError> {
    let Some(v) = v.map(|v| v.trim().to_ascii_lowercase()).filter(|v| !v.is_empty()) else { return Ok(def) };
    opts.iter().copied().find(|o| o.starts_with(&v)).ok_or_else(|| invalid(field, format!("unsupported value `{v}`")))
}

impl Streamlabs {
    pub(crate) fn from_url(url: &str) -> Result<Self, ParseError> {
        let u = AppriseUrl::parse(url)?;
        let tok = token(Some(&u.host), "access_token", 40..=40, |c| c.is_ascii_alphanumeric())?;
        let donation = choice(u.get("call"), &["alerts", "donations"], "alerts", "call")? == "donations";
        let duration = match u.get("duration").map(str::trim).filter(|d| !d.is_empty()) {
            Some(d) => d.parse::<u64>().map_err(|_| invalid("duration", "must be a non-negative integer"))?,
            None => 1000,
        };
        let amount = match u.get("amount").map(str::trim).filter(|d| !d.is_empty()) {
            Some(a) => a
                .parse::<f64>()
                .ok()
                .filter(|f| f.is_finite() && *f >= 0.0)
                .ok_or_else(|| invalid("amount", "must be a non-negative number"))?,
            None => 0.0,
        };
        let currency = u.get("currency").unwrap_or("USD").trim().to_ascii_uppercase();
        if currency.len() != 3 || !currency.chars().all(|c| c.is_ascii_alphabetic()) {
            return Err(invalid("currency", "must be a 3-letter code"));
        }
        let name = u.get("name").map(str::trim).unwrap_or("Anon").to_string();
        if !(2..=25).contains(&name.chars().count()) || name.chars().any(char::is_control) {
            return Err(invalid("name", "must be 2-25 characters"));
        }
        let identifier = u.get("identifier").map(str::trim).filter(|i| !i.is_empty()).unwrap_or(APP_ID);
        let identifier = token(Some(identifier), "identifier", 1..=128, |c| !c.is_control())?;
        let color = u.get("special_text_color").map(|c| c.trim().to_ascii_uppercase()).unwrap_or_default();
        if !color.is_empty() && (color.len() != 1 || !color.chars().all(|c| c.is_ascii_alphabetic())) {
            return Err(invalid("special_text_color", "must be a single letter"));
        }
        Ok(Self {
            token: secret(tok),
            donation,
            alert_type: choice(u.get("alert_type"), ALERTS, "donation", "alert_type")?,
            image_href: link(u.get("image_href"), "image_href")?,
            sound_href: link(u.get("sound_href"), "sound_href")?,
            duration,
            color,
            amount,
            currency,
            name,
            identifier,
            base: fixed_base(API),
        })
    }

    fn amount(&self) -> String {
        if self.amount.fract() == 0.0 && self.amount < 1e15 {
            format!("{}", self.amount as u64)
        } else {
            self.amount.to_string()
        }
    }
}

pub(crate) fn parse(url: &str) -> Result<Box<dyn Notifier>, ParseError> {
    Ok(Box::new(Streamlabs::from_url(url)?))
}

#[async_trait]
impl Notifier for Streamlabs {
    fn service(&self) -> &'static ServiceInfo {
        &INFO
    }

    fn redacted_url(&self) -> String {
        redacted(
            "strmlabs",
            &[MASK],
            &[
                ("call", if self.donation { "DONATIONS" } else { "ALERTS" }.into()),
                ("name", self.name.clone()),
                ("identifier", self.identifier.clone()),
                ("amount", self.amount()),
                ("currency", self.currency.clone()),
                ("alert_type", self.alert_type.into()),
                ("image_href", self.image_href.clone().unwrap_or_default()),
                ("sound_href", self.sound_href.clone().unwrap_or_default()),
                ("duration", self.duration.to_string()),
                ("special_text_color", self.color.clone()),
            ],
        )
    }

    fn target_hosts(&self) -> Vec<String> {
        vec![display_host(&self.base)]
    }

    async fn send(&self, transport: &Transport, message: &Message) -> Outcome {
        let tok = expose(&self.token).to_string();
        let (path, form): (&str, Vec<(String, String)>) = if self.donation {
            let body = truncate(&merged(message, BodyFormat::Text, None), 254);
            (
                "donations",
                vec![
                    ("name".into(), self.name.clone()),
                    ("identifier".into(), self.identifier.clone()),
                    ("amount".into(), self.amount()),
                    ("currency".into(), self.currency.clone()),
                    ("access_token".into(), tok),
                    ("message".into(), body),
                ],
            )
        } else {
            let t = title_text(message);
            let body = text(message, None);
            let (msg, user) = if t.is_empty() { (body, String::new()) } else { (t, body) };
            (
                "alerts",
                vec![
                    ("access_token".into(), tok),
                    ("type".into(), self.alert_type.into()),
                    ("image_href".into(), self.image_href.clone().unwrap_or_default()),
                    ("sound_href".into(), self.sound_href.clone().unwrap_or_default()),
                    ("message".into(), msg),
                    ("user_message".into(), user),
                    ("duration".into(), self.duration.to_string()),
                    ("special_text_color".into(), self.color.clone()),
                ],
            )
        };
        let req = HttpRequest::post(join(&self.base, &[path]))
            .form(form)
            .fixed(is_host(&self.base, "streamlabs.com"))
            .secret(expose(&self.token));
        transport.send(req, |_| None).await
    }
}
