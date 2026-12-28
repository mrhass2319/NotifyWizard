//! Lauther. Ported from Apprise `lauther.py`.

use async_trait::async_trait;
use secrecy::SecretString;
use serde_json::json;
use url::Url;

use super::super::*;
use super::common::text;
use crate::format::{body_as, title_text};
use crate::transport::HttpRequest;
use crate::url::{enc, AppriseUrl};
use crate::{BodyFormat, Message, Transport};

pub(crate) static INFO: ServiceInfo = ServiceInfo {
    id: "lauther",
    name: "Lauther",
    schemas: &["lauther"],
    docs_url: "https://appriseit.com/services/lauther/",
    tier: 2,
    supports_markdown: false,
    supports_html: false,
    max_body_len: Some(2000),
    example: "lauther://{token}",
};

const API: &str = "https://api.lauther.id/v1/push";
const HOST: &str = "api.lauther.id";

pub(crate) struct Lauther {
    token: SecretString,
    priority: i8,
    /// (query key, payload key, value)
    extras: Vec<(&'static str, &'static str, String)>,
    pub(crate) base: Url,
}

fn priority(v: Option<&str>) -> Result<i8, ParseError> {
    let Some(v) = v else { return Ok(0) };
    let l = v.to_ascii_lowercase();
    let named = [("emergency", 2), ("lowest", -2), ("normal", 0), ("high", 1), ("low", -1)];
    let p = match named.iter().find(|(k, _)| l.starts_with(k)) {
        Some((_, p)) => *p,
        None => l.parse::<i8>().map_err(|_| invalid("priority", "expected lowest|low|normal|high|emergency"))?,
    };
    if (-2..=2).contains(&p) {
        Ok(p)
    } else {
        Err(invalid("priority", "must be between -2 and 2"))
    }
}

impl Lauther {
    pub(crate) fn from_url(url: &str) -> Result<Self, ParseError> {
        let u = AppriseUrl::parse(url)?;
        let tok = token(u.get("token").or(Some(&u.host)), "token", 5..=256, |c| c.is_ascii_alphanumeric() || c == '_')?;
        if !tok.to_ascii_lowercase().starts_with("lpt_") || tok[4..].contains('_') {
            return Err(invalid("token", "expected an `lpt_` token"));
        }
        let mut extras = Vec::new();
        for (q, k) in [
            ("sound", "sound"),
            ("click", "url"),
            ("icon", "icon"),
            ("color", "color"),
            ("group", "tag"),
            ("route", "path"),
        ] {
            if let Some(v) = text(&u, &[q], "argument", 512)? {
                extras.push((q, k, v));
            }
        }
        Ok(Self { token: secret(tok), priority: priority(u.get("priority"))?, extras, base: fixed_base(API) })
    }
}

pub(crate) fn parse(url: &str) -> Result<Box<dyn Notifier>, ParseError> {
    Ok(Box::new(Lauther::from_url(url)?))
}

#[async_trait]
impl Notifier for Lauther {
    fn service(&self) -> &'static ServiceInfo {
        &INFO
    }

    fn redacted_url(&self) -> String {
        let mut q = format!("priority={}", self.priority);
        for (k, _, v) in &self.extras {
            q.push_str(&format!("&{k}={}", enc(v)));
        }
        format!("lauther://{MASK}/?{q}")
    }

    fn target_hosts(&self) -> Vec<String> {
        vec![display_host(&self.base)]
    }

    async fn send(&self, transport: &Transport, message: &Message) -> Outcome {
        let mut payload = json!({
            "title": title_text(message),
            "message": body_as(message, BodyFormat::Text, INFO.max_body_len),
            "priority": self.priority,
        });
        for (_, k, v) in &self.extras {
            payload[*k] = json!(v);
        }
        let req = HttpRequest::post(self.base.clone())
            .bearer(expose(&self.token))
            .json(payload)
            .fixed(is_host(&self.base, HOST));
        transport.send(req, |_| None).await
    }
}
