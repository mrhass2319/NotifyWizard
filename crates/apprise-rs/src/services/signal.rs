//! Signal via signal-cli-rest-api. Ported from Apprise `signal_api.py`.

use async_trait::async_trait;
use secrecy::SecretString;
use serde_json::json;
use url::Url;

use super::*;
use crate::format::merged;
use crate::transport::HttpRequest;
use crate::url::{join, AppriseUrl};
use crate::{BodyFormat, Message, Transport};

pub(crate) static INFO: ServiceInfo = ServiceInfo {
    id: "signal",
    name: "Signal API",
    schemas: &["signal", "signals"],
    docs_url: "https://appriseit.com/services/signal/",
    tier: 1,
    supports_markdown: false,
    supports_html: false,
    max_body_len: None,
    example: "signal://{host}:{port}/{from_phone}/{to_phone}",
};

pub(crate) struct Signal {
    auth: Option<(String, Option<SecretString>)>,
    from: String,
    targets: Vec<String>,
    secure: bool,
    pub(crate) base: Url,
}

fn phone(s: &str) -> Option<String> {
    let digits: String = s.chars().filter(|c| c.is_ascii_digit()).collect();
    let clean = s.chars().all(|c| c.is_ascii_digit() || matches!(c, '+' | '-' | '(' | ')' | '.' | ' '));
    (clean && (10..=14).contains(&digits.len())).then(|| format!("+{digits}"))
}

fn target(s: &str) -> Result<String, ParseError> {
    if let Some(g) = s.strip_prefix("group.").or_else(|| s.strip_prefix('@')) {
        let ok = !g.is_empty()
            && g.len() <= 128
            && g.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '=' | '+' | '/' | '-' | '_'));
        return if ok { Ok(format!("group.{g}")) } else { Err(invalid("target", "invalid group id")) };
    }
    phone(s).ok_or_else(|| invalid("target", "invalid phone number"))
}

impl Signal {
    pub(crate) fn from_url(url: &str) -> Result<Self, ParseError> {
        let u = AppriseUrl::parse(url)?;
        let secure = u.schema == "signals";
        let mut path = u.path.iter();
        let from_raw = u.get("from").map(str::to_string).or_else(|| path.next().cloned());
        let from = phone(from_raw.as_deref().ok_or(ParseError::Missing("from_phone"))?)
            .ok_or_else(|| invalid("from_phone", "invalid phone number"))?;
        let mut targets = Vec::new();
        for t in path.cloned().chain(u.get_list("to")) {
            targets.push(target(&t)?);
        }
        if targets.is_empty() {
            targets.push(from.clone());
        }
        Ok(Self {
            auth: u.user.clone().map(|user| (user, u.password.clone().map(secret))),
            from,
            targets,
            secure,
            base: u.base_url(secure, &[])?,
        })
    }
}

pub(crate) fn parse(url: &str) -> Result<Box<dyn Notifier>, ParseError> {
    Ok(Box::new(Signal::from_url(url)?))
}

#[async_trait]
impl Notifier for Signal {
    fn service(&self) -> &'static ServiceInfo {
        &INFO
    }

    fn redacted_url(&self) -> String {
        let schema = if self.secure { "signals" } else { "signal" };
        let auth = match &self.auth {
            Some((u, _)) => format!("{}:{MASK}@", crate::url::enc(u)),
            None => String::new(),
        };
        format!(
            "{schema}://{auth}{}/{}/{}",
            display_host(&self.base),
            crate::url::enc(&self.from),
            self.targets.iter().map(|t| crate::url::enc(t)).collect::<Vec<_>>().join("/")
        )
    }

    fn target_hosts(&self) -> Vec<String> {
        vec![display_host(&self.base)]
    }

    async fn send(&self, transport: &Transport, message: &Message) -> Outcome {
        let payload = json!({
            "message": merged(message, BodyFormat::Text, INFO.max_body_len),
            "number": self.from,
            "recipients": self.targets,
        });
        let mut req = HttpRequest::post(join(&self.base, &["v2", "send"])).json(payload);
        if let Some((u, p)) = &self.auth {
            req = req.basic(u, p.as_ref().map(expose));
        }
        transport.send(req, |v| json_str(v, "timestamp")).await
    }
}
