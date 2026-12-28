//! Amonit. Ported from Apprise `amonit.py`.

use async_trait::async_trait;
use secrecy::SecretString;
use serde_json::json;
use url::Url;

use super::super::*;
use super::common::text;
use crate::format::merged;
use crate::transport::HttpRequest;
use crate::url::{enc, AppriseUrl};
use crate::{BodyFormat, Message, NotifyType, Transport};

pub(crate) static INFO: ServiceInfo = ServiceInfo {
    id: "amonit",
    name: "Amonit",
    schemas: &["amonit"],
    docs_url: "https://appriseit.com/services/amonit/",
    tier: 2,
    supports_markdown: false,
    supports_html: false,
    max_body_len: Some(1000),
    example: "amonit://{token}@{instance}",
};

const DOMAIN: &str = "amonit.dev";

pub(crate) struct Amonit {
    token: SecretString,
    instance: String,
    priority: Option<String>,
    alias: Option<String>,
    pub(crate) base: Url,
}

fn instance(v: Option<&str>) -> Result<String, ParseError> {
    let v = token(v, "instance", 1..=63, |c| c.is_ascii_alphanumeric() || c == '-')?;
    if v.starts_with('-') || v.ends_with('-') {
        return Err(invalid("instance", "unexpected format"));
    }
    Ok(v.to_ascii_lowercase())
}

impl Amonit {
    pub(crate) fn from_url(url: &str) -> Result<Self, ParseError> {
        let u = AppriseUrl::parse(url)?;
        let tok = token(u.get("token").or(u.user.as_deref()), "token", 1..=256, |c| c.is_ascii_alphanumeric())?;
        let inst = instance(u.get("instance").or(Some(&u.host)))?;
        let priority = match u.get("priority").map(|p| p.trim().to_ascii_uppercase()) {
            None => None,
            Some(p) => {
                let p = if p.chars().all(|c| c.is_ascii_digit()) { format!("P{p}") } else { p };
                if !["P1", "P2", "P3", "P4", "P5"].contains(&p.as_str()) {
                    return Err(invalid("priority", "expected P1-P5"));
                }
                Some(p)
            }
        };
        let base = Url::parse(&format!("https://{inst}.{DOMAIN}/api/v1/integrations/events"))
            .map_err(|e| ParseError::InvalidUrl(e.to_string()))?;
        Ok(Self { token: secret(tok), instance: inst, priority, alias: text(&u, &["alias"], "alias", 255)?, base })
    }
}

pub(crate) fn parse(url: &str) -> Result<Box<dyn Notifier>, ParseError> {
    Ok(Box::new(Amonit::from_url(url)?))
}

pub(crate) fn parse_native(url: &str) -> Option<Result<Box<dyn Notifier>, ParseError>> {
    let rest = url.get(..8).filter(|s| s.eq_ignore_ascii_case("https://")).and(url.get(8..))?;
    let (main, query) = rest.split_once('?').map_or((rest, None), |(m, q)| (m, Some(q)));
    let mut parts = main.trim_end_matches('/').split('/');
    let host = parts.next()?.to_ascii_lowercase();
    let inst = host.strip_suffix(".amonit.dev")?;
    if [parts.next()?, parts.next()?, parts.next()?] != ["api", "v1", "integrations"] {
        return None;
    }
    let tok = parts.next()?;
    if parts.next()? != "events" || parts.next().is_some() {
        return None;
    }
    instance(Some(inst)).ok()?;
    if tok.is_empty() || !tok.chars().all(|c| c.is_ascii_alphanumeric()) {
        return None;
    }
    let q = query.map(|q| format!("/?{q}")).unwrap_or_default();
    Some(parse(&format!("amonit://{tok}@{inst}{q}")))
}

#[async_trait]
impl Notifier for Amonit {
    fn service(&self) -> &'static ServiceInfo {
        &INFO
    }

    fn redacted_url(&self) -> String {
        let mut q = Vec::new();
        if let Some(p) = &self.priority {
            q.push(format!("priority={p}"));
        }
        if let Some(a) = &self.alias {
            q.push(format!("alias={}", enc(a)));
        }
        format!("amonit://{MASK}@{}/?{}", self.instance, q.join("&"))
    }

    fn target_hosts(&self) -> Vec<String> {
        vec![display_host(&self.base)]
    }

    async fn send(&self, transport: &Transport, message: &Message) -> Outcome {
        let resolve = message.notify_type == NotifyType::Success;
        let mut payload = json!({
            "message": merged(message, BodyFormat::Text, INFO.max_body_len),
            "action": if resolve { "resolve" } else { "trigger" },
            "details": { "source": APP_ID },
        });
        if let Some(a) = &self.alias {
            payload["alias"] = json!(a);
        }
        if let Some(p) = &self.priority {
            payload["priority"] = json!(p);
        }
        let fixed = self.base.host_str().is_some_and(|h| h.ends_with(".amonit.dev"));
        let req = HttpRequest::post(self.base.clone())
            .header("Accept", "application/json")
            .bearer(expose(&self.token))
            .json(payload)
            .fixed(fixed);
        transport.send(req, |_| None).await
    }
}
