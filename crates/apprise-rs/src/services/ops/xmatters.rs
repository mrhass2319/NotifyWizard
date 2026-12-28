//! xMatters. Ported from Apprise `xmatters.py`.

use async_trait::async_trait;
use secrecy::SecretString;
use serde_json::json;
use url::Url;

use super::super::*;
use super::common::secret_token;
use crate::format::{body_as, title_text, truncate};
use crate::transport::HttpRequest;
use crate::url::{base_url, enc, join, validate_hostname, AppriseUrl};
use crate::{BodyFormat, Message, Transport};

pub(crate) static INFO: ServiceInfo = ServiceInfo {
    id: "xmatters",
    name: "xMatters",
    schemas: &["xmatters"],
    docs_url: "https://appriseit.com/services/xmatters/",
    tier: 2,
    supports_markdown: false,
    supports_html: false,
    max_body_len: Some(32768),
    example: "xmatters://{apikey}@{host}/{integration_id}",
};

const DOMAIN: &str = ".xmatters.com";

enum Auth {
    ApiKey(SecretString),
    Basic(String, SecretString),
}

pub(crate) struct XMatters {
    auth: Auth,
    integration_id: String,
    targets: Vec<String>,
    pub(crate) base: Url,
}

fn integration(v: Option<&str>) -> Result<String, ParseError> {
    let v = token(v, "integration_id", 1..=128, |c| c.is_ascii_alphanumeric() || c == '-')?;
    if v.starts_with('-') {
        return Err(invalid("integration_id", "unexpected format"));
    }
    Ok(v)
}

impl XMatters {
    pub(crate) fn from_url(url: &str) -> Result<Self, ParseError> {
        let u = AppriseUrl::parse(url)?;
        let mut host = u.hostname()?;
        if !host.contains('.') && !host.starts_with('[') {
            host.push_str(DOMAIN);
        }
        let mut entries = u.path.clone().into_iter();
        let integration_id = integration(entries.next().as_deref())?;
        let mut targets = Vec::new();
        for t in entries.chain(u.get_list("to")).chain(u.get_list("recipients")) {
            targets.push(token(Some(&t), "recipient", 1..=256, |c| token_char(c) || c == '@')?);
        }
        let auth = match (&u.user, &u.password, u.get("apikey")) {
            (_, _, Some(k)) => Auth::ApiKey(secret(secret_token(Some(k), "apikey", 1..=512)?)),
            (Some(user), Some(pw), None) => Auth::Basic(user.clone(), secret(pw.clone())),
            (Some(k), None, None) => Auth::ApiKey(secret(secret_token(Some(k), "apikey", 1..=512)?)),
            _ => return Err(ParseError::Missing("apikey")),
        };
        if let Auth::Basic(user, _) = &auth {
            if user.chars().any(char::is_control) {
                return Err(invalid("user", "unexpected format"));
            }
        }
        let base = base_url(true, &validate_hostname(&host)?, u.port, &[])?;
        Ok(Self { auth, integration_id, targets, base })
    }
}

pub(crate) fn parse(url: &str) -> Result<Box<dyn Notifier>, ParseError> {
    Ok(Box::new(XMatters::from_url(url)?))
}

pub(crate) fn parse_native(url: &str) -> Option<Result<Box<dyn Notifier>, ParseError>> {
    let (scheme, rest) = url.split_once("://")?;
    if !scheme.eq_ignore_ascii_case("https") && !scheme.eq_ignore_ascii_case("http") {
        return None;
    }
    let (main, query) = rest.split_once('?').map_or((rest, None), |(m, q)| (m, Some(q)));
    let mut parts = main.trim_end_matches('/').split('/');
    let host = parts.next()?.to_ascii_lowercase();
    if !host.ends_with(DOMAIN) || !host.chars().all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-') {
        return None;
    }
    let fixed: Vec<&str> = parts.by_ref().take(4).collect();
    if fixed != ["api", "integration", "1", "functions"] {
        return None;
    }
    let id = parts.next()?;
    if parts.next()? != "triggers" || parts.next().is_some() || integration(Some(id)).is_err() {
        return None;
    }
    let q = query.map(|q| format!("/?{q}")).unwrap_or_default();
    Some(parse(&format!("xmatters://{host}/{id}{q}")))
}

#[async_trait]
impl Notifier for XMatters {
    fn service(&self) -> &'static ServiceInfo {
        &INFO
    }

    fn redacted_url(&self) -> String {
        let auth = match &self.auth {
            Auth::ApiKey(_) => MASK.to_string(),
            Auth::Basic(u, _) => format!("{}:{MASK}", enc(u)),
        };
        let mut path = vec![enc(&self.integration_id)];
        path.extend(self.targets.iter().map(|t| enc(t)));
        format!("xmatters://{auth}@{}/{}", display_host(&self.base), path.join("/"))
    }

    fn target_hosts(&self) -> Vec<String> {
        vec![display_host(&self.base)]
    }

    async fn send(&self, transport: &Transport, message: &Message) -> Outcome {
        let body = body_as(message, BodyFormat::Text, INFO.max_body_len);
        let title = title_text(message);
        let summary = if title.is_empty() { truncate(&body, 250) } else { truncate(&title, 250) };
        let mut payload = json!({ "summary": summary, "message": body });
        if !self.targets.is_empty() {
            payload["recipients"] = json!(self.targets.join(","));
        }
        let mut url = join(&self.base, &["api", "integration", "1", "functions", &self.integration_id, "triggers"]);
        let mut req = match &self.auth {
            Auth::ApiKey(k) => {
                url.query_pairs_mut().append_pair("apiKey", expose(k));
                HttpRequest::post(url).secret(expose(k))
            }
            Auth::Basic(u, p) => HttpRequest::post(url).basic(u, Some(expose(p))),
        };
        req = req.json(payload).fixed(self.base.host_str().is_some_and(|h| h.ends_with(DOMAIN)));
        transport.send(req, |_| None).await
    }
}
