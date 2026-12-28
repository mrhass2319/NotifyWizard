//! 46elks. Ported from Apprise `fortysixelks.py`.

use async_trait::async_trait;
use secrecy::SecretString;
use url::Url;

use super::common::{key, path_and_to, phone};
use crate::format::merged;
use crate::services::*;
use crate::transport::HttpRequest;
use crate::url::{enc, AppriseUrl};
use crate::{BodyFormat, Message, Transport};

pub(crate) static INFO: ServiceInfo = ServiceInfo {
    id: "fortysixelks",
    name: "46elks",
    schemas: &["46elks", "elks"],
    docs_url: "https://appriseit.com/services/46elks/",
    tier: 2,
    supports_markdown: false,
    supports_html: false,
    max_body_len: Some(160),
    example: "46elks://{user}:{password}@{from_phone}/{phone}",
};

const API: &str = "https://api.46elks.com/a1/sms";

pub(crate) struct FortySixElks {
    user: String,
    password: SecretString,
    source: Option<String>,
    targets: Vec<String>,
    pub(crate) base: Url,
}

fn target(t: &str) -> Result<String, ParseError> {
    let full = phone(t)?;
    Ok(if t.trim_start().starts_with('+') { format!("+{full}") } else { full })
}

impl FortySixElks {
    pub(crate) fn from_url(url: &str) -> Result<Self, ParseError> {
        let u = AppriseUrl::parse(url)?;
        let user = key(u.user.as_deref(), "user")?;
        let password = key(u.password.as_deref(), "password")?;
        let source = u.get("from").map(str::to_string).or_else(|| (!u.host.is_empty()).then(|| u.host.clone()));
        let source = match source {
            Some(s) if phone(&s).is_ok() => Some(s),
            Some(s) if (1..=11).contains(&s.len()) && s.chars().all(|c| c.is_ascii_alphanumeric()) => Some(s),
            Some(_) => return Err(invalid("from", "expected a phone number or alphanumeric sender (max 11)")),
            None => None,
        };
        let mut targets = path_and_to(&u).iter().map(|t| target(t)).collect::<Result<Vec<_>, _>>()?;
        if targets.is_empty() {
            if let Some(s) = source.as_deref().filter(|s| phone(s).is_ok()) {
                targets.push(target(s)?);
            }
        }
        if targets.is_empty() {
            return Err(ParseError::Missing("targets"));
        }
        Ok(Self { user, password: secret(password), source, targets, base: fixed_base(API) })
    }
}

pub(crate) fn parse(url: &str) -> Result<Box<dyn Notifier>, ParseError> {
    Ok(Box::new(FortySixElks::from_url(url)?))
}

/// `https://user:pass@api.46elks.com/a1/sms?to=...&from=...`
pub(crate) fn parse_native(url: &str) -> Option<Result<Box<dyn Notifier>, ParseError>> {
    let rest = url.strip_prefix("https://").or_else(|| url.strip_prefix("http://"))?;
    let (creds, after) = rest.split_once('@')?;
    let (host_path, params) = after.split_once('?')?;
    if creds.is_empty() || creds.contains('/') || params.is_empty() {
        return None;
    }
    let hp = host_path.trim_end_matches('/');
    if !hp.eq_ignore_ascii_case("api.46elks.com/a1/sms") {
        return None;
    }
    Some(parse(&format!("46elks://{creds}@/?{params}")))
}

#[async_trait]
impl Notifier for FortySixElks {
    fn service(&self) -> &'static ServiceInfo {
        &INFO
    }

    fn redacted_url(&self) -> String {
        let t: Vec<String> = self.targets.iter().map(|t| enc(t)).collect();
        format!(
            "46elks://{}:{MASK}@{}/{}",
            enc(&self.user),
            self.source.as_deref().map(enc).unwrap_or_default(),
            t.join("/")
        )
    }

    fn target_hosts(&self) -> Vec<String> {
        vec![display_host(&self.base)]
    }

    async fn send(&self, transport: &Transport, message: &Message) -> Outcome {
        let body = merged(message, BodyFormat::Text, INFO.max_body_len);
        let fixed = is_host(&self.base, "api.46elks.com");
        let mut outcomes = Vec::new();
        for t in &self.targets {
            let mut form = vec![("to".to_string(), t.clone())];
            if let Some(s) = &self.source {
                form.push(("from".into(), s.clone()));
            }
            form.push(("message".into(), body.clone()));
            let req = HttpRequest::post(self.base.clone())
                .basic(&self.user, Some(expose(&self.password)))
                .fixed(fixed)
                .form(form);
            outcomes.push(transport.send(req, |v| json_str(v, "id")).await);
        }
        combine(outcomes)
    }
}
