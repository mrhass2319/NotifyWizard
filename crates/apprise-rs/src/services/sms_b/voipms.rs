//! VoIP.ms. Ported from Apprise `voipms.py`.

use async_trait::async_trait;
use secrecy::SecretString;
use url::Url;

use super::common::{email_required, form_encoded, send_checked, sms_body};
use super::phone::{self, Phone};
use crate::services::{combine, display_host, expose, fixed_base, invalid, is_host, secret, MASK};
use crate::transport::HttpRequest;
use crate::url::{enc, AppriseUrl};
use crate::{Message, Notifier, Outcome, ParseError, ServiceInfo, Transport};

pub(crate) static INFO: ServiceInfo = ServiceInfo {
    id: "voipms",
    name: "VoIPms",
    schemas: &["voipms"],
    docs_url: "https://appriseit.com/services/voipms/",
    tier: 2,
    supports_markdown: false,
    supports_html: false,
    max_body_len: Some(160),
    example: "voipms://{password}:{email_user}@{email_domain}/{from_phone}/{phone}",
};

const API: &str = "https://voip.ms/api/v1/rest.php";
const HOST: &str = "voip.ms";

/// VoIP.ms only supports North American (+1) numbers; returns the 10 digit form.
fn nanp(p: &Phone, field: &'static str) -> Result<String, ParseError> {
    let (country, area, line) = p.parts();
    if !country.is_empty() && country != "1" {
        return Err(invalid(field, "VoIP.ms only supports +1 numbers"));
    }
    Ok(format!("{area}{line}"))
}

pub(crate) struct Voipms {
    email: String,
    password: SecretString,
    source: String,
    targets: Vec<String>,
    pub(crate) base: Url,
}

impl Voipms {
    pub(crate) fn from_url(url: &str) -> Result<Self, ParseError> {
        let u = AppriseUrl::parse(url)?;
        // Apprise swaps the fields: the URL "password" is the email user.
        let password = u.user.clone().filter(|s| !s.is_empty()).ok_or(ParseError::Missing("password"))?;
        if password.chars().any(char::is_control) {
            return Err(invalid("password", "contains control characters"));
        }
        let local = u.password.as_deref().ok_or(ParseError::Missing("email"))?;
        let email = email_required(Some(&format!("{local}@{}", u.host)), "email")?;
        let mut path = u.path.clone();
        let source = match u.get("from") {
            Some(f) => Some(f.to_string()),
            None if !path.is_empty() => Some(path.remove(0)),
            None => None,
        };
        let source = nanp(&phone::require(source.as_deref(), 10, "from_phone")?, "from_phone")?;
        let mut targets = Vec::new();
        for p in phone::list(path.into_iter().chain(u.get_list("to")), 10)? {
            targets.push(nanp(&p, "targets")?);
        }
        if targets.is_empty() {
            targets.push(source.clone());
        }
        Ok(Self { email, password: secret(password), source, targets, base: fixed_base(API) })
    }
}

pub(crate) fn parse(url: &str) -> Result<Box<dyn Notifier>, ParseError> {
    Ok(Box::new(Voipms::from_url(url)?))
}

#[async_trait]
impl Notifier for Voipms {
    fn service(&self) -> &'static ServiceInfo {
        &INFO
    }

    fn redacted_url(&self) -> String {
        let (user, domain) = self.email.split_once('@').unwrap_or((&self.email, ""));
        format!("voipms://{MASK}:{}@{domain}/{}/{}", enc(user), self.source, self.targets.join("/"))
    }

    fn target_hosts(&self) -> Vec<String> {
        vec![display_host(&self.base)]
    }

    async fn send(&self, transport: &Transport, message: &Message) -> Outcome {
        let body = sms_body(message, INFO.max_body_len);
        let pw = expose(&self.password);
        let mut outcomes = Vec::new();
        for target in &self.targets {
            let mut url = self.base.clone();
            // The VoIP.ms REST API only accepts credentials as query parameters.
            url.query_pairs_mut()
                .append_pair("api_username", &self.email)
                .append_pair("api_password", pw)
                .append_pair("did", &self.source)
                .append_pair("message", &body)
                .append_pair("method", "sendSMS")
                .append_pair("dst", target);
            let req = HttpRequest::new(reqwest::Method::GET, url)
                .secret(pw)
                .secret(&form_encoded(pw))
                .fixed(is_host(&self.base, HOST));
            outcomes.push(
                send_checked(transport, req, &[200], |v| {
                    if v.get("status").and_then(|s| s.as_str()) == Some("success") {
                        Ok(None)
                    } else {
                        Err("VoIP.ms reported failure".into())
                    }
                })
                .await,
            );
        }
        combine(outcomes)
    }
}
