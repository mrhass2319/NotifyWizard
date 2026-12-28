//! RingCentral SMS (OAuth password or JWT-bearer grant). Ported from Apprise
//! `ringcentral.py` (login per send; MMS attachments are not supported).

use async_trait::async_trait;
use secrecy::SecretString;
use serde_json::{json, Value};
use url::Url;

use super::common::opaque;
use crate::format::merged;
use crate::services::*;
use crate::transport::{rejected, HttpRequest};
use crate::url::{join, AppriseUrl};
use crate::{BodyFormat, Message, Transport};

pub(crate) static INFO: ServiceInfo = ServiceInfo {
    id: "ringcentral",
    name: "RingCentral",
    schemas: &["ringc"],
    docs_url: "https://appriseit.com/services/ringcentral/",
    tier: 2,
    supports_markdown: false,
    supports_html: false,
    max_body_len: Some(160),
    example: "ringc://{from_phone}:{token}@{client_id}/{secret}/{targets}",
};

pub(crate) struct RingCentral {
    client_id: String,
    client_secret: SecretString,
    token: SecretString,
    jwt: bool,
    sandbox: bool,
    source: String,
    targets: Vec<String>,
    pub(crate) base: Url,
}

/// Apprise `is_phone_no`: digits plus `+()-.` separators, 10-14 digits.
fn phone(s: &str) -> Option<String> {
    if s.is_empty() || !s.chars().all(|c| c.is_ascii_digit() || matches!(c, '+' | '(' | ')' | '-' | '.')) {
        return None;
    }
    let digits: String = s.chars().filter(char::is_ascii_digit).collect();
    (10..=14).contains(&digits.len()).then_some(digits)
}

impl RingCentral {
    pub(crate) fn from_url(url: &str) -> Result<Self, ParseError> {
        let u = AppriseUrl::parse(url)?;
        let mut path = u.path.clone();
        let client_id = token(Some(&u.host), "client_id", 1..=128, alnum_dash)?;
        let mut secret_seg = if path.is_empty() { None } else { Some(path.remove(0)) };
        let (mut source, mut tok) = if u.password.is_some() {
            (u.user.clone(), u.password.clone())
        } else {
            (if path.is_empty() { None } else { Some(path.remove(0)) }, u.user.clone())
        };
        if let Some(t) = u.get("token") {
            tok = Some(t.to_string());
        }
        if let Some(s) = u.get("secret") {
            secret_seg = Some(s.to_string());
        }
        if let Some(s) = u.get_any(&["source", "from"]) {
            source = Some(s.to_string());
        }
        let client_secret = token(secret_seg.as_deref(), "secret", 1..=128, alnum_dash)?;
        let tok = opaque(tok.as_deref(), "token")?;
        let jwt = match u.get("mode").map(str::to_ascii_lowercase).as_deref() {
            None => tok.len() > 60,
            Some(m) if !m.is_empty() && "basic".starts_with(m) => false,
            Some(m) if !m.is_empty() && "jwt".starts_with(m) => true,
            Some(_) => return Err(invalid("mode", "expected basic or jwt")),
        };
        if jwt && !tok.chars().all(|c| c.is_ascii_alphanumeric() || "._-".contains(c)) {
            return Err(invalid("token", "invalid JWT"));
        }
        let sandbox = match u.get("env").map(|e| e.trim().to_ascii_lowercase()).as_deref() {
            None => false,
            Some(e) if !e.is_empty() && "prod".starts_with(e) => false,
            Some(e) if !e.is_empty() && "sandbox".starts_with(e) => true,
            Some(_) => return Err(invalid("env", "expected prod or sandbox")),
        };
        let source = phone(source.as_deref().unwrap_or_default()).ok_or_else(|| invalid("from", "invalid phone"))?;
        let mut targets = Vec::new();
        for t in path.into_iter().chain(u.get_list("to")) {
            targets.push(phone(&t).ok_or_else(|| invalid("target", "invalid phone"))?);
        }
        let host = if sandbox { "platform.devtest.ringcentral.com" } else { "platform.ringcentral.com" };
        Ok(Self {
            client_id,
            client_secret: secret(client_secret),
            token: secret(tok),
            jwt,
            sandbox,
            source,
            targets,
            base: fixed_base(&format!("https://{host}/")),
        })
    }

    fn fixed(&self) -> bool {
        is_host(&self.base, "platform.ringcentral.com") || is_host(&self.base, "platform.devtest.ringcentral.com")
    }

    async fn login(&self, transport: &Transport) -> Result<String, Outcome> {
        let tok = expose(&self.token);
        let form: Vec<(String, String)> = if self.jwt {
            vec![
                ("grant_type".into(), "urn:ietf:params:oauth:grant-type:jwt-bearer".into()),
                ("assertion".into(), tok.to_string()),
            ]
        } else {
            vec![
                ("grant_type".into(), "password".into()),
                ("username".into(), format!("+{}", self.source)),
                ("password".into(), tok.to_string()),
                ("access_token_ttl".into(), "3600".into()),
                ("refresh_token_ttl".into(), "604800".into()),
            ]
        };
        let req = HttpRequest::post(join(&self.base, &["restapi", "oauth", "token"]))
            .form(form)
            .basic(&self.client_id, Some(expose(&self.client_secret)))
            .fixed(self.fixed())
            .secret(tok);
        let resp = transport.execute(req).await?;
        if !resp.ok() {
            return Err(resp.outcome(None));
        }
        match resp.json().as_ref().and_then(|v| v.get("access_token")).and_then(Value::as_str) {
            Some(t) if !t.is_empty() => Ok(t.to_string()),
            _ => Err(rejected("RingCentral authentication returned no access token")),
        }
    }
}

pub(crate) fn parse(url: &str) -> Result<Box<dyn Notifier>, ParseError> {
    Ok(Box::new(RingCentral::from_url(url)?))
}

#[async_trait]
impl Notifier for RingCentral {
    fn service(&self) -> &'static ServiceInfo {
        &INFO
    }

    fn redacted_url(&self) -> String {
        format!(
            "ringc://{}:{MASK}@{}/{MASK}/{}?mode={}&env={}",
            self.source,
            self.client_id,
            self.targets.join("/"),
            if self.jwt { "jwt" } else { "basic" },
            if self.sandbox { "sandbox" } else { "prod" }
        )
    }

    fn target_hosts(&self) -> Vec<String> {
        vec![display_host(&self.base)]
    }

    async fn send(&self, transport: &Transport, message: &Message) -> Outcome {
        let access = match self.login(transport).await {
            Ok(t) => t,
            Err(o) => return o,
        };
        let text = merged(message, BodyFormat::Text, INFO.max_body_len);
        let url = join(&self.base, &["restapi", "v1.0", "account", "~", "extension", "~", "sms"]);
        let targets = if self.targets.is_empty() { std::slice::from_ref(&self.source) } else { &self.targets[..] };
        let mut outcomes = Vec::new();
        for target in targets {
            let payload = json!({
                "from": { "phoneNumber": format!("+{}", self.source) },
                "to": [{ "phoneNumber": format!("+{target}") }],
                "text": text,
            });
            let req = HttpRequest::post(url.clone()).json(payload).bearer(&access).fixed(self.fixed());
            outcomes.push(transport.send(req, |v| json_str(v, "id")).await);
        }
        let _ = transport
            .execute(
                HttpRequest::post(join(&self.base, &["restapi", "oauth", "revoke"]))
                    .form(vec![("token".to_string(), access.clone())])
                    .basic(&self.client_id, Some(expose(&self.client_secret)))
                    .fixed(self.fixed())
                    .secret(&access),
            )
            .await;
        combine(outcomes)
    }
}
