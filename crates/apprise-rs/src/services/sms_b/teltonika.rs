//! Teltonika RUTOS routers (self-hosted). Ported from Apprise `teltonika.py`.

use async_trait::async_trait;
use secrecy::SecretString;
use serde_json::{json, Value};
use url::Url;

use super::common::{send_checked, sms_body};
use super::phone;
use crate::services::{combine, display_host, expose, invalid, secret, MASK};
use crate::transport::{rejected, HttpRequest};
use crate::url::{enc, join, AppriseUrl};
use crate::{Message, Notifier, Outcome, ParseError, ServiceInfo, Transport};

pub(crate) static INFO: ServiceInfo = ServiceInfo {
    id: "teltonika",
    name: "Teltonika",
    schemas: &["teltonika", "teltonikas"],
    docs_url: "https://appriseit.com/services/teltonika/",
    tier: 2,
    supports_markdown: false,
    supports_html: false,
    max_body_len: Some(459),
    example: "teltonikas://{user}:{password}@{host}/{phone}",
};

fn modem_ok(s: &str) -> bool {
    s.len() <= 32
        && s.starts_with(|c: char| c.is_ascii_digit())
        && s.chars().all(|c| c.is_ascii_digit() || c == '.' || c == '-')
}

fn success(v: &Value) -> bool {
    v.get("success").and_then(Value::as_bool) == Some(true)
}

pub(crate) struct Teltonika {
    user: String,
    password: SecretString,
    targets: Vec<String>,
    modem: Option<String>,
    secure: bool,
    pub(crate) base: Url,
}

impl Teltonika {
    pub(crate) fn from_url(url: &str) -> Result<Self, ParseError> {
        let u = AppriseUrl::parse(url)?;
        let secure = u.schema == "teltonikas";
        let user = u.user.clone().filter(|s| !s.trim().is_empty()).ok_or(ParseError::Missing("user"))?;
        let password = u.password.clone().filter(|s| !s.is_empty()).ok_or(ParseError::Missing("password"))?;
        if user.chars().chain(password.chars()).any(char::is_control) {
            return Err(invalid("user", "credentials contain control characters"));
        }
        let modem = match u.get("modem").map(str::trim) {
            None => None,
            Some(m) if modem_ok(m) => Some(m.to_string()),
            Some(_) => return Err(invalid("modem", "expected a modem id such as 1-1 or 2-1")),
        };
        let targets: Vec<String> =
            phone::list(u.path.iter().cloned().chain(u.get_list("to")), 10)?.iter().map(|p| p.e164()).collect();
        if targets.is_empty() {
            return Err(ParseError::Missing("targets"));
        }
        let base = join(&u.base_url(secure, &[])?, &["api", ""]);
        Ok(Self { user, password: secret(password), targets, modem, secure, base })
    }

    async fn login(&self, transport: &Transport) -> Result<String, Outcome> {
        let pw = expose(&self.password);
        let req = HttpRequest::post(join(&self.base, &["login"]))
            .header("Accept", "application/json")
            .secret(pw)
            .json(json!({ "username": self.user, "password": pw }));
        let resp = transport.execute(req).await?;
        let v = resp.json().unwrap_or(Value::Null);
        if resp.status != 200 || !success(&v) {
            return Err(if resp.ok() { rejected("Teltonika login failed") } else { resp.outcome(None) });
        }
        v.pointer("/data/token")
            .and_then(Value::as_str)
            .filter(|t| !t.is_empty())
            .map(str::to_string)
            .ok_or_else(|| rejected("Teltonika login returned no session token"))
    }

    async fn find_modem(&self, transport: &Transport, token: &str) -> Result<String, Outcome> {
        let req = HttpRequest::new(reqwest::Method::GET, join(&self.base, &["modems", "status"]))
            .header("Accept", "application/json")
            .bearer(token);
        let resp = transport.execute(req).await?;
        let v = resp.json().unwrap_or(Value::Null);
        if resp.status != 200 || !success(&v) {
            return Err(if resp.ok() { rejected("Teltonika modem lookup failed") } else { resp.outcome(None) });
        }
        let id = |m: &Value| match m.get("id") {
            Some(Value::String(s)) if !s.is_empty() => Some(s.clone()),
            Some(Value::Number(n)) => Some(n.to_string()),
            _ => None,
        };
        let modems: Vec<&Value> = v
            .get("data")
            .and_then(Value::as_array)
            .map(|a| a.iter().filter(|m| id(m).is_some()).collect())
            .unwrap_or_default();
        modems
            .iter()
            .find(|m| m.get("primary").is_some_and(|p| p.as_bool() == Some(true) || p.as_i64() == Some(1)))
            .or_else(|| modems.first())
            .and_then(|m| id(m))
            .ok_or_else(|| rejected("Teltonika router reported no modem"))
    }
}

pub(crate) fn parse(url: &str) -> Result<Box<dyn Notifier>, ParseError> {
    Ok(Box::new(Teltonika::from_url(url)?))
}

#[async_trait]
impl Notifier for Teltonika {
    fn service(&self) -> &'static ServiceInfo {
        &INFO
    }

    fn redacted_url(&self) -> String {
        let q = self.modem.as_deref().map(|m| format!("?modem={m}")).unwrap_or_default();
        format!(
            "{}://{}:{MASK}@{}/{}{q}",
            if self.secure { "teltonikas" } else { "teltonika" },
            enc(&self.user),
            display_host(&self.base),
            self.targets.join("/")
        )
    }

    fn target_hosts(&self) -> Vec<String> {
        vec![display_host(&self.base)]
    }

    async fn send(&self, transport: &Transport, message: &Message) -> Outcome {
        let token = match self.login(transport).await {
            Ok(t) => t,
            Err(o) => return o,
        };
        let modem = match &self.modem {
            Some(m) => m.clone(),
            None => match self.find_modem(transport, &token).await {
                Ok(m) => m,
                Err(o) => return o,
            },
        };
        let body = sms_body(message, INFO.max_body_len);
        let url = join(&self.base, &["messages", "actions", "send"]);
        let mut outcomes = Vec::new();
        for target in &self.targets {
            let payload = json!({ "data": { "number": target, "message": body, "modem": modem } });
            let req = HttpRequest::post(url.clone()).header("Accept", "application/json").bearer(&token).json(payload);
            outcomes.push(
                send_checked(transport, req, &[200], |v| {
                    if success(v) {
                        Ok(None)
                    } else {
                        Err("Teltonika reported failure".into())
                    }
                })
                .await,
            );
        }
        combine(outcomes)
    }
}
