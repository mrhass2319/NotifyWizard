//! SerwerSMS.pl. Ported from Apprise `serwersms.py`.

use async_trait::async_trait;
use secrecy::SecretString;
use serde_json::{json, Value};
use url::Url;

use super::common::{send_checked, sms_body};
use super::phone;
use crate::services::{combine, display_host, expose, fixed_base, invalid, is_host, secret, MASK};
use crate::transport::HttpRequest;
use crate::url::{enc, AppriseUrl};
use crate::{Message, Notifier, Outcome, ParseError, ServiceInfo, Transport};

pub(crate) static INFO: ServiceInfo = ServiceInfo {
    id: "serwersms",
    name: "SerwerSMS",
    schemas: &["serwersms"],
    docs_url: "https://appriseit.com/services/serwersms/",
    tier: 2,
    supports_markdown: false,
    supports_html: false,
    max_body_len: Some(160),
    example: "serwersms://{user}:{password}@{sender}/{phone}",
};

const API: &str = "https://api2.serwersms.pl/messages/send_sms";
const HOST: &str = "api2.serwersms.pl";

fn sender_ok(s: &str) -> bool {
    let mut chars = s.chars();
    chars.next().is_some_and(|c| c.is_ascii_alphanumeric())
        && s.len() <= 11
        && chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, ' ' | '_' | '-'))
}

pub(crate) struct SerwerSms {
    user: String,
    password: SecretString,
    sender: String,
    phones: Vec<String>,
    groups: Vec<String>,
    pub(crate) base: Url,
}

impl SerwerSms {
    pub(crate) fn from_url(url: &str) -> Result<Self, ParseError> {
        let u = AppriseUrl::parse(url)?;
        let user = u.user.clone().filter(|s| !s.trim().is_empty()).ok_or(ParseError::Missing("user"))?;
        let password = u.password.clone().filter(|s| !s.is_empty()).ok_or(ParseError::Missing("password"))?;
        if user.chars().chain(password.chars()).any(char::is_control) {
            return Err(invalid("user", "credentials contain control characters"));
        }
        let sender = u.get_any(&["sender", "from"]).map(str::to_string).unwrap_or_else(|| u.host.clone());
        let sender = sender.trim().to_string();
        if sender.is_empty() {
            return Err(ParseError::Missing("sender"));
        }
        if !sender_ok(&sender) {
            return Err(invalid("sender", "expected 1-11 letters, digits, spaces, _ or -"));
        }
        let (mut phones, mut groups) = (Vec::new(), Vec::new());
        for t in u.path.iter().cloned().chain(u.get_list("to")) {
            let t = t.trim();
            if let Some(g) = t.strip_prefix('#').filter(|g| !g.is_empty() && g.chars().all(|c| c.is_ascii_digit())) {
                groups.push(g.to_string());
            } else {
                phones.push(phone::require(Some(t), 10, "targets")?.e164());
            }
        }
        if phones.is_empty() && groups.is_empty() {
            return Err(ParseError::Missing("targets"));
        }
        Ok(Self { user, password: secret(password), sender, phones, groups, base: fixed_base(API) })
    }
}

pub(crate) fn parse(url: &str) -> Result<Box<dyn Notifier>, ParseError> {
    Ok(Box::new(SerwerSms::from_url(url)?))
}

#[async_trait]
impl Notifier for SerwerSms {
    fn service(&self) -> &'static ServiceInfo {
        &INFO
    }

    fn redacted_url(&self) -> String {
        let targets: Vec<String> =
            self.phones.iter().cloned().chain(self.groups.iter().map(|g| format!("%23{g}"))).collect();
        format!("serwersms://{}:{MASK}@{}/{}", enc(&self.user), enc(&self.sender), targets.join("/"))
    }

    fn target_hosts(&self) -> Vec<String> {
        vec![display_host(&self.base)]
    }

    async fn send(&self, transport: &Transport, message: &Message) -> Outcome {
        let body = sms_body(message, INFO.max_body_len);
        let calls = self.phones.iter().map(|p| ("phone", p)).chain(self.groups.iter().map(|g| ("group_id", g)));
        let mut outcomes = Vec::new();
        for (key, value) in calls {
            let mut payload = json!({
                "username": self.user,
                "password": expose(&self.password),
                "text": body,
                "sender": self.sender,
            });
            payload[key] = json!(value);
            let req = HttpRequest::post(self.base.clone())
                .secret(expose(&self.password))
                .fixed(is_host(&self.base, HOST))
                .json(payload);
            outcomes.push(
                send_checked(transport, req, &[200], |v| {
                    let ok = match v.get("success") {
                        Some(Value::Bool(b)) => *b,
                        Some(Value::Number(n)) => n.as_f64().is_some_and(|n| n != 0.0),
                        Some(Value::String(s)) => !s.is_empty(),
                        Some(Value::Array(a)) => !a.is_empty(),
                        Some(Value::Object(o)) => !o.is_empty(),
                        _ => false,
                    };
                    if ok {
                        Ok(None)
                    } else {
                        Err("SerwerSMS reported failure".into())
                    }
                })
                .await,
            );
        }
        combine(outcomes)
    }
}
