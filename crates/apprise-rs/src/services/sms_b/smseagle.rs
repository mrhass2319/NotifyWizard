//! SMSEagle (self-hosted SMS gateway). Ported from Apprise `smseagle.py`.

use async_trait::async_trait;
use secrecy::SecretString;
use serde_json::{json, Value};
use url::Url;

use super::common::{ascii_marker, bool_arg, send_checked, sms_body};
use super::phone;
use crate::services::{combine, display_host, expose, invalid, secret, token, token_char, MASK};
use crate::transport::HttpRequest;
use crate::url::{join, AppriseUrl};
use crate::{Message, Notifier, Outcome, ParseError, ServiceInfo, Transport};

pub(crate) static INFO: ServiceInfo = ServiceInfo {
    id: "smseagle",
    name: "SMSEagle",
    schemas: &["smseagle", "smseagles"],
    docs_url: "https://appriseit.com/services/smseagle/",
    tier: 2,
    supports_markdown: false,
    supports_html: false,
    max_body_len: Some(1200),
    example: "smseagles://{token}@{host}/{phone}",
};

const BATCH: usize = 10;

fn name_ok(s: &str) -> bool {
    !s.is_empty() && s.len() <= 128 && s.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
}

pub(crate) struct SmsEagle {
    token: SecretString,
    phones: Vec<String>,
    groups: Vec<String>,
    contacts: Vec<String>,
    priority: u8,
    batch: bool,
    status: bool,
    flash: bool,
    test: bool,
    secure: bool,
    pub(crate) base: Url,
}

impl SmsEagle {
    pub(crate) fn from_url(url: &str) -> Result<Self, ParseError> {
        let u = AppriseUrl::parse(url)?;
        let secure = u.schema == "smseagles";
        let tok = match u.get("token") {
            Some(t) => Some(t.to_string()),
            None if u.password.is_none() => u.user.clone(),
            None => None,
        };
        let tok = token(tok.as_deref(), "token", 1..=256, token_char)?;
        let priority = match u.get("priority").map(|p| p.trim().to_ascii_lowercase()) {
            None => 0,
            Some(p) => match p.as_str() {
                "0" | "n" | "no" | "nor" | "norm" | "norma" | "normal" => 0,
                "1" | "+" | "h" | "hi" | "hig" | "high" => 1,
                _ => return Err(invalid("priority", "expected normal or high")),
            },
        };
        let (mut phones, mut groups, mut contacts) = (Vec::new(), Vec::new(), Vec::new());
        for t in u.path.iter().cloned().chain(u.get_list("to")) {
            let t = t.trim();
            if let Some(p) = phone::parse(t, 9) {
                phones.push(p.as_written());
            } else if let Some(g) = t.strip_prefix('#').filter(|g| name_ok(g)) {
                groups.push(g.to_string());
            } else if let Some(c) = Some(t.strip_prefix('@').unwrap_or(t)).filter(|c| name_ok(c)) {
                contacts.push(c.to_string());
            } else {
                return Err(invalid("targets", format!("`{t}` is not a phone number, #group or @contact")));
            }
        }
        if phones.is_empty() && groups.is_empty() && contacts.is_empty() {
            return Err(ParseError::Missing("targets"));
        }
        let base = join(&u.base_url(secure, &[])?, &["jsonrpc", "sms"]);
        Ok(Self {
            token: secret(tok),
            phones,
            groups,
            contacts,
            priority,
            batch: bool_arg(&u, "batch", false)?,
            status: bool_arg(&u, "status", false)?,
            flash: bool_arg(&u, "flash", false)?,
            test: bool_arg(&u, "test", false)?,
            secure,
            base,
        })
    }
}

pub(crate) fn parse(url: &str) -> Result<Box<dyn Notifier>, ParseError> {
    Ok(Box::new(SmsEagle::from_url(url)?))
}

fn result_ok(v: &Value) -> Result<Option<String>, String> {
    let ok = |e: &Value| e.get("status").and_then(Value::as_str) == Some("ok");
    match v.get("result") {
        Some(r @ Value::Object(_)) if ok(r) => Ok(None),
        Some(Value::Array(items)) if items.iter().all(ok) => Ok(None),
        _ => Err("SMSEagle reported failure".into()),
    }
}

#[async_trait]
impl Notifier for SmsEagle {
    fn service(&self) -> &'static ServiceInfo {
        &INFO
    }

    fn redacted_url(&self) -> String {
        let targets: Vec<String> = self
            .phones
            .iter()
            .cloned()
            .chain(self.groups.iter().map(|g| format!("#{g}")))
            .chain(self.contacts.iter().map(|c| format!("@{c}")))
            .collect();
        let yn = |b: bool| if b { "yes" } else { "no" };
        format!(
            "{}://{MASK}@{}/{}?priority={}&batch={}&status={}&flash={}&test={}",
            if self.secure { "smseagles" } else { "smseagle" },
            display_host(&self.base),
            targets.join("/"),
            if self.priority == 1 { "high" } else { "normal" },
            yn(self.batch),
            yn(self.status),
            yn(self.flash),
            yn(self.test)
        )
    }

    fn target_hosts(&self) -> Vec<String> {
        vec![display_host(&self.base)]
    }

    async fn send(&self, transport: &Transport, message: &Message) -> Outcome {
        let body = sms_body(message, INFO.max_body_len);
        let text = if self.status { format!("{} {body}", ascii_marker(message.notify_type)) } else { body };
        let size = if self.batch { BATCH } else { 1 };
        let mut outcomes = Vec::new();
        let categories: [(&str, &str, &Vec<String>); 3] = [
            ("sms.send_sms", "to", &self.phones),
            ("sms.send_togroup", "groupname", &self.groups),
            ("sms.send_tocontact", "contactname", &self.contacts),
        ];
        for (method, key, targets) in categories {
            for chunk in targets.chunks(size) {
                let mut params = json!({
                    "access_token": expose(&self.token),
                    "message": text,
                    "highpriority": self.priority,
                    "unicode": 1,
                    "message_type": "sms",
                    "responsetype": "extended",
                    "flash": u8::from(self.flash),
                    "test": u8::from(self.test),
                });
                params[key] = json!(chunk.join(","));
                let req = HttpRequest::post(self.base.clone())
                    .secret(expose(&self.token))
                    .json(json!({ "method": method, "params": params }));
                outcomes.push(send_checked(transport, req, &[200, 201], result_ok).await);
            }
        }
        combine(outcomes)
    }
}
