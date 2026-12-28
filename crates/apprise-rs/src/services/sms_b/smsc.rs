//! SMSC (smsc.ru). Ported from Apprise `smsc.py`.

use async_trait::async_trait;
use secrecy::SecretString;
use url::Url;

use super::common::{bool_arg, send_checked, sms_body, text_arg};
use super::phone;
use crate::services::{display_host, expose, fixed_base, invalid, is_host, secret, token, token_char, MASK};
use crate::transport::HttpRequest;
use crate::url::{enc, AppriseUrl};
use crate::{Message, Notifier, Outcome, ParseError, ServiceInfo, Transport};

pub(crate) static INFO: ServiceInfo = ServiceInfo {
    id: "smsc",
    name: "SMSC",
    schemas: &["smsc"],
    docs_url: "https://appriseit.com/services/smsc/",
    tier: 2,
    supports_markdown: false,
    supports_html: false,
    max_body_len: Some(160),
    example: "smsc://{user}:{password}@{phone}",
};

const API: &str = "https://smsc.ru/sys/send.php";
const HOST: &str = "smsc.ru";

pub(crate) struct Smsc {
    login: String,
    password: SecretString,
    targets: Vec<String>,
    sender: Option<String>,
    translit: bool,
    pub(crate) base: Url,
}

impl Smsc {
    pub(crate) fn from_url(url: &str) -> Result<Self, ParseError> {
        let u = AppriseUrl::parse(url)?;
        let login = token(u.user.as_deref(), "user", 1..=128, token_char)?;
        let password = u.password.clone().filter(|p| !p.is_empty()).ok_or(ParseError::Missing("password"))?;
        if password.chars().any(char::is_control) {
            return Err(invalid("password", "contains control characters"));
        }
        let host = (!u.host.is_empty()).then(|| u.host.clone());
        let targets: Vec<String> =
            phone::list(host.into_iter().chain(u.path.iter().cloned()).chain(u.get_list("to")), 10)?
                .iter()
                .map(|p| p.full.clone())
                .collect();
        if targets.is_empty() {
            return Err(ParseError::Missing("targets"));
        }
        Ok(Self {
            login,
            password: secret(password),
            targets,
            sender: text_arg(u.get_any(&["sender", "from"]), "sender", 11)?,
            translit: bool_arg(&u, "translit", false)?,
            base: fixed_base(API),
        })
    }
}

pub(crate) fn parse(url: &str) -> Result<Box<dyn Notifier>, ParseError> {
    Ok(Box::new(Smsc::from_url(url)?))
}

#[async_trait]
impl Notifier for Smsc {
    fn service(&self) -> &'static ServiceInfo {
        &INFO
    }

    fn redacted_url(&self) -> String {
        let mut q = format!("translit={}", if self.translit { "yes" } else { "no" });
        if let Some(s) = &self.sender {
            q.push_str(&format!("&sender={}", enc(s)));
        }
        format!("smsc://{}:{MASK}@{}?{q}", enc(&self.login), self.targets.join("/"))
    }

    fn target_hosts(&self) -> Vec<String> {
        vec![display_host(&self.base)]
    }

    async fn send(&self, transport: &Transport, message: &Message) -> Outcome {
        let mut form = vec![
            ("login".to_string(), self.login.clone()),
            ("psw".to_string(), expose(&self.password).to_string()),
            ("phones".to_string(), self.targets.join(",")),
            ("fmt".to_string(), "3".to_string()),
        ];
        if let Some(s) = &self.sender {
            form.push(("sender".into(), s.clone()));
        }
        if self.translit {
            form.push(("translit".into(), "1".into()));
        }
        form.push(("mes".into(), sms_body(message, INFO.max_body_len)));
        let req = HttpRequest::post(self.base.clone())
            .secret(expose(&self.password))
            .fixed(is_host(&self.base, HOST))
            .form(form);
        send_checked(transport, req, &[200], |v| match v.get("error_code") {
            Some(code) => Err(format!("SMSC error code {code}")),
            None => Ok(v.get("id").map(|i| i.to_string().trim_matches('"').to_string())),
        })
        .await
    }
}
