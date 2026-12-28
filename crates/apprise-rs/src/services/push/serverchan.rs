//! ServerChan (Turbo, SC3 and Max). Ported from Apprise `serverchan.py`.

use async_trait::async_trait;
use secrecy::SecretString;
use url::Url;

use super::common::*;
use crate::services::*;
use crate::transport::HttpRequest;
use crate::url::AppriseUrl;
use crate::{Message, Transport};

pub(crate) static INFO: ServiceInfo = ServiceInfo {
    id: "serverchan",
    name: "ServerChan",
    schemas: &["schan"],
    docs_url: "https://github.com/caronc/apprise/wiki/Notify_serverchan",
    tier: 2,
    supports_markdown: false,
    supports_html: false,
    max_body_len: None,
    example: "schan://{token}",
};

pub(crate) struct ServerChan {
    token: SecretString,
    pub(crate) url: Url,
    fixed: bool,
}

fn endpoint(tok: &str) -> Result<String, ParseError> {
    let digits = |s: &str, max: usize, nonzero: bool| {
        !s.is_empty() && s.len() <= max && s.chars().all(|c| c.is_ascii_digit()) && !(nonzero && s.starts_with('0'))
    };
    let lower = tok.to_ascii_lowercase();
    if let Some(rest) = lower.strip_prefix("scx-") {
        return match rest.split_once('-') {
            Some((uid, t)) if digits(uid, 20, true) && !t.is_empty() => {
                Ok(format!("https://{uid}.max.ft07.com/{tok}.send"))
            }
            _ => Err(invalid("token", "invalid ServerChan Max token")),
        };
    }
    if let Some(rest) = lower.strip_prefix("sctp") {
        let uid: String = rest.chars().take_while(char::is_ascii_digit).collect();
        let after = &rest[uid.len()..];
        return match after.strip_prefix('t') {
            Some(t) if digits(&uid, 63, false) && !t.is_empty() => {
                Ok(format!("https://{uid}.push.ft07.com/send/{tok}.send"))
            }
            _ => Err(invalid("token", "invalid ServerChan3 token")),
        };
    }
    Ok(format!("https://sctapi.ftqq.com/{tok}.send"))
}

impl ServerChan {
    pub(crate) fn from_url(url: &str) -> Result<Self, ParseError> {
        let u = AppriseUrl::parse(url)?;
        let tok = token(arg_or_host(&u, &["token"]), "token", 1..=256, |c| c.is_ascii_alphanumeric() || c == '-')?;
        let url = Url::parse(&endpoint(&tok)?).map_err(|e| ParseError::InvalidUrl(e.to_string()))?;
        Ok(Self { token: secret(tok), url, fixed: true })
    }
}

pub(crate) fn parse(url: &str) -> Result<Box<dyn Notifier>, ParseError> {
    Ok(Box::new(ServerChan::from_url(url)?))
}

#[async_trait]
impl Notifier for ServerChan {
    fn service(&self) -> &'static ServiceInfo {
        &INFO
    }

    fn redacted_url(&self) -> String {
        redacted("schan", &[MASK], &[])
    }

    fn target_hosts(&self) -> Vec<String> {
        vec![display_host(&self.url)]
    }

    async fn send(&self, transport: &Transport, message: &Message) -> Outcome {
        let form = vec![("title".to_string(), title(message, 250)), ("desp".into(), text(message, None))];
        let req = HttpRequest::post(self.url.clone()).form(form).fixed(self.fixed).secret(expose(&self.token));
        send_check(transport, req, |r| json_code(r, "code", &["0"]).map(|_| None)).await
    }
}
