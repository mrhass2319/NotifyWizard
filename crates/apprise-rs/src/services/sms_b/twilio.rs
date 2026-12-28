//! Twilio (SMS, WhatsApp and voice calls). Ported from Apprise `twilio.py`.

use async_trait::async_trait;
use secrecy::SecretString;
use url::Url;

use super::common::{send_checked, sms_body};
use super::phone;
use super::sinch::source_number;
use crate::format::{body_as, escape_html, title_text, truncate};
use crate::services::{combine, display_host, expose, fixed_base, invalid, is_host, json_str, secret, token, MASK};
use crate::transport::HttpRequest;
use crate::url::{join, AppriseUrl};
use crate::{BodyFormat, Message, Notifier, Outcome, ParseError, ServiceInfo, Transport};

pub(crate) static INFO: ServiceInfo = ServiceInfo {
    id: "twilio",
    name: "Twilio",
    schemas: &["twilio"],
    docs_url: "https://appriseit.com/services/twilio/",
    tier: 2,
    supports_markdown: false,
    supports_html: false,
    max_body_len: Some(160),
    example: "twilio://{account_sid}:{auth_token}@{from_phone}/{phone}",
};

const API: &str = "https://api.twilio.com/2010-04-01/Accounts/";
const HOST: &str = "api.twilio.com";
const CALL_MAXLEN: usize = 4000;

/// Split an optional `mode:` prefix; any mode starting with `w` is WhatsApp.
fn split_mode(s: &str) -> (Option<bool>, &str) {
    match s.split_once(':') {
        Some((mode, rest)) => (Some(mode.trim().to_ascii_lowercase().starts_with('w')), rest.trim()),
        None => (None, s.trim()),
    }
}

/// Escape the `mode:` colon in the authority host so `w:15551234567` is not
/// read as host:port.
fn escape_host_mode(url: &str) -> String {
    let Some((schema, rest)) = url.split_once("://") else { return url.to_string() };
    let end = rest.find(['/', '?']).unwrap_or(rest.len());
    let (authority, tail) = rest.split_at(end);
    let (userinfo, host) = match authority.rfind('@') {
        Some(i) => authority.split_at(i + 1),
        None => ("", authority),
    };
    match host.split_once(':') {
        Some((mode, num)) if !mode.is_empty() && !mode.chars().all(|c| c.is_ascii_digit()) => {
            format!("{schema}://{userinfo}{mode}%3A{num}{tail}")
        }
        _ => url.to_string(),
    }
}

pub(crate) struct Twilio {
    sid: SecretString,
    token: SecretString,
    apikey: Option<SecretString>,
    source: String,
    whatsapp_default: bool,
    targets: Vec<(bool, String)>,
    call: bool,
    pub(crate) base: Url,
}

impl Twilio {
    pub(crate) fn from_url(url: &str) -> Result<Self, ParseError> {
        let u = AppriseUrl::parse(&escape_host_mode(url))?;
        let sid = u.get("sid").map(str::to_string).or_else(|| u.user.clone());
        let sid = token(sid.as_deref(), "account_sid", 3..=64, |c| c.is_ascii_alphanumeric())?;
        if !sid[..2].eq_ignore_ascii_case("AC") || !sid[2..].chars().all(|c| c.is_ascii_hexdigit()) {
            return Err(invalid("account_sid", "expected AC followed by hex digits"));
        }
        let tok = u.get("token").map(str::to_string).or_else(|| u.password.clone());
        let tok = token(tok.as_deref(), "auth_token", 1..=128, |c| c.is_ascii_alphanumeric())?;
        let apikey = match u.get("apikey").map(str::trim) {
            None => None,
            Some(k) if k.len() > 2 && k.starts_with("SK") && k[2..].chars().all(|c| c.is_ascii_hexdigit()) => {
                Some(secret(k.to_string()))
            }
            Some(_) => return Err(invalid("apikey", "expected SK followed by hex digits")),
        };
        let call = match u.get("method").map(|m| m.trim().to_ascii_lowercase()) {
            None => false,
            Some(m) if !m.is_empty() && "sms".starts_with(&m) => false,
            Some(m) if !m.is_empty() && "call".starts_with(&m) => true,
            Some(_) => return Err(invalid("method", "expected sms or call")),
        };
        let src = u.get_any(&["source", "from"]).map(str::to_string).unwrap_or_else(|| u.host.clone());
        let (mode, number) = split_mode(&src);
        let whatsapp_default = mode.unwrap_or(false);
        if call && whatsapp_default {
            return Err(invalid("from_phone", "WhatsApp cannot be used with method=call"));
        }
        let (source, short) = source_number(Some(number))?;
        let mut targets = Vec::new();
        for entry in u.path.iter().cloned().chain(u.get_list("to")) {
            let (mode, number) = split_mode(&entry);
            let whatsapp = mode.unwrap_or(whatsapp_default);
            let p = phone::require(Some(number), 10, "target phone")?;
            if whatsapp && (short || call) {
                return Err(invalid("targets", "WhatsApp targets need a full source number and method=sms"));
            }
            targets.push((whatsapp, p.e164()));
        }
        if targets.is_empty() {
            if short || call {
                return Err(ParseError::Missing("targets"));
            }
            targets.push((whatsapp_default, source.clone()));
        }
        Ok(Self {
            sid: secret(sid),
            token: secret(tok),
            apikey,
            source,
            whatsapp_default,
            targets,
            call,
            base: fixed_base(API),
        })
    }

    fn payload_body(&self, message: &Message) -> (&'static str, String) {
        if !self.call {
            return ("Body", sms_body(message, INFO.max_body_len));
        }
        let body = body_as(message, BodyFormat::Text, Some(CALL_MAXLEN));
        if body.trim_start().starts_with('<') {
            return ("Twiml", body);
        }
        let says: String = [truncate(&title_text(message), 250), body]
            .iter()
            .filter(|t| !t.is_empty())
            .map(|t| format!("<Say>{}</Say>", escape_html(t)))
            .collect();
        ("Twiml", format!("<Response>{says}</Response>"))
    }
}

pub(crate) fn parse(url: &str) -> Result<Box<dyn Notifier>, ParseError> {
    Ok(Box::new(Twilio::from_url(url)?))
}

#[async_trait]
impl Notifier for Twilio {
    fn service(&self) -> &'static ServiceInfo {
        &INFO
    }

    fn redacted_url(&self) -> String {
        let targets: Vec<String> =
            self.targets.iter().map(|(w, t)| if *w { format!("w:{t}") } else { t.clone() }).collect();
        let src = if self.whatsapp_default { format!("w%3A{}", self.source) } else { self.source.clone() };
        let mut q = format!("method={}", if self.call { "call" } else { "sms" });
        if self.apikey.is_some() {
            q.push_str(&format!("&apikey={MASK}"));
        }
        format!("twilio://{MASK}:{MASK}@{src}/{}?{q}", targets.join("/"))
    }

    fn target_hosts(&self) -> Vec<String> {
        vec![display_host(&self.base)]
    }

    async fn send(&self, transport: &Transport, message: &Message) -> Outcome {
        let (key, content) = self.payload_body(message);
        let endpoint = if self.call { "Calls.json" } else { "Messages.json" };
        let url = join(&self.base, &[expose(&self.sid), endpoint]);
        let user = self.apikey.as_ref().map(expose).unwrap_or(expose(&self.sid));
        let mut outcomes = Vec::new();
        for (whatsapp, target) in &self.targets {
            let (from, to) = if *whatsapp {
                (format!("whatsapp:{}", self.source), format!("whatsapp:{target}"))
            } else {
                (self.source.clone(), target.clone())
            };
            let form = vec![(key.to_string(), content.clone()), ("From".into(), from), ("To".into(), to)];
            let req = HttpRequest::post(url.clone())
                .header("Accept", "application/json")
                .basic(user, Some(expose(&self.token)))
                .secret(expose(&self.sid))
                .secret(user)
                .fixed(is_host(&self.base, HOST))
                .form(form);
            outcomes.push(send_checked(transport, req, &[200, 201], |v| Ok(json_str(v, "sid"))).await);
        }
        combine(outcomes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn host_mode_is_escaped() {
        assert_eq!(escape_host_mode("twilio://a:b@w:15551234567/x"), "twilio://a:b@w%3A15551234567/x");
        assert_eq!(escape_host_mode("twilio://a:b@15551234567/x"), "twilio://a:b@15551234567/x");
    }
}
