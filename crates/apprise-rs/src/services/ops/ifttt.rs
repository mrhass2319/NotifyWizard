//! IFTTT Webhooks. Ported from Apprise `ifttt.py`.

use async_trait::async_trait;
use secrecy::SecretString;
use serde_json::{json, Map, Value};
use url::Url;

use super::super::*;
use super::common::secret_token;
use crate::format::{body_as, title_text};
use crate::transport::HttpRequest;
use crate::url::{enc, join, AppriseUrl};
use crate::{BodyFormat, Message, Transport};

pub(crate) static INFO: ServiceInfo = ServiceInfo {
    id: "ifttt",
    name: "IFTTT",
    schemas: &["ifttt"],
    docs_url: "https://appriseit.com/services/ifttt/",
    tier: 2,
    supports_markdown: false,
    supports_html: false,
    max_body_len: None,
    example: "ifttt://{webhook_id}/{event}",
};

const API: &str = "https://maker.ifttt.com/";
const HOST: &str = "maker.ifttt.com";

pub(crate) struct Ifttt {
    webhook_id: SecretString,
    events: Vec<String>,
    add: Vec<(String, String)>,
    del: Vec<String>,
    pub(crate) base: Url,
}

fn ident(v: &str, field: &'static str) -> Result<String, ParseError> {
    token(Some(v), field, 1..=128, alnum_dash)
}

impl Ifttt {
    pub(crate) fn from_url(url: &str) -> Result<Self, ParseError> {
        let u = AppriseUrl::parse(url)?;
        let (id, first_event) = match &u.user {
            Some(user) => (user.clone(), Some(u.host.clone())),
            None => (u.host.clone(), None),
        };
        let id = secret_token(Some(&id), "webhook_id", 1..=256)?;
        let mut events = Vec::new();
        for e in first_event.into_iter().filter(|e| !e.is_empty()).chain(u.path.iter().cloned()).chain(u.get_list("to"))
        {
            events.push(ident(&e, "event")?);
        }
        if events.is_empty() {
            return Err(ParseError::Missing("event"));
        }
        let mut add = Vec::new();
        for (k, v) in &u.headers {
            if k.is_empty() || k.chars().any(char::is_control) || v.chars().any(char::is_control) {
                return Err(invalid("add_tokens", "unexpected format"));
            }
            add.push((k.to_lowercase(), v.clone()));
        }
        let del = u.params.iter().map(|(k, _)| k.to_lowercase()).collect();
        Ok(Self { webhook_id: secret(id), events, add, del, base: fixed_base(API) })
    }
}

pub(crate) fn parse(url: &str) -> Result<Box<dyn Notifier>, ParseError> {
    Ok(Box::new(Ifttt::from_url(url)?))
}

pub(crate) fn parse_native(url: &str) -> Option<Result<Box<dyn Notifier>, ParseError>> {
    let (scheme, rest) = url.split_once("://")?;
    if !scheme.eq_ignore_ascii_case("https") && !scheme.eq_ignore_ascii_case("http") {
        return None;
    }
    let (main, query) = rest.split_once('?').map_or((rest, None), |(m, q)| (m, Some(q)));
    let mut parts = main.trim_end_matches('/').split('/');
    if !parts.next()?.eq_ignore_ascii_case(HOST) || parts.next()? != "use" {
        return None;
    }
    let id = parts.next()?;
    let events: Vec<&str> = parts.collect();
    if ident(id, "webhook_id").is_err() || events.iter().any(|e| ident(e, "event").is_err()) {
        return None;
    }
    let target = if events.is_empty() { id.to_string() } else { format!("{id}@{}", events.join("/")) };
    let q = query.map(|q| format!("?{q}")).unwrap_or_default();
    Some(parse(&format!("ifttt://{target}{q}")))
}

#[async_trait]
impl Notifier for Ifttt {
    fn service(&self) -> &'static ServiceInfo {
        &INFO
    }

    fn redacted_url(&self) -> String {
        let mut q: Vec<String> = self.add.iter().map(|(k, v)| format!("+{}={}", enc(k), enc(v))).collect();
        q.extend(self.del.iter().map(|k| format!("-{}", enc(k))));
        let q = if q.is_empty() { String::new() } else { format!("?{}", q.join("&")) };
        format!("ifttt://{MASK}@{}/{q}", self.events.join("/"))
    }

    fn target_hosts(&self) -> Vec<String> {
        vec![display_host(&self.base)]
    }

    async fn send(&self, transport: &Transport, message: &Message) -> Outcome {
        let mut payload = Map::new();
        payload.insert("value1".into(), json!(title_text(message)));
        payload.insert("value2".into(), json!(body_as(message, BodyFormat::Text, None)));
        payload.insert("value3".into(), json!(type_str(message.notify_type)));
        for (k, v) in &self.add {
            payload.insert(k.clone(), json!(v));
        }
        for k in &self.del {
            payload.remove(k);
        }
        let payload = Value::Object(payload);
        let id = expose(&self.webhook_id);
        let mut out = Vec::new();
        for event in &self.events {
            let url = join(&self.base, &["trigger", event, "with", "key", id]);
            let req = HttpRequest::post(url).json(payload.clone()).fixed(is_host(&self.base, HOST)).secret(id);
            out.push(transport.send(req, |_| None).await);
        }
        combine(out)
    }
}
