//! NextMsg. Ported from Apprise `nextmsg.py`.

use async_trait::async_trait;
use secrecy::SecretString;
use serde_json::json;
use url::Url;

use super::super::*;
use crate::format::{body_as, title_text, truncate};
use crate::transport::HttpRequest;
use crate::url::AppriseUrl;
use crate::{BodyFormat, Message, Transport};

pub(crate) static INFO: ServiceInfo = ServiceInfo {
    id: "nextmsg",
    name: "NextMsg",
    schemas: &["nextmsg"],
    docs_url: "https://appriseit.com/services/nextmsg/",
    tier: 2,
    supports_markdown: true,
    supports_html: false,
    max_body_len: Some(640),
    example: "nextmsg://{apikey}/{channel}",
};

const API: &str = "https://api.nextmsg.app/v1/send";
const HOST: &str = "api.nextmsg.app";
const PREFIX: &str = "nextmsg_live_";

pub(crate) struct NextMsg {
    apikey: SecretString,
    channels: Vec<String>,
    pub(crate) base: Url,
}

fn key(v: &str) -> Result<String, ParseError> {
    let v = v.trim().to_ascii_lowercase();
    match v.strip_prefix(PREFIX) {
        Some(hex) if hex.len() == 48 && hex.chars().all(|c| c.is_ascii_hexdigit()) => Ok(v),
        _ if v.is_empty() => Err(ParseError::Missing("apikey")),
        _ => Err(invalid("apikey", "expected nextmsg_live_<48 hex>")),
    }
}

impl NextMsg {
    pub(crate) fn from_url(url: &str) -> Result<Self, ParseError> {
        let u = AppriseUrl::parse(url)?;
        let apikey = key(u.get("key").unwrap_or(&u.host))?;
        let mut channels = Vec::new();
        for c in u.path.iter().cloned().chain(u.get_list("channel")).chain(u.get_list("to")) {
            channels.push(token(Some(&c.to_ascii_lowercase()), "channel", 1..=32, alnum_dash)?);
        }
        Ok(Self { apikey: secret(apikey), channels, base: fixed_base(API) })
    }
}

pub(crate) fn parse(url: &str) -> Result<Box<dyn Notifier>, ParseError> {
    Ok(Box::new(NextMsg::from_url(url)?))
}

pub(crate) fn parse_native(url: &str) -> Option<Result<Box<dyn Notifier>, ParseError>> {
    let (scheme, rest) = url.split_once("://")?;
    if !scheme.eq_ignore_ascii_case("https") && !scheme.eq_ignore_ascii_case("http") {
        return None;
    }
    let rest = rest.split('#').next().unwrap_or_default();
    let (main, query) = rest.split_once('?').map_or((rest, None), |(m, q)| (m, Some(q)));
    let mut parts = main.trim_end_matches('/').split('/');
    if !parts.next()?.eq_ignore_ascii_case(HOST) || parts.next()? != "p" {
        return None;
    }
    let k = parts.next()?;
    if parts.next().is_some() || key(k).is_err() {
        return None;
    }
    let q = query.map(|q| format!("/?{q}")).unwrap_or_default();
    Some(parse(&format!("nextmsg://{k}{q}")))
}

fn escape_title(t: &str) -> String {
    let mut out = String::with_capacity(t.len());
    for c in t.chars() {
        if matches!(c, '*' | '~' | '`' | '\\') {
            out.push('\\');
        }
        out.push(c);
    }
    out
}

#[async_trait]
impl Notifier for NextMsg {
    fn service(&self) -> &'static ServiceInfo {
        &INFO
    }

    fn redacted_url(&self) -> String {
        format!("nextmsg://{MASK}/{}", self.channels.join("/"))
    }

    fn target_hosts(&self) -> Vec<String> {
        vec![display_host(&self.base)]
    }

    async fn send(&self, transport: &Transport, message: &Message) -> Outcome {
        let title = truncate(&title_text(message), 120);
        let body = body_as(message, BodyFormat::Markdown, None);
        let text = if title.is_empty() { body } else { format!("**{}**\n{body}", escape_title(&title)) };
        let text = truncate(&text, INFO.max_body_len.unwrap_or(640));
        let key = expose(&self.apikey);
        let targets: Vec<Option<&String>> =
            if self.channels.is_empty() { vec![None] } else { self.channels.iter().map(Some).collect() };
        let mut out = Vec::new();
        for channel in targets {
            let mut payload = json!({ "message": text });
            if let Some(c) = channel {
                payload["channel"] = json!(c);
            }
            let req = HttpRequest::post(self.base.clone())
                .header("Accept", "application/json")
                .bearer(key)
                .json(payload)
                .fixed(is_host(&self.base, HOST));
            out.push(transport.send(req, |_| None).await);
        }
        combine(out)
    }
}
