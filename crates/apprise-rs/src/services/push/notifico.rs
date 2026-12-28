//! Notifico (official and self-hosted). Ported from Apprise `notifico.py`.

use async_trait::async_trait;
use reqwest::Method;
use secrecy::SecretString;
use url::Url;

use super::common::*;
use crate::format::merged;
use crate::services::*;
use crate::transport::HttpRequest;
use crate::url::{enc, join, AppriseUrl};
use crate::{BodyFormat, Message, NotifyType, Transport};

pub(crate) static INFO: ServiceInfo = ServiceInfo {
    id: "notifico",
    name: "Notifico",
    schemas: &["notifico", "notificos"],
    docs_url: "https://github.com/caronc/apprise/wiki/Notify_notifico",
    tier: 2,
    supports_markdown: false,
    supports_html: false,
    max_body_len: Some(512),
    example: "notifico://{project_id}/{msghook}",
};

const API: &str = "https://n.tkte.ch/";

pub(crate) struct Notifico {
    project: SecretString,
    hook: SecretString,
    official: bool,
    secure: bool,
    color: bool,
    prefix: bool,
    user: Option<String>,
    password: Option<SecretString>,
    pub(crate) base: Url,
}

fn strip_colors(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut it = s.chars().peekable();
    while let Some(c) = it.next() {
        if c != '\x03' {
            out.push(c);
            continue;
        }
        for _ in 0..2 {
            if it.peek().is_some_and(char::is_ascii_digit) {
                it.next();
            }
        }
    }
    out
}

impl Notifico {
    pub(crate) fn from_url(url: &str) -> Result<Self, ParseError> {
        let u = AppriseUrl::parse(url)?;
        let official = !u.host.is_empty() && u.host.chars().all(|c| c.is_ascii_digit()) && u.port.is_none();
        let (proj, hook) = if official {
            (Some(u.host.clone()), u.path.first().cloned())
        } else {
            (u.path.first().cloned(), u.path.get(1).cloned())
        };
        let proj = u.get("project").map(str::to_string).or(proj);
        let hook = u.get("token").map(str::to_string).or(hook);
        let proj = token(proj.as_deref(), "project_id", 1..=32, |c| c.is_ascii_digit())?;
        let hook = token(hook.as_deref(), "msghook", 1..=128, |c| c.is_ascii_alphanumeric())?;
        let secure = u.schema == "notificos";
        let base = if official { fixed_base(API) } else { u.base_url(secure, &[])? };
        Ok(Self {
            project: secret(proj),
            hook: secret(hook),
            official,
            secure,
            color: u.get_bool("color", true),
            prefix: u.get_bool("prefix", true),
            user: if official { None } else { u.user.clone() },
            password: if official { None } else { u.password.as_deref().map(secret) },
            base,
        })
    }
}

pub(crate) fn parse(url: &str) -> Result<Box<dyn Notifier>, ParseError> {
    Ok(Box::new(Notifico::from_url(url)?))
}

/// `https://n.tkte.ch/h/{project}/{hook}`
pub(crate) fn parse_native(url: &str) -> Option<Result<Box<dyn Notifier>, ParseError>> {
    let (u, rest) = native(url, &["n.tkte.ch"], &["h"], true)?;
    match rest.as_slice() {
        [p, h] => Some(parse(&format!("notifico://{p}/{h}/{}", native_query(&u)))),
        _ => None,
    }
}

#[async_trait]
impl Notifier for Notifico {
    fn service(&self) -> &'static ServiceInfo {
        &INFO
    }

    fn redacted_url(&self) -> String {
        let yn = |b: bool| if b { "yes" } else { "no" }.to_string();
        let params = [("color", yn(self.color)), ("prefix", yn(self.prefix))];
        if self.official {
            return redacted("notifico", &[MASK, MASK], &params);
        }
        let schema = if self.secure { "notificos" } else { "notifico" };
        let auth = match &self.user {
            Some(u) if self.password.is_some() => format!("{}:{MASK}@", enc(u)),
            Some(u) => format!("{}@", enc(u)),
            None => String::new(),
        };
        redacted(schema, &[&format!("{auth}{}", display_host(&self.base)), MASK, MASK], &params)
    }

    fn target_hosts(&self) -> Vec<String> {
        vec![display_host(&self.base)]
    }

    async fn send(&self, transport: &Transport, message: &Message) -> Outcome {
        let (color, tok) = match message.notify_type {
            NotifyType::Info => ("\x0310", "i"),
            NotifyType::Success => ("\x0309", "✔"),
            NotifyType::Warning => ("\x0307", "!"),
            NotifyType::Failure => ("\x0304", "✗"),
        };
        let mut body = merged(message, BodyFormat::Text, INFO.max_body_len);
        if !self.color {
            body = strip_colors(&body);
        }
        let payload = match (self.prefix, self.color) {
            (false, _) => body,
            (true, true) => format!("{color}[{tok}]\x03 \x02{APP_ID}\x0f: {body}\x0f"),
            (true, false) => format!("[{tok}] {APP_ID}: {body}"),
        };
        let mut url = join(&self.base, &["h", expose(&self.project), expose(&self.hook)]);
        url.query_pairs_mut().append_pair("payload", &payload);
        let mut req = HttpRequest::new(Method::GET, url)
            .fixed(self.official && is_host(&self.base, "n.tkte.ch"))
            .secret(expose(&self.hook));
        if let Some(user) = &self.user {
            req = req.basic(user, Some(self.password.as_ref().map(expose).unwrap_or("")));
        }
        transport.send(req, |_| None).await
    }
}
