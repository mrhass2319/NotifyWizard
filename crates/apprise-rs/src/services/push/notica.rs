//! Notica (official and self-hosted). Ported from Apprise `notica.py`.

use async_trait::async_trait;
use secrecy::SecretString;
use url::Url;

use super::common::*;
use crate::format::merged;
use crate::services::*;
use crate::transport::HttpRequest;
use crate::url::{enc, AppriseUrl};
use crate::{BodyFormat, Message, Transport};

pub(crate) static INFO: ServiceInfo = ServiceInfo {
    id: "notica",
    name: "Notica",
    schemas: &["notica", "noticas"],
    docs_url: "https://github.com/caronc/apprise/wiki/Notify_notica",
    tier: 2,
    supports_markdown: false,
    supports_html: false,
    max_body_len: None,
    example: "notica://{token}",
};

const API: &str = "https://notica.us/";

pub(crate) struct Notica {
    token: SecretString,
    official: bool,
    secure: bool,
    user: Option<String>,
    password: Option<SecretString>,
    headers: Vec<(String, String)>,
    pub(crate) base: Url,
}

impl Notica {
    pub(crate) fn from_url(url: &str) -> Result<Self, ParseError> {
        let mut u = AppriseUrl::parse(url)?;
        let secure = u.schema == "noticas";
        let tok_ok = |c: char| token_char(c) && c != ':';
        if u.path.is_empty() {
            let tok = token(Some(u.host.trim_start_matches('?')), "token", 1..=256, tok_ok)?;
            return Ok(Self {
                token: secret(tok),
                official: true,
                secure: true,
                user: None,
                password: None,
                headers: Vec::new(),
                base: fixed_base(API),
            });
        }
        let tok = u.path.pop().unwrap_or_default();
        let tok = token(Some(tok.trim_start_matches('?')), "token", 1..=256, tok_ok)?;
        let mut base = u.base_url(secure, &u.path)?;
        if !base.path().ends_with('/') {
            base.set_path(&format!("{}/", base.path()));
        }
        Ok(Self {
            token: secret(tok),
            official: false,
            secure,
            user: u.user.clone(),
            password: u.password.as_deref().map(secret),
            headers: headers(&u.headers)?,
            base,
        })
    }
}

pub(crate) fn parse(url: &str) -> Result<Box<dyn Notifier>, ParseError> {
    Ok(Box::new(Notica::from_url(url)?))
}

/// `https://notica.us/?{token}`
pub(crate) fn parse_native(url: &str) -> Option<Result<Box<dyn Notifier>, ParseError>> {
    let (u, rest) = native(url, &["notica.us"], &[], true)?;
    if !rest.is_empty() {
        return None;
    }
    let q = u.query()?;
    let tok = q.split('&').next().filter(|t| !t.is_empty() && !t.contains('='))?;
    Some(parse(&format!("notica://{tok}")))
}

#[async_trait]
impl Notifier for Notica {
    fn service(&self) -> &'static ServiceInfo {
        &INFO
    }

    fn redacted_url(&self) -> String {
        if self.official {
            return redacted("notica", &[MASK], &[]);
        }
        let schema = if self.secure { "noticas" } else { "notica" };
        let auth = match &self.user {
            Some(u) if self.password.is_some() => format!("{}:{MASK}@", enc(u)),
            Some(u) => format!("{}@", enc(u)),
            None => String::new(),
        };
        let hdrs: Vec<String> = self.headers.iter().map(|(k, _)| format!("+{}={MASK}", enc(k))).collect();
        let q = if hdrs.is_empty() { String::new() } else { format!("?{}", hdrs.join("&")) };
        format!("{schema}://{auth}{}{}{MASK}/{q}", display_host(&self.base), self.base.path())
    }

    fn target_hosts(&self) -> Vec<String> {
        vec![display_host(&self.base)]
    }

    async fn send(&self, transport: &Transport, message: &Message) -> Outcome {
        let mut url = self.base.clone();
        let tok = expose(&self.token);
        if self.official {
            url.set_query(Some(&enc(tok)));
        } else {
            url.query_pairs_mut().append_pair("token", tok);
        }
        let body = format!("d:{}", merged(message, BodyFormat::Text, None));
        let mut req = HttpRequest::post(url)
            .raw("application/x-www-form-urlencoded", body.into_bytes())
            .fixed(self.official && is_host(&self.base, "notica.us"))
            .secret(tok);
        for (k, v) in &self.headers {
            req = req.header(k, v.clone()).secret(v);
        }
        if let Some(user) = &self.user {
            req = req.basic(user, self.password.as_ref().map(expose));
        }
        transport.send(req, |_| None).await
    }
}
