//! PushDeer. Ported from Apprise `pushdeer.py`.

use async_trait::async_trait;
use secrecy::SecretString;
use url::Url;

use super::common::*;
use crate::format::title_text;
use crate::services::*;
use crate::transport::HttpRequest;
use crate::url::{base_url, join, AppriseUrl};
use crate::{Message, Transport};

pub(crate) static INFO: ServiceInfo = ServiceInfo {
    id: "pushdeer",
    name: "PushDeer",
    schemas: &["pushdeer", "pushdeers"],
    docs_url: "https://github.com/caronc/apprise/wiki/Notify_pushdeer",
    tier: 2,
    supports_markdown: false,
    supports_html: false,
    max_body_len: None,
    example: "pushdeer://{pushkey}",
};

const DEFAULT_HOST: &str = "api2.pushdeer.com";

pub(crate) struct PushDeer {
    pushkey: SecretString,
    custom_host: bool,
    secure: bool,
    pub(crate) base: Url,
}

impl PushDeer {
    pub(crate) fn from_url(url: &str) -> Result<Self, ParseError> {
        let mut u = AppriseUrl::parse(url)?;
        let secure = u.schema == "pushdeers";
        let key = u.path.pop();
        let (key, custom_host) = match key {
            Some(k) => (k, true),
            None => (std::mem::take(&mut u.host), false),
        };
        let key = token(Some(&key), "pushkey", 1..=128, |c| c.is_ascii_alphanumeric())?;
        let base = if custom_host {
            u.base_url(secure, &[])?
        } else {
            // The public API is always reached over TLS.
            base_url(true, DEFAULT_HOST, None, &[])?
        };
        Ok(Self { pushkey: secret(key), custom_host, secure, base })
    }
}

pub(crate) fn parse(url: &str) -> Result<Box<dyn Notifier>, ParseError> {
    Ok(Box::new(PushDeer::from_url(url)?))
}

#[async_trait]
impl Notifier for PushDeer {
    fn service(&self) -> &'static ServiceInfo {
        &INFO
    }

    fn redacted_url(&self) -> String {
        let schema = if self.secure { "pushdeers" } else { "pushdeer" };
        if self.custom_host {
            redacted(schema, &[&display_host(&self.base), MASK], &[])
        } else {
            redacted(schema, &[MASK], &[])
        }
    }

    fn target_hosts(&self) -> Vec<String> {
        vec![display_host(&self.base)]
    }

    async fn send(&self, transport: &Transport, message: &Message) -> Outcome {
        let body = text(message, None);
        let t = title_text(message);
        let form = if t.is_empty() {
            vec![("text".to_string(), body), ("type".into(), "text".into()), ("desp".into(), String::new())]
        } else {
            vec![("text".to_string(), t), ("type".into(), "text".into()), ("desp".into(), body)]
        };
        let mut url = join(&self.base, &["message", "push"]);
        url.query_pairs_mut().append_pair("pushkey", expose(&self.pushkey));
        let req = HttpRequest::post(url)
            .form(form)
            .fixed(!self.custom_host && is_host(&self.base, DEFAULT_HOST))
            .secret(expose(&self.pushkey));
        send_check(transport, req, |r| json_code(r, "code", &["0"]).map(|_| None)).await
    }
}
