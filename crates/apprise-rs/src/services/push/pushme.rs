//! PushMe. Ported from Apprise `pushme.py`.

use async_trait::async_trait;
use secrecy::SecretString;
use url::Url;

use super::common::*;
use crate::format::{body_as, title_text};
use crate::services::*;
use crate::transport::HttpRequest;
use crate::url::AppriseUrl;
use crate::{BodyFormat, Message, Transport};

pub(crate) static INFO: ServiceInfo = ServiceInfo {
    id: "pushme",
    name: "PushMe",
    schemas: &["pushme"],
    docs_url: "https://github.com/caronc/apprise/wiki/Notify_pushme",
    tier: 2,
    supports_markdown: true,
    supports_html: false,
    max_body_len: None,
    example: "pushme://{token}",
};

const API: &str = "https://push.i-i.me/";

pub(crate) struct PushMe {
    token: SecretString,
    status: bool,
    markdown: bool,
    pub(crate) base: Url,
}

impl PushMe {
    pub(crate) fn from_url(url: &str) -> Result<Self, ParseError> {
        let u = AppriseUrl::parse(url)?;
        let tok = token(arg_or_host(&u, &["token", "push_key"]), "token", 1..=256, token_char)?;
        let markdown = u.get("format").is_some_and(|f| f.eq_ignore_ascii_case("markdown"));
        Ok(Self { token: secret(tok), status: u.get_bool("status", true), markdown, base: fixed_base(API) })
    }
}

pub(crate) fn parse(url: &str) -> Result<Box<dyn Notifier>, ParseError> {
    Ok(Box::new(PushMe::from_url(url)?))
}

#[async_trait]
impl Notifier for PushMe {
    fn service(&self) -> &'static ServiceInfo {
        &INFO
    }

    fn redacted_url(&self) -> String {
        let fmt = if self.markdown { "markdown" } else { "" };
        redacted(
            "pushme",
            &[MASK],
            &[("status", if self.status { "yes" } else { "no" }.into()), ("format", fmt.into())],
        )
    }

    fn target_hosts(&self) -> Vec<String> {
        vec![display_host(&self.base)]
    }

    async fn send(&self, transport: &Transport, message: &Message) -> Outcome {
        let t = title_text(message);
        let t = if self.status { format!("{} {t}", ascii(message.notify_type)) } else { t };
        let (fmt, kind) = if self.markdown { (BodyFormat::Markdown, "markdown") } else { (BodyFormat::Text, "text") };
        let mut url = self.base.clone();
        url.query_pairs_mut()
            .append_pair("push_key", expose(&self.token))
            .append_pair("title", &t)
            .append_pair("content", &body_as(message, fmt, None))
            .append_pair("type", kind);
        let req = HttpRequest::post(url).fixed(is_host(&self.base, "push.i-i.me")).secret(expose(&self.token));
        send_check(transport, req, |r| {
            if String::from_utf8_lossy(&r.body).trim() == "success" {
                Ok(None)
            } else {
                Err(format!("PushMe refused the notification: {}", r.snippet()))
            }
        })
        .await
    }
}
