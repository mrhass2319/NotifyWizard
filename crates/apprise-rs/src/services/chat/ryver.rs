//! Ryver incoming webhooks. Ported from Apprise `ryver.py`.

use async_trait::async_trait;
use secrecy::SecretString;
use serde_json::json;
use url::Url;

use super::common::{image_url, native};
use crate::format::{body_as, title_text};
use crate::services::*;
use crate::transport::HttpRequest;
use crate::url::{enc, join, AppriseUrl};
use crate::{BodyFormat, Message, Transport};

pub(crate) static INFO: ServiceInfo = ServiceInfo {
    id: "ryver",
    name: "Ryver",
    schemas: &["ryver"],
    docs_url: "https://appriseit.com/services/ryver/",
    tier: 2,
    supports_markdown: true,
    supports_html: false,
    max_body_len: Some(1000),
    example: "ryver://{organization}/{token}",
};

pub(crate) struct Ryver {
    organization: String,
    token: SecretString,
    botname: Option<String>,
    slack_mode: bool,
    include_image: bool,
    pub(crate) base: Url,
}

impl Ryver {
    pub(crate) fn from_url(url: &str) -> Result<Self, ParseError> {
        let u = AppriseUrl::parse(url)?;
        let organization = token(Some(&u.host), "organization", 3..=32, alnum_dash)?;
        let tok = token(u.path.first().map(String::as_str), "token", 15..=15, |c| c.is_ascii_alphanumeric())?;
        let slack_mode = match u.get("mode").map(str::to_ascii_lowercase).as_deref() {
            None | Some("ryver") => false,
            Some("slack") => true,
            Some(_) => return Err(invalid("mode", "expected ryver or slack")),
        };
        let base = crate::url::base_url(
            true,
            &format!("{organization}.ryver.com"),
            None,
            &["application".to_string(), "webhook".to_string()],
        )?;
        Ok(Self {
            organization,
            token: secret(tok),
            botname: u.user.clone(),
            slack_mode,
            include_image: u.get_bool("image", true),
            base,
        })
    }
}

pub(crate) fn parse(url: &str) -> Result<Box<dyn Notifier>, ParseError> {
    Ok(Box::new(Ryver::from_url(url)?))
}

/// `https://{org}.ryver.com/application/webhook/{token}`.
pub(crate) fn parse_native(url: &str) -> Option<Result<Box<dyn Notifier>, ParseError>> {
    let host = ::url::Url::parse(url).ok()?.host_str()?.to_ascii_lowercase();
    let org = host.strip_suffix(".ryver.com")?;
    if org.is_empty() || org.contains('.') {
        return None;
    }
    let (segs, q) = native(url, &[host.as_str()], &["application", "webhook"])?;
    match segs.as_slice() {
        [tok] => Some(parse(&format!("ryver://{org}/{tok}/{q}"))),
        _ => None,
    }
}

fn slack_escape(s: &str) -> String {
    s.replace("\r\n", "\\n").replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;")
}

#[async_trait]
impl Notifier for Ryver {
    fn service(&self) -> &'static ServiceInfo {
        &INFO
    }

    fn redacted_url(&self) -> String {
        let bot = self.botname.as_deref().map(|b| format!("{}@", enc(b))).unwrap_or_default();
        format!(
            "ryver://{bot}{}/{MASK}/?mode={}&image={}",
            self.organization,
            if self.slack_mode { "slack" } else { "ryver" },
            if self.include_image { "yes" } else { "no" }
        )
    }

    fn target_hosts(&self) -> Vec<String> {
        vec![display_host(&self.base)]
    }

    async fn send(&self, transport: &Transport, message: &Message) -> Outcome {
        let mut title = title_text(message);
        let mut body = body_as(message, BodyFormat::Markdown, INFO.max_body_len);
        if self.slack_mode {
            title = slack_escape(&title);
            body = slack_escape(&body);
        }
        let text = if title.is_empty() { body } else { format!("**{title}**\r\n{body}") };
        let avatar = self.include_image.then(|| image_url(message.notify_type, "72x72"));
        let payload = json!({
            "body": text,
            "createSource": { "displayName": self.botname, "avatar": avatar },
        });
        let req = HttpRequest::post(join(&self.base, &[expose(&self.token)]))
            .json(payload)
            .fixed(self.base.host_str().is_some_and(|h| h.ends_with(".ryver.com")))
            .secret(expose(&self.token));
        transport.send(req, |_| None).await
    }
}
