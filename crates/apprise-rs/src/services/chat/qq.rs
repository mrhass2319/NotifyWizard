//! QQ Push (Qmsg). Ported from Apprise `qq.py`.

use async_trait::async_trait;
use secrecy::SecretString;
use url::Url;

use super::common::native;
use crate::format::{body_as, title_text};
use crate::services::*;
use crate::transport::HttpRequest;
use crate::url::{join, AppriseUrl};
use crate::{BodyFormat, Message, Transport};

pub(crate) static INFO: ServiceInfo = ServiceInfo {
    id: "qq",
    name: "QQ Push",
    schemas: &["qq"],
    docs_url: "https://appriseit.com/services/qq/",
    tier: 2,
    supports_markdown: false,
    supports_html: false,
    max_body_len: Some(32768),
    example: "qq://{token}",
};

const API: &str = "https://qmsg.zendee.cn/send/";

pub(crate) struct Qq {
    token: SecretString,
    pub(crate) base: Url,
}

impl Qq {
    pub(crate) fn from_url(url: &str) -> Result<Self, ParseError> {
        let u = AppriseUrl::parse(url)?;
        let tok = token(u.get("token").or(Some(&u.host)), "token", 24..=64, |c| c.is_ascii_alphanumeric())?;
        Ok(Self { token: secret(tok), base: fixed_base(API) })
    }
}

pub(crate) fn parse(url: &str) -> Result<Box<dyn Notifier>, ParseError> {
    Ok(Box::new(Qq::from_url(url)?))
}

/// `https://qmsg.zendee.cn/send/{token}`.
pub(crate) fn parse_native(url: &str) -> Option<Result<Box<dyn Notifier>, ParseError>> {
    let (segs, q) = native(url, &["qmsg.zendee.cn"], &["send"])?;
    match segs.as_slice() {
        [tok] if q.is_empty() && url.starts_with("https://") => Some(parse(&format!("qq://{tok}"))),
        _ => None,
    }
}

#[async_trait]
impl Notifier for Qq {
    fn service(&self) -> &'static ServiceInfo {
        &INFO
    }

    fn redacted_url(&self) -> String {
        format!("qq://{MASK}/")
    }

    fn target_hosts(&self) -> Vec<String> {
        vec![display_host(&self.base)]
    }

    async fn send(&self, transport: &Transport, message: &Message) -> Outcome {
        let title = title_text(message);
        let body = body_as(message, BodyFormat::Text, INFO.max_body_len);
        let msg = if title.is_empty() { body } else { format!("{title}\n{body}") };
        let req = HttpRequest::post(join(&self.base, &[expose(&self.token)]))
            .form(vec![("msg".into(), msg)])
            .fixed(is_host(&self.base, "qmsg.zendee.cn"))
            .secret(expose(&self.token));
        transport.send(req, |_| None).await
    }
}
