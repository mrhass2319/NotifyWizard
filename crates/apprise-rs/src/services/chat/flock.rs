//! Flock webhooks / bot API. Ported from Apprise `flock.py`.

use async_trait::async_trait;
use secrecy::SecretString;
use serde_json::json;
use url::Url;

use super::common::{image_url, native};
use crate::format::{body_as, escape_html, title_text};
use crate::services::*;
use crate::transport::HttpRequest;
use crate::url::{enc, join, AppriseUrl};
use crate::{BodyFormat, Message, Transport};

pub(crate) static INFO: ServiceInfo = ServiceInfo {
    id: "flock",
    name: "Flock",
    schemas: &["flock"],
    docs_url: "https://appriseit.com/services/flock/",
    tier: 2,
    supports_markdown: false,
    supports_html: false,
    max_body_len: Some(32768),
    example: "flock://{token}",
};

const HOOK_API: &str = "https://api.flock.com/hooks/sendMessage";
const BOT_API: &str = "https://api.flock.co/v1/chat.sendMessage";

pub(crate) struct Flock {
    token: SecretString,
    botname: Option<String>,
    targets: Vec<String>,
    include_image: bool,
    pub(crate) hook_base: Url,
    pub(crate) bot_base: Url,
}

fn target(t: &str) -> Option<String> {
    let id_ok = |s: &str| !s.is_empty() && s.len() <= 64 && s.chars().all(|c| c.is_ascii_alphanumeric() || c == '_');
    let (kind, id) = if let Some(id) = t.strip_prefix('#').or_else(|| t.strip_prefix("g:")) {
        ("g", id)
    } else {
        ("u", t.strip_prefix('@').or_else(|| t.strip_prefix("u:")).unwrap_or(t))
    };
    id_ok(id).then(|| format!("{kind}:{id}"))
}

impl Flock {
    pub(crate) fn from_url(url: &str) -> Result<Self, ParseError> {
        let u = AppriseUrl::parse(url)?;
        let tok = token(Some(&u.host), "token", 1..=128, |c| c.is_ascii_alphanumeric() || c == '-')?;
        let mut targets = Vec::new();
        for t in u.path.iter().cloned().chain(u.get_list("to")) {
            targets.push(target(&t).ok_or_else(|| invalid("target", "expected @user or #channel id"))?);
        }
        Ok(Self {
            token: secret(tok),
            botname: u.user.clone(),
            targets,
            include_image: u.get_bool("image", true),
            hook_base: fixed_base(HOOK_API),
            bot_base: fixed_base(BOT_API),
        })
    }
}

pub(crate) fn parse(url: &str) -> Result<Box<dyn Notifier>, ParseError> {
    Ok(Box::new(Flock::from_url(url)?))
}

/// `https://api.flock.com/hooks/sendMessage/{token}`.
pub(crate) fn parse_native(url: &str) -> Option<Result<Box<dyn Notifier>, ParseError>> {
    let (segs, q) = native(url, &["api.flock.com"], &["hooks", "sendMessage"])?;
    match segs.as_slice() {
        [tok] if tok.len() == 24 => Some(parse(&format!("flock://{tok}/{q}"))),
        _ => None,
    }
}

#[async_trait]
impl Notifier for Flock {
    fn service(&self) -> &'static ServiceInfo {
        &INFO
    }

    fn redacted_url(&self) -> String {
        let bot = self.botname.as_deref().map(|b| format!("{}@", enc(b))).unwrap_or_default();
        format!(
            "flock://{bot}{MASK}/{}?image={}",
            self.targets.iter().map(|t| enc(t)).collect::<Vec<_>>().join("/"),
            if self.include_image { "yes" } else { "no" }
        )
    }

    fn target_hosts(&self) -> Vec<String> {
        if self.targets.is_empty() {
            vec![display_host(&self.hook_base)]
        } else {
            vec![display_host(&self.bot_base)]
        }
    }

    async fn send(&self, transport: &Transport, message: &Message) -> Outcome {
        let title = escape_html(&title_text(message));
        let body = escape_html(&body_as(message, BodyFormat::Text, INFO.max_body_len));
        let flockml = if title.is_empty() {
            format!("<flockml>{body}</flockml>")
        } else {
            format!("<flockml><b>{title}</b><br/>{body}</flockml>")
        };
        let payload = json!({
            "token": expose(&self.token),
            "flockml": flockml,
            "sendAs": {
                "name": self.botname.as_deref().unwrap_or(APP_ID),
                "profileImage": self.include_image.then(|| image_url(message.notify_type, "72x72")),
            },
        });
        if self.targets.is_empty() {
            let req = HttpRequest::post(join(&self.hook_base, &[expose(&self.token)]))
                .json(payload)
                .fixed(is_host(&self.hook_base, "api.flock.com"))
                .secret(expose(&self.token));
            return transport.send(req, |_| None).await;
        }
        let mut outcomes = Vec::new();
        for t in &self.targets {
            let mut p = payload.clone();
            p["to"] = json!(t);
            let req = HttpRequest::post(self.bot_base.clone())
                .json(p)
                .fixed(is_host(&self.bot_base, "api.flock.co"))
                .secret(expose(&self.token));
            outcomes.push(transport.send(req, |_| None).await);
        }
        combine(outcomes)
    }
}
