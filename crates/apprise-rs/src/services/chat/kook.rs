//! KOOK (KaiHeiLa) bot/webhook messages. Ported from Apprise `kook.py`.

use async_trait::async_trait;
use secrecy::SecretString;
use serde_json::{json, Value};
use url::Url;

use super::common::{native, send_checked};
use crate::format::merged;
use crate::services::*;
use crate::transport::HttpRequest;
use crate::url::{enc, join, AppriseUrl};
use crate::{BodyFormat, Message, Transport};

pub(crate) static INFO: ServiceInfo = ServiceInfo {
    id: "kook",
    name: "Kook",
    schemas: &["kook"],
    docs_url: "https://appriseit.com/services/kook/",
    tier: 2,
    supports_markdown: true,
    supports_html: false,
    max_body_len: Some(5000),
    example: "kook://{token}/{targets}",
};

const API: &str = "https://www.kookapp.cn/api/v3/";
const KMARKDOWN: u8 = 9;

pub(crate) struct Kook {
    token: SecretString,
    webhook: bool,
    channels: Vec<String>,
    dm_users: Vec<String>,
    pub(crate) base: Url,
}

fn target_id(s: &str) -> bool {
    !s.is_empty() && s.len() <= 20 && s.chars().all(|c| c.is_ascii_digit())
}

/// Convert CommonMark ATX headings into bold lines (KMarkdown has no headings).
pub(super) fn headings_to_bold(body: &str) -> String {
    let mut fence = false;
    body.split('\n')
        .map(|line| {
            let t = line.trim_start();
            if t.starts_with("```") || t.starts_with("~~~") {
                fence = !fence;
            }
            let hashes = t.chars().take_while(|c| *c == '#').count();
            if fence || !(1..=6).contains(&hashes) || !t[hashes..].starts_with([' ', '\t']) {
                return line.to_string();
            }
            let text = t[hashes..].trim().trim_end_matches('#').trim_end();
            if text.is_empty() {
                String::new()
            } else {
                format!("**{text}**")
            }
        })
        .collect::<Vec<_>>()
        .join("\n")
}

impl Kook {
    pub(crate) fn from_url(url: &str) -> Result<Self, ParseError> {
        let u = AppriseUrl::parse(url)?;
        let tok = token(Some(u.get("token").unwrap_or(&u.host)), "token", 1..=512, |c| {
            c.is_ascii_graphic() && !matches!(c, '?' | '#' | '&' | '%' | '\\')
        })?;
        let webhook = match u.get("mode").map(str::to_ascii_lowercase).as_deref() {
            None => false,
            Some(m) if !m.is_empty() && "bot".starts_with(m) => false,
            Some(m) if !m.is_empty() && "webhook".starts_with(m) => true,
            Some(_) => return Err(invalid("mode", "expected bot or webhook")),
        };
        let (mut channels, mut dm_users) = (Vec::new(), Vec::new());
        for t in u.path.iter().cloned().chain(u.get_list("to")) {
            if let Some(user) = t.strip_prefix('@') {
                if !target_id(user) {
                    return Err(invalid("target", "invalid Kook user id"));
                }
                dm_users.push(user.to_string());
            } else {
                let ch = t.strip_prefix('#').unwrap_or(&t);
                if !target_id(ch) {
                    return Err(invalid("target", "invalid Kook channel id"));
                }
                channels.push(ch.to_string());
            }
        }
        if !webhook && channels.is_empty() && dm_users.is_empty() {
            return Err(ParseError::Missing("targets"));
        }
        Ok(Self { token: secret(tok), webhook, channels, dm_users, base: fixed_base(API) })
    }
}

pub(crate) fn parse(url: &str) -> Result<Box<dyn Notifier>, ParseError> {
    Ok(Box::new(Kook::from_url(url)?))
}

/// `https://www.kookapp.cn/api/v3/incoming/{key}`.
pub(crate) fn parse_native(url: &str) -> Option<Result<Box<dyn Notifier>, ParseError>> {
    let (segs, q) = native(url, &["www.kookapp.cn"], &["api", "v3", "incoming"])?;
    let extra = q.strip_prefix('?').map(|q| format!("&{q}")).unwrap_or_default();
    match segs.as_slice() {
        [key] => Some(parse(&format!("kook://{key}/?mode=webhook{extra}"))),
        _ => None,
    }
}

fn check(v: &Value) -> Result<Option<String>, &'static str> {
    match v.get("code").and_then(Value::as_i64).unwrap_or(0) {
        0 => Ok(v.pointer("/data/msg_id").and_then(Value::as_str).map(str::to_string)),
        _ => Err("Kook API error"),
    }
}

#[async_trait]
impl Notifier for Kook {
    fn service(&self) -> &'static ServiceInfo {
        &INFO
    }

    fn redacted_url(&self) -> String {
        let targets: Vec<String> =
            self.channels.iter().cloned().chain(self.dm_users.iter().map(|u| format!("@{u}"))).collect();
        format!(
            "kook://{MASK}/{}?mode={}",
            targets.iter().map(|t| enc(t).replace("%40", "@")).collect::<Vec<_>>().join("/"),
            if self.webhook { "webhook" } else { "bot" }
        )
    }

    fn target_hosts(&self) -> Vec<String> {
        vec![display_host(&self.base)]
    }

    async fn send(&self, transport: &Transport, message: &Message) -> Outcome {
        let text = headings_to_bold(&merged(message, BodyFormat::Markdown, INFO.max_body_len));
        let fixed = is_host(&self.base, "www.kookapp.cn");
        let tok = expose(&self.token);
        if self.webhook {
            let url = join(&self.base, &["incoming", tok]);
            let req =
                HttpRequest::post(url).json(json!({ "type": KMARKDOWN, "content": text })).fixed(fixed).secret(tok);
            return send_checked(transport, req, check).await;
        }
        let targets = self
            .channels
            .iter()
            .map(|c| (["message", "create"], c))
            .chain(self.dm_users.iter().map(|u| (["direct-message", "create"], u)));
        let mut outcomes = Vec::new();
        for (path, id) in targets {
            let req = HttpRequest::post(join(&self.base, &path))
                .json(json!({ "type": KMARKDOWN, "target_id": id, "content": text }))
                .header("Authorization", format!("Bot {tok}"))
                .fixed(fixed)
                .secret(tok);
            outcomes.push(send_checked(transport, req, check).await);
        }
        combine(outcomes)
    }
}
