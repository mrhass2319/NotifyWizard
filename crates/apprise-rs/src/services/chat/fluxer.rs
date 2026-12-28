//! Fluxer webhooks (Discord-compatible API; cloud or self-hosted).
//! Ported from Apprise `fluxer.py` (markdown section-to-field splitting is
//! not ported; markdown bodies are sent as a single embed description).

use async_trait::async_trait;
use secrecy::SecretString;
use serde_json::{json, Value};
use url::Url;

use super::common::{image_url, native, url_prefix};
use crate::format::{body_as, title_text, truncate};
use crate::services::*;
use crate::transport::HttpRequest;
use crate::url::{enc, join, AppriseUrl};
use crate::{BodyFormat, Message, Transport};

pub(crate) static INFO: ServiceInfo = ServiceInfo {
    id: "fluxer",
    name: "Fluxer",
    schemas: &["fluxer", "fluxers"],
    docs_url: "https://appriseit.com/services/fluxer/",
    tier: 2,
    supports_markdown: true,
    supports_html: false,
    max_body_len: Some(2000),
    example: "fluxer://{webhook_id}/{webhook_token}",
};

const CLOUD: &str = "https://api.fluxer.app/";

#[derive(Default, PartialEq, Debug)]
pub(super) struct Pings {
    pub(super) parse: Vec<String>,
    pub(super) users: Vec<String>,
    pub(super) roles: Vec<String>,
}

/// Parse `<@123>`, `<@&123>`, `@123`, `@&123` and `@name` mentions.
pub(super) fn pings(s: &str) -> Pings {
    let mut p = Pings::default();
    for raw in s.split(|c: char| c.is_whitespace() || c == ',') {
        let t = raw.trim_start_matches('<').trim_end_matches('>');
        let Some(t) = t.strip_prefix('@') else { continue };
        let push = |v: &mut Vec<String>, x: &str| {
            if !v.iter().any(|y| y == x) {
                v.push(x.to_string());
            }
        };
        if let Some(r) = t.strip_prefix('&') {
            if !r.is_empty() && r.chars().all(|c| c.is_ascii_digit()) {
                push(&mut p.roles, r);
            }
        } else if !t.is_empty() && t.chars().all(|c| c.is_ascii_digit()) {
            push(&mut p.users, t);
        } else if !t.is_empty() && t.chars().all(|c| c.is_ascii_alphanumeric()) {
            push(&mut p.parse, t);
        }
    }
    p
}

pub(crate) struct Fluxer {
    webhook_id: String,
    webhook_token: SecretString,
    private: bool,
    secure: bool,
    botname: Option<String>,
    avatar: bool,
    avatar_url: Option<String>,
    href: Option<String>,
    thread: Option<String>,
    thread_name: Option<String>,
    tts: bool,
    footer: bool,
    include_image: bool,
    ping: String,
    pub(crate) base: Url,
}

fn https_url(v: Option<&str>, field: &'static str) -> Result<Option<String>, ParseError> {
    match v {
        None => Ok(None),
        Some(a) if (a.starts_with("https://") || a.starts_with("http://")) && Url::parse(a).is_ok() => {
            Ok(Some(a.to_string()))
        }
        Some(_) => Err(invalid(field, "must be an http(s) URL")),
    }
}

impl Fluxer {
    pub(crate) fn from_url(url: &str) -> Result<Self, ParseError> {
        let u = AppriseUrl::parse(url)?;
        let secure = u.schema == "fluxers";
        let mut tokens: Vec<String> = std::iter::once(u.host.clone()).chain(u.path.iter().cloned()).collect();
        let private = match u.get("mode").map(|m| m.trim().to_ascii_lowercase()).as_deref() {
            Some("private") => true,
            Some("cloud") => false,
            Some(_) => return Err(invalid("mode", "expected cloud or private")),
            None => tokens.len() > 2,
        };
        let private = private && !u.host.to_ascii_lowercase().contains("fluxer.app");
        let tok = tokens.pop();
        let wid = tokens.pop();
        let webhook_token = token(tok.as_deref(), "webhook_token", 16..=256, alnum_dash)?;
        let webhook_id = token(wid.as_deref(), "webhook_id", 10..=32, |c| c.is_ascii_digit())?;
        let base = if private {
            let prefix = match u.get("path") {
                Some(p) => url_prefix(Some(p))?,
                None if tokens.len() > 1 => url_prefix(Some(&tokens[1..].join("/")))?,
                None => vec!["api".to_string()],
            };
            u.base_url(secure, &prefix)?
        } else {
            fixed_base(CLOUD)
        };
        let botname = u.get_any(&["botname", "name"]).map(str::to_string).or(u.user.clone());
        if botname.as_ref().is_some_and(|b| b.len() > 80 || b.chars().any(char::is_control)) {
            return Err(invalid("botname", "invalid bot name"));
        }
        let thread = match u.get("thread") {
            None => None,
            Some(t) => Some(token(Some(t), "thread", 1..=32, |c| c.is_ascii_digit())?),
        };
        Ok(Self {
            webhook_id,
            webhook_token: secret(webhook_token),
            private,
            secure,
            botname,
            avatar: u.get_bool("avatar", true),
            avatar_url: https_url(u.get("avatar_url"), "avatar_url")?,
            href: https_url(u.get_any(&["href", "url"]), "href")?,
            thread,
            thread_name: u.get("thread_name").map(|t| truncate(t, 100)),
            tts: u.get_bool("tts", false),
            footer: u.get_bool("footer", false),
            include_image: u.get_bool("image", false),
            ping: u.get("ping").unwrap_or_default().to_string(),
            base,
        })
    }

    fn payload(&self, message: &Message) -> Value {
        let mut payload = json!({ "tts": self.tts, "wait": !self.tts });
        let icon = image_url(message.notify_type, "256x256");
        if self.avatar {
            payload["avatar_url"] = json!(self.avatar_url.clone().unwrap_or_else(|| icon.clone()));
        }
        if let Some(b) = &self.botname {
            payload["username"] = json!(b);
        }
        if let Some(t) = &self.thread_name {
            payload["thread_name"] = json!(t);
        }
        let markdown = message.format == BodyFormat::Markdown || self.href.is_some() || self.thread.is_some();
        let body = body_as(message, if markdown { BodyFormat::Markdown } else { BodyFormat::Text }, None);
        let p = if markdown { pings(&format!("{body} {}", self.ping)) } else { pings(&self.ping) };
        let mut mention = String::new();
        if p != Pings::default() {
            payload["allow_mentions"] = json!({ "parse": p.parse, "users": p.users, "roles": p.roles });
            let all: Vec<String> = p
                .parse
                .iter()
                .map(|v| format!("@{v}"))
                .chain(p.roles.iter().map(|v| format!("<@&{v}>")))
                .chain(p.users.iter().map(|v| format!("<@{v}>")))
                .collect();
            mention = format!("👉 {}", all.join(" "));
        }
        let title = truncate(&title_text(message), 256);
        let max = INFO.max_body_len.unwrap_or(2000);
        if markdown {
            let mut embed = json!({
                "author": { "url": "https://github.com/caronc/apprise" },
                "description": truncate(&body, 4096),
                "color": color_int(message.notify_type),
            });
            if !title.is_empty() {
                embed["title"] = json!(title);
            }
            if let Some(h) = &self.href {
                embed["url"] = json!(h);
            }
            if self.footer {
                embed["footer"] = json!({ "text": APP_ID });
            }
            if self.include_image {
                embed["thumbnail"] = json!({ "url": icon, "height": 256, "width": 256 });
            }
            payload["embeds"] = json!([embed]);
            if !mention.is_empty() {
                payload["content"] = json!(mention);
            }
        } else {
            let head = if title.is_empty() { body } else { format!("{title}\r\n{body}") };
            payload["content"] = json!(truncate(&format!("{head}{mention}"), max));
        }
        payload
    }
}

pub(crate) fn parse(url: &str) -> Result<Box<dyn Notifier>, ParseError> {
    Ok(Box::new(Fluxer::from_url(url)?))
}

/// `https://[api.]fluxer.app/[vN/]webhooks/{id}/{token}`.
pub(crate) fn parse_native(url: &str) -> Option<Result<Box<dyn Notifier>, ParseError>> {
    let (segs, q) = native(url, &["fluxer.app", "api.fluxer.app"], &[])?;
    let rest = match segs.as_slice() {
        [v, w, rest @ ..] if v.starts_with('v') && v[1..].chars().all(|c| c.is_ascii_digit()) && w == "webhooks" => {
            rest
        }
        [w, rest @ ..] if w == "webhooks" => rest,
        _ => return None,
    };
    match rest {
        [id, tok] => Some(parse(&format!("fluxers://{id}/{tok}/{q}"))),
        _ => None,
    }
}

#[async_trait]
impl Notifier for Fluxer {
    fn service(&self) -> &'static ServiceInfo {
        &INFO
    }

    fn redacted_url(&self) -> String {
        let schema = if self.secure { "fluxers" } else { "fluxer" };
        let bot = self.botname.as_deref().map(|b| format!("{}@", enc(b))).unwrap_or_default();
        let yn = |b: bool| if b { "yes" } else { "no" };
        let mut q = vec![
            format!("mode={}", if self.private { "private" } else { "cloud" }),
            format!("tts={}", yn(self.tts)),
            format!("avatar={}", yn(self.avatar)),
            format!("footer={}", yn(self.footer)),
            format!("image={}", yn(self.include_image)),
        ];
        if let Some(t) = &self.thread {
            q.push(format!("thread={t}"));
        }
        if self.private {
            format!(
                "{schema}://{bot}{}{}/{}/{MASK}/?{}",
                display_host(&self.base),
                display_path(&self.base),
                self.webhook_id,
                q.join("&")
            )
        } else {
            format!("{schema}://{bot}{}/{MASK}/?{}", self.webhook_id, q.join("&"))
        }
    }

    fn target_hosts(&self) -> Vec<String> {
        vec![display_host(&self.base)]
    }

    async fn send(&self, transport: &Transport, message: &Message) -> Outcome {
        let mut url = join(&self.base, &["webhooks", &self.webhook_id, expose(&self.webhook_token)]);
        if let Some(t) = &self.thread {
            url.query_pairs_mut().append_pair("thread_id", t);
        }
        let req = HttpRequest::post(url)
            .json(self.payload(message))
            .fixed(is_host(&self.base, "api.fluxer.app"))
            .secret(expose(&self.webhook_token));
        transport.send(req, |v| json_str(v, "id")).await
    }
}
