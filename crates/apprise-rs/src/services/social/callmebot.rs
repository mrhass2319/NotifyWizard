//! CallMeBot (WhatsApp, Signal, Messenger, Telegram text and calls). Ported from Apprise `callmebot.py`.

use async_trait::async_trait;
use reqwest::Method;
use secrecy::SecretString;
use url::Url;

use super::common::{choice, phone};
use crate::format::merged;
use crate::services::*;
use crate::transport::HttpRequest;
use crate::url::{enc, split_list, AppriseUrl};
use crate::{BodyFormat, Message, Transport};

pub(crate) static INFO: ServiceInfo = ServiceInfo {
    id: "callmebot",
    name: "CallMeBot",
    schemas: &["callmebot"],
    docs_url: "https://appriseit.com/services/callmebot/",
    tier: 2,
    supports_markdown: false,
    supports_html: false,
    max_body_len: Some(1000),
    example: "callmebot://{apikey}/{phone}",
};

const MODES: &[&str] = &["whatsapp", "signal", "messenger", "telegram", "call"];
const CC: &[&str] = &["yes", "no", "missed", "only"];
const ERRORS: &[&str] = &[
    "apikey is invalid",
    "account is paused",
    "permission denied",
    "calls disabled",
    "not activated",
    "as spam",
    "too many requests",
    "there was an error",
];

pub(crate) struct CallMeBot {
    mode: &'static str,
    apikey: Option<SecretString>,
    targets: Vec<String>,
    preview: bool,
    lang: Option<String>,
    repeat: Option<u8>,
    cc: Option<&'static str>,
    timeout: Option<u32>,
    pub(crate) base: Option<Url>,
}

fn is_uuid(s: &str) -> bool {
    uuid::Uuid::try_parse(s).is_ok() && s.len() == 36
}

fn tg_user(s: &str) -> Option<String> {
    let u = s.strip_prefix('@').unwrap_or(s);
    let ok = (5..=32).contains(&u.len())
        && u.chars().next().is_some_and(|c| c.is_ascii_alphabetic())
        && u.chars().all(|c| c.is_ascii_alphanumeric() || c == '_');
    ok.then(|| format!("@{u}"))
}

impl CallMeBot {
    pub(crate) fn from_url(url: &str) -> Result<Self, ParseError> {
        let u = AppriseUrl::parse(url)?;
        let at_host = url.split_once("://").is_some_and(|(_, r)| r.starts_with('@'));
        let mut entries: Vec<String> = Vec::new();
        if !u.host.is_empty() {
            entries.push(if at_host { format!("@{}", u.host) } else { u.host.clone() });
        }
        entries.extend(u.path.iter().cloned());
        let mode_q = u.get("mode").map(|m| choice(m, MODES).ok_or_else(|| invalid("mode", "unknown mode")));
        let mode_q = mode_q.transpose()?;
        let keyless_q = matches!(mode_q, Some("telegram" | "call"));
        let apikey = match u.get("apikey") {
            Some(k) => Some(k.to_string()),
            None if !entries.is_empty() && !entries[0].starts_with('@') && !keyless_q => Some(entries.remove(0)),
            None => None,
        };
        entries.extend(u.get_list("to"));
        let entries: Vec<String> = entries.iter().flat_map(|e| split_list(e)).collect();
        let mode = mode_q.unwrap_or(match &apikey {
            None => "telegram",
            Some(_) if entries.is_empty() => "messenger",
            Some(_) if entries.iter().all(|e| is_uuid(e)) => "signal",
            Some(_) => "whatsapp",
        });
        let apikey = if matches!(mode, "telegram" | "call") {
            None
        } else {
            let k = apikey.ok_or(ParseError::Missing("apikey"))?;
            if k.is_empty() || k.len() > 128 || k.chars().any(|c| c.is_whitespace() || c.is_control()) {
                return Err(invalid("apikey", "unexpected format"));
            }
            Some(secret(k))
        };
        let mut targets = Vec::new();
        for e in entries {
            let t = if matches!(mode, "whatsapp" | "signal" | "call") && phone(&e).is_some() {
                phone(&e).map(|p| format!("+{p}"))
            } else if mode == "signal" && is_uuid(&e) {
                Some(e.to_lowercase())
            } else if matches!(mode, "telegram" | "call") {
                tg_user(&e)
            } else {
                None
            };
            targets.push(t.ok_or_else(|| invalid("target", format!("`{e}` is not valid for {mode} mode")))?);
        }
        if targets.is_empty() && mode != "messenger" {
            return Err(ParseError::Missing("target"));
        }
        let repeat = match u.get("repeat") {
            Some(r) => Some(
                r.parse::<u8>()
                    .ok()
                    .filter(|r| (1..=3).contains(r))
                    .ok_or_else(|| invalid("repeat", "expected 1-3"))?,
            ),
            None => None,
        };
        let timeout = match u.get("timeout") {
            Some(t) => {
                Some(t.parse::<u32>().ok().filter(|t| *t >= 1).ok_or_else(|| invalid("timeout", "expected >= 1"))?)
            }
            None => None,
        };
        let cc = match u.get("cc") {
            Some(c) => Some(choice(c, CC).ok_or_else(|| invalid("cc", "expected yes|no|missed|only"))?),
            None => None,
        };
        let lang = match u.get("lang") {
            Some(l) if l.len() > 16 || !l.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_') => {
                return Err(invalid("lang", "unexpected format"))
            }
            l => l.map(str::to_string),
        };
        Ok(Self { mode, apikey, targets, preview: u.get_bool("preview", false), lang, repeat, cc, timeout, base: None })
    }

    fn endpoint(&self) -> Url {
        let (host, path) = match self.mode {
            "whatsapp" => ("https://api.callmebot.com", "/whatsapp.php"),
            "signal" => ("https://signal.callmebot.com", "/signal/send.php"),
            "messenger" => ("https://api.callmebot.com", "/facebook/send.php"),
            "telegram" => ("https://api.callmebot.com", "/text.php"),
            _ => ("https://api.callmebot.com", "/start.php"),
        };
        let mut u = self.base.clone().unwrap_or_else(|| fixed_base(host));
        u.set_path(path);
        u
    }

    async fn get(&self, transport: &Transport, params: Vec<(&str, String)>) -> Outcome {
        let text = params.iter().find(|(k, _)| *k == "text").map(|(_, v)| v.to_lowercase()).unwrap_or_default();
        let mut url = self.endpoint();
        url.query_pairs_mut().extend_pairs(params.iter().map(|(k, v)| (*k, v.as_str())));
        let mut req = HttpRequest::new(Method::GET, url).fixed(self.base.is_none());
        if let Some(k) = &self.apikey {
            req = req.secret(expose(k)).secret(&enc(expose(k)));
        }
        let resp = match transport.execute(req).await {
            Ok(r) => r,
            Err(o) => return o,
        };
        if !resp.ok() || matches!(resp.status, 203 | 208) {
            return if resp.ok() {
                Outcome::Rejected { reason: format!("CallMeBot did not send the message (HTTP {})", resp.status) }
            } else {
                resp.outcome(None)
            };
        }
        let page = String::from_utf8_lossy(&resp.body).to_lowercase();
        let echoes = [text.clone(), html_escape(&text, false), html_escape(&text, true)];
        let said = |p: &str| page.matches(p).count() > echoes.iter().map(|e| e.matches(p).count()).max().unwrap_or(0);
        if let Some(e) = ERRORS.iter().find(|p| said(p)) {
            return Outcome::Rejected { reason: format!("CallMeBot error: {e}") };
        }
        if self.mode == "whatsapp" && !said("message queued") {
            return Outcome::Rejected { reason: "CallMeBot did not confirm the message".into() };
        }
        Outcome::Accepted { provider_id: None }
    }
}

fn html_escape(s: &str, quote: bool) -> String {
    let mut o = s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;");
    if quote {
        o = o.replace('"', "&quot;").replace('\'', "&#x27;");
    }
    o
}

pub(crate) fn parse(url: &str) -> Result<Box<dyn Notifier>, ParseError> {
    Ok(Box::new(CallMeBot::from_url(url)?))
}

/// Accept native `https://api.callmebot.com/...` URLs.
pub(crate) fn parse_native(url: &str) -> Option<Result<Box<dyn Notifier>, ParseError>> {
    let u = Url::parse(url).ok()?;
    let host = u.host_str()?.to_ascii_lowercase();
    if !matches!(host.as_str(), "api.callmebot.com" | "signal.callmebot.com") {
        return None;
    }
    let mode = match u.path().to_ascii_lowercase().as_str() {
        "/whatsapp.php" => "whatsapp",
        "/signal/send.php" => "signal",
        "/facebook/send.php" => "messenger",
        "/text.php" => "telegram",
        "/start.php" => "call",
        _ => return None,
    };
    let mut q = url::form_urlencoded::Serializer::new(String::new());
    q.append_pair("mode", mode);
    let mut to = Vec::new();
    for (k, v) in u.query_pairs() {
        let ours = match k.as_ref() {
            "lang" => "lang",
            "rpt" => "repeat",
            "cc" => "cc",
            "timeout" => "timeout",
            "links" => "preview",
            "apikey" => "apikey",
            "phone" | "user" => {
                to.extend(v.split(['|', ',']).map(str::trim).filter(|x| !x.is_empty()).map(str::to_string));
                continue;
            }
            _ => continue,
        };
        if !v.is_empty() {
            q.append_pair(ours, &v);
        }
    }
    if !to.is_empty() {
        q.append_pair("to", &to.join(","));
    }
    Some(parse(&format!("callmebot:///?{}", q.finish())))
}

#[async_trait]
impl Notifier for CallMeBot {
    fn service(&self) -> &'static ServiceInfo {
        &INFO
    }

    fn redacted_url(&self) -> String {
        let mut entries: Vec<String> = self.targets.iter().map(|t| enc(t.trim_start_matches('@'))).collect();
        if self.apikey.is_some() {
            entries.insert(0, MASK.to_string());
        }
        format!("callmebot://{}/?mode={}", entries.join("/"), self.mode)
    }

    fn target_hosts(&self) -> Vec<String> {
        vec![display_host(&self.endpoint())]
    }

    async fn send(&self, transport: &Transport, message: &Message) -> Outcome {
        let max = if self.mode == "call" { 256 } else { 1000 };
        let text = merged(message, BodyFormat::Text, Some(max));
        let key = || self.apikey.as_ref().map(|k| expose(k).to_string()).unwrap_or_default();
        match self.mode {
            "messenger" => return self.get(transport, vec![("apikey", key()), ("text", text)]).await,
            "telegram" => {
                let users = self.targets.join("|");
                let links = if self.preview { "yes" } else { "no" }.to_string();
                return self.get(transport, vec![("user", users), ("text", text), ("links", links)]).await;
            }
            _ => {}
        }
        let mut out = Vec::with_capacity(self.targets.len());
        for t in &self.targets {
            let params = if self.mode == "call" {
                let mut p = vec![("user", t.clone()), ("text", text.clone())];
                if let Some(l) = &self.lang {
                    p.push(("lang", l.clone()));
                }
                if let Some(r) = self.repeat {
                    p.push(("rpt", r.to_string()));
                }
                if let Some(c) = self.cc {
                    p.push(("cc", c.to_string()));
                }
                if let Some(t) = self.timeout {
                    p.push(("timeout", t.to_string()));
                }
                p
            } else {
                vec![("phone", t.clone()), ("apikey", key()), ("text", text.clone())]
            };
            out.push(self.get(transport, params).await);
        }
        combine(out)
    }
}
