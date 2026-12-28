//! Zoho Cliq channel/bot webhooks. Ported from Apprise `cliq.py`.

use async_trait::async_trait;
use secrecy::SecretString;
use serde_json::json;
use url::Url;

use super::common::{image_url, native};
use crate::format::{body_as, title_text, truncate};
use crate::services::*;
use crate::transport::HttpRequest;
use crate::url::{enc, join, AppriseUrl};
use crate::{BodyFormat, Message, Transport};

pub(crate) static INFO: ServiceInfo = ServiceInfo {
    id: "cliq",
    name: "Zoho Cliq",
    schemas: &["cliq", "zcliq", "zohocliq"],
    docs_url: "https://appriseit.com/services/cliq/",
    tier: 2,
    supports_markdown: false,
    supports_html: false,
    max_body_len: Some(5000),
    example: "cliq://{token}/{targets}",
};

const REGIONS: &[(&str, &str)] = &[
    ("us", "cliq.zoho.com"),
    ("eu", "cliq.zoho.eu"),
    ("in", "cliq.zoho.in"),
    ("au", "cliq.zoho.com.au"),
    ("cn", "cliq.zoho.com.cn"),
    ("jp", "cliq.zoho.jp"),
    ("sa", "cliq.zoho.sa"),
    ("uk", "cliq.zoho.uk"),
    ("ca", "cliq.zohocloud.ca"),
];

pub(crate) struct Cliq {
    token: SecretString,
    botname: Option<String>,
    region: &'static str,
    company: Option<String>,
    targets: Vec<String>,
    include_image: bool,
    broadcast: bool,
    pub(crate) base: Url,
}

fn name_ok(s: &str) -> bool {
    !s.is_empty() && s.len() <= 128 && s.chars().all(|c| c.is_ascii_alphanumeric() || "_.-".contains(c))
}

impl Cliq {
    pub(crate) fn from_url(url: &str) -> Result<Self, ParseError> {
        let u = AppriseUrl::parse(url)?;
        let tok = u.get("token").unwrap_or(&u.host);
        let parts_ok = tok.split('.').count() >= 2
            && tok.split('.').all(|p| !p.is_empty() && p.chars().all(|c| c.is_ascii_alphanumeric()));
        if tok.len() > 512 || !parts_ok {
            return Err(invalid("token", "expected a dotted alphanumeric webhook token"));
        }
        let region_arg = u.get("region").map(|r| r.trim().to_ascii_lowercase()).unwrap_or_else(|| "us".into());
        let (region, domain) = REGIONS
            .iter()
            .find(|(r, _)| *r == region_arg)
            .ok_or_else(|| invalid("region", "unknown Zoho Cliq region"))?;
        let company = match u.get("company") {
            None => None,
            Some(c) => Some(token(Some(c), "company", 1..=64, alnum_dash)?),
        };
        let botname = u.get("botname").map(str::to_string).or(u.user.clone()).map(|b| b.trim().to_string());
        let botname = botname.filter(|b| !b.is_empty());
        if botname.as_ref().is_some_and(|b| b.len() > 128 || b.chars().any(char::is_control)) {
            return Err(invalid("botname", "invalid bot name"));
        }
        let mut targets = Vec::new();
        for t in u.path.iter().cloned().chain(u.get_list("to")) {
            let norm = if let Some(b) = t.strip_prefix('@') {
                name_ok(b).then(|| format!("@{b}"))
            } else {
                let c = t.strip_prefix('#').unwrap_or(&t);
                name_ok(c).then(|| format!("#{c}"))
            };
            targets.push(norm.ok_or_else(|| invalid("target", "invalid channel or bot name"))?);
        }
        if targets.is_empty() {
            return Err(ParseError::Missing("targets"));
        }
        Ok(Self {
            token: secret(tok.to_string()),
            botname,
            region,
            company,
            targets,
            include_image: u.get_bool("image", true),
            broadcast: u.get_bool("broadcast", false),
            base: fixed_base(&format!("https://{domain}/")),
        })
    }
}

pub(crate) fn parse(url: &str) -> Result<Box<dyn Notifier>, ParseError> {
    Ok(Box::new(Cliq::from_url(url)?))
}

/// `https://cliq.zoho.<tld>/[company/{id}/]api/v2/{channelsbyname|bots}/{name}/message?zapikey=...`.
pub(crate) fn parse_native(url: &str) -> Option<Result<Box<dyn Notifier>, ParseError>> {
    let host = Url::parse(url).ok()?.host_str()?.to_ascii_lowercase();
    let region = REGIONS.iter().find(|(_, d)| *d == host)?.0;
    let (segs, q) = native(url, &[host.as_str()], &[])?;
    let segs: Vec<&str> = segs.iter().map(String::as_str).collect();
    let (company, rest) = match segs.as_slice() {
        ["company", c, rest @ ..] => (Some(*c), rest),
        rest => (None, rest),
    };
    let (kind, name) = match rest {
        ["api", "v2", kind, name, "message"] => (*kind, *name),
        _ => return None,
    };
    let target = match kind {
        "bots" => format!("@{name}"),
        "channelsbyname" => format!("%23{name}"),
        _ => return None,
    };
    let tok = url::form_urlencoded::parse(q.trim_start_matches('?').as_bytes())
        .find(|(k, _)| k == "zapikey")
        .map(|(_, v)| v.into_owned())?;
    let company = company.map(|c| format!("&company={}", enc(c))).unwrap_or_default();
    Some(parse(&format!("cliq://{}/{target}?region={region}{company}", enc(&tok))))
}

#[async_trait]
impl Notifier for Cliq {
    fn service(&self) -> &'static ServiceInfo {
        &INFO
    }

    fn redacted_url(&self) -> String {
        let bot = self.botname.as_deref().map(|b| format!("{}@", enc(b))).unwrap_or_default();
        let targets: Vec<String> = self.targets.iter().map(|t| t.replace('#', "%23")).collect();
        let mut q = vec![
            format!("image={}", if self.include_image { "yes" } else { "no" }),
            format!("broadcast={}", if self.broadcast { "yes" } else { "no" }),
        ];
        if self.region != "us" {
            q.push(format!("region={}", self.region));
        }
        if let Some(c) = &self.company {
            q.push(format!("company={c}"));
        }
        format!("cliq://{bot}{MASK}/{}?{}", targets.join("/"), q.join("&"))
    }

    fn target_hosts(&self) -> Vec<String> {
        vec![display_host(&self.base)]
    }

    async fn send(&self, transport: &Transport, message: &Message) -> Outcome {
        let title = truncate(&title_text(message), 200);
        let body = body_as(message, BodyFormat::Text, INFO.max_body_len);
        let mut payload = json!({ "text": if body.is_empty() { title.clone() } else { body.clone() } });
        if !title.is_empty() && !body.is_empty() {
            payload["card"] = json!({ "title": title, "theme": "modern-inline" });
        }
        if self.botname.is_some() || self.include_image {
            payload["bot"] = json!({ "name": self.botname.as_deref().unwrap_or(APP_ID) });
            if self.include_image {
                payload["bot"]["image"] = json!(image_url(message.notify_type, "72x72"));
            }
        }
        let fixed = REGIONS.iter().any(|(_, d)| is_host(&self.base, d));
        let mut outcomes = Vec::new();
        for target in &self.targets {
            let (is_bot, name) = (target.starts_with('@'), &target[1..]);
            let mut segs: Vec<&str> = Vec::new();
            if let Some(c) = &self.company {
                segs.extend(["company", c.as_str()]);
            }
            segs.extend(["api", "v2", if is_bot { "bots" } else { "channelsbyname" }, name, "message"]);
            let mut url = join(&self.base, &segs);
            url.query_pairs_mut().append_pair("zapikey", expose(&self.token));
            let mut p = payload.clone();
            if is_bot && self.broadcast {
                p["broadcast"] = json!(true);
            }
            let req = HttpRequest::post(url).json(p).fixed(fixed).secret(expose(&self.token));
            outcomes.push(transport.send(req, |_| None).await);
        }
        combine(outcomes)
    }
}
