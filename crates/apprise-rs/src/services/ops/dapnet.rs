//! DAPNET (Hampager). Ported from Apprise `dapnet.py`.
//!
//! Upstream posts to `http://www.hampager.de:8080/calls` (plaintext, Basic
//! auth); we use the same REST API through the TLS front end at
//! `https://hampager.de/api/calls`.

use async_trait::async_trait;
use secrecy::SecretString;
use serde_json::json;
use url::Url;

use super::super::*;
use crate::format::merged;
use crate::transport::HttpRequest;
use crate::url::{enc, split_list, AppriseUrl};
use crate::{BodyFormat, Message, Transport};

pub(crate) static INFO: ServiceInfo = ServiceInfo {
    id: "dapnet",
    name: "Dapnet",
    schemas: &["dapnet"],
    docs_url: "https://appriseit.com/services/dapnet/",
    tier: 2,
    supports_markdown: false,
    supports_html: false,
    max_body_len: Some(80),
    example: "dapnet://{user}:{password}@{callsign}",
};

const API: &str = "https://hampager.de/api/calls";
const HOST: &str = "hampager.de";
const BATCH: usize = 50;

pub(crate) struct Dapnet {
    user: String,
    password: SecretString,
    targets: Vec<String>,
    txgroups: Vec<String>,
    emergency: bool,
    batch: bool,
    pub(crate) base: Url,
}

/// Apprise `is_call_sign`: returns the upper-cased call sign without SSID.
fn call_sign(v: &str) -> Option<String> {
    let (cs, ssid) = v.split_once('-').map_or((v, None), |(c, s)| (c, Some(s)));
    if ssid.is_some_and(|s| s.is_empty() || s.len() > 2 || !s.chars().all(|c| c.is_ascii_digit())) {
        return None;
    }
    let b = cs.as_bytes();
    if !(3..=6).contains(&b.len()) || !b.iter().all(u8::is_ascii_alphanumeric) {
        return None;
    }
    // [0-9a-z]{1,2}[0-9][a-z0-9]{1,3}: a digit at index 1 or 2 with 1-3 chars after it.
    let ok = (1..=2).any(|i| b.get(i).is_some_and(u8::is_ascii_digit) && (1..=3).contains(&(b.len() - i - 1)));
    ok.then(|| cs.to_ascii_uppercase())
}

impl Dapnet {
    pub(crate) fn from_url(url: &str) -> Result<Self, ParseError> {
        let u = AppriseUrl::parse(url)?;
        let user = token(u.user.as_deref(), "user", 1..=64, alnum_dash)?;
        let password = u.password.clone().filter(|p| !p.is_empty()).ok_or(ParseError::Missing("password"))?;
        let mut targets = Vec::new();
        let host = (!u.host.is_empty()).then(|| u.host.clone());
        for t in host.into_iter().chain(u.path.iter().cloned()).chain(u.get_list("to")) {
            let cs = call_sign(&t).ok_or_else(|| invalid("callsign", format!("`{t}` is not a call sign")))?;
            if !targets.contains(&cs) {
                targets.push(cs);
            }
        }
        if targets.is_empty() {
            return Err(ParseError::Missing("callsign"));
        }
        let emergency = match u.get("priority").map(str::to_ascii_lowercase) {
            Some(p) => p.starts_with('e') || p.starts_with('1'),
            None => false,
        };
        let mut txgroups: Vec<String> =
            u.get("txgroups").map(split_list).unwrap_or_default().into_iter().map(|g| g.to_ascii_lowercase()).collect();
        if txgroups.is_empty() {
            txgroups.push("dl-all".into());
        }
        for g in &txgroups {
            token(Some(g), "txgroups", 1..=64, alnum_dash)?;
        }
        Ok(Self {
            user,
            password: secret(password),
            targets,
            txgroups,
            emergency,
            batch: u.get_bool("batch", false),
            base: fixed_base(API),
        })
    }
}

pub(crate) fn parse(url: &str) -> Result<Box<dyn Notifier>, ParseError> {
    Ok(Box::new(Dapnet::from_url(url)?))
}

#[async_trait]
impl Notifier for Dapnet {
    fn service(&self) -> &'static ServiceInfo {
        &INFO
    }

    fn redacted_url(&self) -> String {
        format!(
            "dapnet://{}:{MASK}@{}/?priority={}&batch={}&txgroups={}",
            enc(&self.user),
            self.targets.join("/"),
            if self.emergency { "emergency" } else { "normal" },
            if self.batch { "yes" } else { "no" },
            enc(&self.txgroups.join(","))
        )
    }

    fn target_hosts(&self) -> Vec<String> {
        vec![display_host(&self.base)]
    }

    async fn send(&self, transport: &Transport, message: &Message) -> Outcome {
        let text = merged(message, BodyFormat::Text, INFO.max_body_len);
        let size = if self.batch { BATCH } else { 1 };
        let pw = expose(&self.password);
        let mut out = Vec::new();
        for chunk in self.targets.chunks(size) {
            let payload = json!({
                "text": text,
                "callSignNames": chunk,
                "transmitterGroupNames": self.txgroups,
                "emergency": self.emergency,
            });
            let req = HttpRequest::post(self.base.clone())
                .basic(&self.user, Some(pw))
                .json(payload)
                .fixed(is_host(&self.base, HOST));
            out.push(transport.send(req, |_| None).await);
        }
        combine(out)
    }
}
