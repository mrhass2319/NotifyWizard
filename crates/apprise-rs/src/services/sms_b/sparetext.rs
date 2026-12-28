//! Sparetext (cloud or self-hosted). Ported from Apprise `sparetext.py`.

use async_trait::async_trait;
use secrecy::SecretString;
use serde_json::json;
use url::Url;

use super::common::{any_ok, bool_arg, choice, send_checked, sms_body};
use super::phone;
use crate::services::{alnum_dash, combine, display_host, expose, fixed_base, is_host, secret, token, MASK};
use crate::transport::HttpRequest;
use crate::url::{enc, join, validate_hostname, AppriseUrl};
use crate::{Message, Notifier, Outcome, ParseError, ServiceInfo, Transport};

pub(crate) static INFO: ServiceInfo = ServiceInfo {
    id: "sparetext",
    name: "Sparetext",
    schemas: &["sparetext", "sparetexts"],
    docs_url: "https://appriseit.com/services/sparetext/",
    tier: 2,
    supports_markdown: false,
    supports_html: false,
    max_body_len: Some(1600),
    example: "sparetext://{apikey}/{phone}",
};

const API: &str = "https://sparetext.dev/api/v1/";
const HOST: &str = "sparetext.dev";
const BATCH: usize = 100;

fn is_official(h: &str) -> bool {
    let h = h.trim_end_matches('.').to_ascii_lowercase();
    h == HOST || h == "www.sparetext.dev"
}

fn looks_like_key(s: &str) -> bool {
    let lower = s.to_ascii_lowercase();
    lower
        .strip_prefix("spt_")
        .and_then(|r| r.split_once('_'))
        .is_some_and(|(mid, _)| !mid.is_empty() && mid.chars().all(|c| c.is_ascii_alphanumeric()))
}

pub(crate) struct Sparetext {
    apikey: SecretString,
    targets: Vec<String>,
    device: Option<String>,
    batch: bool,
    private: bool,
    secure: bool,
    user: Option<String>,
    password: Option<SecretString>,
    pub(crate) base: Url,
}

impl Sparetext {
    pub(crate) fn from_url(url: &str) -> Result<Self, ParseError> {
        let u = AppriseUrl::parse(url)?;
        let mut path = u.path.clone();
        let key = u.get("key").map(str::to_string);
        let host = u.host.clone();
        let official = is_official(&host);
        let private = match u.get("mode") {
            Some(m) => choice(m, &["cloud", "private"], "mode")? == "private",
            None if official || looks_like_key(&host) => false,
            None if u.user.is_some() || u.password.is_some() || u.port.is_some() => true,
            None => {
                validate_hostname(&host).is_ok()
                    && phone::parse(&host, 10).is_none()
                    && (key.is_some()
                        || !host.chars().all(alnum_dash)
                        || path.first().is_some_and(|p| looks_like_key(p)))
            }
        };
        let mut raw = Vec::new();
        let apikey = if private {
            key.or_else(|| (!path.is_empty()).then(|| path.remove(0)))
        } else if let Some(k) = key {
            if !official && !host.is_empty() {
                raw.push(host.clone());
            }
            Some(k)
        } else if !official {
            Some(host.clone())
        } else {
            (!path.is_empty()).then(|| path.remove(0))
        };
        let apikey = token(apikey.as_deref(), "apikey", 1..=256, alnum_dash)?;
        raw.extend(path);
        raw.extend(u.get_list("to"));
        let targets: Vec<String> = phone::list(&raw, 10)?.iter().map(|p| p.as_written()).collect();
        if targets.is_empty() {
            return Err(ParseError::Missing("targets"));
        }
        let secure = u.schema == "sparetexts";
        let base = if private { join(&u.base_url(secure, &[])?, &["api", "v1", ""]) } else { fixed_base(API) };
        Ok(Self {
            apikey: secret(apikey),
            targets,
            device: u.get("device").map(|d| token(Some(d), "device", 1..=128, alnum_dash)).transpose()?,
            batch: bool_arg(&u, "batch", true)?,
            private,
            secure,
            user: if private { u.user.clone().filter(|s| !s.is_empty()) } else { None },
            password: if private { u.password.clone().filter(|s| !s.is_empty()).map(secret) } else { None },
            base,
        })
    }
}

pub(crate) fn parse(url: &str) -> Result<Box<dyn Notifier>, ParseError> {
    Ok(Box::new(Sparetext::from_url(url)?))
}

#[async_trait]
impl Notifier for Sparetext {
    fn service(&self) -> &'static ServiceInfo {
        &INFO
    }

    fn redacted_url(&self) -> String {
        let mut q = vec![format!("batch={}", if self.batch { "yes" } else { "no" })];
        if let Some(d) = &self.device {
            q.push(format!("device={}", enc(d)));
        }
        let targets: Vec<String> = self.targets.iter().map(|t| enc(t)).collect();
        if self.private {
            let auth = match (&self.user, &self.password) {
                (Some(u), Some(_)) => format!("{}:{MASK}@", enc(u)),
                (Some(u), None) => format!("{}@", enc(u)),
                _ => String::new(),
            };
            format!(
                "{}://{auth}{}/{MASK}/{}?mode=private&{}",
                if self.secure { "sparetexts" } else { "sparetext" },
                display_host(&self.base),
                targets.join("/"),
                q.join("&")
            )
        } else {
            format!("sparetext://{MASK}/{}?{}", targets.join("/"), q.join("&"))
        }
    }

    fn target_hosts(&self) -> Vec<String> {
        vec![display_host(&self.base)]
    }

    async fn send(&self, transport: &Transport, message: &Message) -> Outcome {
        let body = sms_body(message, INFO.max_body_len);
        let url = join(&self.base, &["messages"]);
        let size = if self.batch { BATCH } else { 1 };
        let mut outcomes = Vec::new();
        for chunk in self.targets.chunks(size) {
            let mut payload = json!({ "to": chunk, "text": body });
            if let Some(d) = &self.device {
                payload["deviceId"] = json!(d);
            }
            let mut req = HttpRequest::post(url.clone())
                .header("Accept", "application/json")
                .header("x-api-key", expose(&self.apikey))
                .header("Idempotency-Key", uuid::Uuid::new_v4().to_string())
                .secret(expose(&self.apikey))
                .fixed(!self.private && is_host(&self.base, HOST))
                .json(payload);
            if let Some(user) = &self.user {
                req = req.basic(user, self.password.as_ref().map(expose));
            }
            outcomes.push(send_checked(transport, req, &[201, 202], any_ok).await);
        }
        combine(outcomes)
    }
}
