//! PushWard (optional AES-256-GCM end-to-end encryption). Ported from Apprise `pushward.py`.

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use async_trait::async_trait;
use base64::Engine;
use rand::RngCore;
use secrecy::SecretString;
use serde_json::{json, Map, Value};
use sha2::Sha256;
use url::Url;

use super::common::*;
use crate::services::*;
use crate::transport::HttpRequest;
use crate::url::AppriseUrl;
use crate::{Message, NotifyType, Transport};

pub(crate) static INFO: ServiceInfo = ServiceInfo {
    id: "pushward",
    name: "PushWard",
    schemas: &["pushward"],
    docs_url: "https://github.com/caronc/apprise/wiki/Notify_pushward",
    tier: 2,
    supports_markdown: false,
    supports_html: false,
    max_body_len: Some(3000),
    example: "pushward://{apikey}",
};

const API: &str = "https://api.pushward.app/notifications";
const LEVELS: &[&str] = &["passive", "active", "time-sensitive", "critical"];
const ENVELOPE_MAX: usize = 3072;
const PLAINTEXT_MAX: usize = (ENVELOPE_MAX - 13) * 3 / 4 - 28;

pub(crate) struct PushWard {
    apikey: SecretString,
    level: Option<&'static str>,
    levels: [&'static str; 4],
    volume: Option<f64>,
    ack: bool,
    repeat: u32,
    expire: u32,
    url: Option<String>,
    subtitle: Option<String>,
    thread: Option<String>,
    collapse: Option<String>,
    snooze: Vec<u32>,
    key: Option<SecretString>,
    e2ee: bool,
    pub(crate) base: Url,
}

const DEFAULT_LEVELS: [&str; 4] = ["active", "active", "time-sensitive", "time-sensitive"];

fn level(v: &str) -> Result<&'static str, ParseError> {
    let v = v.trim().to_ascii_lowercase();
    LEVELS
        .iter()
        .copied()
        .find(|l| *l == v)
        .or_else(|| LEVELS.iter().copied().find(|l| !v.is_empty() && l.starts_with(&v)))
        .ok_or_else(|| invalid("level", format!("unsupported PushWard level `{v}`")))
}

fn idx(t: NotifyType) -> usize {
    match t {
        NotifyType::Info => 0,
        NotifyType::Success => 1,
        NotifyType::Warning => 2,
        NotifyType::Failure => 3,
    }
}

fn bounded(v: Option<&str>, field: &'static str, max: usize) -> Result<Option<String>, ParseError> {
    match v.filter(|v| !v.is_empty()) {
        Some(v) if v.chars().count() > max || v.chars().any(char::is_control) => {
            Err(invalid(field, format!("must be at most {max} printable characters")))
        }
        v => Ok(v.map(str::to_string)),
    }
}

fn int_in(
    v: Option<&str>,
    field: &'static str,
    range: std::ops::RangeInclusive<u32>,
    def: u32,
) -> Result<u32, ParseError> {
    match v {
        None => Ok(def),
        Some(v) => v
            .trim()
            .parse::<u32>()
            .ok()
            .filter(|n| range.contains(n))
            .ok_or_else(|| invalid(field, format!("must be between {} and {}", range.start(), range.end()))),
    }
}

fn hkdf(key: &[u8], info: &[u8], len: usize) -> Vec<u8> {
    let mut out = vec![0u8; len];
    // `len` is at most 32 bytes, far below the HKDF-SHA256 output limit.
    let _ = hkdf::Hkdf::<Sha256>::new(None, key).expand(info, &mut out);
    out
}

pub(crate) fn encrypt(key_hex: &str, fields: &Map<String, Value>, nonce: [u8; 12]) -> Result<String, String> {
    let key = hex::decode(key_hex).map_err(|_| "invalid encryption key".to_string())?;
    let mut plain = serde_json::to_vec(fields).map_err(|e| e.to_string())?;
    let pad = (64 - plain.len() % 64) % 64;
    if plain.len() + pad <= PLAINTEXT_MAX {
        plain.extend(std::iter::repeat_n(b' ', pad));
    }
    let kid = hex::encode(hkdf(&key, b"pushward/e2e/v1/kid", 4));
    let cipher = Aes256Gcm::new_from_slice(&hkdf(&key, b"pushward/e2e/v1/enc", 32)).map_err(|e| e.to_string())?;
    let aad = format!("pw1.{kid}");
    let sealed = cipher
        .encrypt(Nonce::from_slice(&nonce), Payload { msg: &plain, aad: aad.as_bytes() })
        .map_err(|_| "encryption failed".to_string())?;
    let mut raw = nonce.to_vec();
    raw.extend(sealed);
    Ok(format!("{aad}.{}", base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(raw)))
}

impl PushWard {
    pub(crate) fn from_url(url: &str) -> Result<Self, ParseError> {
        let u = AppriseUrl::parse(url)?;
        let key = token(arg_or_host(&u, &["apikey"]), "apikey", 5..=256, |c| c.is_ascii_alphanumeric() || c == '_')?;
        if !key.to_ascii_lowercase().starts_with("hlk_") || key[4..].contains('_') {
            return Err(invalid("apikey", "PushWard integration keys look like `hlk_...`"));
        }
        let mut levels = DEFAULT_LEVELS;
        for (i, k) in ["info", "success", "warning", "failure"].iter().enumerate() {
            if let Some(v) = u.get(k).filter(|v| !v.is_empty()) {
                levels[i] = level(v)?;
            }
        }
        let volume = match u.get("volume") {
            Some(v) => Some(
                v.trim()
                    .parse::<f64>()
                    .ok()
                    .filter(|f| (0.0..=1.0).contains(f))
                    .ok_or_else(|| invalid("volume", "must be between 0.0 and 1.0"))?,
            ),
            None => None,
        };
        let ack = u.get_bool("ack", false);
        let snooze = match u.get("snooze") {
            Some(s) => {
                let list: Vec<u32> = crate::url::split_list(s)
                    .iter()
                    .map(|v| v.parse::<u32>().ok().filter(|n| (1..=1440).contains(n)))
                    .collect::<Option<_>>()
                    .ok_or_else(|| invalid("snooze", "values must be minutes between 1 and 1440"))?;
                let mut uniq = list.clone();
                uniq.sort_unstable();
                uniq.dedup();
                if list.is_empty() || list.len() > 3 || uniq.len() != list.len() {
                    return Err(invalid("snooze", "provide 1-3 distinct values"));
                }
                list
            }
            None => Vec::new(),
        };
        if ack && !snooze.is_empty() {
            return Err(invalid("snooze", "cannot be combined with ack"));
        }
        let enc_key = match u.get("key") {
            Some(k) => {
                let k: String = k.split_whitespace().collect::<String>().to_ascii_lowercase();
                if k.len() != 64 || !k.chars().all(is_hex) {
                    return Err(invalid("key", "must be 64 hex characters"));
                }
                Some(k)
            }
            None => None,
        };
        let e2ee = u.get_bool("e2ee", true);
        if u.get("e2ee").is_some() && e2ee && enc_key.is_none() {
            return Err(invalid("e2ee", "requires an encryption key (`key=`)"));
        }
        Ok(Self {
            apikey: secret(key),
            level: u.get("level").filter(|v| !v.is_empty()).map(level).transpose()?,
            levels,
            volume,
            ack,
            repeat: int_in(u.get("repeat"), "repeat", 30..=3600, 60)?,
            expire: int_in(u.get("expire"), "expire", 60..=10800, 3600)?,
            url: bounded(link(u.get("url"), "url")?.as_deref(), "url", 2048)?,
            subtitle: bounded(u.get("subtitle"), "subtitle", 256)?,
            thread: bounded(u.get("thread"), "thread", 128)?,
            collapse: bounded(u.get("collapse"), "collapse", 64)?,
            snooze,
            key: enc_key.map(secret),
            e2ee,
            base: fixed_base(API),
        })
    }
}

pub(crate) fn parse(url: &str) -> Result<Box<dyn Notifier>, ParseError> {
    Ok(Box::new(PushWard::from_url(url)?))
}

#[async_trait]
impl Notifier for PushWard {
    fn service(&self) -> &'static ServiceInfo {
        &INFO
    }

    fn redacted_url(&self) -> String {
        let mut params: Vec<(&str, String)> = vec![("level", self.level.unwrap_or_default().into())];
        for (i, k) in ["info", "success", "warning", "failure"].iter().enumerate() {
            if self.levels[i] != DEFAULT_LEVELS[i] {
                params.push((k, self.levels[i].into()));
            }
        }
        let masked = self.key.is_some() && self.e2ee;
        let hide = |v: &Option<String>| {
            v.as_ref().map(|v| if masked { MASK.to_string() } else { v.clone() }).unwrap_or_default()
        };
        params.extend([
            ("volume", self.volume.map(|v| v.to_string()).unwrap_or_default()),
            ("ack", if self.ack { "yes".into() } else { String::new() }),
            ("repeat", if self.repeat != 60 { self.repeat.to_string() } else { String::new() }),
            ("expire", if self.expire != 3600 { self.expire.to_string() } else { String::new() }),
            ("url", hide(&self.url)),
            ("subtitle", hide(&self.subtitle)),
            ("thread", self.thread.clone().unwrap_or_default()),
            ("collapse", self.collapse.clone().unwrap_or_default()),
            ("snooze", self.snooze.iter().map(u32::to_string).collect::<Vec<_>>().join(",")),
            ("key", if self.key.is_some() { MASK.into() } else { String::new() }),
            ("e2ee", if self.e2ee { String::new() } else { "no".into() }),
        ]);
        redacted("pushward", &[MASK], &params)
    }

    fn target_hosts(&self) -> Vec<String> {
        vec![display_host(&self.base)]
    }

    async fn send(&self, transport: &Transport, message: &Message) -> Outcome {
        let lvl = self.level.unwrap_or(self.levels[idx(message.notify_type)]);
        let t = title(message, 256);
        let mut p = json!({
            "title": if t.is_empty() { APP_ID.to_string() } else { t },
            "body": text(message, INFO.max_body_len),
            "level": lvl,
            "source": "apprise",
            "source_display_name": APP_ID,
            "icon_url": image_url(message.notify_type, "128x128"),
        });
        if lvl == "critical" {
            if let Some(v) = self.volume {
                p["volume"] = json!(v);
            }
        }
        if self.ack && lvl != "passive" {
            p["acknowledge"] = json!({ "repeat_seconds": self.repeat, "expire_seconds": self.expire });
        }
        for (k, v) in [
            ("url", &self.url),
            ("subtitle", &self.subtitle),
            ("thread_id", &self.thread),
            ("collapse_id", &self.collapse),
        ] {
            if let Some(v) = v {
                p[k] = json!(v);
            }
        }
        if !self.snooze.is_empty() {
            p["snooze"] = json!(self.snooze);
        }
        if let (Some(key), true, Value::Object(obj)) = (&self.key, self.e2ee, &mut p) {
            let mut fields = Map::new();
            for f in ["title", "subtitle", "body", "url"] {
                if let Some(v) = obj.remove(f) {
                    fields.insert(f.to_string(), v);
                }
            }
            if fields.get("body").and_then(Value::as_str).is_none_or(str::is_empty) {
                return Outcome::Rejected { reason: "PushWard E2EE requires a non-empty body".into() };
            }
            let mut nonce = [0u8; 12];
            rand::thread_rng().fill_bytes(&mut nonce);
            match encrypt(expose(key), &fields, nonce) {
                Ok(env) if env.len() <= ENVELOPE_MAX => {
                    obj.insert("encrypted".into(), json!(env));
                }
                Ok(_) => return Outcome::Rejected { reason: "PushWard encrypted envelope too large".into() },
                Err(e) => return Outcome::Rejected { reason: e },
            }
        }
        let req = HttpRequest::post(self.base.clone())
            .bearer(expose(&self.apikey))
            .json(p)
            .fixed(is_host(&self.base, "api.pushward.app"));
        transport.send(req, |_| None).await
    }
}
