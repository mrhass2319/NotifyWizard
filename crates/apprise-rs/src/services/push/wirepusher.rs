//! WirePusher (optional AES-128-CBC message encryption). Ported from Apprise `wirepusher.py`.

use async_trait::async_trait;
use base64::Engine;
use rand::RngCore;
use secrecy::SecretString;
use sha1::{Digest, Sha1};
use url::Url;

use super::common::*;
use crate::services::*;
use crate::transport::HttpRequest;
use crate::url::AppriseUrl;
use crate::{Message, Transport};

pub(crate) static INFO: ServiceInfo = ServiceInfo {
    id: "wirepusher",
    name: "WirePusher",
    schemas: &["wirepusher"],
    docs_url: "https://github.com/caronc/apprise/wiki/Notify_wirepusher",
    tier: 2,
    supports_markdown: false,
    supports_html: false,
    max_body_len: None,
    example: "wirepusher://{target_id}",
};

const API: &str = "https://wirepusher.com/send";

pub(crate) struct WirePusher {
    targets: Vec<SecretString>,
    wp_type: Option<String>,
    emergency: bool,
    callback: Option<String>,
    action: Option<String>,
    image: Option<String>,
    password: Option<SecretString>,
    pub(crate) base: Url,
}

/// Upstream scheme: key = first 16 bytes of SHA1(password), AES-CBC/PKCS7,
/// base64 with `+/=` mapped to `-._`.
pub(crate) fn encrypt(text: &str, password: &str, iv: &[u8; 16]) -> String {
    let digest = Sha1::digest(password.as_bytes());
    let mut key = [0u8; 16];
    key.copy_from_slice(&digest[..16]);
    let out = base64::engine::general_purpose::STANDARD.encode(aes128_cbc(&key, iv, text.as_bytes()));
    out.chars()
        .map(|c| match c {
            '+' => '-',
            '/' => '.',
            '=' => '_',
            c => c,
        })
        .collect()
}

impl WirePusher {
    pub(crate) fn from_url(url: &str) -> Result<Self, ParseError> {
        let u = AppriseUrl::parse(url)?;
        let raw = Some(u.host.clone())
            .filter(|h| !h.is_empty())
            .into_iter()
            .chain(u.path.iter().cloned())
            .chain(u.get_list("to"));
        let targets = raw
            .map(|t| token(Some(&t), "target_id", 4..=32, |c| c.is_ascii_alphanumeric()).map(secret))
            .collect::<Result<Vec<_>, _>>()?;
        if targets.is_empty() {
            return Err(ParseError::Missing("target_id"));
        }
        let wp_type = u.get("type").map(str::trim).filter(|t| !t.is_empty());
        let wp_type = wp_type.map(|t| token(Some(t), "type", 1..=64, token_char)).transpose()?;
        let emergency = match u.get("priority").map(|p| p.trim().to_ascii_lowercase()).filter(|p| !p.is_empty()) {
            Some(p) if "emergency".starts_with(&p) => true,
            Some(p) if "normal".starts_with(&p) => false,
            Some(_) => return Err(invalid("priority", "must be normal or emergency")),
            None => false,
        };
        let password = u.get_any(&["password", "pass"]).filter(|p| !p.is_empty()).map(secret);
        if password.is_some() && wp_type.is_none() {
            return Err(invalid("type", "encryption requires a message type (`type=`)"));
        }
        Ok(Self {
            targets,
            wp_type,
            emergency,
            callback: link(u.get("callback"), "callback")?,
            action: link(u.get_any(&["action", "click"]), "action")?,
            image: link(u.get("image_url"), "image_url")?,
            password,
            base: fixed_base(API),
        })
    }
}

pub(crate) fn parse(url: &str) -> Result<Box<dyn Notifier>, ParseError> {
    Ok(Box::new(WirePusher::from_url(url)?))
}

#[async_trait]
impl Notifier for WirePusher {
    fn service(&self) -> &'static ServiceInfo {
        &INFO
    }

    fn redacted_url(&self) -> String {
        let parts: Vec<&str> = self.targets.iter().map(|_| MASK).collect();
        let o = |v: &Option<String>| v.clone().unwrap_or_default();
        redacted(
            "wirepusher",
            &parts,
            &[
                ("priority", if self.emergency { "emergency".into() } else { String::new() }),
                ("type", o(&self.wp_type)),
                ("callback", o(&self.callback)),
                ("action", o(&self.action)),
                ("image_url", o(&self.image)),
                ("password", if self.password.is_some() { MASK.into() } else { String::new() }),
            ],
        )
    }

    fn target_hosts(&self) -> Vec<String> {
        vec![display_host(&self.base)]
    }

    async fn send(&self, transport: &Transport, message: &Message) -> Outcome {
        let t = title(message, 250);
        let mut t = if t.is_empty() { "Apprise Notifications".to_string() } else { t };
        let mut body = text(message, None);
        let mut base = Vec::new();
        if let Some(pw) = &self.password {
            let mut iv = [0u8; 16];
            rand::thread_rng().fill_bytes(&mut iv);
            base.push(("iv".to_string(), hex::encode(iv)));
            t = encrypt(&t, expose(pw), &iv);
            body = encrypt(&body, expose(pw), &iv);
        }
        base.push(("title".into(), t));
        base.push(("message".into(), body));
        if let Some(ty) = &self.wp_type {
            base.push(("type".into(), ty.clone()));
        }
        if self.emergency {
            base.push(("priority".into(), "emergency".into()));
            if let Some(c) = &self.callback {
                base.push(("callback".into(), c.clone()));
            }
        }
        if let Some(a) = &self.action {
            base.push(("action".into(), a.clone()));
        }
        if let Some(i) = &self.image {
            base.push(("image_url".into(), i.clone()));
        }
        let mut outcomes = Vec::new();
        for batch in self.targets.chunks(5) {
            let ids: Vec<&str> = batch.iter().map(expose).collect();
            let mut form = base.clone();
            form.push(("id".into(), ids.join(",")));
            let mut req = HttpRequest::post(self.base.clone()).form(form).fixed(is_host(&self.base, "wirepusher.com"));
            for id in &ids {
                req = req.secret(id);
            }
            if let Some(pw) = &self.password {
                req = req.secret(expose(pw));
            }
            outcomes.push(
                send_check(transport, req, |r| {
                    let v = r.json().unwrap_or_default();
                    let failed: Vec<usize> = ids
                        .iter()
                        .enumerate()
                        .filter(|(_, id)| {
                            v.get("results").and_then(|m| m.get(**id)).and_then(|s| s.as_str()) != Some("success")
                        })
                        .map(|(i, _)| i + 1)
                        .collect();
                    if failed.is_empty() {
                        Ok(None)
                    } else {
                        Err(format!("WirePusher did not accept target(s) #{failed:?} in batch"))
                    }
                })
                .await,
            );
        }
        combine(outcomes)
    }
}
