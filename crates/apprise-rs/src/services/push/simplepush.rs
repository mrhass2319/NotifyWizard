//! Simplepush. Ported from Apprise `simplepush.py`.
//!
//! End-to-end encryption follows upstream: a URL password derives an
//! XChaCha20-Poly1305 key via Argon2id + HKDF (salted with the topic, or the
//! account password salt), and integration keys open the organisation keys
//! wrapped for them with NaCl `crypto_box`. Attachments are not supported.

use std::collections::{BTreeMap, HashMap};
use std::sync::Mutex;

use async_trait::async_trait;
use base64::Engine;
use chacha20poly1305::aead::{Aead, KeyInit};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use reqwest::Method;
use secrecy::SecretString;
use serde_json::{json, Value};
use sha2::{Digest, Sha256, Sha512};
use url::Url;

use super::common::*;
use crate::format::body_as;
use crate::services::*;
use crate::transport::HttpRequest;
use crate::url::{enc, join, split_list, AppriseUrl};
use crate::{BodyFormat, Message, Transport};

pub(crate) static INFO: ServiceInfo = ServiceInfo {
    id: "simplepush",
    name: "Simplepush",
    schemas: &["spush", "simplepush"],
    docs_url: "https://github.com/caronc/apprise/wiki/Notify_simplepush",
    tier: 2,
    supports_markdown: true,
    supports_html: false,
    max_body_len: Some(7000),
    example: "spush://{token}",
};

const API: &str = "https://api.simplepu.sh/v1/";
const B64: base64::engine::GeneralPurpose = base64::engine::general_purpose::STANDARD;
/// Server limits on the ciphertext of encrypted fields.
const ENC_TITLE_MAX: usize = 500;
const ENC_CONTENT_MAX: usize = 10000;
const PRIORITY_MAP: &[(&str, u8)] = &[("mi", 1), ("l", 2), ("d", 3), ("n", 3), ("h", 4), ("c", 5), ("e", 5), ("ma", 5)];

pub(crate) struct SimplePush {
    token: SecretString,
    password: Option<SecretString>,
    integration: bool,
    seed: [u8; 32],
    topics: Vec<String>,
    members: Vec<String>,
    broadcast: bool,
    shared: bool,
    priority: Option<u8>,
    volume: Option<f64>,
    tag: Option<String>,
    links: Vec<String>,
    topic_auth: Option<SecretString>,
    pub(crate) base: Url,
    keys: Mutex<HashMap<String, ([u8; 32], String)>>,
    account_salt: Mutex<Option<String>>,
    org_keys: Mutex<Option<BTreeMap<i64, [u8; 32]>>>,
}

/// `sha256(salt)[:16] --Argon2id(password)--> master(64)`, then
/// `HKDF-SHA256-Expand(master, "symmetric-key")` and the key fingerprint
/// `base64(sha256(key)[:8])`.
pub(crate) fn derive_key(password: &str, salt: &str) -> Result<([u8; 32], String), String> {
    let salt = Sha256::digest(salt.as_bytes());
    let params = argon2::Params::new(64 * 1024, 3, 1, Some(64)).map_err(|e| e.to_string())?;
    let a2 = argon2::Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, params);
    let mut master = [0u8; 64];
    a2.hash_password_into(password.as_bytes(), &salt[..16], &mut master).map_err(|e| e.to_string())?;
    let hk = hkdf::Hkdf::<Sha256>::from_prk(&master).map_err(|e| e.to_string())?;
    let mut key = [0u8; 32];
    hk.expand(b"symmetric-key", &mut key).map_err(|e| e.to_string())?;
    let fp = B64.encode(&Sha256::digest(key)[..8]);
    Ok((key, fp))
}

/// XChaCha20-Poly1305: `nonce(24) || ciphertext || tag(16)`.
fn seal(data: &[u8], key: &[u8; 32]) -> Result<Vec<u8>, String> {
    let nonce: [u8; 24] = rand::random();
    let ct = XChaCha20Poly1305::new(key.into())
        .encrypt(XNonce::from_slice(&nonce), data)
        .map_err(|_| "encryption failed".to_string())?;
    Ok([nonce.as_slice(), &ct].concat())
}

/// Base64 of the sealed UTF-8 text.
fn encrypt_field(text: &str, key: &[u8; 32]) -> Result<String, String> {
    seal(text.as_bytes(), key).map(|b| B64.encode(b))
}

/// libsodium `crypto_box_seed_keypair`: the secret key is `sha512(seed)[:32]`.
pub(crate) fn seed_secret_key(seed: &[u8; 32]) -> crypto_box::SecretKey {
    let h = Sha512::digest(seed);
    let mut sk = [0u8; 32];
    sk.copy_from_slice(&h[..32]);
    crypto_box::SecretKey::from_bytes(sk)
}

/// Opens the organisation keys wrapped (`nonce(24) || crypto_box`) for this token.
fn open_org_keys(v: &Value, seed: &[u8; 32]) -> Option<BTreeMap<i64, [u8; 32]>> {
    use crypto_box::aead::Aead as _;
    let admin = B64.decode(v.get("adminPubkeyB64")?.as_str()?).ok()?;
    let admin = crypto_box::PublicKey::from_slice(&admin).ok()?;
    let sbox = crypto_box::SalsaBox::new(&admin, &seed_secret_key(seed));
    let mut keys = BTreeMap::new();
    for wrap in v.get("wrappedKeys")?.as_array()? {
        let blob = B64.decode(wrap.get("blob")?.as_str()?).ok()?;
        if blob.len() < 24 {
            return None;
        }
        let version = match wrap.get("version")? {
            Value::Number(n) => n.as_i64()?,
            Value::String(s) => s.trim().parse().ok()?,
            _ => return None,
        };
        let key = sbox.decrypt(crypto_box::Nonce::from_slice(&blob[..24]), &blob[24..]).ok()?;
        keys.insert(version, <[u8; 32]>::try_from(key.as_slice()).ok()?);
    }
    Some(keys)
}

fn truncate_bytes(s: &mut String, max: usize) {
    if s.len() > max {
        let mut i = max;
        while !s.is_char_boundary(i) {
            i -= 1;
        }
        s.truncate(i);
    }
}

impl SimplePush {
    fn credential(&self) -> &str {
        let t = expose(&self.token);
        if self.integration {
            t.split('.').next().unwrap_or(t)
        } else {
            t
        }
    }

    pub(crate) fn from_url(url: &str) -> Result<Self, ParseError> {
        let u = AppriseUrl::parse(url)?;
        let tok = token(Some(&u.host), "token", 1..=512, |c| alnum_dash(c) || c == '.' || c == '=')?;
        let integration = tok.starts_with("spi_");
        let mut seed = [0u8; 32];
        if integration {
            let (cred, s) = tok.split_once('.').unwrap_or((&tok, ""));
            let s = base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(s.trim_end_matches('='));
            match s.ok().and_then(|s| <[u8; 32]>::try_from(s.as_slice()).ok()) {
                Some(s) if cred != "spi_" => seed = s,
                _ => return Err(invalid("token", "integration keys look like `spi_<id>.<seed>`")),
            }
        }
        let password = u
            .get_any(&["password", "pass"])
            .or(u.user.as_deref())
            .or(u.password.as_deref())
            .filter(|p| !p.is_empty())
            .map(str::to_string);
        if integration && password.is_some() {
            return Err(invalid("password", "organisation sends use the organisation key, not a password"));
        }
        let broadcast = u.get_bool("broadcast", false);
        let (mut topics, mut members) = (Vec::new(), Vec::new());
        for t in u.path.iter().cloned().chain(u.get_list("to")) {
            let (list, v) = match t.strip_prefix('@') {
                Some(m) => (&mut members, m.trim().to_string()),
                None => (&mut topics, t.clone()),
            };
            list.push(token(Some(&v), "target", 1..=128, token_char)?);
        }
        if !integration && (broadcast || !members.is_empty()) {
            return Err(invalid("targets", "members and broadcast require an integration key"));
        }
        if integration && broadcast && !(topics.is_empty() && members.is_empty()) {
            return Err(invalid("broadcast", "cannot be combined with targets"));
        }
        if integration && !broadcast && topics.is_empty() && members.is_empty() {
            return Err(invalid("targets", "integration keys require a target or broadcast=yes"));
        }
        let priority = match u.get("priority").map(|p| p.trim().to_ascii_lowercase()).filter(|p| !p.is_empty()) {
            Some(p) => Some(
                match p.parse::<u8>() {
                    Ok(n @ 1..=5) => Some(n),
                    Ok(_) => None,
                    Err(_) => PRIORITY_MAP.iter().find(|(k, _)| p.starts_with(k)).map(|(_, v)| *v),
                }
                .ok_or_else(|| invalid("priority", "must be 1-5 or min/low/normal/high/max"))?,
            ),
            None => None,
        };
        let volume = match u.get("critical_volume").filter(|v| !v.trim().is_empty()) {
            Some(v) => {
                let f = v.trim().parse::<f64>().ok().filter(|f| *f > 0.0 && *f <= 1.0);
                let f = f.ok_or_else(|| invalid("critical_volume", "must be > 0 and <= 1"))?;
                if priority != Some(5) {
                    return Err(invalid("critical_volume", "requires priority=5"));
                }
                Some(f)
            }
            None => None,
        };
        let mut links = Vec::new();
        for l in u.get("links").unwrap_or_default().split_whitespace().flat_map(split_list) {
            links.extend(link(Some(&l), "links")?);
        }
        if links.len() > 25 {
            return Err(invalid("links", "at most 25 links are allowed"));
        }
        let tag = u.get("sptag").map(str::trim).filter(|t| !t.is_empty());
        let tag = tag.map(|t| token(Some(t), "sptag", 1..=128, |c| !c.is_control())).transpose()?;
        let topic_auth = u.get("topic_auth_token").map(str::trim).filter(|t| !t.is_empty());
        let topic_auth = topic_auth.map(|t| token(Some(t), "topic_auth_token", 1..=512, token_char)).transpose()?;
        Ok(Self {
            token: secret(tok),
            password: password.map(secret),
            integration,
            seed,
            topics,
            members,
            broadcast,
            shared: u.get_bool("shared", false),
            priority,
            volume,
            tag,
            links,
            topic_auth: topic_auth.map(secret),
            base: fixed_base(API),
            keys: Mutex::new(HashMap::new()),
            account_salt: Mutex::new(None),
            org_keys: Mutex::new(None),
        })
    }

    fn auth(&self, req: HttpRequest) -> HttpRequest {
        let mut req = req.fixed(is_host(&self.base, "api.simplepu.sh")).secret(expose(&self.token));
        if let Some(pw) = &self.password {
            req = req.secret(expose(pw));
        }
        if self.integration {
            req.bearer(self.credential())
        } else {
            req.header("API-Token", self.credential())
        }
    }

    async fn get_json(&self, transport: &Transport, path: &[&str]) -> Result<Value, Outcome> {
        let resp = transport.execute(self.auth(HttpRequest::new(Method::GET, join(&self.base, path)))).await?;
        if !resp.ok() {
            return Err(resp.outcome(None));
        }
        resp.json()
            .filter(Value::is_object)
            .ok_or_else(|| Outcome::Rejected { reason: "Simplepush returned an unreadable response".into() })
    }

    /// Integration keys: confirm the `send` scope and open the organisation keys
    /// (empty when the organisation has no encryption).
    async fn org_keys(&self, transport: &Transport) -> Result<BTreeMap<i64, [u8; 32]>, Outcome> {
        if let Some(k) = self.org_keys.lock().ok().and_then(|g| g.clone()) {
            return Ok(k);
        }
        let v = self.get_json(transport, &["org", "integration", "keys"]).await?;
        let rejected = |r: &str| Outcome::Rejected { reason: r.into() };
        let scopes = v.get("scopes").and_then(Value::as_array).cloned().unwrap_or_default();
        if !scopes.iter().any(|s| s.as_str() == Some("send")) {
            return Err(rejected("Simplepush integration key lacks the `send` scope"));
        }
        let mut keys = BTreeMap::new();
        if v.get("enabled").is_some_and(|e| !matches!(e, Value::Null | Value::Bool(false))) {
            if v.get("wrappedKeys").and_then(Value::as_array).is_none_or(Vec::is_empty) {
                return Err(rejected(
                    "Simplepush organisation encryption is on but holds no keys for this integration token",
                ));
            }
            keys = open_org_keys(&v, &self.seed)
                .ok_or_else(|| rejected("could not open the Simplepush organisation keys with this token"))?;
        }
        if let Ok(mut g) = self.org_keys.lock() {
            *g = Some(keys.clone());
        }
        Ok(keys)
    }

    async fn password_salt(&self, transport: &Transport) -> Result<String, Outcome> {
        if let Some(s) = self.account_salt.lock().ok().and_then(|g| g.clone()) {
            return Ok(s);
        }
        let v = self.get_json(transport, &["user"]).await?;
        let salt = v
            .get("passwordSalt")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| Outcome::Rejected { reason: "Simplepush returned no password salt".into() })?
            .to_string();
        if let Ok(mut g) = self.account_salt.lock() {
            *g = Some(salt.clone());
        }
        Ok(salt)
    }

    async fn personal_key(&self, password: &str, salt: String) -> Result<([u8; 32], String), Outcome> {
        if let Some(k) = self.keys.lock().ok().and_then(|g| g.get(&salt).cloned()) {
            return Ok(k);
        }
        let pw = password.to_string();
        let s = salt.clone();
        let k = tokio::task::spawn_blocking(move || derive_key(&pw, &s))
            .await
            .map_err(|e| e.to_string())
            .and_then(|r| r)
            .map_err(|e| Outcome::Rejected { reason: format!("Simplepush key derivation failed: {e}") })?;
        if let Ok(mut g) = self.keys.lock() {
            g.insert(salt, k.clone());
        }
        Ok(k)
    }

    /// The key and `encryption` marker for one task; `None` sends in the clear.
    async fn encryption(
        &self,
        transport: &Transport,
        topic: Option<&str>,
    ) -> Result<Option<([u8; 32], Value)>, Outcome> {
        if self.integration {
            let keys = self.org_keys(transport).await?;
            return Ok(keys.iter().next_back().map(|(v, k)| (*k, json!({ "type": "org", "v": v }))));
        }
        let Some(pw) = &self.password else {
            return Ok(None);
        };
        let salt = match topic {
            Some(t) => t.to_string(),
            None => self.password_salt(transport).await?,
        };
        let (key, fp) = self.personal_key(expose(pw), salt).await?;
        Ok(Some((key, json!({ "type": "personal", "keyFingerprint": fp }))))
    }
}

pub(crate) fn parse(url: &str) -> Result<Box<dyn Notifier>, ParseError> {
    Ok(Box::new(SimplePush::from_url(url)?))
}

#[async_trait]
impl Notifier for SimplePush {
    fn service(&self) -> &'static ServiceInfo {
        &INFO
    }

    fn redacted_url(&self) -> String {
        let auth = if self.password.is_some() { format!("{MASK}@") } else { String::new() };
        let mut parts = vec![format!("{auth}{MASK}")];
        parts.extend(self.topics.iter().map(|t| enc(t)));
        parts.extend(self.members.iter().map(|t| format!("@{}", enc(t))));
        let parts: Vec<&str> = parts.iter().map(String::as_str).collect();
        let yes = |b: bool| if b { "yes".to_string() } else { String::new() };
        redacted(
            "spush",
            &parts,
            &[
                ("broadcast", yes(self.broadcast)),
                ("shared", yes(self.shared)),
                ("priority", self.priority.map(|p| p.to_string()).unwrap_or_default()),
                ("critical_volume", self.volume.map(|v| v.to_string()).unwrap_or_default()),
                ("sptag", self.tag.clone().unwrap_or_default()),
                ("links", self.links.join(" ")),
                ("topic_auth_token", if self.topic_auth.is_some() { MASK.into() } else { String::new() }),
            ],
        )
    }

    fn target_hosts(&self) -> Vec<String> {
        vec![display_host(&self.base)]
    }

    async fn send(&self, transport: &Transport, message: &Message) -> Outcome {
        let mut body = body_as(message, BodyFormat::Markdown, INFO.max_body_len);
        let mut t = title(message, 300);
        // Encrypted text grows with its byte size, so the limits count bytes then.
        if self.password.is_some() || self.integration {
            truncate_bytes(&mut body, 7000);
            truncate_bytes(&mut t, 300);
        }
        let mut base = json!({});
        if self.broadcast {
            base["broadcast"] = json!(true);
        }
        if self.shared {
            base["shared"] = json!(true);
        }
        if let Some(p) = self.priority {
            base["priority"] = json!(p);
        }
        if let Some(v) = self.volume {
            base["criticalVolume"] = json!(v);
        }
        let (title_f, content) = if !body.is_empty() {
            base["contentFormat"] = json!("markdown");
            (Some(t).filter(|t| !t.is_empty()), body)
        } else {
            (None, t)
        };
        let fields =
            [("title", title_f), ("content", Some(content).filter(|c| !c.is_empty())), ("tag", self.tag.clone())];
        let mut targets: Vec<(Option<&str>, Option<&str>)> = Vec::new();
        targets.extend(self.topics.iter().map(|t| (Some("topic"), Some(t.as_str()))));
        targets.extend(self.members.iter().map(|m| (Some("member"), Some(m.as_str()))));
        if targets.is_empty() {
            targets.push((None, None));
        }
        let mut outcomes = Vec::new();
        for (kind, target) in targets {
            let mut p = base.clone();
            if let (Some(k), Some(v)) = (kind, target) {
                p[k] = json!(v);
            }
            if kind == Some("topic") {
                if let Some(a) = &self.topic_auth {
                    p["topicAuthToken"] = json!(expose(a));
                }
            }
            let enc_key = match self.encryption(transport, target.filter(|_| kind == Some("topic"))).await {
                Ok(k) => k,
                Err(o) => {
                    outcomes.push(o);
                    continue;
                }
            };
            match self.fill(&mut p, &fields, enc_key) {
                Ok(()) => {}
                Err(reason) => {
                    outcomes.push(Outcome::Rejected { reason });
                    continue;
                }
            }
            let mut req = self.auth(HttpRequest::post(join(&self.base, &["tasks", "json"]))).json(p);
            if let Some(a) = &self.topic_auth {
                req = req.secret(expose(a));
            }
            outcomes.push(transport.send(req, |v| json_str(v, "id")).await);
        }
        combine(outcomes)
    }
}

impl SimplePush {
    /// Adds the text fields and links, encrypted when a key is given.
    fn fill(
        &self,
        p: &mut Value,
        fields: &[(&str, Option<String>)],
        enc_key: Option<([u8; 32], Value)>,
    ) -> Result<(), String> {
        let Some((key, marker)) = enc_key else {
            for (k, v) in fields {
                if let Some(v) = v {
                    p[*k] = json!(v);
                }
            }
            if !self.links.is_empty() {
                p["links"] = json!(self.links);
            }
            return Ok(());
        };
        for (k, v) in fields {
            let Some(v) = v else { continue };
            let c = encrypt_field(v, &key)?;
            let max = match *k {
                "title" => ENC_TITLE_MAX,
                "content" => ENC_CONTENT_MAX,
                _ => usize::MAX,
            };
            if c.len() > max {
                return Err(format!(
                    "the Simplepush {k} is too long once encrypted; {} characters exceed the limit of {max}",
                    c.len()
                ));
            }
            p[*k] = json!(c);
        }
        if !self.links.is_empty() {
            let links = self.links.iter().map(|l| encrypt_field(l, &key)).collect::<Result<Vec<_>, _>>()?;
            p["links"] = json!(links);
        }
        p["encryption"] = marker;
        Ok(())
    }
}
