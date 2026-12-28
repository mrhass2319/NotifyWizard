//! Web Push with VAPID (RFC 8030 / RFC 8291 aes128gcm / RFC 8292). Ported
//! from Apprise `vapid/`.
//!
//! Upstream reads key and subscription files; here the subscription is given
//! inline (`vapid://{subscriber}/[{label}/]{p256dh}/{auth}/{endpoint...}/{key}`),
//! via `?p256dh=&auth=&endpoint=&key=`, or as `?sub={base64url subscription
//! JSON}`. `key` is the raw base64url P-256 private scalar (as produced by
//! web-push's `generateVAPIDKeys()`).

use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes128Gcm, Nonce};
use async_trait::async_trait;
use hkdf::Hkdf;
use p256::ecdsa::signature::Signer;
use p256::ecdsa::{Signature, SigningKey};
use p256::{PublicKey, SecretKey};
use rand::RngCore;
use secrecy::SecretString;
use serde_json::{json, Value};
use sha2::Sha256;
use url::Url;

use super::common::*;
use crate::format::merged;
use crate::services::*;
use crate::transport::{rejected, HttpRequest};
use crate::url::AppriseUrl;
use crate::{BodyFormat, Message, Transport};

pub(crate) static INFO: ServiceInfo = ServiceInfo {
    id: "vapid",
    name: "Web Push (VAPID)",
    schemas: &["vapid"],
    docs_url: "https://appriseit.com/services/vapid/",
    tier: 2,
    supports_markdown: false,
    supports_html: false,
    max_body_len: Some(BODY_MAX),
    example: "vapid://{subscriber_email}/{p256dh}/{auth}/{endpoint}/{private_key}",
};

const BODY_MAX: usize = 4000;
const RECORD_SIZE: u32 = 4096;
const JWT_TTL: i64 = 43_200;
const MODES: &[&str] = &["chrome", "firefox", "edge", "opera", "apple"];

pub(crate) struct Vapid {
    subscriber: String,
    label: Option<String>,
    endpoint: Url,
    /// Recipient public key (uncompressed SEC1) and auth secret.
    ua_public: Vec<u8>,
    auth: SecretString,
    key: SecretString,
    mode: &'static str,
    ttl: u32,
}

fn is_p256dh(s: &str) -> bool {
    let s = s.strip_suffix('=').unwrap_or(s);
    s.len() == 87 && s.starts_with('B') && s.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
}

fn is_auth(s: &str) -> bool {
    let s = s.strip_suffix("==").unwrap_or(s);
    s.len() == 22 && s.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
}

fn is_raw_key(s: &str) -> bool {
    let s = s.strip_suffix('=').unwrap_or(s);
    s.len() == 43 && s.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
}

fn endpoint_url(s: &str) -> Result<Url, ParseError> {
    let s = s.trim();
    let full = if s.contains("://") { s.to_string() } else { format!("https://{s}") };
    let url = Url::parse(&full).map_err(|_| invalid("endpoint", "invalid push endpoint URL"))?;
    if !matches!(url.scheme(), "https" | "http") || url.host_str().is_none() || url.path().len() <= 1 {
        return Err(invalid("endpoint", "push endpoint must be an http(s) URL with a path"));
    }
    if !url.username().is_empty() || url.password().is_some() || url.fragment().is_some() {
        return Err(invalid("endpoint", "push endpoint must not contain credentials or a fragment"));
    }
    Ok(url)
}

fn signing_key(raw: &str) -> Option<SigningKey> {
    if !is_raw_key(raw.trim()) {
        return None;
    }
    SigningKey::from_slice(&b64url_decode(raw)?).ok()
}

/// Origin (`scheme://host[:port]`) used as the JWT audience.
fn origin(url: &Url) -> String {
    url.origin().ascii_serialization()
}

/// ES256 VAPID JWT (RFC 8292) for `audience`.
fn vapid_jwt(key: &SigningKey, audience: &str, subscriber: &str, now: i64) -> String {
    let header = b64url(json!({"alg": "ES256", "typ": "JWT"}).to_string().as_bytes());
    let claims = json!({"aud": audience, "exp": now + JWT_TTL, "sub": format!("mailto:{subscriber}")});
    let input = format!("{header}.{}", b64url(claims.to_string().as_bytes()));
    let sig: Signature = key.sign(input.as_bytes());
    format!("{input}.{}", b64url(&sig.to_bytes()))
}

fn uncompressed(pk: &PublicKey) -> Vec<u8> {
    use p256::elliptic_curve::sec1::ToSec1Point;
    pk.to_sec1_point(false).as_bytes().to_vec()
}

fn hkdf(salt: &[u8], ikm: &[u8], info: &[u8], out: &mut [u8]) -> bool {
    Hkdf::<Sha256>::new(Some(salt), ikm).expand(info, out).is_ok()
}

/// RFC 8291 aes128gcm encryption with the given ephemeral key and salt.
fn encrypt(plain: &[u8], ua_public: &[u8], auth: &[u8], as_secret: &SecretKey, salt: &[u8; 16]) -> Option<Vec<u8>> {
    let ua = PublicKey::from_sec1_bytes(ua_public).ok()?;
    let as_public = uncompressed(&as_secret.public_key());
    let shared = p256::ecdh::diffie_hellman(as_secret.to_nonzero_scalar(), ua.as_affine());
    let mut info = b"WebPush: info\0".to_vec();
    info.extend_from_slice(ua_public);
    info.extend_from_slice(&as_public);
    let mut ikm = [0u8; 32];
    let mut cek = [0u8; 16];
    let mut nonce = [0u8; 12];
    if !(hkdf(auth, shared.raw_secret_bytes(), &info, &mut ikm)
        && hkdf(salt, &ikm, b"Content-Encoding: aes128gcm\0", &mut cek)
        && hkdf(salt, &ikm, b"Content-Encoding: nonce\0", &mut nonce))
    {
        return None;
    }
    let mut padded = plain.to_vec();
    padded.push(0x02);
    let cipher = Aes128Gcm::new_from_slice(&cek).ok()?;
    let ct = cipher.encrypt(Nonce::from_slice(&nonce), padded.as_slice()).ok()?;
    let mut out = Vec::with_capacity(86 + ct.len());
    out.extend_from_slice(salt);
    out.extend_from_slice(&RECORD_SIZE.to_be_bytes());
    out.push(u8::try_from(as_public.len()).ok()?);
    out.extend_from_slice(&as_public);
    out.extend_from_slice(&ct);
    Some(out)
}

fn random_secret() -> Option<SecretKey> {
    let mut rng = rand::rngs::OsRng;
    (0..8).find_map(|_| {
        let mut b = [0u8; 32];
        rng.fill_bytes(&mut b);
        SecretKey::from_slice(&b).ok()
    })
}

struct Sub {
    label: Option<String>,
    p256dh: Option<String>,
    auth: Option<String>,
    endpoint: Option<String>,
    key: Option<String>,
}

/// Locate an inline `[label/]p256dh/auth/endpoint.../key` subscription.
fn inline(entries: &[String]) -> Option<Sub> {
    let n = entries.len();
    let start = (0..2.min(n.saturating_sub(2))).find(|&i| is_p256dh(&entries[i]) && is_auth(&entries[i + 1]))?;
    let mut rest: Vec<String> = entries[start + 2..].to_vec();
    let mut scheme = "";
    if rest.first().is_some_and(|r| r.eq_ignore_ascii_case("https:") || r.eq_ignore_ascii_case("http:")) {
        scheme = if rest.remove(0).eq_ignore_ascii_case("http:") { "http://" } else { "https://" };
    }
    let mut key = None;
    if rest.len() >= 2 && rest.last().is_some_and(|k| is_raw_key(k)) {
        key = rest.pop();
    }
    Some(Sub {
        label: (start > 0).then(|| entries[0].clone()),
        p256dh: Some(entries[start].clone()),
        auth: Some(entries[start + 1].clone()),
        endpoint: (!rest.is_empty()).then(|| format!("{scheme}{}", rest.join("/"))),
        key,
    })
}

pub(crate) fn parse(url: &str) -> Result<Box<dyn Notifier>, ParseError> {
    from_url(url).map(|n| Box::new(n) as Box<dyn Notifier>)
}

pub(crate) fn from_url(url: &str) -> Result<Vapid, ParseError> {
    let u = AppriseUrl::parse(url)?;
    let subscriber = match (u.get("from"), &u.user) {
        (Some(f), _) => f.to_string(),
        (None, Some(user)) => format!("{user}@{}", u.host),
        (None, None) => return Err(ParseError::Missing("subscriber")),
    };
    let subscriber = addr(&subscriber, "subscriber")?.email;
    let mut entries = u.path.clone();
    if u.get("from").is_some() && !u.host.is_empty() {
        entries.insert(0, u.host.clone());
    }
    let mut sub = inline(&entries).unwrap_or(Sub { label: None, p256dh: None, auth: None, endpoint: None, key: None });
    if let Some(s) = u.get("sub") {
        let raw = b64url_decode(s).ok_or_else(|| invalid("sub", "expected base64url subscription JSON"))?;
        let v: Value = serde_json::from_slice(&raw).map_err(|_| invalid("sub", "invalid subscription JSON"))?;
        sub.endpoint = json_str(&v, "endpoint").or(sub.endpoint);
        if let Some(keys) = v.get("keys") {
            sub.p256dh = json_str(keys, "p256dh").or(sub.p256dh);
            sub.auth = json_str(keys, "auth").or(sub.auth);
        }
    }
    for (k, slot) in [
        ("label", &mut sub.label),
        ("p256dh", &mut sub.p256dh),
        ("auth", &mut sub.auth),
        ("endpoint", &mut sub.endpoint),
        ("key", &mut sub.key),
    ] {
        if let Some(v) = u.get(k) {
            *slot = Some(v.to_string());
        }
    }
    let p256dh = sub.p256dh.ok_or(ParseError::Missing("p256dh"))?;
    let ua_public = Some(&p256dh)
        .filter(|p| is_p256dh(p))
        .and_then(|p| b64url_decode(p))
        .filter(|b| PublicKey::from_sec1_bytes(b).is_ok())
        .ok_or_else(|| invalid("p256dh", "invalid subscription public key"))?;
    let auth = sub.auth.ok_or(ParseError::Missing("auth"))?;
    if !is_auth(&auth) || b64url_decode(&auth).is_none_or(|a| a.len() != 16) {
        return Err(invalid("auth", "invalid subscription auth secret"));
    }
    let endpoint = endpoint_url(&sub.endpoint.ok_or(ParseError::Missing("endpoint"))?)?;
    let key = sub.key.ok_or(ParseError::Missing("key"))?;
    if signing_key(&key).is_none() {
        return Err(invalid("key", "expected a 43 character base64url P-256 private key"));
    }
    let mode = match u.get("mode").map(str::to_ascii_lowercase) {
        Some(m) => *MODES.iter().find(|x| **x == m).ok_or_else(|| invalid("mode", "unknown mode"))?,
        None => MODES[0],
    };
    let ttl = match u.get("ttl") {
        Some(t) => t.parse::<u32>().ok().filter(|t| *t <= 60).ok_or_else(|| invalid("ttl", "expected 0-60"))?,
        None => 0,
    };
    let label = sub.label.filter(|l| !l.is_empty());
    if label.as_deref().is_some_and(|l| l.len() > 64 || l.chars().any(char::is_control)) {
        return Err(invalid("label", "invalid label"));
    }
    Ok(Vapid { subscriber, label, endpoint, ua_public, auth: secret(auth), key: secret(key.trim()), mode, ttl })
}

#[async_trait]
impl Notifier for Vapid {
    fn service(&self) -> &'static ServiceInfo {
        &INFO
    }

    fn redacted_url(&self) -> String {
        let mut q = vec![("mode", self.mode.to_string()), ("ttl", self.ttl.to_string())];
        if let Some(l) = &self.label {
            q.push(("label", l.clone()));
        }
        q.push(("endpoint", origin(&self.endpoint)));
        q.push(("auth", MASK.into()));
        q.push(("key", MASK.into()));
        let sub = crate::url::enc(&self.subscriber);
        redacted("vapid", &[&sub], &q)
    }

    fn target_hosts(&self) -> Vec<String> {
        vec![display_host(&self.endpoint)]
    }

    async fn send(&self, transport: &Transport, message: &Message) -> Outcome {
        let Some(key) = signing_key(expose(&self.key)) else { return rejected("invalid VAPID private key") };
        let auth = b64url_decode(expose(&self.auth)).unwrap_or_default();
        let body = merged(message, BodyFormat::Text, Some(BODY_MAX));
        let mut salt = [0u8; 16];
        rand::rngs::OsRng.fill_bytes(&mut salt);
        let Some(eph) = random_secret() else { return rejected("failed to generate an ephemeral key") };
        let Some(payload) = encrypt(body.as_bytes(), &self.ua_public, &auth, &eph, &salt) else {
            return rejected("Web Push encryption failed");
        };
        let jwt = vapid_jwt(&key, &origin(&self.endpoint), &self.subscriber, chrono::Utc::now().timestamp());
        let k = b64url(&uncompressed(&PublicKey::from(key.verifying_key())));
        let req = HttpRequest::post(self.endpoint.clone())
            .header("TTL", self.ttl.to_string())
            .header("Content-Encoding", "aes128gcm")
            .header("Authorization", format!("vapid t={jwt}, k={k}"))
            .secret(&jwt)
            .raw("application/octet-stream", payload);
        match transport.execute(req).await {
            Ok(r) if matches!(r.status, 404 | 410) => {
                rejected(&format!("subscription expired or unsubscribed (HTTP {})", r.status))
            }
            Ok(r) if r.ok() && !matches!(r.status, 200 | 201 | 202 | 204) => {
                rejected(&format!("unexpected HTTP {}", r.status))
            }
            Ok(r) => r.outcome(None),
            Err(o) => o,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use p256::ecdsa::signature::Verifier;

    fn d(s: &str) -> Vec<u8> {
        b64url_decode(s).expect("test")
    }

    #[test]
    fn rfc8291_appendix_a_vector() {
        let as_secret = SecretKey::from_slice(&d("yfWPiYE-n46HLnH0KqZOF1fJJU3MYrct3AELtAQ-oRw")).expect("test");
        assert_eq!(
            b64url(&uncompressed(&as_secret.public_key())),
            "BP4z9KsN6nGRTbVYI_c7VJSPQTBtkgcy27mlmlMoZIIgDll6e3vCYLocInmYWAmS6TlzAC8wEqKK6PBru3jl7A8"
        );
        let ua_public = d("BCVxsr7N_eNgVRqvHtD0zTZsEc6-VV-JvLexhqUzORcxaOzi6-AYWXvTBHm4bjyPjs7Vd8pZGH6SRpkNtoIAiw4");
        let auth = d("BTBZMqHH6r4Tts7J_aSIgg");
        let salt: [u8; 16] = d("DGv6ra1nlYgDCS1FRnbzlw").try_into().expect("test");
        let out =
            encrypt(b"When I grow up, I want to be a watermelon", &ua_public, &auth, &as_secret, &salt).expect("test");
        assert_eq!(
            b64url(&out),
            "DGv6ra1nlYgDCS1FRnbzlwAAEABBBP4z9KsN6nGRTbVYI_c7VJSPQTBtkgcy27mlmlMoZIIgDll6e3vCYLocInmYWAmS6TlzAC8wEqKK6PBru3jl7A_yl95bQpu6cVPTpK4Mqgkf1CXztLVBSt2Ks3oZwbuwXPXLWyouBWLVWGNWQexSgSxsj_Qulcy4a-fN"
        );
    }

    #[test]
    fn vapid_jwt_is_valid_es256() {
        let key = signing_key("yfWPiYE-n46HLnH0KqZOF1fJJU3MYrct3AELtAQ-oRw").expect("test");
        let jwt = vapid_jwt(&key, "https://push.example.net", "ops@example.com", 1_000);
        let parts: Vec<&str> = jwt.split('.').collect();
        assert_eq!(parts.len(), 3);
        let claims: Value = serde_json::from_slice(&d(parts[1])).expect("test");
        assert_eq!(claims, json!({"aud": "https://push.example.net", "exp": 44_200, "sub": "mailto:ops@example.com"}));
        let sig = Signature::from_slice(&d(parts[2])).expect("test");
        let input = format!("{}.{}", parts[0], parts[1]);
        assert!(key.verifying_key().verify(input.as_bytes(), &sig).is_ok());
    }
}
