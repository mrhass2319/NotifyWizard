//! Session Open Group Server (SOGS) community rooms. Ported from Apprise `sogs.py`.

use async_trait::async_trait;
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;
use blake2::{Blake2b512, Digest};
use ed25519_dalek::{Signer, SigningKey};
use secrecy::SecretString;
use serde_json::json;
use url::Url;

use crate::format::merged;
use crate::services::*;
use crate::transport::{rejected, HttpRequest};
use crate::url::{enc, join, AppriseUrl};
use crate::{BodyFormat, Message, Transport};

pub(crate) static INFO: ServiceInfo = ServiceInfo {
    id: "sogs",
    name: "Session Open Group Server",
    schemas: &["session", "sessions", "sogs"],
    docs_url: "https://appriseit.com/services/sogs/",
    tier: 2,
    supports_markdown: false,
    supports_html: false,
    max_body_len: Some(2000),
    example: "sessions://{public_key}:{seed}@{host}/{room}",
};

pub(crate) struct Sogs {
    public_key: [u8; 32],
    seed: SecretString,
    rooms: Vec<String>,
    secure: bool,
    pub(crate) base: Url,
}

fn hex32(v: &str, field: &'static str) -> Result<[u8; 32], ParseError> {
    let v = v.trim();
    if v.len() != 64 || !v.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(invalid(field, "expected 64 hex characters"));
    }
    let bytes = hex::decode(v).map_err(|_| invalid(field, "expected 64 hex characters"))?;
    bytes.try_into().map_err(|_| invalid(field, "expected 32 bytes"))
}

fn is_room(r: &str) -> bool {
    (1..=64).contains(&r.len()) && r.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
}

/// Protobuf-style base-128 varint.
fn varint(mut n: usize, out: &mut Vec<u8>) {
    loop {
        let b = (n & 0x7f) as u8;
        n >>= 7;
        if n == 0 {
            out.push(b);
            return;
        }
        out.push(b | 0x80);
    }
}

/// Length-delimited protobuf field (wire type 2).
fn ld_field(field: usize, data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len() + 8);
    varint((field << 3) | 2, &mut out);
    varint(data.len(), &mut out);
    out.extend_from_slice(data);
    out
}

/// `Content { dataMessage { body } }` followed by the Session padding marker.
pub(super) fn session_message(text: &str) -> Vec<u8> {
    let mut content = ld_field(1, &ld_field(1, text.as_bytes()));
    content.push(0x80);
    content
}

impl Sogs {
    pub(crate) fn from_url(url: &str) -> Result<Self, ParseError> {
        let u = AppriseUrl::parse(url)?;
        let secure = u.schema != "session";
        let pk = u.get_any(&["public_key", "key"]).or(u.user.as_deref()).ok_or(ParseError::Missing("public_key"))?;
        let public_key = hex32(pk, "public_key")?;
        let seed = u.get("seed").or(u.password.as_deref()).ok_or(ParseError::Missing("seed"))?;
        hex32(seed, "seed")?;
        let mut rooms = Vec::new();
        for r in u.path.iter().cloned().chain(u.get_list("to")) {
            let r = r.trim().to_ascii_lowercase();
            if !is_room(&r) {
                return Err(invalid("room", "expected 1-64 characters of [A-Za-z0-9_-]"));
            }
            if !rooms.contains(&r) {
                rooms.push(r);
            }
        }
        if rooms.is_empty() {
            return Err(ParseError::Missing("room"));
        }
        Ok(Self {
            public_key,
            seed: secret(seed.trim().to_ascii_lowercase()),
            rooms,
            secure,
            base: u.base_url(secure, &[])?,
        })
    }

    fn signing_key(&self) -> Option<SigningKey> {
        let bytes: [u8; 32] = hex::decode(expose(&self.seed)).ok()?.try_into().ok()?;
        Some(SigningKey::from_bytes(&bytes))
    }

    /// The four `X-SOGS-*` request authentication headers.
    pub(super) fn auth_headers(
        &self,
        key: &SigningKey,
        path: &str,
        body: &[u8],
        nonce: [u8; 16],
        ts: u64,
    ) -> [(&'static str, String); 4] {
        let ts = ts.to_string();
        let mut to_sign = Vec::with_capacity(32 + 16 + ts.len() + 4 + path.len() + 64);
        to_sign.extend_from_slice(&self.public_key);
        to_sign.extend_from_slice(&nonce);
        to_sign.extend_from_slice(ts.as_bytes());
        to_sign.extend_from_slice(b"POST");
        to_sign.extend_from_slice(path.as_bytes());
        if !body.is_empty() {
            to_sign.extend_from_slice(&Blake2b512::digest(body));
        }
        let sig = key.sign(&to_sign);
        [
            ("X-SOGS-Pubkey", format!("00{}", hex::encode(key.verifying_key().to_bytes()))),
            ("X-SOGS-Nonce", B64.encode(nonce)),
            ("X-SOGS-Timestamp", ts),
            ("X-SOGS-Signature", B64.encode(sig.to_bytes())),
        ]
    }
}

pub(crate) fn parse(url: &str) -> Result<Box<dyn Notifier>, ParseError> {
    Ok(Box::new(Sogs::from_url(url)?))
}

#[async_trait]
impl Notifier for Sogs {
    fn service(&self) -> &'static ServiceInfo {
        &INFO
    }

    fn redacted_url(&self) -> String {
        let schema = if self.secure { "sessions" } else { "session" };
        let rooms: Vec<String> = self.rooms.iter().map(|r| enc(r)).collect();
        format!("{schema}://{}:{MASK}@{}/{}", hex::encode(self.public_key), display_host(&self.base), rooms.join("/"))
    }

    fn target_hosts(&self) -> Vec<String> {
        vec![display_host(&self.base)]
    }

    async fn send(&self, transport: &Transport, message: &Message) -> Outcome {
        let Some(key) = self.signing_key() else {
            return rejected("invalid SOGS seed");
        };
        let data = session_message(&merged(message, BodyFormat::Text, INFO.max_body_len));
        let payload = json!({ "data": B64.encode(&data), "signature": B64.encode(key.sign(&data).to_bytes()) });
        let body = payload.to_string().into_bytes();
        let ts = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs());
        let mut outcomes = Vec::new();
        for room in &self.rooms {
            let url = join(&self.base, &["room", room, "message"]);
            let mut req =
                HttpRequest::post(url.clone()).raw("application/json", body.clone()).secret(expose(&self.seed));
            for (k, v) in self.auth_headers(&key, url.path(), &body, rand::random(), ts) {
                req = req.header(k, v);
            }
            outcomes.push(transport.send(req, |_| None).await);
        }
        combine(outcomes)
    }
}
