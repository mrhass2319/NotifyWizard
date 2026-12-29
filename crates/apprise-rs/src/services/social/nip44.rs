//! NIP-44 version 2 payload encryption (secp256k1 ECDH + HKDF-SHA256 +
//! ChaCha20 + HMAC-SHA256) and NIP-59 gift wrapping used by NIP-17 DMs.

use base64::Engine as _;
use chacha20::cipher::{KeyIvInit, StreamCipher};
use chacha20::ChaCha20;
use hkdf::Hkdf;
use hmac::{Hmac, KeyInit as _, Mac};
use k256::elliptic_curve::point::AffineCoordinates;
use k256::schnorr::{SigningKey, VerifyingKey};
use k256::ProjectivePoint;
use rand::{Rng, RngCore};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

const SALT: &[u8] = b"nip44-v2";
const VERSION: u8 = 2;
const KIND_SEAL: u64 = 13;
const KIND_GIFT_WRAP: u64 = 1059;
/// Seals and wraps are back-dated by up to two days to hide timing.
const JITTER: u64 = 2 * 24 * 60 * 60;

type HmacSha256 = Hmac<Sha256>;

/// ECDH shared x coordinate (unhashed), as used by NIP-04 and NIP-44.
pub(crate) fn shared_x(sk: &SigningKey, pubkey: &[u8; 32]) -> Option<[u8; 32]> {
    let vk = VerifyingKey::from_slice(pubkey).ok()?;
    let p = (ProjectivePoint::from(*vk.as_affine()) * sk.as_nonzero_scalar().as_ref()).to_affine();
    p.x().as_slice().try_into().ok()
}

/// HKDF-extract of the shared x with the `nip44-v2` salt.
pub(crate) fn conversation_key(sk: &SigningKey, pubkey: &[u8; 32]) -> Option<[u8; 32]> {
    let shared = shared_x(sk, pubkey)?;
    let (prk, _) = Hkdf::<Sha256>::extract(Some(SALT), &shared);
    prk.as_slice().try_into().ok()
}

/// (chacha key, chacha nonce, hmac key) for one message.
pub(crate) fn message_keys(conv: &[u8; 32], nonce: &[u8; 32]) -> Option<([u8; 32], [u8; 12], [u8; 32])> {
    let hk = Hkdf::<Sha256>::from_prk(conv).ok()?;
    let mut okm = [0u8; 76];
    hk.expand(nonce, &mut okm).ok()?;
    Some((okm[..32].try_into().ok()?, okm[32..44].try_into().ok()?, okm[44..].try_into().ok()?))
}

pub(crate) fn padded_len(len: usize) -> usize {
    if len <= 32 {
        return 32;
    }
    let next_power = (len - 1).checked_next_power_of_two().unwrap_or(usize::MAX);
    let chunk = if next_power <= 256 { 32 } else { next_power / 8 };
    chunk * ((len - 1) / chunk + 1)
}

fn mac(key: &[u8; 32], nonce: &[u8], ct: &[u8]) -> Option<HmacSha256> {
    let mut m = HmacSha256::new_from_slice(key).ok()?;
    m.update(nonce);
    m.update(ct);
    Some(m)
}

/// Encrypt `plain` (1..=65535 bytes) with an explicit 32-byte nonce.
pub(crate) fn encrypt(plain: &str, conv: &[u8; 32], nonce: &[u8; 32]) -> Option<String> {
    let data = plain.as_bytes();
    if data.is_empty() || data.len() > 65_535 {
        return None;
    }
    let (key, iv, hkey) = message_keys(conv, nonce)?;
    let mut buf = Vec::with_capacity(2 + padded_len(data.len()));
    buf.extend_from_slice(&u16::try_from(data.len()).ok()?.to_be_bytes());
    buf.extend_from_slice(data);
    buf.resize(2 + padded_len(data.len()), 0);
    ChaCha20::new(&key.into(), &iv.into()).apply_keystream(&mut buf);
    let tag = mac(&hkey, nonce, &buf)?.finalize().into_bytes();
    let mut out = Vec::with_capacity(1 + 32 + buf.len() + 32);
    out.push(VERSION);
    out.extend_from_slice(nonce);
    out.extend_from_slice(&buf);
    out.extend_from_slice(&tag);
    Some(base64::engine::general_purpose::STANDARD.encode(out))
}

/// Encrypt with a fresh random nonce.
pub(crate) fn encrypt_random(plain: &str, conv: &[u8; 32]) -> Option<String> {
    let mut nonce = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut nonce);
    encrypt(plain, conv, &nonce)
}

#[cfg(test)]
pub(crate) fn decrypt(payload: &str, conv: &[u8; 32]) -> Option<String> {
    if payload.is_empty() || payload.starts_with('#') || !(132..=87_472).contains(&payload.len()) {
        return None;
    }
    let raw = base64::engine::general_purpose::STANDARD.decode(payload).ok()?;
    if raw.len() < 99 || raw.first() != Some(&VERSION) {
        return None;
    }
    let nonce: [u8; 32] = raw.get(1..33)?.try_into().ok()?;
    let (ct, tag) = raw.get(33..)?.split_at(raw.len() - 33 - 32);
    let (key, iv, hkey) = message_keys(conv, &nonce)?;
    mac(&hkey, &nonce, ct)?.verify_slice(tag).ok()?;
    let mut buf = ct.to_vec();
    ChaCha20::new(&key.into(), &iv.into()).apply_keystream(&mut buf);
    let len = usize::from(u16::from_be_bytes([*buf.first()?, *buf.get(1)?]));
    if len == 0 || buf.len() != 2 + padded_len(len) {
        return None;
    }
    String::from_utf8(buf.get(2..2 + len)?.to_vec()).ok()
}

/// Unsigned NIP-01 event with its `id` filled in.
pub(crate) fn rumor(pubkey: &str, kind: u64, content: &str, tags: Value, created_at: u64) -> Option<(Value, [u8; 32])> {
    let ser = serde_json::to_string(&json!([0, pubkey, created_at, kind, tags, content])).ok()?;
    let id: [u8; 32] = Sha256::digest(ser.as_bytes()).into();
    let ev = json!({
        "id": hex::encode(id),
        "pubkey": pubkey,
        "created_at": created_at,
        "kind": kind,
        "tags": tags,
        "content": content,
    });
    Some((ev, id))
}

/// Signed NIP-01 event.
pub(crate) fn sign_event(sk: &SigningKey, kind: u64, content: &str, tags: Value, created_at: u64) -> Option<Value> {
    let pubkey = hex::encode(sk.verifying_key().to_bytes());
    let (mut ev, id) = rumor(&pubkey, kind, content, tags, created_at)?;
    let mut aux = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut aux);
    let sig = sk.sign_raw(&id, &aux).ok()?;
    ev["sig"] = json!(hex::encode(sig.to_bytes()));
    Some(ev)
}

/// Check a relay-supplied event's shape, id and BIP-340 signature.
pub(crate) fn verify_event(ev: &Value) -> bool {
    let s = |k: &str| ev.get(k).and_then(Value::as_str);
    let (Some(id), Some(pk), Some(sig), Some(content)) = (s("id"), s("pubkey"), s("sig"), s("content")) else {
        return false;
    };
    let (Some(created_at), Some(kind)) =
        (ev.get("created_at").and_then(Value::as_u64), ev.get("kind").and_then(Value::as_u64))
    else {
        return false;
    };
    let Some(tags) = ev.get("tags").filter(|t| {
        t.as_array().is_some_and(|a| a.iter().all(|t| t.as_array().is_some_and(|v| v.iter().all(Value::is_string))))
    }) else {
        return false;
    };
    let Some((_, digest)) = rumor(pk, kind, content, tags.clone(), created_at) else { return false };
    let (Ok(idb), Ok(pkb), Ok(sigb)) = (hex::decode(id), hex::decode(pk), hex::decode(sig)) else { return false };
    if idb != digest || id.len() != 64 || pk.len() != 64 || sig.len() != 128 {
        return false;
    }
    let (Ok(vk), Ok(sig)) = (VerifyingKey::from_slice(&pkb), k256::schnorr::Signature::try_from(sigb.as_slice()))
    else {
        return false;
    };
    vk.verify_raw(&digest, &sig).is_ok()
}

fn random_key() -> Option<SigningKey> {
    for _ in 0..8 {
        let mut b = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut b);
        if let Ok(k) = SigningKey::from_slice(&b) {
            return Some(k);
        }
    }
    None
}

fn jittered(now: u64) -> u64 {
    now.saturating_sub(rand::thread_rng().gen_range(0..JITTER))
}

/// NIP-59: seal `rumor` (kind 13, signed by `sender`) and gift wrap it
/// (kind 1059, signed by a throwaway key) for `recipient`.
pub(crate) fn gift_wrap(sender: &SigningKey, recipient: &[u8; 32], rumor: &Value, now: u64) -> Option<Value> {
    let sealed = encrypt_random(&serde_json::to_string(rumor).ok()?, &conversation_key(sender, recipient)?)?;
    let seal = sign_event(sender, KIND_SEAL, &sealed, json!([]), jittered(now))?;
    let wrapper = random_key()?;
    let wrapped = encrypt_random(&serde_json::to_string(&seal).ok()?, &conversation_key(&wrapper, recipient)?)?;
    sign_event(&wrapper, KIND_GIFT_WRAP, &wrapped, json!([["p", hex::encode(recipient)]]), jittered(now))
}
