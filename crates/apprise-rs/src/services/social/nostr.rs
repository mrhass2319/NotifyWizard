//! Nostr public notes (NIP-01), NIP-17 private DMs (NIP-44 v2 + NIP-59 gift
//! wrap, the default for targets) and legacy NIP-04 DMs over websocket
//! relays. Ported from Apprise `nostr/` (attachments/Blossom omitted).

use std::collections::{HashMap, HashSet};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use aes_gcm::aes::cipher::{generic_array::GenericArray, BlockEncrypt, KeyInit};
use aes_gcm::aes::Aes256;
use async_trait::async_trait;
use base64::Engine as _;
use k256::schnorr::{SigningKey, VerifyingKey};
use rand::RngCore;
use reqwest::Method;
use secrecy::SecretString;
use serde_json::{json, Value};
use url::Url;

use super::common::{choice, targets};
use super::nip44::{gift_wrap, rumor, sign_event, verify_event};
use super::ws::Ws;
use crate::format::merged;
use crate::services::*;
use crate::transport::HttpRequest;
use crate::url::{enc, AppriseUrl};
use crate::{BodyFormat, Message, Transport};

pub(crate) use super::nip44::shared_x;

pub(crate) static INFO: ServiceInfo = ServiceInfo {
    id: "nostr",
    name: "Nostr",
    schemas: &["nostr"],
    docs_url: "https://appriseit.com/services/nostr/",
    tier: 2,
    supports_markdown: false,
    supports_html: false,
    max_body_len: Some(7000),
    example: "nostr://{nsec}",
};

const DEFAULT_RELAYS: &[&str] = &["wss://relay.damus.io", "wss://nos.lol", "wss://relay.primal.net"];
const KIND_NOTE: u64 = 1;
const KIND_NIP04: u64 = 4;
const KIND_CHAT: u64 = 14;
const KIND_AUTH: u64 = 22242;
const KIND_INBOX_RELAYS: u64 = 10050;
/// NIP-17 asks senders to use 1-3 of the recipient's listed relays.
const MAX_INBOX_RELAYS: usize = 3;
const INBOX_TTL: Duration = Duration::from_secs(3600);
const MAX_RELAY_MESSAGES: usize = 64;
const BECH32: &[u8] = b"qpzry9x8gf2tvdw0s3jn54khce6mua7l";

fn polymod(values: &[u8]) -> u32 {
    const GEN: [u32; 5] = [0x3b6a_57b2, 0x2650_8e6d, 0x1ea1_19fa, 0x3d42_33dd, 0x2a14_62b3];
    let mut chk: u32 = 1;
    for v in values {
        let top = chk >> 25;
        chk = ((chk & 0x01ff_ffff) << 5) ^ u32::from(*v);
        for (i, g) in GEN.iter().enumerate() {
            if (top >> i) & 1 == 1 {
                chk ^= g;
            }
        }
    }
    chk
}

/// Decode a bech32 string into (hrp, 8-bit data).
pub(crate) fn bech32_decode(s: &str) -> Option<(String, Vec<u8>)> {
    if s.len() > 200 || (s.to_lowercase() != s && s.to_uppercase() != s) {
        return None;
    }
    let s = s.to_lowercase();
    let pos = s.rfind('1')?;
    let (hrp, data) = (s.get(..pos)?, s.get(pos + 1..)?);
    if hrp.is_empty() || data.len() < 6 || !hrp.bytes().all(|b| (33..=126).contains(&b)) {
        return None;
    }
    let vals: Vec<u8> =
        data.bytes().map(|c| BECH32.iter().position(|x| *x == c).map(|p| p as u8)).collect::<Option<_>>()?;
    let mut exp: Vec<u8> = hrp.bytes().map(|b| b >> 5).collect();
    exp.push(0);
    exp.extend(hrp.bytes().map(|b| b & 31));
    exp.extend(&vals);
    if polymod(&exp) != 1 {
        return None;
    }
    let payload = vals.get(..vals.len() - 6)?;
    let (mut acc, mut bits, mut out) = (0u32, 0u32, Vec::new());
    for v in payload {
        acc = (acc << 5) | u32::from(*v);
        bits += 5;
        while bits >= 8 {
            bits -= 8;
            out.push(((acc >> bits) & 0xff) as u8);
        }
        acc &= (1 << bits) - 1;
    }
    if bits >= 5 || acc != 0 {
        return None;
    }
    Some((hrp.to_string(), out))
}

/// 64 hex chars or a bech32 key with the given human-readable part.
fn decode_key(v: &str, hrp: &str) -> Option<[u8; 32]> {
    let v = v.trim();
    let bytes = if v.len() == 64 && v.chars().all(|c| c.is_ascii_hexdigit()) {
        hex::decode(v).ok()?
    } else {
        let (h, d) = bech32_decode(v)?;
        if h != hrp {
            return None;
        }
        d
    };
    bytes.try_into().ok()
}

fn is_nip05(t: &str) -> bool {
    let Some((name, domain)) = t.split_once('@') else { return false };
    let labels: Vec<&str> = domain.split('.').collect();
    !name.is_empty()
        && name.len() <= 64
        && name.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
        && labels.len() >= 2
        && domain.len() <= 253
        && labels.iter().all(|l| !l.is_empty() && l.chars().all(|c| c.is_ascii_alphanumeric() || c == '-'))
}

/// Normalise a relay to a `ws(s)://` URL (default `wss://`).
fn relay(v: &str) -> Option<Url> {
    let v = v.trim();
    if v.is_empty() || v.len() > 2048 || v.chars().any(|c| c.is_whitespace() || c == '#') {
        return None;
    }
    let lower = v.to_ascii_lowercase();
    let full = if lower.starts_with("wss://") || lower.starts_with("ws://") {
        v.to_string()
    } else if lower.contains("://") {
        return None;
    } else {
        format!("wss://{v}")
    };
    let u = Url::parse(&full).ok()?;
    (matches!(u.scheme(), "ws" | "wss") && u.host_str().is_some() && u.port() != Some(0) && u.username().is_empty())
        .then_some(u)
}

/// NIP-04: AES-256-CBC with PKCS#7, `base64(ct)?iv=base64(iv)`.
pub(crate) fn nip04_encrypt(plain: &str, key: &[u8; 32], iv: [u8; 16]) -> String {
    let cipher = Aes256::new(GenericArray::from_slice(key));
    let mut data = plain.as_bytes().to_vec();
    let pad = 16 - data.len() % 16;
    data.extend(std::iter::repeat_n(pad as u8, pad));
    let mut prev = iv;
    let mut out = Vec::with_capacity(data.len());
    for chunk in data.chunks(16) {
        let mut block = [0u8; 16];
        for (i, b) in chunk.iter().enumerate() {
            block[i] = b ^ prev[i];
        }
        let mut ga = GenericArray::from(block);
        cipher.encrypt_block(&mut ga);
        prev.copy_from_slice(&ga);
        out.extend_from_slice(&ga);
    }
    let b64 = base64::engine::general_purpose::STANDARD;
    format!("{}?iv={}", b64.encode(out), b64.encode(iv))
}

fn now() -> u64 {
    u64::try_from(chrono::Utc::now().timestamp()).unwrap_or(0)
}

fn signing_failed() -> Outcome {
    Outcome::Rejected { reason: "Nostr event signing failed".into() }
}

/// One relay connection: publishing, querying and NIP-42 authentication.
struct Session<'a> {
    ws: Ws,
    sk: &'a SigningKey,
    url: &'a Url,
    challenge: Option<String>,
}

impl Session<'_> {
    /// Next JSON array from the relay; `AUTH` challenges are remembered.
    async fn recv(&mut self) -> Result<Vec<Value>, Outcome> {
        loop {
            let Ok(Value::Array(a)) = serde_json::from_str::<Value>(&self.ws.recv_text().await?) else { continue };
            if a.first().and_then(Value::as_str) == Some("AUTH") {
                self.challenge = a.get(1).and_then(Value::as_str).map(str::to_string);
                continue;
            }
            return Ok(a);
        }
    }

    async fn send(&mut self, v: Value) -> Result<(), Outcome> {
        self.ws.send_text(&v.to_string()).await
    }

    async fn wait_ok(&mut self, id: &str) -> Result<(bool, String), Outcome> {
        for _ in 0..MAX_RELAY_MESSAGES {
            let a = self.recv().await?;
            if a.first().and_then(Value::as_str) == Some("OK") && a.get(1).and_then(Value::as_str) == Some(id) {
                let reason = a.get(3).and_then(Value::as_str).unwrap_or_default().chars().take(200).collect();
                return Ok((a.get(2) == Some(&Value::Bool(true)), reason));
            }
        }
        Err(Outcome::Unknown { reason: format!("relay {} did not acknowledge the event", self.url) })
    }

    /// Answer the pending challenge once; true if the relay accepted it.
    async fn authenticate(&mut self) -> Result<bool, Outcome> {
        let Some(c) = self.challenge.take() else { return Ok(false) };
        let tags = json!([["relay", self.url.as_str()], ["challenge", c]]);
        let auth = sign_event(self.sk, KIND_AUTH, "", tags, now()).ok_or_else(signing_failed)?;
        let id = auth.get("id").and_then(Value::as_str).unwrap_or_default().to_string();
        self.send(json!(["AUTH", auth])).await?;
        Ok(self.wait_ok(&id).await?.0)
    }

    async fn publish(&mut self, ev: &Value) -> Result<(bool, String), Outcome> {
        let id = ev.get("id").and_then(Value::as_str).unwrap_or_default().to_string();
        self.send(json!(["EVENT", ev])).await?;
        let mut r = self.wait_ok(&id).await?;
        if !r.0 && r.1.starts_with("auth-required") && self.authenticate().await? {
            self.send(json!(["EVENT", ev])).await?;
            r = self.wait_ok(&id).await?;
        }
        Ok(r)
    }

    /// Collect events for `filter` until EOSE; Some(reason) if CLOSED.
    async fn subscribe(&mut self, sub: &str, filter: &Value, out: &mut Vec<Value>) -> Result<Option<String>, Outcome> {
        let limit = filter.get("limit").and_then(Value::as_u64).map_or(MAX_RELAY_MESSAGES, |l| l as usize);
        self.send(json!(["REQ", sub, filter])).await?;
        for _ in 0..MAX_RELAY_MESSAGES {
            let a = self.recv().await?;
            if a.get(1).and_then(Value::as_str) != Some(sub) {
                continue;
            }
            match a.first().and_then(Value::as_str) {
                Some("EVENT") => {
                    if let Some(ev) = a.get(2).filter(|e| e.is_object()) {
                        out.push(ev.clone());
                    }
                    if out.len() >= limit {
                        self.send(json!(["CLOSE", sub])).await?;
                        return Ok(None);
                    }
                }
                Some("EOSE") => {
                    self.send(json!(["CLOSE", sub])).await?;
                    return Ok(None);
                }
                Some("CLOSED") => return Ok(Some(a.get(2).and_then(Value::as_str).unwrap_or_default().to_string())),
                _ => {}
            }
        }
        Err(Outcome::Unknown { reason: format!("relay {} did not finish the query", self.url) })
    }

    async fn query(&mut self, filter: &Value) -> Result<Vec<Value>, Outcome> {
        let mut raw = [0u8; 8];
        rand::thread_rng().fill_bytes(&mut raw);
        let sub = hex::encode(raw);
        let mut events = Vec::new();
        let reason = self.subscribe(&sub, filter, &mut events).await?;
        if reason.is_some_and(|r| r.starts_with("auth-required")) && self.authenticate().await? {
            self.subscribe(&sub, filter, &mut events).await?;
        }
        Ok(events)
    }
}

/// Recipient pubkey -> (DM relays, looked up at).
type InboxCache = Mutex<HashMap<[u8; 32], (Vec<Url>, Instant)>>;

#[derive(Clone)]
enum Target {
    Key([u8; 32]),
    Nip05(String),
}

pub(crate) struct Nostr {
    secret: SecretString,
    targets: Vec<(String, Target)>,
    relays: Vec<Url>,
    default_relays: bool,
    nip04: bool,
    inbox: InboxCache,
    /// Tests only: accept `ws://` and private addresses in recipients'
    /// relay lists (normally `wss://` to public addresses only).
    pub(crate) insecure_inbox: bool,
}

impl Nostr {
    pub(crate) fn from_url(url: &str) -> Result<Self, ParseError> {
        let u = AppriseUrl::parse(url)?;
        let key = u.get("key").unwrap_or(&u.host);
        let sk_bytes =
            decode_key(key, "nsec").ok_or_else(|| invalid("secret_key", "expected nsec or 64 hex characters"))?;
        SigningKey::from_slice(&sk_bytes).map_err(|_| invalid("secret_key", "not a valid secp256k1 secret key"))?;
        let nip04 = match u.get("mode") {
            Some(m) => {
                choice(m, &["nip17", "nip04"]).ok_or_else(|| invalid("mode", "expected nip17|nip04"))? == "nip04"
            }
            None => false,
        };
        let mut tgts = Vec::new();
        for t in targets(&u, &u.path) {
            if let Some(pk) = decode_key(&t, "npub").filter(|pk| VerifyingKey::from_slice(pk).is_ok()) {
                tgts.push((t, Target::Key(pk)));
            } else if is_nip05(&t) {
                let t = t.to_lowercase();
                tgts.push((t.clone(), Target::Nip05(t)));
            } else {
                return Err(invalid("target", format!("`{t}` is not an npub, hex public key or NIP-05 address")));
            }
        }
        let mut relays = Vec::new();
        for r in u.get_list("relay") {
            relays.push(relay(&r).ok_or_else(|| invalid("relay", format!("`{r}` is not a valid relay")))?);
        }
        let default_relays = relays.is_empty();
        if default_relays {
            relays = DEFAULT_RELAYS.iter().filter_map(|r| Url::parse(r).ok()).collect();
        }
        Ok(Self {
            secret: secret(hex::encode(sk_bytes)),
            targets: tgts,
            relays,
            default_relays,
            nip04,
            inbox: Mutex::new(HashMap::new()),
            insecure_inbox: false,
        })
    }

    fn key(&self) -> Option<SigningKey> {
        let b = hex::decode(expose(&self.secret)).ok()?;
        SigningKey::from_slice(&b).ok()
    }

    async fn resolve(&self, transport: &Transport, t: &Target) -> Result<[u8; 32], Outcome> {
        let addr = match t {
            Target::Key(k) => return Ok(*k),
            Target::Nip05(a) => a,
        };
        let bad = || Outcome::Rejected { reason: format!("NIP-05 lookup for {addr} failed") };
        let (name, domain) = addr.split_once('@').ok_or_else(bad)?;
        let mut url = Url::parse(&format!("https://{domain}/.well-known/nostr.json")).map_err(|_| bad())?;
        url.query_pairs_mut().append_pair("name", name);
        let resp = transport.execute(HttpRequest::new(Method::GET, url).header("Accept", "application/json")).await?;
        if !resp.ok() {
            return Err(resp.outcome(None));
        }
        let pk = resp.json().and_then(|v| v.get("names")?.get(name)?.as_str().map(str::to_string)).ok_or_else(bad)?;
        decode_key(&pk, "npub").filter(|k| pk.len() == 64 && VerifyingKey::from_slice(k).is_ok()).ok_or_else(bad)
    }

    /// Send every event to each relay; accepted when each reached one.
    async fn publish(
        &self,
        transport: &Transport,
        sk: &SigningKey,
        relays: &[Url],
        events: &[Value],
        fixed: bool,
        public_only: bool,
    ) -> Outcome {
        let mut accepted = HashSet::new();
        let mut fails = Vec::new();
        for url in relays {
            let ws = match Ws::connect(transport, url, fixed, public_only).await {
                Ok(w) => w,
                Err(o) => {
                    fails.push(o);
                    continue;
                }
            };
            let mut s = Session { ws, sk, url, challenge: None };
            for ev in events {
                match s.publish(ev).await {
                    Ok((true, _)) => {
                        accepted.insert(ev.get("id").and_then(Value::as_str).unwrap_or_default().to_string());
                    }
                    Ok((false, r)) => {
                        fails.push(Outcome::Rejected { reason: format!("relay {url} rejected event: {r}") })
                    }
                    Err(o) => {
                        fails.push(o);
                        break;
                    }
                }
            }
            s.ws.close().await;
            if accepted.len() == events.len() {
                break;
            }
        }
        if accepted.len() == events.len() {
            let id = events.first().and_then(|e| e.get("id")).and_then(Value::as_str).map(str::to_string);
            return Outcome::Accepted { provider_id: id };
        }
        if fails.iter().any(|o| matches!(o, Outcome::Transient { .. } | Outcome::Unknown { .. })) {
            let reasons: Vec<String> = fails.iter().map(|o| format!("{o:?}")).collect();
            return Outcome::Transient {
                reason: format!("no relay accepted the event: {}", reasons.join("; ")),
                retry_after: None,
            };
        }
        fails.into_iter().next().unwrap_or(Outcome::Rejected { reason: "no relays configured".into() })
    }

    /// The relays `pubkey` reads DMs from (kind 10050); None if no relay
    /// could be asked, empty if none are listed.
    async fn inbox_relays(&self, transport: &Transport, sk: &SigningKey, pubkey: &[u8; 32]) -> Option<Vec<Url>> {
        if let Ok(g) = self.inbox.lock() {
            if let Some((r, _)) = g.get(pubkey).filter(|(_, at)| at.elapsed() < INBOX_TTL) {
                return Some(r.clone());
            }
        }
        let author = hex::encode(pubkey);
        let filter = json!({ "kinds": [KIND_INBOX_RELAYS], "authors": [author], "limit": 1 });
        let mut newest: Option<Value> = None;
        let mut answered = false;
        for url in &self.relays {
            let Ok(ws) = Ws::connect(transport, url, self.default_relays, false).await else { continue };
            let mut s = Session { ws, sk, url, challenge: None };
            let res = s.query(&filter).await;
            s.ws.close().await;
            let Ok(events) = res else { continue };
            answered = true;
            let created = |e: &Value| e.get("created_at").and_then(Value::as_u64).unwrap_or(0);
            for ev in events {
                if verify_event(&ev)
                    && ev.get("kind").and_then(Value::as_u64) == Some(KIND_INBOX_RELAYS)
                    && ev.get("pubkey").and_then(Value::as_str) == Some(author.as_str())
                    && newest.as_ref().is_none_or(|n| created(&ev) > created(n))
                {
                    newest = Some(ev);
                }
            }
        }
        if !answered {
            return None;
        }
        let mut out: Vec<Url> = Vec::new();
        let tags = newest.as_ref().and_then(|e| e.get("tags")).and_then(Value::as_array).cloned().unwrap_or_default();
        for tag in tags {
            let (Some("relay"), Some(v)) = (tag.get(0).and_then(Value::as_str), tag.get(1).and_then(Value::as_str))
            else {
                continue;
            };
            let secure = v.get(..6).is_some_and(|p| p.eq_ignore_ascii_case("wss://"));
            if let Some(u) = relay(v).filter(|_| secure || self.insecure_inbox) {
                if !out.contains(&u) {
                    out.push(u);
                }
            }
            if out.len() >= MAX_INBOX_RELAYS {
                break;
            }
        }
        if let Ok(mut g) = self.inbox.lock() {
            g.retain(|_, (_, at)| at.elapsed() < INBOX_TTL);
            g.insert(*pubkey, (out.clone(), Instant::now()));
        }
        Some(out)
    }

    async fn send_nip17(&self, transport: &Transport, sk: &SigningKey, pk: &[u8; 32], text: &str) -> Outcome {
        let npub = hex::encode(pk);
        let Some(relays) = self.inbox_relays(transport, sk, pk).await else {
            return Outcome::Transient {
                reason: format!("could not look up the NIP-17 DM relays of {npub}"),
                retry_after: None,
            };
        };
        if relays.is_empty() {
            return Outcome::Rejected {
                reason: format!("{npub} lists no NIP-17 DM relays (kind 10050); ?mode=nip04 may reach them instead"),
            };
        }
        let own: [u8; 32] = sk.verifying_key().to_bytes().into();
        let to_self = *pk == own;
        let ts = now();
        let Some((chat, _)) = rumor(&hex::encode(own), KIND_CHAT, text, json!([["p", npub]]), ts) else {
            return signing_failed();
        };
        let Some(wrap) = gift_wrap(sk, pk, &chat, ts) else { return signing_failed() };
        let public_only = !to_self && !self.insecure_inbox;
        let out = self.publish(transport, sk, &relays, &[wrap], false, public_only).await;
        if !to_self && matches!(out, Outcome::Accepted { .. }) {
            // Best-effort copy to our own inbox so other clients show it.
            if let Some(mine) = self.inbox_relays(transport, sk, &own).await.filter(|r| !r.is_empty()) {
                if let Some(copy) = gift_wrap(sk, &own, &chat, ts) {
                    let _ = self.publish(transport, sk, &mine, &[copy], false, false).await;
                }
            }
        }
        out
    }
}

pub(crate) fn parse(url: &str) -> Result<Box<dyn Notifier>, ParseError> {
    Ok(Box::new(Nostr::from_url(url)?))
}

#[async_trait]
impl Notifier for Nostr {
    fn service(&self) -> &'static ServiceInfo {
        &INFO
    }

    fn redacted_url(&self) -> String {
        let t: Vec<String> = self.targets.iter().map(|(d, _)| enc(d)).collect();
        let mut q = Vec::new();
        if self.nip04 {
            q.push("mode=nip04".to_string());
        }
        if !self.default_relays {
            let r: Vec<String> = self.relays.iter().map(|r| enc(r.as_str())).collect();
            q.push(format!("relay={}", r.join(",")));
        }
        format!("nostr://{MASK}/{}?{}", t.join("/"), q.join("&"))
    }

    fn target_hosts(&self) -> Vec<String> {
        self.relays.iter().filter_map(|r| r.host_str().map(str::to_string)).collect()
    }

    async fn send(&self, transport: &Transport, message: &Message) -> Outcome {
        let Some(sk) = self.key() else {
            return Outcome::Rejected { reason: "invalid Nostr secret key".into() };
        };
        let text = merged(message, BodyFormat::Text, INFO.max_body_len);
        if self.targets.is_empty() {
            let Some(ev) = sign_event(&sk, KIND_NOTE, &text, json!([]), now()) else { return signing_failed() };
            return self.publish(transport, &sk, &self.relays, &[ev], self.default_relays, false).await;
        }
        if text.is_empty() {
            return Outcome::Accepted { provider_id: None };
        }
        let mut out = Vec::with_capacity(self.targets.len());
        for (_, t) in &self.targets {
            let pk = match self.resolve(transport, t).await {
                Ok(pk) => pk,
                Err(o) => {
                    out.push(o);
                    continue;
                }
            };
            if !self.nip04 {
                out.push(self.send_nip17(transport, &sk, &pk, &text).await);
                continue;
            }
            let Some(shared) = shared_x(&sk, &pk) else {
                out.push(Outcome::Rejected { reason: "ECDH failed".into() });
                continue;
            };
            let mut iv = [0u8; 16];
            rand::thread_rng().fill_bytes(&mut iv);
            let content = nip04_encrypt(&text, &shared, iv);
            match sign_event(&sk, KIND_NIP04, &content, json!([["p", hex::encode(pk)]]), now()) {
                Some(ev) => {
                    out.push(self.publish(transport, &sk, &self.relays, &[ev], self.default_relays, false).await)
                }
                None => out.push(signing_failed()),
            }
        }
        combine(out)
    }
}
