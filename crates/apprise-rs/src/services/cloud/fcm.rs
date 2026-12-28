//! Firebase Cloud Messaging. Ported from Apprise `fcm/`.
//!
//! - Legacy mode: `fcm://{apikey}/{targets}` (server key).
//! - OAuth2 (HTTP v1) mode: upstream reads a service-account JSON file; we
//!   can't reference server files, so the key is supplied inline instead:
//!   `?email={client_email}&key={base64url DER private key}` (PKCS#8 or
//!   PKCS#1), or `?keyjson={base64url service-account JSON}`.

use async_trait::async_trait;
use jsonwebtoken::{Algorithm, EncodingKey, Header};
use secrecy::SecretString;
use serde_json::{json, Map, Value};
use url::Url;

use super::common::*;
use crate::format::{body_as, title_text};
use crate::services::*;
use crate::transport::{rejected, HttpRequest};
use crate::url::AppriseUrl;
use crate::{BodyFormat, Message, Transport};

pub(crate) static INFO: ServiceInfo = ServiceInfo {
    id: "fcm",
    name: "Firebase Cloud Messaging",
    schemas: &["fcm"],
    docs_url: "https://appriseit.com/services/fcm/",
    tier: 2,
    supports_markdown: false,
    supports_html: false,
    max_body_len: Some(BODY_MAX),
    example: "fcm://{project}/{device_or_#topic}?mode=oauth2&email={client_email}&key={private_key_der_b64url}",
};

const BODY_MAX: usize = 1024;
const LEGACY_API: &str = "https://fcm.googleapis.com/fcm/send";
const V1_API: &str = "https://fcm.googleapis.com/";
const TOKEN_URI: &str = "https://oauth2.googleapis.com/token";
const SCOPE: &str = "https://www.googleapis.com/auth/firebase.messaging";
const PRIORITIES: &[&str] = &["min", "low", "normal", "high", "max"];

enum Auth {
    Legacy(SecretString),
    OAuth { project: String, email: String, key_id: Option<String>, der: SecretString, token: TokenCache },
}

pub(crate) struct Fcm {
    auth: Auth,
    targets: Vec<String>,
    priority: Option<&'static str>,
    /// `None` = no colour; `Some(None)` = notification-type colour.
    color: Option<Option<String>>,
    image: Option<Url>,
    data: Map<String, Value>,
    pub(crate) base: Url,
    pub(crate) token_url: Url,
}

// --- Minimal DER handling for PKCS#8 → PKCS#1 RSA keys --------------------

const RSA_OID: &[u8] = &[0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x01];

/// Read one DER TLV: returns (tag, content, rest).
fn tlv(data: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let (&tag, rest) = data.split_first()?;
    let (&first, rest) = rest.split_first()?;
    let (len, rest) = if first < 0x80 {
        (usize::from(first), rest)
    } else {
        let n = usize::from(first & 0x7F);
        if n == 0 || n > 4 || rest.len() < n {
            return None;
        }
        let len = rest[..n].iter().fold(0usize, |a, &b| (a << 8) | usize::from(b));
        (len, &rest[n..])
    };
    (rest.len() >= len).then(|| (tag, &rest[..len], &rest[len..]))
}

/// Return the PKCS#1 `RSAPrivateKey` DER from PKCS#8 or PKCS#1 input.
fn pkcs1(der: &[u8]) -> Option<Vec<u8>> {
    let (tag, body, _) = tlv(der)?;
    if tag != 0x30 {
        return None;
    }
    let (t1, _, after_ver) = tlv(body)?;
    if t1 != 0x02 {
        return None;
    }
    match tlv(after_ver)? {
        // PKCS#8: version, AlgorithmIdentifier SEQUENCE, OCTET STRING key.
        (0x30, alg, rest) => {
            if !alg.starts_with(RSA_OID) {
                return None;
            }
            let (t, inner, _) = tlv(rest)?;
            (t == 0x04).then(|| inner.to_vec())
        }
        // PKCS#1: version followed by the modulus INTEGER.
        (0x02, _, _) => Some(der.to_vec()),
        _ => None,
    }
}

/// Decode a PEM block or bare base64/base64url DER into PKCS#1 DER.
fn rsa_key(s: &str) -> Option<Vec<u8>> {
    let body: String = s
        .lines()
        .filter(|l| !l.trim_start().starts_with("-----"))
        .flat_map(|l| l.chars())
        .filter(|c| !c.is_whitespace())
        .collect();
    let body = body.replace("\\n", "");
    pkcs1(&b64url_decode(&body)?)
}

fn sign_jwt(email: &str, key_id: Option<&str>, der: &[u8], audience: &str) -> Option<String> {
    let now = chrono::Utc::now().timestamp();
    let mut header = Header::new(Algorithm::RS256);
    header.kid = key_id.map(str::to_string);
    let claims = json!({"iss": email, "scope": SCOPE, "aud": audience, "iat": now, "exp": now + 3600});
    jsonwebtoken::encode(&header, &claims, &EncodingKey::from_rsa_der(der)).ok()
}

fn target(s: &str) -> Option<String> {
    let s = s.trim();
    let (topic, name) = match s.strip_prefix('#') {
        Some(n) => (true, n),
        None => (false, s),
    };
    let ok = !name.is_empty()
        && name.len() <= 4096
        && name.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | ':' | '.' | '~' | '%'));
    ok.then(|| if topic { format!("#{name}") } else { name.to_string() })
}

fn parse_color(v: Option<&str>) -> Result<Option<Option<String>>, ParseError> {
    let Some(v) = v.map(str::trim).filter(|v| !v.is_empty()) else { return Ok(Some(None)) };
    let lower = v.to_ascii_lowercase();
    if matches!(lower.as_str(), "yes" | "true" | "y" | "1" | "on") {
        return Ok(Some(None));
    }
    if matches!(lower.as_str(), "no" | "false" | "n" | "0" | "off") {
        return Ok(None);
    }
    let hex = lower.trim_start_matches('#');
    if (hex.len() == 3 || hex.len() == 6) && hex.chars().all(|c| c.is_ascii_hexdigit()) {
        let full = if hex.len() == 3 { hex.chars().flat_map(|c| [c, c]).collect() } else { hex.to_string() };
        return Ok(Some(Some(format!("#{full}"))));
    }
    Err(invalid("color", "expected yes, no or a hex colour"))
}

struct KeyInfo {
    email: String,
    key_id: Option<String>,
    der: Vec<u8>,
    project: Option<String>,
}

fn key_from_query(u: &AppriseUrl) -> Result<KeyInfo, ParseError> {
    if let Some(j) = u.get("keyjson") {
        let raw = b64url_decode(j).ok_or_else(|| invalid("keyjson", "expected base64url service-account JSON"))?;
        let v: Value = serde_json::from_slice(&raw).map_err(|_| invalid("keyjson", "invalid service-account JSON"))?;
        if v.get("type").and_then(Value::as_str).is_some_and(|t| t != "service_account") {
            return Err(invalid("keyjson", "not a service_account key"));
        }
        let email = json_str(&v, "client_email").ok_or(ParseError::Missing("client_email"))?;
        let pem = json_str(&v, "private_key").ok_or(ParseError::Missing("private_key"))?;
        let der = rsa_key(&pem).ok_or_else(|| invalid("keyjson", "unsupported private key"))?;
        return Ok(KeyInfo { email, key_id: json_str(&v, "private_key_id"), der, project: json_str(&v, "project_id") });
    }
    let email = u.get("email").ok_or(ParseError::Missing("email"))?.to_string();
    let key = u.get("key").ok_or(ParseError::Missing("key"))?;
    let der =
        rsa_key(key).ok_or_else(|| invalid("key", "expected a base64url RSA private key (PKCS#8 or PKCS#1 DER)"))?;
    Ok(KeyInfo { email, key_id: u.get("keyid").map(str::to_string), der, project: None })
}

pub(crate) fn parse(url: &str) -> Result<Box<dyn Notifier>, ParseError> {
    from_url(url).map(|n| Box::new(n) as Box<dyn Notifier>)
}

pub(crate) fn from_url(url: &str) -> Result<Fcm, ParseError> {
    let u = AppriseUrl::parse(url)?;
    let has_key = u.get("keyjson").is_some() || u.get("key").is_some() || u.get("keyfile").is_some();
    let oauth = match u.get("mode").map(str::to_ascii_lowercase).as_deref() {
        Some("oauth2") => true,
        Some("legacy") => false,
        Some(_) => return Err(invalid("mode", "expected legacy or oauth2")),
        None => has_key,
    };
    if u.get("keyfile").is_some() {
        return Err(invalid("keyfile", "key files are not supported; pass ?email=&key= or ?keyjson= instead"));
    }
    let auth = if oauth {
        let k = key_from_query(&u)?;
        let project = u.get("project").map(str::to_string).unwrap_or_else(|| u.host.clone());
        let project = token(Some(&project), "project", 1..=64, |c| alnum_dash(c) || c == '.' || c == ':')?;
        if k.project.as_deref().is_some_and(|p| p != project) {
            return Err(invalid("project", "does not match the service account's project_id"));
        }
        if parse_addr(&k.email).is_none() {
            return Err(invalid("email", "invalid service account email"));
        }
        if let Some(kid) = &k.key_id {
            token(Some(kid), "keyid", 1..=128, |c| c.is_ascii_alphanumeric())?;
        }
        if sign_jwt(&k.email, None, &k.der, TOKEN_URI).is_none() {
            return Err(invalid("key", "private key cannot sign RS256"));
        }
        Auth::OAuth {
            project,
            email: k.email,
            key_id: k.key_id,
            der: secret(b64url(&k.der)),
            token: TokenCache::default(),
        }
    } else {
        let key = u.get("apikey").map(str::to_string).unwrap_or_else(|| u.host.clone());
        Auth::Legacy(secret(token(Some(&key), "apikey", 1..=512, |c| alnum_dash(c) || c == ':' || c == '.')?))
    };
    let mut targets = Vec::new();
    for t in u.path.iter().cloned().chain(u.get_list("to")) {
        targets.push(target(&t).ok_or_else(|| invalid("targets", "invalid device token or #topic"))?);
    }
    if targets.is_empty() {
        return Err(ParseError::Missing("targets"));
    }
    let priority = match u.get("priority").map(str::to_ascii_lowercase) {
        Some(p) if p.len() >= 2 => Some(
            *PRIORITIES.iter().find(|x| x.starts_with(&p)).ok_or_else(|| invalid("priority", "unknown priority"))?,
        ),
        Some(_) => return Err(invalid("priority", "unknown priority")),
        None => None,
    };
    let image = u
        .get("image_url")
        .map(|i| match Url::parse(i) {
            Ok(url) if matches!(url.scheme(), "https" | "http") => Ok(url),
            _ => Err(invalid("image_url", "expected an http(s) URL")),
        })
        .transpose()?;
    let base = match &auth {
        Auth::Legacy(_) => fixed_base(LEGACY_API),
        Auth::OAuth { .. } => fixed_base(V1_API),
    };
    Ok(Fcm {
        auth,
        targets,
        priority,
        color: parse_color(u.get("color"))?,
        image,
        data: u.headers.iter().map(|(k, v)| (k.clone(), json!(v))).collect(),
        base,
        token_url: fixed_base(TOKEN_URI),
    })
}

/// Recursive JSON merge (Apprise `dict_full_update`).
fn merge(dst: &mut Value, src: Value) {
    match (dst, src) {
        (Value::Object(d), Value::Object(s)) => {
            for (k, v) in s {
                merge(d.entry(k).or_insert(Value::Null), v);
            }
        }
        (d, s) => *d = s,
    }
}

fn priority_payload(p: &str, oauth: bool) -> Value {
    let high = matches!(p, "high" | "max");
    if !oauth {
        return json!({"priority": if high { "high" } else { "normal" }});
    }
    let urgency = match p {
        "min" => "very-low",
        "low" => "low",
        "normal" => "normal",
        _ => "high",
    };
    let mut apns = json!({"apns-priority": if high { "10" } else { "5" }});
    if high {
        apns["apns-push-type"] = json!("alert");
    }
    json!({"message": {
        "android": {"priority": if high { "HIGH" } else { "NORMAL" }},
        "apns": {"headers": apns},
        "webpush": {"headers": {"Urgency": urgency}},
    }})
}

impl Fcm {
    fn oauth(&self) -> bool {
        matches!(self.auth, Auth::OAuth { .. })
    }

    async fn access_token(&self, transport: &Transport) -> Result<SecretString, Outcome> {
        let Auth::OAuth { email, key_id, der, token, .. } = &self.auth else {
            return Err(rejected("not in OAuth mode"));
        };
        if let Some(t) = token.get() {
            return Ok(t);
        }
        let der = b64url_decode(expose(der)).unwrap_or_default();
        let jwt = sign_jwt(email, key_id.as_deref(), &der, TOKEN_URI)
            .ok_or_else(|| rejected("failed to sign the service account JWT"))?;
        let req = HttpRequest::post(self.token_url.clone())
            .fixed(is_host(&self.token_url, "oauth2.googleapis.com"))
            .secret(&jwt)
            .form(vec![
                ("grant_type".into(), "urn:ietf:params:oauth:grant-type:jwt-bearer".into()),
                ("assertion".into(), jwt.clone()),
            ]);
        let resp = transport.execute(req).await?;
        if !resp.ok() {
            return Err(resp.outcome(None));
        }
        let (tok, ttl) =
            resp.json().and_then(|v| token_response(&v, 3600)).ok_or_else(|| rejected("Google returned no token"))?;
        let tok = secret(tok);
        token.set(tok.clone(), ttl);
        Ok(tok)
    }

    fn payload(&self, recipient: &str, title: &str, body: &str, color: Option<&str>) -> Value {
        let mut p = if self.oauth() {
            let mut n = json!({"title": title, "body": body});
            if let Some(i) = &self.image {
                n["image"] = json!(i.as_str());
            }
            let mut m = json!({"notification": n});
            if let Some(c) = color {
                m["android"] = json!({"notification": {"color": c}});
            }
            if !self.data.is_empty() {
                m["data"] = json!(self.data);
            }
            match recipient.strip_prefix('#') {
                Some(t) => m["topic"] = json!(t),
                None => m["token"] = json!(recipient),
            }
            json!({"message": m})
        } else {
            let mut n = json!({"title": title, "body": body});
            if let Some(c) = color {
                n["color"] = json!(c);
            }
            if let Some(i) = &self.image {
                n["image"] = json!(i.as_str());
            }
            let mut m = json!({"notification": n});
            if !self.data.is_empty() {
                m["data"] = json!(self.data);
            }
            m["to"] = json!(match recipient.strip_prefix('#') {
                Some(t) => format!("/topics/{t}"),
                None => recipient.to_string(),
            });
            m
        };
        if let Some(pr) = self.priority {
            merge(&mut p, priority_payload(pr, self.oauth()));
        }
        p
    }
}

#[async_trait]
impl Notifier for Fcm {
    fn service(&self) -> &'static ServiceInfo {
        &INFO
    }

    fn redacted_url(&self) -> String {
        let targets: Vec<String> = self.targets.iter().map(|t| crate::url::enc(t)).collect();
        let mut q = Vec::new();
        let host = match &self.auth {
            Auth::Legacy(_) => {
                q.push(("mode", "legacy".to_string()));
                MASK.to_string()
            }
            Auth::OAuth { project, email, .. } => {
                q.push(("mode", "oauth2".to_string()));
                q.push(("email", email.clone()));
                q.push(("key", MASK.to_string()));
                crate::url::enc(project)
            }
        };
        if let Some(p) = self.priority {
            q.push(("priority", p.to_string()));
        }
        match &self.color {
            None => q.push(("color", "no".into())),
            Some(Some(c)) => q.push(("color", c.clone())),
            Some(None) => {}
        }
        redacted("fcm", &[&host, &targets.join("/")], &q)
    }

    fn target_hosts(&self) -> Vec<String> {
        let mut v = vec![display_host(&self.base)];
        if self.oauth() {
            v.push(display_host(&self.token_url));
        }
        v
    }

    async fn send(&self, transport: &Transport, message: &Message) -> Outcome {
        let title = title_text(message);
        let body = body_as(message, BodyFormat::Text, Some(BODY_MAX));
        let color = match &self.color {
            None => None,
            Some(Some(c)) => Some(c.clone()),
            Some(None) => Some(color(message.notify_type).to_ascii_lowercase()),
        };
        let fixed = is_host(&self.base, "fcm.googleapis.com");
        let mut outs = Vec::new();
        for t in &self.targets {
            let payload = self.payload(t, &title, &body, color.as_deref());
            let req = match &self.auth {
                Auth::Legacy(key) => HttpRequest::post(self.base.clone())
                    .fixed(fixed)
                    .header("Authorization", format!("key={}", expose(key)))
                    .secret(expose(key)),
                Auth::OAuth { project, .. } => {
                    let tok = match self.access_token(transport).await {
                        Ok(t) => t,
                        Err(o) => return o,
                    };
                    let url = crate::url::join(&self.base, &["v1", "projects", project, "messages:send"]);
                    HttpRequest::post(url).fixed(fixed).bearer(expose(&tok))
                }
            };
            let out = send_ok(transport, req.json(payload), &[200, 204], |v| json_str(v, "name")).await;
            if let (Auth::OAuth { token, .. }, Outcome::Rejected { reason }) = (&self.auth, &out) {
                if reason.starts_with("HTTP 401") {
                    token.clear();
                }
            }
            outs.push(out);
        }
        combine(outs)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn der_unwraps_pkcs8_and_accepts_pkcs1() {
        // SEQUENCE { INTEGER 0, SEQUENCE { rsaEncryption OID, NULL }, OCTET STRING { 30 03 02 01 00 } }
        let inner = [0x30, 0x03, 0x02, 0x01, 0x00];
        let mut alg = RSA_OID.to_vec();
        alg.extend([0x05, 0x00]);
        let mut body = vec![0x02, 0x01, 0x00, 0x30, alg.len() as u8];
        body.extend(&alg);
        body.extend([0x04, inner.len() as u8]);
        body.extend(inner);
        let mut der = vec![0x30, body.len() as u8];
        der.extend(body);
        assert_eq!(pkcs1(&der).expect("test"), inner.to_vec());
        let p1 = [0x30, 0x06, 0x02, 0x01, 0x00, 0x02, 0x01, 0x05];
        assert_eq!(pkcs1(&p1).expect("test"), p1.to_vec());
        assert!(pkcs1(&[0x30, 0x10]).is_none());
    }

    #[test]
    fn priority_merges_into_oauth_payload() {
        let mut p = json!({"message": {"android": {"notification": {"color": "#fff"}}}});
        merge(&mut p, priority_payload("max", true));
        assert_eq!(p["message"]["android"]["notification"]["color"], "#fff");
        assert_eq!(p["message"]["android"]["priority"], "HIGH");
        assert_eq!(p["message"]["apns"]["headers"]["apns-push-type"], "alert");
        assert_eq!(priority_payload("low", false), json!({"priority": "normal"}));
    }
}
