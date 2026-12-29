//! Local HTTP server: webhook receiver, Apprise-compatible and ntfy-compatible ingest.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Instant;

use axum::body::Body;
use axum::extract::{ConnectInfo, DefaultBodyLimit, Path, State};
use axum::http::{header, HeaderMap, Request, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use hmac::{Hmac, KeyInit as _, Mac};
use secrecy::{ExposeSecret, SecretString};
use sha2::{Digest, Sha256};
use subtle::{Choice, ConstantTimeEq};

use crate::config::{ActiveSource, Registry};
use crate::queue::EventSink;

pub const BODY_LIMIT: usize = 1024 * 1024;
const RL_CAPACITY: f64 = 60.0;
const RL_REFILL_PER_SEC: f64 = 1.0;
const RL_MAX_TRACKED: usize = 10_000;

/// Per-IP token bucket charged only on authentication failures.
#[derive(Default)]
pub struct AuthFailureLimiter {
    buckets: Mutex<HashMap<IpAddr, (f64, Instant)>>,
}

impl AuthFailureLimiter {
    fn level(tokens: f64, at: Instant, now: Instant) -> f64 {
        (tokens + now.duration_since(at).as_secs_f64() * RL_REFILL_PER_SEC).min(RL_CAPACITY)
    }

    /// True while the IP still has budget.
    pub fn allowed(&self, ip: IpAddr) -> bool {
        let map = self.buckets.lock().unwrap_or_else(|e| e.into_inner());
        map.get(&ip).is_none_or(|(t, at)| Self::level(*t, *at, Instant::now()) >= 1.0)
    }

    pub fn charge(&self, ip: IpAddr) {
        let now = Instant::now();
        let mut map = self.buckets.lock().unwrap_or_else(|e| e.into_inner());
        if map.len() >= RL_MAX_TRACKED {
            map.retain(|_, (t, at)| Self::level(*t, *at, now) < RL_CAPACITY);
        }
        if map.len() >= RL_MAX_TRACKED {
            return;
        }
        let entry = map.entry(ip).or_insert((RL_CAPACITY, now));
        entry.0 = (Self::level(entry.0, entry.1, now) - 1.0).max(0.0);
        entry.1 = now;
    }
}

#[derive(Clone)]
pub struct AppState {
    pub registry: Arc<Registry>,
    pub sink: Arc<dyn EventSink>,
    pub limiter: Arc<AuthFailureLimiter>,
}

pub fn router(state: AppState) -> Router {
    Router::new()
        .route("/healthz", get(|| async { "ok" }))
        .route("/hooks/{source_id}", post(webhook).fallback(webhook_wrong_method))
        // Apprise API v2 (`X-Apprise-Config-ID` header) and v1 (key in the path).
        .route("/notify", post(notify_v2).fallback(notify_v2_wrong_method))
        .route("/notify/", post(notify_v2).fallback(notify_v2_wrong_method))
        .route("/notify/{key}", post(notify).fallback(notify_wrong_method))
        // ntfy: JSON publishes at `/ntfy` or the server root (Apprise `ntfy://`),
        // topic publishes at `/ntfy/<topic>` or `/<topic>`.
        .route("/", post(ntfy_json).fallback(ntfy_wrong_method))
        .route("/ntfy", post(ntfy_json).fallback(ntfy_wrong_method))
        .route("/ntfy/{topic}", post(ntfy_topic).put(ntfy_topic).fallback(ntfy_wrong_method))
        .route("/{topic}", post(ntfy_topic).put(ntfy_topic).fallback(ntfy_wrong_method))
        .layer(DefaultBodyLimit::max(BODY_LIMIT))
        .with_state(state)
}

fn client_ip(req: &Request<Body>) -> IpAddr {
    req.extensions().get::<ConnectInfo<SocketAddr>>().map(|c| c.0.ip()).unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED))
}

fn error(status: StatusCode, msg: &'static str) -> Response {
    (status, Json(serde_json::json!({ "error": msg }))).into_response()
}

fn unauthorized() -> Response {
    let mut r = error(StatusCode::UNAUTHORIZED, "unauthorized");
    r.headers_mut().insert(header::WWW_AUTHENTICATE, header::HeaderValue::from_static("Basic realm=\"notifywizard\""));
    r
}

fn ntfy_unauthorized() -> Response {
    let mut r = error(StatusCode::UNAUTHORIZED, "unauthorized");
    r.headers_mut().insert(header::WWW_AUTHENTICATE, header::HeaderValue::from_static("Bearer realm=\"notifywizard\""));
    r
}

/// Count a refusal against a matched source and return `resp`.
fn reject(st: &AppState, src: &ActiveSource, reason: &'static str, resp: Response) -> Response {
    st.registry.record_rejected(&src.cfg.id, reason);
    resp
}

fn digest(s: &[u8]) -> [u8; 32] {
    Sha256::digest(s).into()
}

/// Constant-time equality (hashing first removes the length side channel).
fn ct_eq(a: &[u8], b: &[u8]) -> Choice {
    digest(a).ct_eq(&digest(b))
}

fn secret_bytes(s: &Option<SecretString>) -> Option<&[u8]> {
    s.as_ref().map(|v| v.expose_secret().as_bytes())
}

/// HTTP Basic credentials, or Ombi's `Access-Token` header (password only).
fn webhook_authorized(src: &ActiveSource, headers: &HeaderMap) -> bool {
    let (Some(user), Some(pass)) =
        (secret_bytes(&src.secrets.webhook_username), secret_bytes(&src.secrets.webhook_password))
    else {
        return false;
    };
    if let Some(basic) = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Basic ").or_else(|| v.strip_prefix("basic ")))
    {
        let Ok(mut raw) = B64.decode(basic.trim()) else { return false };
        let ok = match raw.iter().position(|b| *b == b':') {
            Some(i) => bool::from(ct_eq(&raw[..i], user) & ct_eq(&raw[i + 1..], pass)),
            None => false,
        };
        zeroize::Zeroize::zeroize(&mut raw);
        return ok;
    }
    if src.cfg.app == shared_types::AppKind::Ombi {
        if let Some(tok) = headers.get("access-token") {
            return bool::from(ct_eq(tok.as_bytes(), pass));
        }
    }
    false
}

/// Signature headers accepted for signed webhooks, in order of preference.
const SIGNATURE_HEADERS: [&str; 2] = ["x-notifywizard-signature", "x-hub-signature-256"];

/// Verify `sha256=<hex>` (HMAC-SHA256 of the raw body) in constant time.
fn signature_valid(secret: &SecretString, headers: &HeaderMap, body: &[u8]) -> bool {
    let Some(value) = SIGNATURE_HEADERS.iter().find_map(|h| headers.get(*h)).and_then(|v| v.to_str().ok()) else {
        return false;
    };
    let Some((scheme, hex_sig)) = value.trim().split_at_checked(7) else { return false };
    if !scheme.eq_ignore_ascii_case("sha256=") {
        return false;
    }
    let Ok(expected) = hex::decode(hex_sig.trim()) else { return false };
    let Ok(mut mac) = Hmac::<Sha256>::new_from_slice(secret.expose_secret().as_bytes()) else { return false };
    mac.update(body);
    mac.verify_slice(&expected).is_ok()
}

/// Maximum clock skew accepted for `X-Questarr-Timestamp`.
const QUESTARR_MAX_SKEW_SECS: i64 = 300;

fn questarr_timestamp(headers: &HeaderMap) -> Option<&str> {
    headers.get("x-questarr-timestamp").and_then(|v| v.to_str().ok()).map(str::trim).filter(|t| !t.is_empty())
}

/// `X-Questarr-Timestamp` (unix seconds) is present and within ±5 minutes.
fn questarr_fresh(headers: &HeaderMap, now: i64) -> bool {
    questarr_timestamp(headers)
        .and_then(|t| t.parse::<i64>().ok())
        .is_some_and(|ts| now.abs_diff(ts) <= QUESTARR_MAX_SKEW_SECS.unsigned_abs())
}

/// Questarr signs `"<timestamp>.<raw body>"`: `X-Questarr-Signature: sha256=<hex>`.
fn questarr_signature_valid(secret: &SecretString, headers: &HeaderMap, body: &[u8]) -> bool {
    let Some(ts) = questarr_timestamp(headers) else { return false };
    let Some(value) = headers.get("x-questarr-signature").and_then(|v| v.to_str().ok()) else { return false };
    let Some((scheme, hex_sig)) = value.trim().split_at_checked(7) else { return false };
    if !scheme.eq_ignore_ascii_case("sha256=") {
        return false;
    }
    let Ok(expected) = hex::decode(hex_sig.trim()) else { return false };
    let Ok(mut mac) = Hmac::<Sha256>::new_from_slice(secret.expose_secret().as_bytes()) else { return false };
    mac.update(ts.as_bytes());
    mac.update(b".");
    mac.update(body);
    mac.verify_slice(&expected).is_ok()
}

fn unix_now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
}

fn is_json(headers: &HeaderMap) -> bool {
    headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.split(';').next())
        .map(|m| {
            let m = m.trim().to_ascii_lowercase();
            m == "application/json" || (m.starts_with("application/") && m.ends_with("+json"))
        })
        .unwrap_or(false)
}

async fn read_body(body: Body) -> Result<axum::body::Bytes, Response> {
    axum::body::to_bytes(body, BODY_LIMIT).await.map_err(|_| error(StatusCode::PAYLOAD_TOO_LARGE, "payload too large"))
}

fn method_not_allowed() -> Response {
    error(StatusCode::METHOD_NOT_ALLOWED, "method not allowed")
}

/// Wrong HTTP method: counted against the source only when it is identified.
fn wrong_method(st: &AppState, req: &Request<Body>, find: impl FnOnce() -> Option<Arc<ActiveSource>>) -> Response {
    if st.limiter.allowed(client_ip(req)) {
        if let Some(src) = find() {
            st.registry.record_rejected(&src.cfg.id, "method not allowed");
        }
    }
    method_not_allowed()
}

async fn webhook_wrong_method(
    State(st): State<AppState>,
    Path(source_id): Path<String>,
    req: Request<Body>,
) -> Response {
    wrong_method(&st, &req, || st.registry.get(&source_id))
}

async fn webhook(State(st): State<AppState>, Path(source_id): Path<String>, req: Request<Body>) -> Response {
    let ip = client_ip(&req);
    if !st.limiter.allowed(ip) {
        return error(StatusCode::TOO_MANY_REQUESTS, "too many requests");
    }
    let Some(src) = st.registry.get(&source_id) else {
        st.limiter.charge(ip);
        st.registry.record_unknown_key();
        return error(StatusCode::NOT_FOUND, "not found");
    };
    if !src.cfg.enabled || !src.cfg.webhook_enabled {
        st.limiter.charge(ip);
        let reason = if src.cfg.enabled { "webhook disabled" } else { "source disabled" };
        return reject(&st, &src, reason, error(StatusCode::NOT_FOUND, "not found"));
    }
    // Questarr cannot send Basic credentials; it authenticates only with its
    // own HMAC signature (checked below once the body is read).
    let questarr = src.cfg.app == shared_types::AppKind::Questarr;
    if questarr {
        if src.secrets.webhook_hmac_secret.is_none() || !questarr_fresh(req.headers(), unix_now()) {
            st.limiter.charge(ip);
            tracing::warn!(source_id = %src.cfg.id, %ip, "Questarr webhook timestamp or secret missing or stale");
            return reject(&st, &src, "invalid signature", unauthorized());
        }
    } else if !webhook_authorized(&src, req.headers()) {
        st.limiter.charge(ip);
        st.registry.record_unknown_key();
        tracing::warn!(source_id = %src.cfg.id, %ip, "webhook authentication failed");
        return unauthorized();
    }
    if !is_json(req.headers()) {
        let resp = error(StatusCode::UNSUPPORTED_MEDIA_TYPE, "expected application/json");
        return reject(&st, &src, "unsupported content type", resp);
    }
    let (parts, body) = req.into_parts();
    let body = match read_body(body).await {
        Ok(b) => b,
        Err(r) => return reject(&st, &src, "payload too large", r),
    };
    let signed = match &src.secrets.webhook_hmac_secret {
        Some(secret) if questarr => questarr_signature_valid(secret, &parts.headers, &body),
        Some(secret) => signature_valid(secret, &parts.headers, &body),
        None => !questarr,
    };
    if !signed {
        st.limiter.charge(ip);
        tracing::warn!(source_id = %src.cfg.id, %ip, "webhook signature missing or invalid");
        return reject(&st, &src, "invalid signature", unauthorized());
    }
    let mut events = match adapters::parse_webhook(src.cfg.app, &src.cfg.id, &body) {
        Ok(ev) => ev,
        Err(adapters::AdapterError::Unsupported(_)) => {
            return reject(&st, &src, "webhooks not supported for this app", error(StatusCode::NOT_FOUND, "not found"))
        }
        Err(e) => {
            tracing::warn!(source_id = %src.cfg.id, error = %e, "rejected webhook payload");
            return reject(&st, &src, "invalid payload", error(StatusCode::BAD_REQUEST, "invalid payload"));
        }
    };
    if let Some(meta) = st.registry.metadata(&src.cfg.id) {
        for e in &mut events {
            adapters::enrich(e, &meta);
        }
    }
    let count = events.len();
    if let Err(e) = st.sink.enqueue(events).await {
        tracing::error!(source_id = %src.cfg.id, error = %e, "failed to queue webhook events");
        return error(StatusCode::SERVICE_UNAVAILABLE, "temporarily unavailable");
    }
    st.registry.record_accepted(&src.cfg.id);
    tracing::info!(source_id = %src.cfg.id, events = count, "webhook accepted");
    (StatusCode::ACCEPTED, Json(serde_json::json!({ "ok": true }))).into_response()
}

/// Constant-time scan over every source's ingest key.
pub fn find_by_ingest_key(sources: &crate::config::SourceMap, key: &str) -> Option<Arc<ActiveSource>> {
    let mut found: Option<Arc<ActiveSource>> = None;
    for src in sources.values() {
        let Some(candidate) = secret_bytes(&src.secrets.ingest_key) else { continue };
        if bool::from(ct_eq(candidate, key.as_bytes())) && found.is_none() {
            found = Some(src.clone());
        }
    }
    found
}

/// Apprise API v2 sends the key in `X-Apprise-Config-ID` instead of the path.
fn apprise_config_id(headers: &HeaderMap) -> Option<String> {
    headers
        .get("x-apprise-config-id")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|k| !k.is_empty())
        .map(str::to_owned)
}

async fn notify(State(st): State<AppState>, Path(key): Path<String>, req: Request<Body>) -> Response {
    apprise_ingest(st, Some(key), req).await
}

async fn notify_v2(State(st): State<AppState>, req: Request<Body>) -> Response {
    let key = apprise_config_id(req.headers());
    apprise_ingest(st, key, req).await
}

async fn notify_wrong_method(State(st): State<AppState>, Path(key): Path<String>, req: Request<Body>) -> Response {
    wrong_method(&st, &req, || find_by_ingest_key(&st.registry.snapshot(), &key))
}

async fn notify_v2_wrong_method(State(st): State<AppState>, req: Request<Body>) -> Response {
    wrong_method(&st, &req, || {
        apprise_config_id(req.headers()).and_then(|k| find_by_ingest_key(&st.registry.snapshot(), &k))
    })
}

/// Shared Apprise ingest for `/notify/{key}` (v1) and `/notify` + `X-Apprise-Config-ID` (v2).
async fn apprise_ingest(st: AppState, key: Option<String>, req: Request<Body>) -> Response {
    let ip = client_ip(&req);
    if !st.limiter.allowed(ip) {
        return error(StatusCode::TOO_MANY_REQUESTS, "too many requests");
    }
    let sources = st.registry.snapshot();
    let Some(src) = key.as_deref().and_then(|k| find_by_ingest_key(&sources, k)) else {
        st.limiter.charge(ip);
        st.registry.record_unknown_key();
        tracing::warn!(%ip, "apprise ingest with missing or unknown key");
        return error(StatusCode::NOT_FOUND, "not found");
    };
    if !src.cfg.enabled || !src.cfg.apprise_ingest_enabled {
        st.limiter.charge(ip);
        let reason = if src.cfg.enabled { "apprise ingest disabled" } else { "source disabled" };
        return reject(&st, &src, reason, error(StatusCode::NOT_FOUND, "not found"));
    }
    let content_type =
        req.headers().get(header::CONTENT_TYPE).and_then(|v| v.to_str().ok()).unwrap_or("application/json").to_owned();
    let body = match read_body(req.into_body()).await {
        Ok(b) => b,
        Err(r) => return reject(&st, &src, "payload too large", r),
    };
    let payload = match apprise_rs::ingest::parse_payload(&content_type, &body) {
        Ok(p) => p,
        Err(e) => {
            use apprise_rs::ingest::IngestError;
            tracing::warn!(source_id = %src.cfg.id, error = %e, "rejected apprise ingest payload");
            let (status, reason) = match e {
                IngestError::TooLarge => (StatusCode::PAYLOAD_TOO_LARGE, "payload too large"),
                IngestError::ContentType => (StatusCode::BAD_REQUEST, "unsupported content type"),
                IngestError::EmptyBody => (StatusCode::BAD_REQUEST, "empty body"),
                IngestError::Malformed(_) => (StatusCode::BAD_REQUEST, "invalid payload"),
            };
            let msg = if status == StatusCode::BAD_REQUEST { "invalid payload" } else { reason };
            return reject(&st, &src, reason, error(status, msg));
        }
    };
    let event = adapters::from_apprise_ingest(src.cfg.app, &src.cfg.id, &payload);
    if let Err(e) = st.sink.enqueue(vec![event]).await {
        tracing::error!(source_id = %src.cfg.id, error = %e, "failed to queue ingest event");
        return error(StatusCode::SERVICE_UNAVAILABLE, "temporarily unavailable");
    }
    st.registry.record_accepted(&src.cfg.id);
    tracing::info!(source_id = %src.cfg.id, "apprise notification accepted");
    Json(serde_json::json!({ "ok": true })).into_response()
}

/// ntfy credentials: `Bearer <ingest_key>` or Basic with any user and the key as password.
fn ntfy_key(headers: &HeaderMap) -> Option<SecretString> {
    let raw = headers.get(header::AUTHORIZATION)?.to_str().ok()?.trim();
    let (scheme, value) = raw.split_once(' ')?;
    let value = value.trim();
    if scheme.eq_ignore_ascii_case("bearer") {
        return (!value.is_empty()).then(|| SecretString::from(value.to_owned()));
    }
    if !scheme.eq_ignore_ascii_case("basic") {
        return None;
    }
    let mut decoded = B64.decode(value).ok()?;
    let key = decoded
        .iter()
        .position(|b| *b == b':')
        .and_then(|i| std::str::from_utf8(&decoded[i + 1..]).ok())
        .filter(|p| !p.is_empty())
        .map(|p| SecretString::from(p.to_owned()));
    zeroize::Zeroize::zeroize(&mut decoded);
    key
}

/// First present header among ntfy's aliases (`X-Title`, `Title`, `t`, ...),
/// with RFC 2047 encoded words decoded.
fn ntfy_header(headers: &HeaderMap, names: &[&str]) -> Option<String> {
    names
        .iter()
        .find_map(|n| headers.get(*n))
        .map(|v| adapters::ntfy::decode_header(&String::from_utf8_lossy(v.as_bytes())).trim().to_owned())
        .filter(|v| !v.is_empty())
}

fn ntfy_id() -> String {
    use rand::Rng;
    const ALPHABET: &[u8] = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
    let mut rng = rand::thread_rng();
    (0..12).map(|_| char::from(ALPHABET[rng.gen_range(0..ALPHABET.len())])).collect()
}

/// Build a message from a JSON publish body (`{topic, message, title, priority, tags, click, icon, markdown}`).
fn ntfy_from_json(body: &[u8]) -> Result<adapters::NtfyMessage, &'static str> {
    let v: serde_json::Value = serde_json::from_slice(body).map_err(|_| "invalid JSON")?;
    let obj = v.as_object().ok_or("expected a JSON object")?;
    let text = |k: &str| obj.get(k).and_then(|x| x.as_str()).map(str::to_owned);
    let priority = match obj.get("priority") {
        None | Some(serde_json::Value::Null) => None,
        Some(serde_json::Value::Number(n)) => {
            Some(n.as_u64().and_then(|p| adapters::ntfy::parse_priority(&p.to_string())).ok_or("invalid priority")?)
        }
        Some(serde_json::Value::String(s)) => Some(adapters::ntfy::parse_priority(s).ok_or("invalid priority")?),
        Some(_) => return Err("invalid priority"),
    };
    let tags = match obj.get("tags") {
        Some(serde_json::Value::Array(a)) => {
            adapters::ntfy::parse_tags(&a.iter().filter_map(|t| t.as_str()).collect::<Vec<_>>().join(","))
        }
        Some(serde_json::Value::String(s)) => adapters::ntfy::parse_tags(s),
        _ => Vec::new(),
    };
    Ok(adapters::NtfyMessage {
        topic: text("topic").unwrap_or_default(),
        message: text("message").unwrap_or_default(),
        title: text("title"),
        priority,
        tags,
        click: text("click"),
        icon: text("icon"),
        markdown: obj.get("markdown").and_then(|m| m.as_bool()).unwrap_or(false),
    })
}

/// Build a message from a `PUT|POST /ntfy/<topic>` request (body = message, metadata in headers).
/// A file upload (`X-Filename`, or a non-UTF-8 body) is ignored; its message comes from `X-Message`.
fn ntfy_from_headers(topic: String, headers: &HeaderMap, body: &[u8]) -> Result<adapters::NtfyMessage, &'static str> {
    let filename = ntfy_header(headers, &["x-filename", "filename", "file", "f"]);
    let header_message = ntfy_header(headers, &["x-message", "message", "m"]);
    let text = std::str::from_utf8(body).ok().filter(|_| filename.is_none());
    let message = match (text, header_message) {
        (Some(t), _) if !t.trim().is_empty() => t.to_owned(),
        (_, Some(m)) => m,
        (Some(_), None) => String::new(),
        (None, None) => match &filename {
            Some(f) => format!("You received a file: {f}"),
            None => "You received a file".to_owned(),
        },
    };
    let priority = match ntfy_header(headers, &["x-priority", "priority", "prio", "p"]) {
        Some(p) => Some(adapters::ntfy::parse_priority(&p).ok_or("invalid priority")?),
        None => None,
    };
    let markdown = ntfy_header(headers, &["x-markdown", "markdown", "md"])
        .is_some_and(|v| adapters::ntfy::parse_bool(&v))
        || headers
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| v.trim().to_ascii_lowercase().starts_with("text/markdown"));
    Ok(adapters::NtfyMessage {
        topic,
        message,
        title: ntfy_header(headers, &["x-title", "title", "ti", "t"]),
        priority,
        tags: ntfy_header(headers, &["x-tags", "tags", "tag", "ta"])
            .map(|t| adapters::ntfy::parse_tags(&t))
            .unwrap_or_default(),
        click: ntfy_header(headers, &["x-click", "click"]),
        icon: ntfy_header(headers, &["x-icon", "icon"]),
        markdown,
    })
}

async fn ntfy_topic(State(st): State<AppState>, Path(topic): Path<String>, req: Request<Body>) -> Response {
    ntfy_publish(st, Some(topic), req).await
}

async fn ntfy_json(State(st): State<AppState>, req: Request<Body>) -> Response {
    ntfy_publish(st, None, req).await
}

async fn ntfy_wrong_method(State(st): State<AppState>, req: Request<Body>) -> Response {
    wrong_method(&st, &req, || {
        ntfy_key(req.headers()).and_then(|k| find_by_ingest_key(&st.registry.snapshot(), k.expose_secret()))
    })
}

async fn ntfy_publish(st: AppState, topic: Option<String>, req: Request<Body>) -> Response {
    let ip = client_ip(&req);
    if !st.limiter.allowed(ip) {
        return error(StatusCode::TOO_MANY_REQUESTS, "too many requests");
    }
    let creds_in_url = req
        .uri()
        .query()
        .is_some_and(|q| url::form_urlencoded::parse(q.as_bytes()).any(|(k, _)| k.eq_ignore_ascii_case("auth")));
    if creds_in_url {
        st.limiter.charge(ip);
        st.registry.record_unknown_key();
        return error(StatusCode::BAD_REQUEST, "credentials in the URL are not accepted; use the Authorization header");
    }
    let src = ntfy_key(req.headers()).and_then(|key| find_by_ingest_key(&st.registry.snapshot(), key.expose_secret()));
    let Some(src) = src else {
        st.limiter.charge(ip);
        st.registry.record_unknown_key();
        tracing::warn!(%ip, "ntfy publish with missing or unknown credentials");
        return ntfy_unauthorized();
    };
    if !src.cfg.enabled || !src.cfg.ntfy_ingest_enabled {
        st.limiter.charge(ip);
        let reason = if src.cfg.enabled { "ntfy ingest disabled" } else { "source disabled" };
        return reject(&st, &src, reason, ntfy_unauthorized());
    }
    let headers = req.headers().clone();
    let body = match read_body(req.into_body()).await {
        Ok(b) => b,
        Err(r) => return reject(&st, &src, "payload too large", r),
    };
    let parsed = match topic {
        Some(topic) => ntfy_from_headers(topic, &headers, &body),
        None => ntfy_from_json(&body),
    };
    let mut msg = match parsed {
        Ok(m) => m,
        Err(reason) => {
            tracing::warn!(source_id = %src.cfg.id, reason, "rejected ntfy publish");
            return reject(&st, &src, reason, error(StatusCode::BAD_REQUEST, reason));
        }
    };
    if !adapters::ntfy::valid_topic(&msg.topic) {
        return reject(&st, &src, "invalid topic", error(StatusCode::BAD_REQUEST, "invalid topic"));
    }
    if msg.message.trim().is_empty() {
        // ntfy's default body for empty publishes.
        msg.message = "triggered".into();
    }
    let event = adapters::from_ntfy(src.cfg.app, &src.cfg.id, &msg);
    if let Err(e) = st.sink.enqueue(vec![event]).await {
        tracing::error!(source_id = %src.cfg.id, error = %e, "failed to queue ntfy event");
        return error(StatusCode::SERVICE_UNAVAILABLE, "temporarily unavailable");
    }
    st.registry.record_accepted(&src.cfg.id);
    tracing::info!(source_id = %src.cfg.id, "ntfy message accepted");
    let message: String = msg.message.chars().take(4096).collect();
    Json(serde_json::json!({
        "id": ntfy_id(),
        "time": chrono::Utc::now().timestamp(),
        "event": "message",
        "topic": msg.topic,
        "message": message,
    }))
    .into_response()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::LocalSecrets;
    use crate::queue::MemorySink;
    use shared_types::{AppKind, EventKind, SourceConfig};
    use tower::ServiceExt;

    fn source(id: &str, app: AppKind, ingest: Option<&str>) -> (String, Arc<ActiveSource>) {
        source_with(id, app, ingest, false)
    }

    fn source_with(id: &str, app: AppKind, ingest: Option<&str>, ntfy: bool) -> (String, Arc<ActiveSource>) {
        let cfg = SourceConfig {
            id: id.into(),
            name: id.into(),
            app,
            base_url: "http://sonarr.lan:8989".into(),
            enabled: true,
            webhook_enabled: true,
            poll_enabled: false,
            apprise_ingest_enabled: ingest.is_some(),
            poll_interval_secs: 60,
            tls_insecure: false,
            ntfy_ingest_enabled: ntfy,
            sealed_secrets: None,
            revision: 1,
        };
        let secrets = LocalSecrets {
            api_key: None,
            webhook_username: Some(SecretString::from("hook".to_owned())),
            webhook_password: Some(SecretString::from("s3cret".to_owned())),
            ingest_key: ingest.map(|k| SecretString::from(k.to_owned())),
            username: None,
            password: None,
            webhook_hmac_secret: None,
        };
        (id.to_owned(), Arc::new(ActiveSource { cfg, secrets }))
    }

    fn setup() -> (Router, Arc<MemorySink>, Arc<Registry>) {
        let registry = Arc::new(Registry::default());
        let mut disabled = source("off", AppKind::Sonarr, None);
        if let Some(s) = Arc::get_mut(&mut disabled.1) {
            s.cfg.enabled = false;
        }
        let mut signed = source("sig", AppKind::Sonarr, None);
        if let Some(s) = Arc::get_mut(&mut signed.1) {
            s.secrets.webhook_hmac_secret = Some(SecretString::from(HMAC_KEY.to_owned()));
        }
        registry.replace(
            [
                source("son", AppKind::Sonarr, None),
                source("abs", AppKind::Audiobookshelf, Some("ingest-key-abs-0123456789")),
                source("baz", AppKind::Bazarr, Some("ingest-key-baz-0123456789")),
                source_with("cus", AppKind::Custom, Some("ingest-key-cus-0123456789"), true),
                signed,
                disabled,
            ]
            .into_iter()
            .collect(),
        );
        let sink = Arc::new(MemorySink::default());
        let state = AppState {
            registry: registry.clone(),
            sink: sink.clone(),
            limiter: Arc::new(AuthFailureLimiter::default()),
        };
        (router(state), sink, registry)
    }

    fn basic(user: &str, pass: &str) -> String {
        format!("Basic {}", B64.encode(format!("{user}:{pass}")))
    }

    fn hook(path: &str, auth: Option<&str>, ct: &str, body: Vec<u8>) -> Request<Body> {
        let mut b = Request::post(path).header(header::CONTENT_TYPE, ct);
        if let Some(a) = auth {
            b = b.header(header::AUTHORIZATION, a);
        }
        b.body(Body::from(body)).unwrap_or_else(|e| panic!("{e}"))
    }

    async fn send(app: &Router, req: Request<Body>) -> StatusCode {
        app.clone().oneshot(req).await.map(|r| r.status()).unwrap_or_else(|e| match e {})
    }

    const TEST_BODY: &str =
        r#"{"eventType":"Test","instanceName":"Sonarr","series":{"id":1,"title":"Test Title","year":2024}}"#;

    #[tokio::test]
    async fn webhook_auth() {
        let (app, sink, registry) = setup();
        let body = || TEST_BODY.as_bytes().to_vec();
        assert_eq!(send(&app, hook("/hooks/son", None, "application/json", body())).await, StatusCode::UNAUTHORIZED);
        assert_eq!(
            send(&app, hook("/hooks/son", Some(&basic("hook", "wrong")), "application/json", body())).await,
            StatusCode::UNAUTHORIZED
        );
        assert_eq!(
            send(&app, hook("/hooks/son", Some(&basic("other", "s3cret")), "application/json", body())).await,
            StatusCode::UNAUTHORIZED
        );
        assert!(sink.taken().is_empty());
        assert_eq!(
            send(&app, hook("/hooks/son", Some(&basic("hook", "s3cret")), "application/json; charset=utf-8", body()))
                .await,
            StatusCode::ACCEPTED
        );
        let events = sink.taken();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].kind, EventKind::Test);
        assert_eq!(events[0].source_id, "son");
        assert!(registry.statuses().iter().any(|s| s.source_id == "son" && s.last_webhook_at.is_some()));

        assert_eq!(
            send(&app, hook("/hooks/nope", Some(&basic("hook", "s3cret")), "application/json", body())).await,
            StatusCode::NOT_FOUND
        );
        assert_eq!(
            send(&app, hook("/hooks/off", Some(&basic("hook", "s3cret")), "application/json", body())).await,
            StatusCode::NOT_FOUND
        );
        assert_eq!(
            send(&app, hook("/hooks/son", Some(&basic("hook", "s3cret")), "text/plain", body())).await,
            StatusCode::UNSUPPORTED_MEDIA_TYPE
        );
        assert_eq!(
            send(&app, hook("/hooks/son", Some(&basic("hook", "s3cret")), "application/json", b"[1,2".to_vec())).await,
            StatusCode::BAD_REQUEST
        );
        let get = Request::get("/hooks/son").body(Body::empty()).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(send(&app, get).await, StatusCode::METHOD_NOT_ALLOWED);
        let health = Request::get("/healthz").body(Body::empty()).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(send(&app, health).await, StatusCode::OK);
        let other = Request::get("/api/anything").body(Body::empty()).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(send(&app, other).await, StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn body_limit() {
        let (app, sink, _) = setup();
        let mut big = br#"{"eventType":"Test","pad":""#.to_vec();
        big.extend(std::iter::repeat_n(b'a', BODY_LIMIT + 10));
        big.extend(b"\"}");
        assert_eq!(
            send(&app, hook("/hooks/son", Some(&basic("hook", "s3cret")), "application/json", big)).await,
            StatusCode::PAYLOAD_TOO_LARGE
        );
        assert!(sink.taken().is_empty());
    }

    #[tokio::test]
    async fn auth_failures_are_rate_limited() {
        let (app, _, _) = setup();
        for _ in 0..(RL_CAPACITY as usize) {
            assert_eq!(
                send(&app, hook("/hooks/son", Some(&basic("hook", "x")), "application/json", TEST_BODY.into())).await,
                StatusCode::UNAUTHORIZED
            );
        }
        assert_eq!(
            send(&app, hook("/hooks/son", Some(&basic("hook", "s3cret")), "application/json", TEST_BODY.into())).await,
            StatusCode::TOO_MANY_REQUESTS
        );
    }

    #[test]
    fn ingest_key_lookup() {
        let (_, _, registry) = setup();
        let map = registry.snapshot();
        assert_eq!(
            find_by_ingest_key(&map, "ingest-key-baz-0123456789").map(|s| s.cfg.id.clone()).as_deref(),
            Some("baz")
        );
        assert_eq!(
            find_by_ingest_key(&map, "ingest-key-abs-0123456789").map(|s| s.cfg.id.clone()).as_deref(),
            Some("abs")
        );
        assert!(find_by_ingest_key(&map, "ingest-key-baz-012345678").is_none());
        assert!(find_by_ingest_key(&map, "").is_none());
    }

    #[tokio::test]
    async fn apprise_ingest() {
        let (app, sink, _) = setup();
        let body = br#"{"title":"Backup Failed","body":"Backup failed: disk full","type":"failure"}"#.to_vec();
        assert_eq!(
            send(&app, hook("/notify/wrong-key", None, "application/json", body.clone())).await,
            StatusCode::NOT_FOUND
        );
        let resp = app
            .clone()
            .oneshot(hook("/notify/ingest-key-abs-0123456789", None, "application/json", body))
            .await
            .unwrap_or_else(|e| match e {});
        assert_eq!(resp.status(), StatusCode::OK);
        let bytes = axum::body::to_bytes(resp.into_body(), 1024).await.unwrap_or_default();
        assert_eq!(serde_json::from_slice::<serde_json::Value>(&bytes).ok(), Some(serde_json::json!({"ok": true})));
        let events = sink.taken();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].kind, EventKind::BackupFailed);
        assert_eq!(events[0].source_id, "abs");
    }

    const NTFY_KEY: &str = "ingest-key-cus-0123456789";

    fn ntfy_req(method: &str, path: &str, auth: Option<&str>, headers: &[(&str, &str)], body: &str) -> Request<Body> {
        let mut b = Request::builder().method(method).uri(path);
        if let Some(a) = auth {
            b = b.header(header::AUTHORIZATION, a);
        }
        for (k, v) in headers {
            b = b.header(*k, *v);
        }
        b.body(Body::from(body.to_owned())).unwrap_or_else(|e| panic!("{e}"))
    }

    async fn json_of(app: &Router, req: Request<Body>) -> (StatusCode, serde_json::Value) {
        let resp = app.clone().oneshot(req).await.unwrap_or_else(|e| match e {});
        let status = resp.status();
        let bytes = axum::body::to_bytes(resp.into_body(), 64 * 1024).await.unwrap_or_default();
        (status, serde_json::from_slice(&bytes).unwrap_or_default())
    }

    #[tokio::test]
    async fn ntfy_auth() {
        let (app, sink, _) = setup();
        let bearer = format!("Bearer {NTFY_KEY}");
        assert_eq!(send(&app, ntfy_req("POST", "/ntfy/backups", None, &[], "hi")).await, StatusCode::UNAUTHORIZED);
        assert_eq!(
            send(&app, ntfy_req("POST", "/ntfy/backups", Some("Bearer wrong"), &[], "hi")).await,
            StatusCode::UNAUTHORIZED
        );
        // The ABS key is valid but ntfy ingest is disabled for that source.
        assert_eq!(
            send(&app, ntfy_req("POST", "/ntfy/backups", Some("Bearer ingest-key-abs-0123456789"), &[], "hi")).await,
            StatusCode::UNAUTHORIZED
        );
        assert_eq!(
            send(&app, ntfy_req("POST", &format!("/ntfy/backups?auth={NTFY_KEY}"), None, &[], "hi")).await,
            StatusCode::BAD_REQUEST
        );
        assert!(sink.taken().is_empty());
        assert_eq!(send(&app, ntfy_req("PUT", "/ntfy/backups", Some(&bearer), &[], "hi")).await, StatusCode::OK);
        assert_eq!(
            send(&app, ntfy_req("POST", "/ntfy/backups", Some(&basic("anyone", NTFY_KEY)), &[], "hi")).await,
            StatusCode::OK
        );
        assert_eq!(
            send(&app, ntfy_req("POST", "/ntfy/bad.topic", Some(&bearer), &[], "hi")).await,
            StatusCode::BAD_REQUEST
        );
        let events = sink.taken();
        assert_eq!(events.len(), 2);
        assert!(events.iter().all(|e| e.source_id == "cus" && e.origin == shared_types::Origin::NtfyIngest));
    }

    #[tokio::test]
    async fn ntfy_headers_are_parsed() {
        let (app, sink, registry) = setup();
        let bearer = format!("Bearer {NTFY_KEY}");
        let hdrs = [("X-Title", "Backup failed"), ("p", "urgent"), ("Tags", "warning,skull"), ("md", "yes")];
        let (status, body) =
            json_of(&app, ntfy_req("POST", "/ntfy/backups", Some(&bearer), &hdrs, "Disk **full**")).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["event"], "message");
        assert_eq!(body["topic"], "backups");
        assert_eq!(body["message"], "Disk **full**");
        assert!(body["id"].as_str().is_some_and(|id| id.len() == 12));
        let events = sink.taken();
        assert_eq!(events[0].title, "Backup failed");
        assert_eq!(events[0].severity, shared_types::Severity::Failure);
        assert_eq!(events[0].fields.get("body_format").and_then(|v| v.as_str()), Some("markdown"));
        assert!(registry.statuses().iter().any(|s| s.source_id == "cus" && s.last_webhook_at.is_some()));

        assert_eq!(
            send(&app, ntfy_req("POST", "/ntfy/backups", Some(&bearer), &[("X-Priority", "9")], "x")).await,
            StatusCode::BAD_REQUEST
        );
    }

    #[tokio::test]
    async fn ntfy_json_publish() {
        let (app, sink, _) = setup();
        let bearer = format!("Bearer {NTFY_KEY}");
        let body = r#"{"topic":"jobs","message":"Sync complete","title":"Recyclarr","priority":2,"tags":["white_check_mark"],"click":"https://example.com/run/1"}"#;
        let (status, resp) = json_of(&app, ntfy_req("POST", "/ntfy", Some(&bearer), &[], body)).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(resp["topic"], "jobs");
        let events = sink.taken();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].severity, shared_types::Severity::Success);
        assert_eq!(events[0].fields.get("link").and_then(|v| v.as_str()), Some("https://example.com/run/1"));
        for bad in [r#"{"message":"no topic"}"#, r#"{"topic":"a","priority":8}"#, "[1]", "nope"] {
            assert_eq!(send(&app, ntfy_req("POST", "/ntfy", Some(&bearer), &[], bad)).await, StatusCode::BAD_REQUEST);
        }
        assert_eq!(sink.taken().len(), 1, "rejected publishes are not queued");
    }

    const HMAC_KEY: &str = "hmac-signing-key";

    fn sign(body: &[u8]) -> String {
        let mut mac = Hmac::<Sha256>::new_from_slice(HMAC_KEY.as_bytes()).unwrap_or_else(|e| panic!("{e}"));
        mac.update(body);
        format!("sha256={}", hex::encode(mac.finalize().into_bytes()))
    }

    fn status_of(registry: &Registry, id: &str) -> shared_types::SourceStatus {
        registry.statuses().into_iter().find(|s| s.source_id == id).unwrap_or_else(|| panic!("status {id}"))
    }

    #[tokio::test]
    async fn webhook_hmac_signature() {
        let (app, sink, registry) = setup();
        let auth = basic("hook", "s3cret");
        let signed = |sig: Option<(&str, String)>, auth: Option<&str>| {
            let mut b = Request::post("/hooks/sig").header(header::CONTENT_TYPE, "application/json");
            if let Some(a) = auth {
                b = b.header(header::AUTHORIZATION, a);
            }
            if let Some((h, v)) = sig {
                b = b.header(h, v);
            }
            b.body(Body::from(TEST_BODY)).unwrap_or_else(|e| panic!("{e}"))
        };
        let good = sign(TEST_BODY.as_bytes());
        assert_eq!(send(&app, signed(None, Some(&auth))).await, StatusCode::UNAUTHORIZED);
        assert_eq!(
            send(&app, signed(Some(("X-NotifyWizard-Signature", sign(b"other"))), Some(&auth))).await,
            StatusCode::UNAUTHORIZED
        );
        assert_eq!(
            send(&app, signed(Some(("X-NotifyWizard-Signature", "sha256=zz".into())), Some(&auth))).await,
            StatusCode::UNAUTHORIZED
        );
        // Basic auth is still required with a valid signature.
        assert_eq!(
            send(&app, signed(Some(("X-NotifyWizard-Signature", good.clone())), None)).await,
            StatusCode::UNAUTHORIZED
        );
        assert!(sink.taken().is_empty());
        let st = status_of(&registry, "sig");
        assert_eq!((st.ingest_accepted, st.ingest_rejected), (0, 3));
        assert_eq!(st.last_rejected_reason.as_deref(), Some("invalid signature"));
        assert_eq!(registry.unknown_key_rejections(), 1);

        assert_eq!(
            send(&app, signed(Some(("X-NotifyWizard-Signature", good.clone())), Some(&auth))).await,
            StatusCode::ACCEPTED
        );
        let upper = good.replacen("sha256=", "SHA256=", 1).to_uppercase();
        assert_eq!(send(&app, signed(Some(("X-Hub-Signature-256", upper)), Some(&auth))).await, StatusCode::ACCEPTED);
        assert_eq!(sink.taken().len(), 2);
        assert_eq!(status_of(&registry, "sig").ingest_accepted, 2);
    }

    fn questarr_sign(ts: &str, body: &[u8]) -> String {
        let mut mac = Hmac::<Sha256>::new_from_slice(HMAC_KEY.as_bytes()).unwrap_or_else(|e| panic!("{e}"));
        mac.update(ts.as_bytes());
        mac.update(b".");
        mac.update(body);
        format!("sha256={}", hex::encode(mac.finalize().into_bytes()))
    }

    #[tokio::test]
    async fn questarr_webhook_signature_only() {
        let registry = Arc::new(Registry::default());
        let mut qsr = source("qsr", AppKind::Questarr, None);
        if let Some(s) = Arc::get_mut(&mut qsr.1) {
            s.secrets.webhook_username = None;
            s.secrets.webhook_password = None;
            s.secrets.webhook_hmac_secret = Some(SecretString::from(HMAC_KEY.to_owned()));
        }
        registry.replace([qsr, source("qsr-nokey", AppKind::Questarr, None)].into_iter().collect());
        let sink = Arc::new(MemorySink::default());
        let limiter = Arc::new(AuthFailureLimiter::default());
        let app = router(AppState { registry: registry.clone(), sink: sink.clone(), limiter: limiter.clone() });
        let body = br#"{"id":"d-1","type":"webhook.test","createdAt":"2025-03-01T00:00:00Z","data":{}}"#;
        let req = |path: &str, ts: Option<String>, sig: Option<String>, auth: Option<&str>| {
            let mut b = Request::post(path).header(header::CONTENT_TYPE, "application/json");
            if let Some(t) = ts {
                b = b.header("X-Questarr-Timestamp", t);
            }
            if let Some(sg) = sig {
                b = b.header("X-Questarr-Signature", sg);
            }
            if let Some(a) = auth {
                b = b.header(header::AUTHORIZATION, a);
            }
            b.header("X-Questarr-Event", "webhook.test")
                .header("X-Questarr-Delivery", "d-1")
                .body(Body::from(body.to_vec()))
                .unwrap_or_else(|e| panic!("{e}"))
        };
        let now = unix_now().to_string();
        let stale = (unix_now() - 301).to_string();
        let good = questarr_sign(&now, body);
        let unauthorized = [
            // No timestamp / no signature.
            req("/hooks/qsr", None, Some(good.clone()), None),
            req("/hooks/qsr", Some(now.clone()), None, None),
            // Signature over another timestamp or body.
            req("/hooks/qsr", Some(now.clone()), Some(questarr_sign("1", body)), None),
            req("/hooks/qsr", Some(now.clone()), Some(questarr_sign(&now, b"{}")), None),
            // Stale timestamp, even when correctly signed.
            req("/hooks/qsr", Some(stale.clone()), Some(questarr_sign(&stale, body)), None),
            // Basic credentials are not an alternative for Questarr.
            req("/hooks/qsr-nokey", Some(now.clone()), Some(good.clone()), Some(&basic("hook", "s3cret"))),
        ];
        for r in unauthorized {
            assert_eq!(send(&app, r).await, StatusCode::UNAUTHORIZED);
        }
        assert!(sink.taken().is_empty());
        assert_eq!(status_of(&registry, "qsr").last_rejected_reason.as_deref(), Some("invalid signature"));

        // Signature alone is enough (no Basic auth), in either case of the scheme.
        assert_eq!(
            send(&app, req("/hooks/qsr", Some(now.clone()), Some(good.clone()), None)).await,
            StatusCode::ACCEPTED
        );
        let upper = good.replacen("sha256=", "SHA256=", 1);
        assert_eq!(send(&app, req("/hooks/qsr", Some(now.clone()), Some(upper), None)).await, StatusCode::ACCEPTED);
        let events = sink.taken();
        assert_eq!(events.len(), 2);
        assert_eq!(events[0].kind, EventKind::Test);
        assert_eq!(events[0].dedup_key, events[1].dedup_key, "retries share the delivery id");

        // Failures keep charging the per-IP limiter.
        for _ in 0..60 {
            send(&app, req("/hooks/qsr", Some(now.clone()), Some(questarr_sign("1", body)), None)).await;
        }
        assert_eq!(
            send(&app, req("/hooks/qsr", Some(now.clone()), Some(good), None)).await,
            StatusCode::TOO_MANY_REQUESTS
        );
    }

    #[tokio::test]
    async fn apprise_v2_header_key() {
        let (app, sink, registry) = setup();
        let body = r#"{"title":"Backup Failed","body":"disk full","type":"failure"}"#;
        let v2 = |path: &str, key: Option<&str>| {
            let mut b = Request::post(path).header(header::CONTENT_TYPE, "application/json");
            if let Some(k) = key {
                b = b.header("X-Apprise-Config-ID", k);
            }
            b.body(Body::from(body)).unwrap_or_else(|e| panic!("{e}"))
        };
        assert_eq!(send(&app, v2("/notify", None)).await, StatusCode::NOT_FOUND);
        assert_eq!(send(&app, v2("/notify", Some("wrong-key"))).await, StatusCode::NOT_FOUND);
        assert_eq!(registry.unknown_key_rejections(), 2);
        assert_eq!(send(&app, v2("/notify", Some("ingest-key-abs-0123456789"))).await, StatusCode::OK);
        assert_eq!(send(&app, v2("/notify/", Some("ingest-key-baz-0123456789"))).await, StatusCode::OK);
        let events = sink.taken();
        assert_eq!(events.iter().map(|e| e.source_id.as_str()).collect::<Vec<_>>(), ["abs", "baz"]);
        assert_eq!(status_of(&registry, "abs").ingest_accepted, 1);
    }

    #[tokio::test]
    async fn apprise_multipart_and_diagnostics() {
        let (app, sink, registry) = setup();
        let mp = b"--b0\r\nContent-Disposition: form-data; name=\"title\"\r\n\r\nHi\r\n--b0\r\nContent-Disposition: form-data; name=\"body\"\r\n\r\nBackup failed\r\n--b0\r\nContent-Disposition: form-data; name=\"attach\"; filename=\"log.txt\"\r\nContent-Type: text/plain\r\n\r\nlog data\r\n--b0--\r\n";
        let path = "/notify/ingest-key-abs-0123456789";
        assert_eq!(send(&app, hook(path, None, "multipart/form-data; boundary=b0", mp.to_vec())).await, StatusCode::OK);
        assert_eq!(sink.taken()[0].title, "Hi");
        assert_eq!(
            send(&app, hook(path, None, "multipart/form-data; boundary=b0", mp[..40].to_vec())).await,
            StatusCode::BAD_REQUEST
        );
        let get = Request::get(path).body(Body::empty()).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(send(&app, get).await, StatusCode::METHOD_NOT_ALLOWED);
        let st = status_of(&registry, "abs");
        assert_eq!((st.ingest_accepted, st.ingest_rejected), (1, 2));
        assert_eq!(st.last_rejected_reason.as_deref(), Some("method not allowed"));
        assert!(st.last_rejected_at.is_some());
        assert_eq!(registry.unknown_key_rejections(), 0);
    }

    #[tokio::test]
    async fn ntfy_root_and_encoded_headers() {
        let (app, sink, registry) = setup();
        let bearer = format!("Bearer {NTFY_KEY}");
        // Apprise `ntfy://` private mode: JSON to the server root.
        let body = r#"{"topic":"jobs","message":"Done","title":"Recyclarr","icon":"https://example.com/i.png"}"#;
        let (status, resp) = json_of(&app, ntfy_req("POST", "/", Some(&bearer), &[], body)).await;
        assert_eq!((status, resp["topic"].as_str()), (StatusCode::OK, Some("jobs")));
        assert_eq!(send(&app, ntfy_req("POST", "/", None, &[], body)).await, StatusCode::UNAUTHORIZED);
        // Valid key, ntfy ingest disabled for that source.
        assert_eq!(
            send(&app, ntfy_req("POST", "/", Some("Bearer ingest-key-abs-0123456789"), &[], body)).await,
            StatusCode::UNAUTHORIZED
        );
        let ev = sink.taken();
        assert_eq!(ev.len(), 1);
        assert_eq!(ev[0].fields.get("icon").and_then(|v| v.as_str()), Some("https://example.com/i.png"));

        let hdrs = [
            ("X-Title", "=?UTF-8?B?QmFja3VwIOKchQ==?="),
            ("X-Tags", "=?utf-8?q?white=5Fcheck=5Fmark?="),
            ("X-Message", "=?UTF-8?Q?Caf=C3=A9?="),
            ("X-Filename", "report.pdf"),
        ];
        let (status, resp) =
            json_of(&app, ntfy_req("PUT", "/backups", Some(&basic("u", NTFY_KEY)), &hdrs, "%PDF-binary")).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(resp["message"], "Caf\u{e9}");
        let ev = sink.taken();
        assert_eq!(ev[1].title, "Backup \u{2705}");
        assert_eq!(ev[1].severity, shared_types::Severity::Success);

        // Empty body falls back to the message header.
        let (_, resp) =
            json_of(&app, ntfy_req("POST", "/ntfy/backups", Some(&bearer), &[("m", "from header")], "")).await;
        assert_eq!(resp["message"], "from header");
        assert_eq!(sink.taken().len(), 3);

        let st = status_of(&registry, "cus");
        assert_eq!(st.ingest_accepted, 3);
        assert_eq!(status_of(&registry, "abs").last_rejected_reason.as_deref(), Some("ntfy ingest disabled"));
        assert_eq!(registry.unknown_key_rejections(), 1);
    }
}
