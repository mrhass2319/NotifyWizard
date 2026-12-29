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
        .route("/hooks/{source_id}", post(webhook))
        .route("/notify/{key}", post(notify))
        .route("/ntfy", post(ntfy_json))
        .route("/ntfy/{topic}", post(ntfy_topic).put(ntfy_topic))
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

async fn webhook(State(st): State<AppState>, Path(source_id): Path<String>, req: Request<Body>) -> Response {
    let ip = client_ip(&req);
    if !st.limiter.allowed(ip) {
        return error(StatusCode::TOO_MANY_REQUESTS, "too many requests");
    }
    let src = st.registry.get(&source_id).filter(|s| s.cfg.enabled && s.cfg.webhook_enabled);
    let Some(src) = src else {
        st.limiter.charge(ip);
        return error(StatusCode::NOT_FOUND, "not found");
    };
    if !webhook_authorized(&src, req.headers()) {
        st.limiter.charge(ip);
        tracing::warn!(source_id = %src.cfg.id, %ip, "webhook authentication failed");
        return unauthorized();
    }
    if !is_json(req.headers()) {
        return error(StatusCode::UNSUPPORTED_MEDIA_TYPE, "expected application/json");
    }
    let body = match read_body(req.into_body()).await {
        Ok(b) => b,
        Err(r) => return r,
    };
    let events = match adapters::parse_webhook(src.cfg.app, &src.cfg.id, &body) {
        Ok(ev) => ev,
        Err(adapters::AdapterError::Unsupported(_)) => return error(StatusCode::NOT_FOUND, "not found"),
        Err(e) => {
            tracing::warn!(source_id = %src.cfg.id, error = %e, "rejected webhook payload");
            return error(StatusCode::BAD_REQUEST, "invalid payload");
        }
    };
    let count = events.len();
    if let Err(e) = st.sink.enqueue(events).await {
        tracing::error!(source_id = %src.cfg.id, error = %e, "failed to queue webhook events");
        return error(StatusCode::SERVICE_UNAVAILABLE, "temporarily unavailable");
    }
    st.registry.record_webhook(&src.cfg.id);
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

async fn notify(State(st): State<AppState>, Path(key): Path<String>, req: Request<Body>) -> Response {
    let ip = client_ip(&req);
    if !st.limiter.allowed(ip) {
        return error(StatusCode::TOO_MANY_REQUESTS, "too many requests");
    }
    let sources = st.registry.snapshot();
    let src = find_by_ingest_key(&sources, &key).filter(|s| s.cfg.enabled && s.cfg.apprise_ingest_enabled);
    let Some(src) = src else {
        st.limiter.charge(ip);
        tracing::warn!(%ip, "apprise ingest with unknown key");
        return error(StatusCode::NOT_FOUND, "not found");
    };
    let content_type =
        req.headers().get(header::CONTENT_TYPE).and_then(|v| v.to_str().ok()).unwrap_or("application/json").to_owned();
    let body = match read_body(req.into_body()).await {
        Ok(b) => b,
        Err(r) => return r,
    };
    let payload = match apprise_rs::ingest::parse_payload(&content_type, &body) {
        Ok(p) => p,
        Err(e) => {
            tracing::warn!(source_id = %src.cfg.id, error = %e, "rejected apprise ingest payload");
            return error(StatusCode::BAD_REQUEST, "invalid payload");
        }
    };
    let event = adapters::from_apprise_ingest(src.cfg.app, &src.cfg.id, &payload);
    if let Err(e) = st.sink.enqueue(vec![event]).await {
        tracing::error!(source_id = %src.cfg.id, error = %e, "failed to queue ingest event");
        return error(StatusCode::SERVICE_UNAVAILABLE, "temporarily unavailable");
    }
    st.registry.record_webhook(&src.cfg.id);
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

/// First present header among ntfy's aliases (`X-Title`, `Title`, `t`, ...).
fn ntfy_header(headers: &HeaderMap, names: &[&str]) -> Option<String> {
    names
        .iter()
        .find_map(|n| headers.get(*n))
        .map(|v| String::from_utf8_lossy(v.as_bytes()).trim().to_owned())
        .filter(|v| !v.is_empty())
}

fn ntfy_id() -> String {
    use rand::Rng;
    const ALPHABET: &[u8] = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
    let mut rng = rand::thread_rng();
    (0..12).map(|_| char::from(ALPHABET[rng.gen_range(0..ALPHABET.len())])).collect()
}

/// Build a message from a JSON publish body (`{topic, message, title, priority, tags, click, markdown}`).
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
        markdown: obj.get("markdown").and_then(|m| m.as_bool()).unwrap_or(false),
    })
}

/// Build a message from a `PUT|POST /ntfy/<topic>` request (body = message, metadata in headers).
fn ntfy_from_headers(topic: String, headers: &HeaderMap, body: &[u8]) -> Result<adapters::NtfyMessage, &'static str> {
    let message = std::str::from_utf8(body).map_err(|_| "message must be UTF-8 text")?.to_owned();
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
        markdown,
    })
}

async fn ntfy_topic(State(st): State<AppState>, Path(topic): Path<String>, req: Request<Body>) -> Response {
    ntfy_publish(st, Some(topic), req).await
}

async fn ntfy_json(State(st): State<AppState>, req: Request<Body>) -> Response {
    ntfy_publish(st, None, req).await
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
        return error(StatusCode::BAD_REQUEST, "credentials in the URL are not accepted; use the Authorization header");
    }
    let src = ntfy_key(req.headers()).and_then(|key| {
        let sources = st.registry.snapshot();
        find_by_ingest_key(&sources, key.expose_secret()).filter(|s| s.cfg.enabled && s.cfg.ntfy_ingest_enabled)
    });
    let Some(src) = src else {
        st.limiter.charge(ip);
        tracing::warn!(%ip, "ntfy publish with missing or unknown credentials");
        let mut r = error(StatusCode::UNAUTHORIZED, "unauthorized");
        r.headers_mut()
            .insert(header::WWW_AUTHENTICATE, header::HeaderValue::from_static("Bearer realm=\"notifywizard\""));
        return r;
    };
    let headers = req.headers().clone();
    let body = match read_body(req.into_body()).await {
        Ok(b) => b,
        Err(r) => return r,
    };
    let parsed = match topic {
        Some(topic) => ntfy_from_headers(topic, &headers, &body),
        None => ntfy_from_json(&body),
    };
    let mut msg = match parsed {
        Ok(m) => m,
        Err(reason) => {
            tracing::warn!(source_id = %src.cfg.id, reason, "rejected ntfy publish");
            return error(StatusCode::BAD_REQUEST, reason);
        }
    };
    if !adapters::ntfy::valid_topic(&msg.topic) {
        return error(StatusCode::BAD_REQUEST, "invalid topic");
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
    st.registry.record_webhook(&src.cfg.id);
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
        };
        (id.to_owned(), Arc::new(ActiveSource { cfg, secrets }))
    }

    fn setup() -> (Router, Arc<MemorySink>, Arc<Registry>) {
        let registry = Arc::new(Registry::default());
        let mut disabled = source("off", AppKind::Sonarr, None);
        if let Some(s) = Arc::get_mut(&mut disabled.1) {
            s.cfg.enabled = false;
        }
        registry.replace(
            [
                source("son", AppKind::Sonarr, None),
                source("abs", AppKind::Audiobookshelf, Some("ingest-key-abs-0123456789")),
                source("baz", AppKind::Bazarr, Some("ingest-key-baz-0123456789")),
                source_with("cus", AppKind::Custom, Some("ingest-key-cus-0123456789"), true),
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
}
