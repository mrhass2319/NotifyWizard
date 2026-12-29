//! Connector API (JSON, bearer connector token).

use axum::body::Bytes;
use axum::extract::State;
use axum::http::{header, Extensions, HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde::de::DeserializeOwned;
use serde_json::json;
use shared_types::protocol::{EnrollRequest, EnrollResponse, EventBatch, EventBatchResponse, StatusReport, MAX_BATCH};
use shared_types::{ConnectorConfig, NewsletterReport, NormalizedEvent, Origin};

use crate::auth::client_ip;
use crate::models::*;
use crate::repo::{self, WorkspaceId};
use crate::routing;
use crate::state::AppState;
use crate::util;
use crate::web::connections::valid_pubkey;

pub const MAX_TITLE: usize = 300;
pub const MAX_SUMMARY: usize = 1000;
pub const MAX_FIELDS_JSON: usize = 16 * 1024;
pub const MAX_DEDUP_KEY: usize = 512;

pub struct ApiError(StatusCode, &'static str);

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let mut res = (self.0, Json(json!({ "error": self.1 }))).into_response();
        if self.0 == StatusCode::UNAUTHORIZED {
            res.headers_mut().insert(header::WWW_AUTHENTICATE, header::HeaderValue::from_static("Bearer"));
        }
        res
    }
}

impl From<objstore::StoreError> for ApiError {
    fn from(e: objstore::StoreError) -> Self {
        tracing::error!(error = %e, "connector api store error");
        ApiError(StatusCode::INTERNAL_SERVER_ERROR, "internal error")
    }
}

impl From<anyhow::Error> for ApiError {
    fn from(e: anyhow::Error) -> Self {
        tracing::error!(error = %format!("{e:#}"), "connector api error");
        ApiError(StatusCode::INTERNAL_SERVER_ERROR, "internal error")
    }
}

type ApiResult<T> = Result<Json<T>, ApiError>;

const UNAUTHORIZED: ApiError = ApiError(StatusCode::UNAUTHORIZED, "unauthorized");

fn parse_json<T: DeserializeOwned>(headers: &HeaderMap, body: &[u8]) -> Result<T, ApiError> {
    let ct = headers.get(header::CONTENT_TYPE).and_then(|v| v.to_str().ok()).unwrap_or("");
    if !ct.starts_with("application/json") {
        return Err(ApiError(StatusCode::UNSUPPORTED_MEDIA_TYPE, "expected application/json"));
    }
    serde_json::from_slice(body).map_err(|_| ApiError(StatusCode::BAD_REQUEST, "malformed JSON"))
}

/// Authenticated connector (tenant scope derived from the token record).
pub struct ConnectorAuth {
    pub ws: WorkspaceId,
    pub connector: Connector,
}

fn bearer(headers: &HeaderMap) -> Option<&str> {
    let v = headers.get(header::AUTHORIZATION)?.to_str().ok()?;
    let t = v.strip_prefix("Bearer ").or_else(|| v.strip_prefix("bearer "))?.trim();
    (!t.is_empty() && t.len() <= 256).then_some(t)
}

pub async fn authenticate(state: &AppState, headers: &HeaderMap) -> Result<ConnectorAuth, ApiError> {
    let token = bearer(headers).ok_or(UNAUTHORIZED)?;
    // Lookup by sha256(token): no secret-dependent comparisons.
    let rec: ConnectorToken =
        state.repo.get_value(repo::CONNECTOR_TOKENS, &util::sha256_hex(token)).await?.ok_or(UNAUTHORIZED)?;
    let ws = WorkspaceId::authorized(rec.workspace_id);
    let connector: Connector = state.repo.ws_get(&ws, &rec.connector_id).await?.ok_or(UNAUTHORIZED)?;
    if connector.revoked {
        return Err(UNAUTHORIZED);
    }
    Ok(ConnectorAuth { ws, connector })
}

pub async fn enroll(
    State(state): State<AppState>,
    headers: HeaderMap,
    ext: Extensions,
    body: Bytes,
) -> ApiResult<EnrollResponse> {
    let ip = client_ip(&headers, &ext, state.config.trust_forwarded_for);
    if state.limiters.enroll_ip.check_key(&ip).is_err() {
        return Err(ApiError(StatusCode::TOO_MANY_REQUESTS, "too many requests"));
    }
    let req: EnrollRequest = parse_json(&headers, &body)?;
    if req.enrollment_token.is_empty() || req.enrollment_token.len() > 256 {
        return Err(UNAUTHORIZED);
    }
    if !valid_pubkey(&req.public_key) {
        return Err(ApiError(StatusCode::BAD_REQUEST, "invalid public key"));
    }
    let hostname = req
        .hostname
        .as_deref()
        .map(|h| util::truncate(h.trim(), 253))
        .filter(|h| !h.is_empty() && h.bytes().all(|b| b.is_ascii_alphanumeric() || b".-_".contains(&b)));
    let version = util::truncate(&req.version, 64);
    let key = util::sha256_hex(&req.enrollment_token);
    let now = util::now();
    // Single use: CAS flip `used` on a valid enrollment.
    let mut claimed: Option<Enrollment> = None;
    state
        .repo
        .update::<Enrollment, _>(repo::ENROLLMENTS, &key, |cur| {
            let e = cur?;
            if e.used || e.expires_at <= now {
                return None;
            }
            claimed = Some(e.clone());
            Some(Enrollment { used: true, ..e })
        })
        .await?;
    let Some(e) = claimed else { return Err(UNAUTHORIZED) };
    let ws = WorkspaceId::authorized(e.workspace_id.clone());
    let token = util::random_token();
    let token_hash = util::sha256_hex(&token);
    let c = Connector {
        id: util::new_id(),
        name: e.connector_name.clone(),
        public_key_b64: req.public_key.trim().to_owned(),
        hostname,
        version,
        created_at: now,
        last_seen: Some(now),
        revoked: false,
        token_hash: token_hash.clone(),
        unknown_key_rejections: 0,
    };
    state.repo.ws_put(&ws, &c.id, &c).await?;
    state
        .repo
        .put_if(
            repo::CONNECTOR_TOKENS,
            &token_hash,
            None,
            &ConnectorToken { workspace_id: e.workspace_id, connector_id: c.id.clone() },
        )
        .await?;
    state.repo.audit(&ws, None, "connector.enrolled", &c.name, &format!("connector {} from {ip}", c.id)).await;
    Ok(Json(EnrollResponse { connector_id: c.id, connector_token: token }))
}

pub async fn config(State(state): State<AppState>, headers: HeaderMap) -> ApiResult<ConnectorConfig> {
    let auth = authenticate(&state, &headers).await?;
    let mut sources: Vec<Source> = state.repo.ws_list(&auth.ws).await?;
    sources.retain(|s| s.connector_id == auth.connector.id);
    sources.sort_by(|a, b| a.id.cmp(&b.id));
    let ids: std::collections::BTreeSet<&str> = sources.iter().filter(|s| s.enabled).map(|s| s.id.as_str()).collect();
    let newsletter_jobs = crate::newsletter::jobs_for_sources(&state.repo, &auth.ws, &ids).await?;
    Ok(Json(ConnectorConfig {
        connector_id: auth.connector.id.clone(),
        sources: sources.iter().map(Source::to_config).collect(),
        newsletter_jobs,
    }))
}

/// Size/shape validation of an incoming event.
pub fn validate_event(ev: &NormalizedEvent) -> Result<(), &'static str> {
    if ev.origin == Origin::Newsletter {
        return Err("newsletter origin is reserved for the hub");
    }
    if ev.dedup_key.is_empty() || ev.dedup_key.len() > MAX_DEDUP_KEY {
        return Err("dedup_key length");
    }
    if ev.title.chars().count() > MAX_TITLE {
        return Err("title too long");
    }
    if ev.summary.chars().count() > MAX_SUMMARY {
        return Err("summary too long");
    }
    let fields_len = serde_json::to_vec(&ev.fields).map(|v| v.len()).unwrap_or(usize::MAX);
    if fields_len > MAX_FIELDS_JSON {
        return Err("fields too large");
    }
    Ok(())
}

pub async fn events(State(state): State<AppState>, headers: HeaderMap, body: Bytes) -> ApiResult<EventBatchResponse> {
    let auth = authenticate(&state, &headers).await?;
    let batch: EventBatch = parse_json(&headers, &body)?;
    if batch.events.len() > MAX_BATCH {
        return Err(ApiError(StatusCode::PAYLOAD_TOO_LARGE, "too many events in batch"));
    }
    let sources: Vec<Source> = state.repo.ws_list(&auth.ws).await?;
    let (mut accepted, mut duplicates, mut rejected) = (0, 0, 0);
    for mut ev in batch.events {
        let owned = sources
            .iter()
            .find(|s| s.id == ev.source_id && s.connector_id == auth.connector.id && s.app == ev.app && s.enabled);
        if owned.is_none() {
            rejected += 1;
            continue;
        }
        if let Err(why) = validate_event(&ev) {
            tracing::warn!(source = %ev.source_id, why, "rejected event");
            rejected += 1;
            continue;
        }
        ev.sensitive |= ev.app.sensitive_by_default();
        let stored = StoredEvent { event: ev, received_at: util::now() };
        match state.repo.insert_event(&auth.ws, &stored).await? {
            Some(r) => {
                accepted += 1;
                if let Err(e) = routing::route_event(&state.repo, &auth.ws, &stored.event, &r).await {
                    tracing::error!(error = %format!("{e:#}"), "routing failed");
                }
            }
            None => duplicates += 1,
        }
    }
    touch_connector(&state, &auth, None, None).await;
    Ok(Json(EventBatchResponse { accepted, duplicates, rejected }))
}

async fn touch_connector(
    state: &AppState,
    auth: &ConnectorAuth,
    version: Option<String>,
    unknown_key_rejections: Option<u64>,
) {
    let now = util::now();
    let mut prev_seen = None;
    let res = state
        .repo
        .ws_update::<Connector, _>(&auth.ws, &auth.connector.id, |c| {
            let mut c = c?;
            prev_seen = c.last_seen;
            let fresh = c.last_seen.is_some_and(|t| now - t < chrono::Duration::seconds(30));
            if fresh
                && version.as_ref().is_none_or(|v| *v == c.version)
                && unknown_key_rejections.is_none_or(|n| n == c.unknown_key_rejections)
            {
                return None;
            }
            c.last_seen = Some(now);
            if let Some(v) = &version {
                c.version = v.clone();
            }
            if let Some(n) = unknown_key_rejections {
                c.unknown_key_rejections = n;
            }
            Some(c)
        })
        .await;
    match res {
        Ok(Some(c)) if prev_seen.is_none_or(|t| (now - t).num_seconds() > crate::health::OFFLINE_SECS) => {
            if let Err(e) = crate::health::connector_seen(&state.repo, &auth.ws, &c).await {
                tracing::warn!(error = %format!("{e:#}"), "connector online transition failed");
            }
        }
        Ok(_) => {}
        Err(e) => tracing::warn!(error = %e, "failed to update connector last_seen"),
    }
}

fn sanitize_status(mut s: shared_types::SourceStatus) -> shared_types::SourceStatus {
    s.app_version = s.app_version.map(|v| util::truncate(&v, 64));
    s.last_error = s.last_error.map(|v| util::truncate(&v, 500));
    s.last_rejected_reason = s.last_rejected_reason.map(|v| util::truncate(&v, 200));
    s.capabilities.events.truncate(64);
    s.health.truncate(MAX_HEALTH);
    for h in &mut s.health {
        h.source = util::truncate(&h.source, 100);
        h.message = util::truncate(&h.message, 300);
        h.wiki_url = crate::newsletter::public_https(h.wiki_url.take()).map(|u| util::truncate(&u, 500));
    }
    s.metadata = s.metadata.take().map(|m| m.for_hub()).filter(|m| !m.is_empty());
    s
}

/// Maximum health checks kept per source.
pub const MAX_HEALTH: usize = 50;
/// Maximum newsletter report body.
pub const NEWSLETTER_LIMIT: usize = 2 * 1024 * 1024;

/// `POST NEWSLETTER_PATH`: a connector answers a newsletter job.
pub async fn newsletter_report(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: Bytes,
) -> ApiResult<serde_json::Value> {
    let auth = authenticate(&state, &headers).await?;
    if body.len() > NEWSLETTER_LIMIT {
        return Err(ApiError(StatusCode::PAYLOAD_TOO_LARGE, "report too large"));
    }
    let report: NewsletterReport = parse_json(&headers, &body)?;
    if report.sections.len() > 32 || report.sections.iter().any(|s| s.items.len() > 1000) {
        return Err(ApiError(StatusCode::PAYLOAD_TOO_LARGE, "too many items"));
    }
    use crate::newsletter::ReportError;
    let res = crate::newsletter::accept_report(&state.delivery, &auth.ws, &auth.connector.id, report).await?;
    touch_connector(&state, &auth, None, None).await;
    match res {
        Ok(()) => Ok(Json(json!({ "accepted": true }))),
        Err(ReportError::UnknownJob) => Err(ApiError(StatusCode::NOT_FOUND, "unknown job")),
        Err(ReportError::Forbidden) => Err(ApiError(StatusCode::FORBIDDEN, "job does not belong to this connector")),
        Err(ReportError::Closed) => Err(ApiError(StatusCode::CONFLICT, "run is no longer collecting")),
    }
}

pub async fn status(State(state): State<AppState>, headers: HeaderMap, body: Bytes) -> ApiResult<serde_json::Value> {
    let auth = authenticate(&state, &headers).await?;
    let report: StatusReport = parse_json(&headers, &body)?;
    if report.sources.len() > 1000 {
        return Err(ApiError(StatusCode::PAYLOAD_TOO_LARGE, "too many sources"));
    }
    let mut updated = 0usize;
    for st in report.sources {
        let id = st.source_id.clone();
        let st = sanitize_status(st);
        let connector_id = auth.connector.id.clone();
        let res = state
            .repo
            .ws_update::<Source, _>(&auth.ws, &id, |s| {
                let mut s = s?;
                if s.connector_id != connector_id {
                    return None;
                }
                s.status = Some(st.clone());
                s.status_at = Some(util::now());
                Some(s)
            })
            .await?;
        if res.is_some() {
            updated += 1;
        }
    }
    touch_connector(
        &state,
        &auth,
        Some(util::truncate(&report.connector_version, 64)),
        Some(report.unknown_key_rejections),
    )
    .await;
    Ok(Json(json!({ "updated": updated })))
}
