//! Authentication: passwords, TOTP, sessions, rate limits and request extractors.

use std::collections::HashMap;
use std::num::NonZeroU32;
use std::sync::Mutex;

use argon2::password_hash::phc::PasswordHash;
use argon2::password_hash::{PasswordHasher, PasswordVerifier};
use argon2::{Algorithm, Argon2, Params, Version};
use axum::body::Bytes;
use axum::extract::{FromRequest, FromRequestParts, Request};
use axum::http::{header, request::Parts, HeaderMap, Method};
use axum::response::{IntoResponse, Redirect, Response};
use chrono::{DateTime, Duration, Utc};
use governor::{DefaultKeyedRateLimiter, Quota, RateLimiter};
use serde::de::DeserializeOwned;

use crate::models::{Role, Session, User};
use crate::repo::WorkspaceId;
use crate::security::{csrf_ok, origin_check, OriginCheck};
use crate::state::AppState;
use crate::util::{self, ct_eq};
use crate::web::AppError;

pub const SESSION_COOKIE: &str = "nw_session";
pub const PRE_COOKIE: &str = "nw_pre";
pub const PENDING_COOKIE: &str = "nw_pending";
pub const SESSION_ABSOLUTE_HOURS: i64 = 12;
pub const SESSION_IDLE_MINUTES: i64 = 30;
pub const PENDING_LOGIN_MINUTES: i64 = 10;
pub const MAX_TOTP_ATTEMPTS: u32 = 5;
pub const MIN_PASSWORD_LEN: usize = 12;
pub const MAX_PASSWORD_LEN: usize = 256;

// ---- passwords ------------------------------------------------------------

#[derive(Clone, Copy, Debug)]
pub struct PasswordCfg {
    pub m_cost: u32,
    pub t_cost: u32,
    pub p_cost: u32,
}

impl PasswordCfg {
    /// OWASP recommendation for argon2id: 19 MiB, 2 iterations, 1 lane.
    pub const PRODUCTION: PasswordCfg = PasswordCfg { m_cost: 19 * 1024, t_cost: 2, p_cost: 1 };
    /// Cheap parameters for tests only.
    pub const TESTING: PasswordCfg = PasswordCfg { m_cost: 64, t_cost: 1, p_cost: 1 };

    fn argon(&self) -> anyhow::Result<Argon2<'static>> {
        let params = Params::new(self.m_cost, self.t_cost, self.p_cost, None)
            .map_err(|e| anyhow::anyhow!("argon2 params: {e}"))?;
        Ok(Argon2::new(Algorithm::Argon2id, Version::V0x13, params))
    }

    pub fn hash_blocking(&self, password: &str) -> anyhow::Result<String> {
        self.argon()?
            .hash_password(password.as_bytes())
            .map(|h| h.to_string())
            .map_err(|e| anyhow::anyhow!("argon2 hash: {e}"))
    }

    pub async fn hash(&self, password: String) -> anyhow::Result<String> {
        let cfg = *self;
        tokio::task::spawn_blocking(move || cfg.hash_blocking(&password)).await?
    }
}

pub fn verify_password_blocking(hash: &str, password: &str) -> bool {
    match PasswordHash::new(hash) {
        Ok(parsed) => Argon2::default().verify_password(password.as_bytes(), &parsed).is_ok(),
        Err(_) => false,
    }
}

pub async fn verify_password(hash: String, password: String) -> bool {
    tokio::task::spawn_blocking(move || verify_password_blocking(&hash, &password)).await.unwrap_or(false)
}

pub fn password_policy(pw: &str) -> Result<(), String> {
    let n = pw.chars().count();
    if n < MIN_PASSWORD_LEN {
        return Err(format!("Password must be at least {MIN_PASSWORD_LEN} characters."));
    }
    if n > MAX_PASSWORD_LEN {
        return Err("Password is too long.".into());
    }
    Ok(())
}

// ---- TOTP -----------------------------------------------------------------

pub fn new_totp_secret() -> String {
    totp_rs::Secret::generate().to_base32()
}

pub fn totp(secret_b32: &str, account: &str) -> Option<totp_rs::Totp> {
    let secret = totp_rs::Secret::try_from_base32(secret_b32).ok()?;
    let account = account.replace(':', "_");
    totp_rs::Builder::new()
        .with_algorithm(totp_rs::Algorithm::SHA1)
        .with_digits(6)
        .with_skew(1)
        .with_step_duration(30)
        .with_secret(secret)
        .with_issuer(Some("NotifyWizard"))
        .with_account_name(account)
        .build()
        .ok()
}

/// Verify a TOTP code at unix time `now` (±1 step). Returns the matched time
/// step so callers can reject reuse.
pub fn totp_check(secret_b32: &str, code: &str, now: u64) -> Option<u64> {
    let code = code.trim().replace(' ', "");
    if code.len() != 6 || !code.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let t = totp(secret_b32, "user")?;
    let mut matched = None;
    for off in [-30i64, 0, 30] {
        let at = now.saturating_add_signed(off);
        if ct_eq(&t.generate(at).to_string(), &code) && matched.is_none() {
            matched = Some(at / 30);
        }
    }
    matched
}

// ---- rate limiting ----------------------------------------------------------

pub struct Limiters {
    pub login_ip: DefaultKeyedRateLimiter<String>,
    pub login_email: DefaultKeyedRateLimiter<String>,
    pub enroll_ip: DefaultKeyedRateLimiter<String>,
    /// Last accepted TOTP step per user (replay protection).
    pub totp_steps: Mutex<HashMap<String, u64>>,
}

fn nz(n: u32) -> NonZeroU32 {
    NonZeroU32::new(n).unwrap_or(NonZeroU32::MIN)
}

impl Default for Limiters {
    fn default() -> Self {
        Self {
            login_ip: RateLimiter::keyed(Quota::per_minute(nz(10))),
            login_email: RateLimiter::keyed(Quota::per_hour(nz(20)).allow_burst(nz(5))),
            enroll_ip: RateLimiter::keyed(Quota::per_minute(nz(10))),
            totp_steps: Mutex::new(HashMap::new()),
        }
    }
}

impl Limiters {
    pub fn accept_totp_step(&self, user_id: &str, step: u64) -> bool {
        let Ok(mut m) = self.totp_steps.lock() else { return false };
        match m.get(user_id) {
            Some(last) if *last >= step => false,
            _ => {
                m.insert(user_id.to_owned(), step);
                true
            }
        }
    }

    pub fn cleanup(&self) {
        self.login_ip.retain_recent();
        self.login_email.retain_recent();
        self.enroll_ip.retain_recent();
    }
}

/// Client IP for rate limiting.
pub fn client_ip(parts_headers: &HeaderMap, ext: &axum::http::Extensions, trust_xff: bool) -> String {
    if trust_xff {
        if let Some(ip) = parts_headers
            .get("x-forwarded-for")
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.rsplit(',').next())
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty())
        {
            return ip;
        }
    }
    ext.get::<axum::extract::ConnectInfo<std::net::SocketAddr>>()
        .map(|c| c.0.ip().to_string())
        .unwrap_or_else(|| "unknown".into())
}

// ---- pending (password ok, second factor outstanding) logins ---------------

#[derive(Clone, Debug)]
pub struct PendingLogin {
    pub user_id: String,
    /// Secret being enrolled (user has no TOTP yet).
    pub enroll_secret: Option<String>,
    pub expires_at: DateTime<Utc>,
    pub attempts: u32,
}

// ---- sessions ---------------------------------------------------------------

pub fn new_session(user_id: &str, workspace_id: &str, now: DateTime<Utc>) -> Session {
    Session {
        user_id: user_id.to_owned(),
        csrf_token: util::random_token(),
        workspace_id: workspace_id.to_owned(),
        created_at: now,
        expires_at: now + Duration::hours(SESSION_ABSOLUTE_HOURS),
        last_seen: now,
    }
}

pub fn session_valid(s: &Session, now: DateTime<Utc>) -> bool {
    now < s.expires_at && now - s.last_seen < Duration::minutes(SESSION_IDLE_MINUTES)
}

/// Create a session for the user in their first (or preferred) workspace.
/// Returns the cookie token.
pub async fn start_session(state: &AppState, user: &User, preferred_ws: Option<&str>) -> Result<String, AppError> {
    let mut ms = state.repo.memberships_for_user(&user.id).await?;
    ms.sort_by(|a, b| a.workspace_id.cmp(&b.workspace_id));
    let ws = preferred_ws
        .and_then(|p| ms.iter().find(|m| m.workspace_id == p))
        .or_else(|| ms.first())
        .map(|m| m.workspace_id.clone())
        .ok_or_else(|| AppError::BadRequest("Your account is not a member of any workspace.".into()))?;
    let token = util::random_token();
    state.repo.put_session(&token, &new_session(&user.id, &ws, util::now())).await?;
    Ok(token)
}

pub fn session_cookie(state: &AppState, token: &str) -> String {
    state.cookies.build(SESSION_COOKIE, token, None, crate::security::SameSite::Strict)
}

// ---- extractors -------------------------------------------------------------

/// Authenticated, authorized request context.
#[derive(Clone, Debug)]
pub struct AuthCtx {
    pub user: User,
    pub ws: WorkspaceId,
    pub role: Role,
    pub csrf: String,
    pub session_token: String,
}

impl AuthCtx {
    pub fn require(&self, role: Role) -> Result<(), AppError> {
        if self.role.allows(role) {
            Ok(())
        } else {
            Err(AppError::Forbidden)
        }
    }
    pub fn uid(&self) -> Option<&str> {
        Some(self.user.id.as_str())
    }
}

fn to_login() -> Response {
    Redirect::to("/login").into_response()
}

impl FromRequestParts<AppState> for AuthCtx {
    type Rejection = Response;

    async fn from_request_parts(parts: &mut Parts, state: &AppState) -> Result<Self, Self::Rejection> {
        if let Some(ctx) = parts.extensions.get::<AuthCtx>() {
            return Ok(ctx.clone());
        }
        let token = state.cookies.read(&parts.headers, SESSION_COOKIE).ok_or_else(to_login)?;
        let (_, mut session) =
            state.repo.session(&token).await.map_err(|e| AppError::from(e).into_response())?.ok_or_else(to_login)?;
        let now = util::now();
        if !session_valid(&session, now) {
            let _ = state.repo.delete_session(&token).await;
            return Err(to_login());
        }
        let user = match state.repo.user(&session.user_id).await {
            Ok(Some(u)) if !u.disabled => u,
            _ => {
                let _ = state.repo.delete_session(&token).await;
                return Err(to_login());
            }
        };
        let membership = match state.repo.membership(&user.id, &session.workspace_id).await {
            Ok(Some(m)) => m,
            _ => {
                // Membership removed: fall back to another workspace, if any.
                let ms = state.repo.memberships_for_user(&user.id).await.unwrap_or_default();
                match ms.into_iter().next() {
                    Some(m) => {
                        session.workspace_id = m.workspace_id.clone();
                        m
                    }
                    None => {
                        let _ = state.repo.delete_session(&token).await;
                        return Err(to_login());
                    }
                }
            }
        };
        if now - session.last_seen > Duration::seconds(60) || membership.workspace_id != session.workspace_id {
            session.last_seen = now;
            let _ = state.repo.put_session(&token, &session).await;
        }
        let ctx = AuthCtx {
            user,
            ws: WorkspaceId::authorized(membership.workspace_id.clone()),
            role: membership.role,
            csrf: session.csrf_token.clone(),
            session_token: token,
        };
        parts.extensions.insert(ctx.clone());
        Ok(ctx)
    }
}

/// Parsed `application/x-www-form-urlencoded` body.
#[derive(Debug, Clone, Default)]
pub struct FormData(pub Vec<(String, String)>);

impl FormData {
    pub fn parse(bytes: &[u8]) -> Result<Self, AppError> {
        serde_urlencoded::from_bytes::<Vec<(String, String)>>(bytes)
            .map(FormData)
            .map_err(|_| AppError::BadRequest("Malformed form submission.".into()))
    }
    pub fn get(&self, k: &str) -> Option<&str> {
        self.0.iter().find(|(key, _)| key == k).map(|(_, v)| v.as_str())
    }
    /// Trimmed value; empty → `None`.
    pub fn text(&self, k: &str) -> Option<String> {
        self.get(k).map(str::trim).filter(|v| !v.is_empty()).map(str::to_owned)
    }
    pub fn text_or(&self, k: &str) -> String {
        self.text(k).unwrap_or_default()
    }
    pub fn all(&self, k: &str) -> Vec<String> {
        self.0.iter().filter(|(key, v)| key == k && !v.trim().is_empty()).map(|(_, v)| v.trim().to_owned()).collect()
    }
    pub fn checked(&self, k: &str) -> bool {
        matches!(self.get(k), Some("on" | "1" | "true" | "yes"))
    }
    pub fn parse_into<T: DeserializeOwned>(&self) -> Result<T, AppError> {
        let encoded =
            serde_urlencoded::to_string(&self.0).map_err(|_| AppError::BadRequest("Malformed form.".into()))?;
        serde_urlencoded::from_str(&encoded).map_err(|e| AppError::BadRequest(format!("Invalid form: {e}")))
    }
}

fn is_form(headers: &HeaderMap) -> bool {
    headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .map(|v| v.split(';').next().unwrap_or("").trim().eq_ignore_ascii_case("application/x-www-form-urlencoded"))
        .unwrap_or(false)
}

async fn read_form(parts: Parts, body: axum::body::Body, state: &AppState) -> Result<FormData, Response> {
    if parts.method != Method::POST || !is_form(&parts.headers) {
        return Err(AppError::BadRequest("Expected a form submission.".into()).into_response());
    }
    let req = Request::from_parts(parts, body);
    let bytes = Bytes::from_request(req, state).await.map_err(IntoResponse::into_response)?;
    FormData::parse(&bytes).map_err(IntoResponse::into_response)
}

fn check_origin(headers: &HeaderMap, state: &AppState) -> Result<(), Response> {
    let expected = state.config.origin();
    match origin_check(headers, &expected) {
        OriginCheck::Ok => Ok(()),
        OriginCheck::Mismatch(seen) => {
            tracing::warn!(%expected, %seen, "form rejected: browser origin does not match NOTIFYWIZARD_PUBLIC_URL");
            Err(AppError::WrongOrigin { expected, seen }.into_response())
        }
        OriginCheck::Missing => {
            tracing::warn!("form rejected: browser sent no Origin, Sec-Fetch-Site or Referer");
            Err(AppError::Csrf.into_response())
        }
    }
}

/// Authenticated POST form with CSRF + Origin verification.
pub struct AuthForm {
    pub ctx: AuthCtx,
    pub form: FormData,
}

impl FromRequest<AppState> for AuthForm {
    type Rejection = Response;

    async fn from_request(req: Request, state: &AppState) -> Result<Self, Self::Rejection> {
        let (mut parts, body) = req.into_parts();
        let ctx = AuthCtx::from_request_parts(&mut parts, state).await?;
        check_origin(&parts.headers, state)?;
        let form = read_form(parts, body, state).await?;
        if !csrf_ok(&ctx.csrf, form.get("_csrf")) {
            return Err(AppError::Csrf.into_response());
        }
        Ok(AuthForm { ctx, form })
    }
}

/// Unauthenticated POST form (login, setup, invite) protected by Origin check
/// plus a double-submit token bound to the `nw_pre` cookie.
pub struct PublicForm {
    pub form: FormData,
    pub ip: String,
    pub headers: HeaderMap,
}

impl FromRequest<AppState> for PublicForm {
    type Rejection = Response;

    async fn from_request(req: Request, state: &AppState) -> Result<Self, Self::Rejection> {
        let (parts, body) = req.into_parts();
        check_origin(&parts.headers, state)?;
        let pre = state.cookies.read(&parts.headers, PRE_COOKIE);
        let ip = client_ip(&parts.headers, &parts.extensions, state.config.trust_forwarded_for);
        let headers = parts.headers.clone();
        let form = read_form(parts, body, state).await?;
        match pre {
            Some(p) if csrf_ok(&p, form.get("_csrf")) => Ok(PublicForm { form, ip, headers }),
            _ => Err(AppError::Csrf.into_response()),
        }
    }
}

/// Pre-auth CSRF token: existing `nw_pre` cookie or a fresh one (returned
/// with the `Set-Cookie` value to attach).
pub fn pre_token(state: &AppState, headers: &HeaderMap) -> (String, Option<String>) {
    match state.cookies.read(headers, PRE_COOKIE) {
        Some(t) => (t, None),
        None => {
            let t = util::random_token();
            let c = state.cookies.build(PRE_COOKIE, &t, Some(3600), crate::security::SameSite::Strict);
            (t, Some(c))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn session_expiry_rules() {
        let now = util::now();
        let s = new_session("u", "w", now);
        assert!(session_valid(&s, now + Duration::minutes(29)));
        assert!(!session_valid(&s, now + Duration::minutes(31)));
        let mut s2 = s.clone();
        s2.last_seen = now + Duration::hours(12);
        assert!(!session_valid(&s2, now + Duration::hours(12) + Duration::seconds(1)));
        assert!(session_valid(&s2, now + Duration::hours(11) + Duration::minutes(59)));
    }

    #[test]
    fn verifies_hashes_created_by_argon2_0_5() {
        let legacy =
            "$argon2id$v=19$m=19456,t=2,p=1$30h30X7P2yZO333t1jZhoA$gXi2wtSbddi7gzCVCCL78VCfXpaNK2VO94PLekGPun8";
        assert!(verify_password_blocking(legacy, "correct horse battery"));
        assert!(!verify_password_blocking(legacy, "correct horse batteries"));
    }

    #[test]
    fn password_hash_roundtrip() {
        let h = PasswordCfg::TESTING.hash_blocking("correct horse battery").unwrap();
        assert!(h.starts_with("$argon2id$"));
        assert!(verify_password_blocking(&h, "correct horse battery"));
        assert!(!verify_password_blocking(&h, "wrong"));
        assert!(!verify_password_blocking("garbage", "x"));
        assert!(password_policy("short").is_err());
        assert!(password_policy("long enough password").is_ok());
    }

    #[test]
    fn totp_verify_and_replay() {
        let secret = new_totp_secret();
        let t = totp(&secret, "a@b.c").unwrap();
        let now = 1_800_000_000u64;
        let code = t.generate(now).to_string();
        let step = totp_check(&secret, &code, now).unwrap();
        assert_eq!(step, now / 30);
        assert!(totp_check(&secret, &code, now + 30).is_some());
        assert!(totp_check(&secret, &code, now + 120).is_none());
        assert!(totp_check(&secret, "abcdef", now).is_none());
        let l = Limiters::default();
        assert!(l.accept_totp_step("u", step));
        assert!(!l.accept_totp_step("u", step));
        assert!(l.accept_totp_step("u", step + 1));
    }

    #[test]
    fn form_helpers() {
        let f = FormData::parse(b"a=1&b=+x+&c=on&k=x&k=y&k=").unwrap();
        assert_eq!(f.text("b").as_deref(), Some("x"));
        assert!(f.checked("c"));
        assert!(!f.checked("zz"));
        assert_eq!(f.all("k"), vec!["x", "y"]);
    }
}
