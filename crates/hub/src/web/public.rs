//! Unauthenticated flows: setup, login (+TOTP), logout, OIDC, invites, workspace switch.

use std::collections::HashMap;

use axum::extract::{Path, Query, State};
use axum::http::HeaderMap;
use axum::response::{IntoResponse, Redirect};
use minijinja::context;

use crate::auth::{self, AuthForm, PendingLogin, PublicForm, PENDING_COOKIE};
use crate::models::*;
use crate::oidc::{OidcIdentity, OIDC_COOKIE};
use crate::repo::{self, WorkspaceId, INVITES};
use crate::security::SameSite;
use crate::state::AppState;
use crate::ui::{self, public_page, redirect_flash, with_cookie};
use crate::util::{self, sha256_hex};
use crate::web::{AppError, AppResult};

// ---- setup ------------------------------------------------------------------

pub async fn setup_page(State(state): State<AppState>, headers: HeaderMap) -> AppResult {
    if state.repo.any_users().await? {
        return Ok(Redirect::to("/login").into_response());
    }
    let (pre, cookie) = auth::pre_token(&state, &headers);
    Ok(with_cookie(public_page(&state, "setup.html", context! { csrf => pre })?, cookie))
}

pub async fn setup_submit(State(state): State<AppState>, f: PublicForm) -> AppResult {
    if state.repo.any_users().await? {
        return Err(AppError::NotFound);
    }
    if state.limiters.login_ip.check_key(&f.ip).is_err() {
        return Err(AppError::TooMany);
    }
    let form = &f.form;
    let expected = state.setup_token.lock().ok().and_then(|g| g.clone()).unwrap_or_default();
    let provided = form.text_or("setup_token");
    let rerender = |msg: &str| -> AppResult {
        public_page(
            &state,
            "setup.html",
            context! { csrf => form.get("_csrf"), error => msg, email => form.text_or("email"), display_name => form.text_or("display_name"), workspace => form.text_or("workspace") },
        )
    };
    if expected.is_empty() || !util::ct_eq(&expected, &provided) {
        return rerender("The setup token is not valid. It is printed in the hub log on first start (or set via NOTIFYWIZARD_SETUP_TOKEN).");
    }
    let Some(email) = util::normalize_email(&form.text_or("email")) else {
        return rerender("Enter a valid email address.");
    };
    let display_name = util::truncate(&form.text_or("display_name"), 100);
    let ws_name = util::truncate(&form.text_or("workspace"), 100);
    if display_name.is_empty() || ws_name.is_empty() {
        return rerender("Name and workspace name are required.");
    }
    let password = form.get("password").unwrap_or_default().to_owned();
    if let Err(m) = auth::password_policy(&password) {
        return rerender(&m);
    }
    if form.get("password_confirm") != Some(password.as_str()) {
        return rerender("Passwords do not match.");
    }
    let hash = state.passwords.hash(password).await?;
    let now = util::now();
    let user = User {
        id: util::new_id(),
        email,
        display_name,
        password_hash: Some(hash),
        totp_secret: None,
        oidc_subject: None,
        disabled: false,
        created_at: now,
    };
    state.repo.create_user(&user).await?;
    let ws = Workspace { id: util::new_id(), name: ws_name.clone(), created_at: now };
    state.repo.put(repo::WORKSPACES, &ws.id, &ws).await?;
    state
        .repo
        .put_membership(&Membership { user_id: user.id.clone(), workspace_id: ws.id.clone(), role: Role::Admin })
        .await?;
    let wsid = WorkspaceId::authorized(ws.id.clone());
    state.repo.put_settings(&wsid, &Settings { brand: ws_name, ..Settings::default() }).await?;
    state.repo.audit(&wsid, Some(&user.id), "setup.completed", &user.email, "first admin and workspace created").await;
    if let Ok(mut g) = state.setup_token.lock() {
        *g = None;
    }
    Ok(redirect_flash(
        &state,
        "/login",
        "success",
        "Setup complete. Sign in to finish enrolling your authenticator app.",
    ))
}

// ---- login --------------------------------------------------------------------

pub async fn login_page(State(state): State<AppState>, headers: HeaderMap) -> AppResult {
    if !state.repo.any_users().await? {
        return Ok(Redirect::to("/setup").into_response());
    }
    let (pre, cookie) = auth::pre_token(&state, &headers);
    let flash = ui::read_flash(&state, &headers);
    let mut res = public_page(&state, "login.html", context! { csrf => pre, flash => flash.clone() })?;
    if flash.is_some() {
        res = with_cookie(res, Some(state.cookies.clear(ui::FLASH_COOKIE)));
    }
    Ok(with_cookie(res, cookie))
}

const GENERIC_LOGIN_ERROR: &str = "Invalid email or password.";

pub async fn login_submit(State(state): State<AppState>, f: PublicForm) -> AppResult {
    if !state.config.allow_local_login {
        return Err(AppError::NotFound);
    }
    let form = &f.form;
    let email_raw = form.text_or("email").to_lowercase();
    let render_err = |msg: &str| -> AppResult {
        let mut res = public_page(
            &state,
            "login.html",
            context! { csrf => form.get("_csrf"), error => msg, email => email_raw.clone() },
        )?;
        *res.status_mut() = axum::http::StatusCode::UNAUTHORIZED;
        Ok(res)
    };
    if state.limiters.login_ip.check_key(&f.ip).is_err() || state.limiters.login_email.check_key(&email_raw).is_err() {
        let mut res = public_page(
            &state,
            "login.html",
            context! { csrf => form.get("_csrf"), error => "Too many sign-in attempts. Please wait a few minutes and try again.", email => email_raw.clone() },
        )?;
        *res.status_mut() = axum::http::StatusCode::TOO_MANY_REQUESTS;
        return Ok(res);
    }
    let password = form.get("password").unwrap_or_default().to_owned();
    let user = match util::normalize_email(&email_raw) {
        Some(e) => state.repo.user_by_email(&e).await?,
        None => None,
    };
    let hash = user.as_ref().and_then(|u| u.password_hash.clone()).unwrap_or_else(|| state.dummy_hash.clone());
    let ok = auth::verify_password(hash, password).await;
    let user = match user {
        Some(u) if ok && !u.disabled && u.password_hash.is_some() => u,
        _ => {
            tracing::info!(ip = %f.ip, "failed local login");
            return render_err(GENERIC_LOGIN_ERROR);
        }
    };
    let token = util::random_token();
    let pending = PendingLogin {
        user_id: user.id.clone(),
        enroll_secret: if user.totp_secret.is_some() { None } else { Some(auth::new_totp_secret()) },
        expires_at: util::now() + chrono::Duration::minutes(auth::PENDING_LOGIN_MINUTES),
        attempts: 0,
    };
    if let Ok(mut m) = state.pending_logins.lock() {
        let now = util::now();
        m.retain(|_, p| p.expires_at > now);
        m.insert(sha256_hex(&token), pending);
    }
    let cookie = state.cookies.build(PENDING_COOKIE, &token, Some(auth::PENDING_LOGIN_MINUTES * 60), SameSite::Strict);
    Ok(with_cookie(Redirect::to("/login/totp").into_response(), Some(cookie)))
}

fn pending_for(state: &AppState, headers: &HeaderMap) -> Option<(String, PendingLogin)> {
    let token = state.cookies.read(headers, PENDING_COOKIE)?;
    let key = sha256_hex(&token);
    let m = state.pending_logins.lock().ok()?;
    let p = m.get(&key)?.clone();
    (p.expires_at > util::now()).then_some((key, p))
}

pub async fn totp_page(State(state): State<AppState>, headers: HeaderMap) -> AppResult {
    let Some((_, p)) = pending_for(&state, &headers) else {
        return Ok(Redirect::to("/login").into_response());
    };
    let (pre, cookie) = auth::pre_token(&state, &headers);
    let user = state.repo.user(&p.user_id).await?.ok_or(AppError::NotFound)?;
    let enroll = p.enroll_secret.as_ref().map(|s| {
        context! {
            secret => s,
            url => auth::totp(s, &user.email).and_then(|t| t.to_url().ok()).unwrap_or_default(),
        }
    });
    Ok(with_cookie(public_page(&state, "totp.html", context! { csrf => pre, enroll => enroll })?, cookie))
}

pub async fn totp_submit(State(state): State<AppState>, f: PublicForm) -> AppResult {
    let Some((key, mut p)) = pending_for(&state, &f.headers) else {
        return Ok(Redirect::to("/login").into_response());
    };
    p.attempts += 1;
    if p.attempts > auth::MAX_TOTP_ATTEMPTS {
        if let Ok(mut m) = state.pending_logins.lock() {
            m.remove(&key);
        }
        return Ok(redirect_flash(&state, "/login", "error", "Too many incorrect codes. Sign in again."));
    }
    if let Ok(mut m) = state.pending_logins.lock() {
        m.insert(key.clone(), p.clone());
    }
    let mut user = state.repo.user(&p.user_id).await?.ok_or(AppError::NotFound)?;
    let secret = p.enroll_secret.clone().or_else(|| user.totp_secret.clone()).unwrap_or_default();
    let now_unix = u64::try_from(util::now().timestamp()).unwrap_or(0);
    let step = auth::totp_check(&secret, f.form.get("code").unwrap_or_default(), now_unix);
    let ok = step.map(|s| state.limiters.accept_totp_step(&user.id, s)).unwrap_or(false);
    if !ok || user.disabled {
        let enroll = p.enroll_secret.as_ref().map(|s| {
            context! { secret => s, url => auth::totp(s, &user.email).and_then(|t| t.to_url().ok()).unwrap_or_default() }
        });
        let mut res = public_page(
            &state,
            "totp.html",
            context! { csrf => f.form.get("_csrf"), enroll => enroll, error => "That code is not valid. Check your device clock and try again." },
        )?;
        *res.status_mut() = axum::http::StatusCode::UNAUTHORIZED;
        return Ok(res);
    }
    if let Ok(mut m) = state.pending_logins.lock() {
        m.remove(&key);
    }
    let enrolled = p.enroll_secret.is_some();
    if let Some(s) = p.enroll_secret {
        user.totp_secret = Some(s);
        state.repo.put(repo::USERS, &user.id, &user).await?;
    }
    let token = auth::start_session(&state, &user, None).await?;
    if let Some((_, s)) = state.repo.session(&token).await? {
        let ws = WorkspaceId::authorized(s.workspace_id);
        if enrolled {
            state.repo.audit(&ws, Some(&user.id), "totp.enrolled", &user.email, "").await;
        }
        state.repo.audit(&ws, Some(&user.id), "login", &user.email, "local password + TOTP").await;
    }
    let res = with_cookie(Redirect::to("/").into_response(), Some(auth::session_cookie(&state, &token)));
    Ok(with_cookie(res, Some(state.cookies.clear(PENDING_COOKIE))))
}

pub async fn logout(State(state): State<AppState>, f: AuthForm) -> AppResult {
    state.repo.delete_session(&f.ctx.session_token).await?;
    state.repo.audit(&f.ctx.ws, f.ctx.uid(), "logout", &f.ctx.user.email, "").await;
    Ok(with_cookie(Redirect::to("/login").into_response(), Some(state.cookies.clear(auth::SESSION_COOKIE))))
}

pub async fn switch_workspace(State(state): State<AppState>, f: AuthForm) -> AppResult {
    let target = f.form.text_or("workspace_id");
    if state.repo.membership(&f.ctx.user.id, &target).await?.is_none() {
        return Err(AppError::Forbidden);
    }
    let token = f.ctx.session_token.clone();
    let updated = state
        .repo
        .update::<Session, _>(repo::SESSIONS, &sha256_hex(&token), |s| {
            s.map(|mut s| {
                s.workspace_id = target.clone();
                s
            })
        })
        .await?;
    if updated.is_none() {
        return Ok(Redirect::to("/login").into_response());
    }
    Ok(Redirect::to("/").into_response())
}

// ---- invites ----------------------------------------------------------------

async fn load_invite(state: &AppState, token: &str) -> Result<Option<(u64, Invite)>, AppError> {
    if token.len() > 128 {
        return Ok(None);
    }
    let found = state.repo.get::<Invite>(INVITES, &sha256_hex(token)).await?;
    Ok(found.filter(|(_, i)| !i.used && i.expires_at > util::now()))
}

fn invalid_invite(state: &AppState) -> AppResult {
    let mut res = public_page(
        state,
        "message.html",
        context! { title => "Invitation not valid", message => "This invitation link is invalid, expired or has already been used. Ask a workspace admin for a new one." },
    )?;
    *res.status_mut() = axum::http::StatusCode::NOT_FOUND;
    Ok(res)
}

pub async fn invite_page(State(state): State<AppState>, Path(token): Path<String>, headers: HeaderMap) -> AppResult {
    let Some((_, inv)) = load_invite(&state, &token).await? else {
        return invalid_invite(&state);
    };
    let existing = state.repo.user_by_email(&inv.email).await?.is_some();
    let ws_name = state.repo.workspace(&inv.workspace_id).await?.map(|w| w.name).unwrap_or_default();
    let (pre, cookie) = auth::pre_token(&state, &headers);
    Ok(with_cookie(
        public_page(
            &state,
            "invite.html",
            context! { csrf => pre, token => token, email => inv.email, role => inv.role.slug(), workspace => ws_name, existing => existing },
        )?,
        cookie,
    ))
}

/// Mark an invite used (CAS) and add the membership.
async fn consume_invite(
    state: &AppState,
    token_hash: &str,
    ver: u64,
    inv: &Invite,
    user_id: &str,
) -> Result<bool, AppError> {
    let mut used = inv.clone();
    used.used = true;
    if state.repo.put_if(INVITES, token_hash, Some(ver), &used).await.is_err() {
        return Ok(false);
    }
    state
        .repo
        .put_membership(&Membership {
            user_id: user_id.to_owned(),
            workspace_id: inv.workspace_id.clone(),
            role: inv.role,
        })
        .await?;
    let ws = WorkspaceId::authorized(inv.workspace_id.clone());
    state.repo.audit(&ws, Some(user_id), "invite.accepted", &inv.email, &format!("role {}", inv.role.slug())).await;
    Ok(true)
}

pub async fn invite_submit(State(state): State<AppState>, Path(token): Path<String>, f: PublicForm) -> AppResult {
    if state.limiters.login_ip.check_key(&f.ip).is_err() {
        return Err(AppError::TooMany);
    }
    let Some((ver, inv)) = load_invite(&state, &token).await? else {
        return invalid_invite(&state);
    };
    let token_hash = sha256_hex(&token);
    if let Some(user) = state.repo.user_by_email(&inv.email).await? {
        if !consume_invite(&state, &token_hash, ver, &inv, &user.id).await? {
            return invalid_invite(&state);
        }
        return Ok(redirect_flash(&state, "/login", "success", "Invitation accepted. Sign in to continue."));
    }
    if !state.config.allow_local_login {
        return Err(AppError::BadRequest("Local accounts are disabled; use single sign-on.".into()));
    }
    let form = &f.form;
    let ws_name = state.repo.workspace(&inv.workspace_id).await?.map(|w| w.name).unwrap_or_default();
    let rerender = |msg: &str| -> AppResult {
        public_page(
            &state,
            "invite.html",
            context! { csrf => form.get("_csrf"), token => token.clone(), email => inv.email.clone(), role => inv.role.slug(), workspace => ws_name.clone(), existing => false, error => msg, display_name => form.text_or("display_name") },
        )
    };
    let display_name = util::truncate(&form.text_or("display_name"), 100);
    if display_name.is_empty() {
        return rerender("Enter your name.");
    }
    let password = form.get("password").unwrap_or_default().to_owned();
    if let Err(m) = auth::password_policy(&password) {
        return rerender(&m);
    }
    if form.get("password_confirm") != Some(password.as_str()) {
        return rerender("Passwords do not match.");
    }
    let user = User {
        id: util::new_id(),
        email: inv.email.clone(),
        display_name,
        password_hash: Some(state.passwords.hash(password).await?),
        totp_secret: None,
        oidc_subject: None,
        disabled: false,
        created_at: util::now(),
    };
    // Mark the invite used first so a racing request cannot reuse it.
    let mut used = inv.clone();
    used.used = true;
    if state.repo.put_if(INVITES, &token_hash, Some(ver), &used).await.is_err() {
        return invalid_invite(&state);
    }
    if state.repo.create_user(&user).await.is_err() {
        return Err(AppError::BadRequest("An account with this email already exists.".into()));
    }
    state
        .repo
        .put_membership(&Membership {
            user_id: user.id.clone(),
            workspace_id: inv.workspace_id.clone(),
            role: inv.role,
        })
        .await?;
    let ws = WorkspaceId::authorized(inv.workspace_id.clone());
    state.repo.audit(&ws, Some(&user.id), "invite.accepted", &inv.email, &format!("role {}", inv.role.slug())).await;
    Ok(redirect_flash(&state, "/login", "success", "Account created. Sign in to enroll your authenticator app."))
}

// ---- OIDC --------------------------------------------------------------------

pub async fn oidc_start(State(state): State<AppState>, Query(q): Query<HashMap<String, String>>) -> AppResult {
    let Some(oidc) = &state.oidc else { return Err(AppError::NotFound) };
    let invite = q.get("invite").filter(|t| t.len() <= 128).cloned();
    let (url, st, pending) = oidc.start(invite).await.map_err(|e| {
        tracing::warn!(error = %e, "OIDC start failed");
        AppError::BadRequest("Single sign-on is currently unavailable.".into())
    })?;
    if let Ok(mut m) = state.oidc_pending.lock() {
        let now = util::now();
        m.retain(|_, p| p.expires_at > now);
        if m.len() > 10_000 {
            return Err(AppError::TooMany);
        }
        m.insert(st.clone(), pending);
    }
    // Lax so the cookie survives the top-level redirect back from the IdP.
    let cookie = state.cookies.build(OIDC_COOKIE, &st, Some(600), SameSite::Lax);
    Ok(with_cookie(Redirect::to(&url).into_response(), Some(cookie)))
}

fn sso_denied(state: &AppState) -> AppResult {
    public_page(
        state,
        "message.html",
        context! { title => "Sign-in not permitted", message => "This identity is not linked to an account here. Access is by invitation only: ask a workspace admin to invite your (verified) email address." },
    )
}

pub async fn oidc_callback(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<HashMap<String, String>>,
) -> AppResult {
    let Some(oidc) = &state.oidc else { return Err(AppError::NotFound) };
    let (Some(code), Some(st)) = (q.get("code"), q.get("state")) else {
        return Err(AppError::BadRequest("Single sign-on was cancelled or failed.".into()));
    };
    let cookie_state = state.cookies.read(&headers, OIDC_COOKIE).unwrap_or_default();
    if !util::ct_eq(&cookie_state, st) {
        return Err(AppError::Csrf);
    }
    let pending = state.oidc_pending.lock().ok().and_then(|mut m| m.remove(st));
    let Some(pending) = pending.filter(|p| p.expires_at > util::now()) else {
        return Err(AppError::BadRequest("The sign-in attempt expired. Please try again.".into()));
    };
    let id = oidc.finish(code.clone(), &pending).await.map_err(|e| {
        tracing::warn!(error = %e, "OIDC callback failed");
        AppError::BadRequest("Single sign-on failed.".into())
    })?;
    let Some(user) = resolve_oidc_user(&state, &id, pending.invite_token.as_deref()).await? else {
        return sso_denied(&state);
    };
    if user.disabled {
        return sso_denied(&state);
    }
    let token = auth::start_session(&state, &user, None).await?;
    if let Some((_, s)) = state.repo.session(&token).await? {
        let ws = WorkspaceId::authorized(s.workspace_id);
        state.repo.audit(&ws, Some(&user.id), "login", &user.email, "OIDC").await;
    }
    // A meta refresh (not a redirect) so the SameSite=Strict session cookie
    // is sent on the next, same-site navigation.
    let res = public_page(&state, "redirect.html", context! { to => "/" })?;
    let res = with_cookie(res, Some(auth::session_cookie(&state, &token)));
    Ok(with_cookie(res, Some(state.cookies.clear(OIDC_COOKIE))))
}

/// Linked subject → user; otherwise only via a valid invite for the verified email.
async fn resolve_oidc_user(
    state: &AppState,
    id: &OidcIdentity,
    invite_token: Option<&str>,
) -> Result<Option<User>, AppError> {
    if let Some(u) = state.repo.user_by_oidc(&id.issuer, &id.subject).await? {
        return Ok(Some(u));
    }
    let Some(email) = id.email.as_deref().filter(|_| id.email_verified).and_then(util::normalize_email) else {
        return Ok(None);
    };
    // Find a valid invite: the one from the link, else any for this email.
    let mut candidate: Option<(String, u64, Invite)> = None;
    if let Some(t) = invite_token {
        if let Some((ver, inv)) = load_invite(state, t).await? {
            candidate = Some((sha256_hex(t), ver, inv));
        }
    }
    if candidate.is_none() {
        let now = util::now();
        candidate = state
            .repo
            .list::<Invite>(INVITES)
            .await?
            .into_iter()
            .find(|(_, _, i)| !i.used && i.expires_at > now && i.email == email);
    }
    let Some((hash, ver, inv)) = candidate else { return Ok(None) };
    if inv.email != email {
        return Ok(None);
    }
    let user = match state.repo.user_by_email(&email).await? {
        Some(mut u) => {
            if u.oidc_subject.is_some() {
                return Ok(None);
            }
            u.oidc_subject = Some(id.subject.clone());
            u
        }
        None => {
            let u = User {
                id: util::new_id(),
                email: email.clone(),
                display_name: id.name.clone().map(|n| util::truncate(&n, 100)).unwrap_or_else(|| email.clone()),
                password_hash: None,
                totp_secret: None,
                oidc_subject: Some(id.subject.clone()),
                disabled: false,
                created_at: util::now(),
            };
            state.repo.create_user(&u).await?;
            u
        }
    };
    if !consume_invite(state, &hash, ver, &inv, &user.id).await? {
        return Ok(None);
    }
    state.repo.link_oidc(&id.issuer, &id.subject, &user.id).await?;
    state.repo.put(repo::USERS, &user.id, &user).await?;
    Ok(Some(user))
}
