//! Admin pages: `/audit`, `/members`, `/settings`.

use std::collections::HashMap;

use axum::extract::{Path, Query, State};
use axum::http::HeaderMap;
use minijinja::context;
use minijinja::value::Serde;

use crate::auth::{AuthCtx, AuthForm};
use crate::models::*;
use crate::repo::INVITES;
use crate::state::AppState;
use crate::ui::{self, redirect_flash};
use crate::util;
use crate::web::{AppError, AppResult};

pub const INVITE_HOURS: i64 = 72;
pub const MAX_APPROVED_HOSTS: usize = 100;
pub const MIN_QUOTA: u32 = 1;
pub const MAX_QUOTA: u32 = 100_000;

pub async fn audit(
    State(state): State<AppState>,
    ctx: AuthCtx,
    headers: HeaderMap,
    Query(q): Query<HashMap<String, String>>,
) -> AppResult {
    let now = util::now();
    let days: Vec<String> = (0..30).map(|i| util::day_of(now - chrono::Duration::days(i))).collect();
    let day = q.get("day").filter(|d| util::is_day(d)).cloned().unwrap_or_else(|| days[0].clone());
    let mut entries = state.repo.audit_for_day(&ctx.ws, &day).await?;
    entries.sort_by_key(|a| std::cmp::Reverse(a.at));
    let mut names: HashMap<String, String> = HashMap::new();
    let mut rows = Vec::with_capacity(entries.len());
    for e in &entries {
        let actor = match &e.actor_user_id {
            Some(uid) => {
                if !names.contains_key(uid) {
                    let n = state.repo.user(uid).await?.map(|u| u.email).unwrap_or_else(|| "(removed user)".into());
                    names.insert(uid.clone(), n);
                }
                names.get(uid).cloned().unwrap_or_default()
            }
            None => "system".into(),
        };
        rows.push(context! { at => Serde(&e.at), actor => actor, action => &e.action, target => &e.target, detail => &e.detail });
    }
    ui::page(&state, &ctx, &headers, "audit.html", "audit", context! { rows => rows, day => day, days => days }).await
}

pub async fn members(State(state): State<AppState>, ctx: AuthCtx, headers: HeaderMap) -> AppResult {
    let mut rows = Vec::new();
    for m in state.repo.memberships_for_ws(&ctx.ws).await? {
        let u = state.repo.user(&m.user_id).await?;
        rows.push(context! {
            user_id => &m.user_id, role => m.role.slug(), is_self => m.user_id == ctx.user.id,
            email => u.as_ref().map(|u| u.email.clone()).unwrap_or_default(),
            name => u.as_ref().map(|u| u.display_name.clone()).unwrap_or_default(),
            oidc => u.as_ref().map(|u| u.oidc_subject.is_some()).unwrap_or(false),
            totp => u.as_ref().map(|u| u.totp_secret.is_some()).unwrap_or(false),
        });
    }
    ui::page(
        &state,
        &ctx,
        &headers,
        "members.html",
        "members",
        context! { members => rows, roles => ["viewer", "operator", "admin"] },
    )
    .await
}

pub async fn invite(State(state): State<AppState>, f: AuthForm) -> AppResult {
    let ctx = &f.ctx;
    ctx.require(Role::Admin)?;
    let Some(email) = f.form.get("email").and_then(util::normalize_email) else {
        return Ok(redirect_flash(&state, "/members", "error", "Enter a valid email address."));
    };
    let Some(role) = f.form.get("role").and_then(Role::from_slug) else {
        return Ok(redirect_flash(&state, "/members", "error", "Choose a role."));
    };
    if let Some(u) = state.repo.user_by_email(&email).await? {
        if state.repo.membership(&u.id, ctx.ws.as_str()).await?.is_some() {
            return Ok(redirect_flash(&state, "/members", "error", "That person is already a member."));
        }
    }
    let token = util::random_token();
    let inv = Invite {
        workspace_id: ctx.ws.as_str().to_owned(),
        email: email.clone(),
        role,
        expires_at: util::now() + chrono::Duration::hours(INVITE_HOURS),
        used: false,
    };
    state.repo.put_if(INVITES, &util::sha256_hex(&token), None, &inv).await?;
    state.repo.audit(&ctx.ws, ctx.uid(), "member.invited", &email, role.slug()).await;
    let link = format!("{}/invite/{}", state.origin(), token);
    ui::page(
        &state,
        ctx,
        &HeaderMap::new(),
        "secret_once.html",
        "members",
        context! {
            title => "Invitation created",
            intro => format!("Send this link to {email} through a trusted channel. It works once, expires in {INVITE_HOURS} hours, and is shown only now."),
            secret_items => vec![context! { label => "Invite link", value => link }],
            notes => vec!["The invitee sets a password and enrolls TOTP, or signs in with single sign-on using the same email address."],
            back => "/members",
        },
    )
    .await
}

fn admin_count(ms: &[Membership]) -> usize {
    ms.iter().filter(|m| m.role == Role::Admin).count()
}

/// Would changing `user_id`'s role to `new_role` (None = removal) leave the workspace without an admin?
pub fn leaves_no_admin(ms: &[Membership], user_id: &str, new_role: Option<Role>) -> bool {
    let is_admin = ms.iter().any(|m| m.user_id == user_id && m.role == Role::Admin);
    is_admin && new_role != Some(Role::Admin) && admin_count(ms) <= 1
}

pub async fn change_role(State(state): State<AppState>, Path(user_id): Path<String>, f: AuthForm) -> AppResult {
    let ctx = &f.ctx;
    ctx.require(Role::Admin)?;
    let Some(role) = f.form.get("role").and_then(Role::from_slug) else {
        return Ok(redirect_flash(&state, "/members", "error", "Choose a role."));
    };
    let ms = state.repo.memberships_for_ws(&ctx.ws).await?;
    let Some(m) = ms.iter().find(|m| m.user_id == user_id) else { return Err(AppError::NotFound) };
    if leaves_no_admin(&ms, &user_id, Some(role)) {
        return Ok(redirect_flash(&state, "/members", "error", "A workspace needs at least one admin."));
    }
    let mut m = m.clone();
    m.role = role;
    state.repo.put_membership(&m).await?;
    state.repo.audit(&ctx.ws, ctx.uid(), "member.role_changed", &user_id, role.slug()).await;
    Ok(redirect_flash(&state, "/members", "success", "Role updated."))
}

pub async fn remove_member(State(state): State<AppState>, Path(user_id): Path<String>, f: AuthForm) -> AppResult {
    let ctx = &f.ctx;
    ctx.require(Role::Admin)?;
    let ms = state.repo.memberships_for_ws(&ctx.ws).await?;
    if !ms.iter().any(|m| m.user_id == user_id) {
        return Err(AppError::NotFound);
    }
    if leaves_no_admin(&ms, &user_id, None) {
        return Ok(redirect_flash(&state, "/members", "error", "You can't remove the last admin."));
    }
    state.repo.delete_membership(&ctx.ws, &user_id).await?;
    state.repo.audit(&ctx.ws, ctx.uid(), "member.removed", &user_id, "").await;
    let to = if user_id == ctx.user.id { "/" } else { "/members" };
    Ok(redirect_flash(&state, to, "success", "Member removed."))
}

pub async fn settings_page(State(state): State<AppState>, ctx: AuthCtx, headers: HeaderMap) -> AppResult {
    ctx.require(Role::Admin)?;
    let s = state.repo.settings(&ctx.ws).await?;
    settings_view(&state, &ctx, &headers, &s, None).await
}

async fn settings_view(
    state: &AppState,
    ctx: &AuthCtx,
    headers: &HeaderMap,
    s: &Settings,
    error: Option<String>,
) -> AppResult {
    let health = health_view(state, ctx, &s.health_notify).await?;
    let mut res = ui::page(
        state,
        ctx,
        headers,
        "settings.html",
        "settings",
        context! {
            s => context! {
                brand => &s.brand, has_resend_key => s.resend_api_key.is_some(), has_webhook_secret => s.resend_webhook_secret.is_some(),
                approved_hosts => s.approved_hosts.join("\n"), allow_private_targets => s.allow_private_targets,
                send_quota_per_hour => s.send_quota_per_hour,
            },
            webhook_url => format!("{}/webhooks/resend/{}", state.origin(), ctx.ws.as_str()),
            tls_ca_pem => state.tls_ca_pem.get(),
            tls_ca_fingerprint => state.tls_ca_pem.get().and_then(|p| tls_server::pem_fingerprint(p)),
            error => &error,
            health => health,
        },
    )
    .await?;
    if error.is_some() {
        *res.status_mut() = axum::http::StatusCode::UNPROCESSABLE_ENTITY;
    }
    Ok(res)
}

async fn health_view(state: &AppState, ctx: &AuthCtx, h: &HealthNotify) -> Result<minijinja::Value, AppError> {
    let dests: Vec<Destination> = state.repo.ws_list(&ctx.ws).await?;
    Ok(context! {
        enabled => h.enabled,
        categories => shared_types::health_category::ALL.iter().map(|&(slug, label)| context! {
            slug => slug, label => label, checked => h.categories.iter().any(|c| c == slug),
        }).collect::<Vec<_>>(),
        destinations => dests.iter().map(|d| context! {
            id => &d.id, name => &d.name, enabled => d.enabled, checked => h.destination_ids.contains(&d.id),
        }).collect::<Vec<_>>(),
    })
}

/// `POST /settings/health`: the "Send health notifications" opt-in (manages one rule).
pub async fn health_save(State(state): State<AppState>, f: AuthForm) -> AppResult {
    let ctx = &f.ctx;
    ctx.require(Role::Admin)?;
    let form = &f.form;
    let mut s = state.repo.settings(&ctx.ws).await?;
    let dests: Vec<Destination> = state.repo.ws_list(&ctx.ws).await?;
    let categories: Vec<String> = shared_types::health_category::ALL
        .iter()
        .map(|(slug, _)| (*slug).to_owned())
        .filter(|slug| form.all("health_category").contains(slug))
        .collect();
    let destination_ids: Vec<String> =
        dests.iter().map(|d| d.id.clone()).filter(|id| form.all("health_destination").contains(id)).collect();
    let h = HealthNotify { enabled: form.checked("health_enabled"), categories, destination_ids };
    s.health_notify = h.clone();
    let empty = HeaderMap::new();
    if h.enabled && h.categories.is_empty() {
        return settings_view(&state, ctx, &empty, &s, Some("Choose at least one kind of health notification.".into()))
            .await;
    }
    if h.enabled && h.destination_ids.is_empty() {
        return settings_view(&state, ctx, &empty, &s, Some("Choose where to send health notifications.".into())).await;
    }
    let mut cur = state.repo.settings(&ctx.ws).await?;
    cur.health_notify = h.clone();
    state.repo.put_settings(&ctx.ws, &cur).await?;
    crate::health::apply_managed_rule(&state.repo, &ctx.ws, &h).await?;
    state
        .repo
        .audit(
            &ctx.ws,
            ctx.uid(),
            "settings.health_notify",
            "settings",
            &format!("enabled={} categories={}", h.enabled, h.categories.join("+")),
        )
        .await;
    Ok(redirect_flash(&state, "/settings", "success", "Health notification settings saved."))
}

/// Normalize a host entry: lowercase hostname / IP, optional `:port`; no scheme or path.
pub fn normalize_host(raw: &str) -> Option<String> {
    let h = raw.trim().to_ascii_lowercase();
    if h.is_empty() || h.len() > 253 {
        return None;
    }
    let ok = h.bytes().all(|b| b.is_ascii_alphanumeric() || b".-:[]".contains(&b));
    ok.then_some(h)
}

pub async fn settings_save(State(state): State<AppState>, f: AuthForm) -> AppResult {
    let ctx = &f.ctx;
    ctx.require(Role::Admin)?;
    let form = &f.form;
    let cur = state.repo.settings(&ctx.ws).await?;
    let mut s = cur.clone();
    s.brand = util::truncate(&form.text_or("brand"), 80);
    s.allow_private_targets = form.checked("allow_private_targets");
    let empty = HeaderMap::new();
    if s.brand.is_empty() {
        return settings_view(&state, ctx, &empty, &s, Some("Brand name is required.".into())).await;
    }
    let mut hosts = Vec::new();
    for line in form.text_or("approved_hosts").lines().map(str::trim).filter(|l| !l.is_empty()) {
        match normalize_host(line) {
            Some(h) if !hosts.contains(&h) => hosts.push(h),
            Some(_) => {}
            None => {
                return settings_view(&state, ctx, &empty, &s, Some(format!("\"{line}\" is not a valid host name.")))
                    .await
            }
        }
    }
    if hosts.len() > MAX_APPROVED_HOSTS {
        return settings_view(&state, ctx, &empty, &s, Some(format!("At most {MAX_APPROVED_HOSTS} approved hosts.")))
            .await;
    }
    s.approved_hosts = hosts;
    match form.text_or("send_quota_per_hour").parse::<u32>() {
        Ok(q) if (MIN_QUOTA..=MAX_QUOTA).contains(&q) => s.send_quota_per_hour = q,
        _ => {
            return settings_view(
                &state,
                ctx,
                &empty,
                &s,
                Some(format!("Quota must be between {MIN_QUOTA} and {MAX_QUOTA}.")),
            )
            .await;
        }
    }
    let mut secret_changes = Vec::new();
    if form.checked("clear_resend_key") {
        s.resend_api_key = None;
        secret_changes.push("resend_api_key cleared");
    } else if let Some(k) = form.text("resend_api_key") {
        if k.len() > 256 || k.chars().any(|c| c.is_whitespace() || c.is_control()) {
            return settings_view(&state, ctx, &empty, &s, Some("The Resend API key looks invalid.".into())).await;
        }
        s.resend_api_key = Some(k);
        secret_changes.push("resend_api_key set");
    }
    if form.checked("clear_webhook_secret") {
        s.resend_webhook_secret = None;
        secret_changes.push("resend_webhook_secret cleared");
    } else if let Some(k) = form.text("resend_webhook_secret") {
        if !k.starts_with("whsec_") || k.len() > 256 {
            return settings_view(
                &state,
                ctx,
                &empty,
                &s,
                Some("The webhook signing secret must start with whsec_.".into()),
            )
            .await;
        }
        s.resend_webhook_secret = Some(k);
        secret_changes.push("resend_webhook_secret set");
    }
    state.repo.put_settings(&ctx.ws, &s).await?;
    if !secret_changes.is_empty() {
        state.delivery.resend_cache.invalidate(&ctx.ws);
    }
    state
        .repo
        .audit(
            &ctx.ws,
            ctx.uid(),
            "settings.updated",
            "settings",
            &format!(
                "private_targets={} hosts={} quota={}",
                s.allow_private_targets,
                s.approved_hosts.len(),
                s.send_quota_per_hour
            ),
        )
        .await;
    for c in secret_changes {
        state.repo.audit(&ctx.ws, ctx.uid(), "settings.secret_changed", "settings", c).await;
    }
    Ok(redirect_flash(&state, "/settings", "success", "Settings saved."))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn m(u: &str, r: Role) -> Membership {
        Membership { user_id: u.into(), workspace_id: "w".into(), role: r }
    }

    #[test]
    fn last_admin_protection() {
        let ms = vec![m("a", Role::Admin), m("b", Role::Viewer)];
        assert!(leaves_no_admin(&ms, "a", None));
        assert!(leaves_no_admin(&ms, "a", Some(Role::Operator)));
        assert!(!leaves_no_admin(&ms, "a", Some(Role::Admin)));
        assert!(!leaves_no_admin(&ms, "b", None));
        let ms2 = vec![m("a", Role::Admin), m("b", Role::Admin)];
        assert!(!leaves_no_admin(&ms2, "a", None));
    }

    #[test]
    fn host_normalization() {
        assert_eq!(normalize_host(" NTFY.lan:8080 ").as_deref(), Some("ntfy.lan:8080"));
        assert!(normalize_host("http://x/").is_none());
        assert!(normalize_host("").is_none());
    }
}
