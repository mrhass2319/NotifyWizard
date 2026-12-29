//! `/recipient-lists`: app-defined email recipient lists for Resend destinations.

use axum::extract::{Path, State};
use axum::http::HeaderMap;
use minijinja::context;

use crate::auth::{AuthCtx, AuthForm};
use crate::models::*;
use crate::state::AppState;
use crate::ui::{self, redirect_flash};
use crate::util;
use crate::web::{AppError, AppResult};

pub const MAX_NAME: usize = 100;

/// Parse a list of addresses (newline, comma or semicolon separated):
/// normalized, deduplicated, 1..=[`MAX_RECIPIENT_LIST_SIZE`].
pub fn parse_list_emails(raw: &str) -> Result<Vec<String>, String> {
    let mut out: Vec<String> = Vec::new();
    for part in raw.split([',', '\n', ';']).map(str::trim).filter(|s| !s.is_empty()) {
        let e = util::normalize_email(part)
            .ok_or_else(|| format!("\"{}\" is not a valid email address.", util::truncate(part, 80)))?;
        out.push(e);
    }
    out.sort();
    out.dedup();
    if out.is_empty() {
        return Err("Enter at least one email address.".into());
    }
    if out.len() > MAX_RECIPIENT_LIST_SIZE {
        return Err(format!("A list can hold at most {MAX_RECIPIENT_LIST_SIZE} addresses."));
    }
    Ok(out)
}

fn users_of(dests: &[Destination], list_id: &str) -> Vec<String> {
    dests
        .iter()
        .filter(|d| {
            matches!(&d.kind, DestinationKind::Resend { recipients: ResendRecipients::List { list_id: l }, .. } if l == list_id)
        })
        .map(|d| d.name.clone())
        .collect()
}

pub async fn list(State(state): State<AppState>, ctx: AuthCtx, headers: HeaderMap) -> AppResult {
    let mut lists: Vec<RecipientList> = state.repo.ws_list(&ctx.ws).await?;
    lists.sort_by_key(|l| l.name.to_lowercase());
    let dests: Vec<Destination> = state.repo.ws_list(&ctx.ws).await?;
    let rows: Vec<_> = lists
        .iter()
        .map(|l| context! { id => &l.id, name => &l.name, count => l.emails.len(), used_by => users_of(&dests, &l.id), updated_at => l.updated_at.format("%Y-%m-%d %H:%M").to_string() })
        .collect();
    ui::page(
        &state,
        &ctx,
        &headers,
        "recipient_lists.html",
        "destinations",
        context! { lists => rows, max => MAX_RECIPIENT_LIST_SIZE },
    )
    .await
}

async fn form_page(
    state: &AppState,
    ctx: &AuthCtx,
    id: Option<&str>,
    name: &str,
    emails: &str,
    used_by: Vec<String>,
    error: Option<String>,
) -> AppResult {
    let mut res = ui::page(
        state,
        ctx,
        &HeaderMap::new(),
        "recipient_list_form.html",
        "destinations",
        context! { l => context! { id => id, name => name, emails => emails, used_by => used_by }, error => &error, max => MAX_RECIPIENT_LIST_SIZE },
    )
    .await?;
    if error.is_some() {
        *res.status_mut() = axum::http::StatusCode::UNPROCESSABLE_ENTITY;
    }
    Ok(res)
}

pub async fn new_form(State(state): State<AppState>, ctx: AuthCtx) -> AppResult {
    ctx.require(Role::Operator)?;
    form_page(&state, &ctx, None, "", "", Vec::new(), None).await
}

pub async fn edit(State(state): State<AppState>, ctx: AuthCtx, Path(id): Path<String>) -> AppResult {
    let l: RecipientList = state.repo.ws_get(&ctx.ws, &id).await?.ok_or(AppError::NotFound)?;
    let dests: Vec<Destination> = state.repo.ws_list(&ctx.ws).await?;
    form_page(&state, &ctx, Some(&l.id), &l.name, &l.emails.join("\n"), users_of(&dests, &l.id), None).await
}

async fn save(state: &AppState, f: &AuthForm, existing: Option<RecipientList>) -> AppResult {
    let ctx = &f.ctx;
    let name = util::truncate(&f.form.text_or("name"), MAX_NAME);
    let raw = f.form.text_or("emails");
    let id = existing.as_ref().map(|l| l.id.clone());
    macro_rules! fail {
        ($msg:expr) => {
            return form_page(state, ctx, id.as_deref(), &name, &raw, Vec::new(), Some($msg)).await
        };
    }
    if name.trim().is_empty() {
        fail!("Name is required.".to_owned());
    }
    let emails = match parse_list_emails(&raw) {
        Ok(e) => e,
        Err(e) => fail!(e),
    };
    let now = util::now();
    let l = RecipientList {
        id: existing.as_ref().map(|l| l.id.clone()).unwrap_or_else(util::new_id),
        name: name.trim().to_owned(),
        emails,
        created_at: existing.as_ref().map(|l| l.created_at).unwrap_or(now),
        updated_at: now,
    };
    state.repo.ws_put(&ctx.ws, &l.id, &l).await?;
    let action = if existing.is_some() { "recipient_list.updated" } else { "recipient_list.created" };
    state.repo.audit(&ctx.ws, ctx.uid(), action, &l.name, &format!("{} addresses", l.emails.len())).await;
    Ok(redirect_flash(state, "/recipient-lists", "success", &format!("Recipient list \"{}\" saved.", l.name)))
}

pub async fn create(State(state): State<AppState>, f: AuthForm) -> AppResult {
    f.ctx.require(Role::Operator)?;
    save(&state, &f, None).await
}

pub async fn update(State(state): State<AppState>, Path(id): Path<String>, f: AuthForm) -> AppResult {
    f.ctx.require(Role::Operator)?;
    let l: RecipientList = state.repo.ws_get(&f.ctx.ws, &id).await?.ok_or(AppError::NotFound)?;
    save(&state, &f, Some(l)).await
}

pub async fn delete(State(state): State<AppState>, Path(id): Path<String>, f: AuthForm) -> AppResult {
    let ctx = &f.ctx;
    ctx.require(Role::Operator)?;
    let l: RecipientList = state.repo.ws_get(&ctx.ws, &id).await?.ok_or(AppError::NotFound)?;
    let dests: Vec<Destination> = state.repo.ws_list(&ctx.ws).await?;
    let used = users_of(&dests, &id);
    if !used.is_empty() {
        let msg = format!("\"{}\" is used by destination(s): {}. Change them first.", l.name, used.join(", "));
        return Ok(redirect_flash(&state, &format!("/recipient-lists/{id}"), "error", &msg));
    }
    state.repo.ws_delete::<RecipientList>(&ctx.ws, &id).await?;
    state.repo.audit(&ctx.ws, ctx.uid(), "recipient_list.deleted", &l.name, &id).await;
    Ok(redirect_flash(&state, "/recipient-lists", "success", &format!("Recipient list \"{}\" deleted.", l.name)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn list_parsing() {
        assert_eq!(parse_list_emails("b@x.io\nA@x.io; a@x.io").unwrap(), vec!["a@x.io", "b@x.io"]);
        assert!(parse_list_emails(" \n").is_err());
        assert!(parse_list_emails("ok@x.io, nope").unwrap_err().contains("nope"));
        let many: String = (0..=MAX_RECIPIENT_LIST_SIZE).map(|i| format!("u{i}@x.io\n")).collect();
        assert!(parse_list_emails(&many).is_err());
        let exact: String = (0..MAX_RECIPIENT_LIST_SIZE).map(|i| format!("u{i}@x.io\n")).collect();
        assert_eq!(parse_list_emails(&exact).unwrap().len(), MAX_RECIPIENT_LIST_SIZE);
    }
}
