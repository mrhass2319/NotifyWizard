//! `/deliveries`: delivery log, detail and replay.

use std::collections::HashMap;

use axum::extract::{Path, Query, State};
use axum::http::HeaderMap;
use minijinja::context;
use minijinja::value::Serde;

use crate::auth::{AuthCtx, AuthForm};
use crate::models::*;
use crate::state::AppState;
use crate::ui::{self, redirect_flash};
use crate::util;
use crate::web::{AppError, AppResult};

pub const MAX_ROWS: usize = 500;

fn last_days(n: i64) -> Vec<String> {
    let now = util::now();
    (0..n).map(|i| util::day_of(now - chrono::Duration::days(i))).collect()
}

pub async fn list(
    State(state): State<AppState>,
    ctx: AuthCtx,
    headers: HeaderMap,
    Query(q): Query<HashMap<String, String>>,
) -> AppResult {
    let days = last_days(14);
    let day = q.get("day").filter(|d| util::is_day(d)).cloned().unwrap_or_else(|| days[0].clone());
    let status = q.get("status").and_then(|s| DeliveryStatus::from_slug(s));
    let mut list = state.repo.deliveries_for_day(&ctx.ws, &day).await?;
    if let Some(s) = status {
        list.retain(|d| d.status == s);
    }
    list.sort_by_key(|a| std::cmp::Reverse(a.created_at));
    let total = list.len();
    list.truncate(MAX_ROWS);
    let dests: Vec<Destination> = state.repo.ws_list(&ctx.ws).await?;
    let mut rows = Vec::with_capacity(list.len());
    for d in &list {
        let ev = state.repo.event(&ctx.ws, &d.event_ref).await?;
        rows.push(context! {
            id => &d.id, day => d.day(), status => d.status.slug(), attempts => d.attempts,
            created_at => Serde(&d.created_at), updated_at => Serde(&d.updated_at), last_error => &d.last_error,
            destination => dests.iter().find(|x| x.id == d.destination_id).map(|x| x.name.clone()).unwrap_or_else(|| "(deleted)".into()),
            title => ev.as_ref().map(|e| e.event.title.clone()).unwrap_or_default(),
            app => ev.as_ref().map(|e| e.event.app.display_name()).unwrap_or_default(),
        });
    }
    ui::page(
        &state,
        &ctx,
        &headers,
        "deliveries.html",
        "deliveries",
        context! {
            rows => rows, day => day, days => days, total => total, truncated => total > MAX_ROWS,
            status => status.map(|s| s.slug()).unwrap_or(""),
            statuses => DeliveryStatus::ALL.iter().map(|s| s.slug()).collect::<Vec<_>>(),
        },
    )
    .await
}

pub async fn detail(
    State(state): State<AppState>,
    ctx: AuthCtx,
    headers: HeaderMap,
    Path((day, id)): Path<(String, String)>,
) -> AppResult {
    if !util::is_day(&day) {
        return Err(AppError::NotFound);
    }
    let (_, d) = state.repo.delivery(&ctx.ws, &day, &id).await?.ok_or(AppError::NotFound)?;
    let ev = state.repo.event(&ctx.ws, &d.event_ref).await?;
    let dest: Option<Destination> = state.repo.ws_get(&ctx.ws, &d.destination_id).await?;
    let rule: Option<Rule> = state.repo.ws_get(&ctx.ws, &d.rule_id).await?;
    let event = ev.map(|e| {
        context! {
            title => e.event.title, summary => e.event.summary, app => e.event.app.display_name(),
            kind => e.event.kind.label(), severity => e.event.severity.slug(), origin => format!("{:?}", e.event.origin),
            occurred_at => Serde(e.event.occurred_at), received_at => Serde(e.received_at), sensitive => e.event.sensitive,
            fields => serde_json::to_string_pretty(&e.event.fields).unwrap_or_default(),
        }
    });
    let events: Vec<_> = d.provider_events.iter().rev().map(|(at, m)| context! { at => Serde(at), msg => m }).collect();
    ui::page(
        &state,
        &ctx,
        &headers,
        "delivery.html",
        "deliveries",
        context! {
            d => context! {
                id => d.id, day => day, status => d.status.slug(), attempts => d.attempts, replays => d.replays,
                next_attempt_at => Serde(d.next_attempt_at), last_error => d.last_error, provider_id => d.provider_id,
                created_at => Serde(d.created_at), updated_at => Serde(d.updated_at), replayable => d.status.replayable(),
            },
            event => event, events => events,
            destination => dest.map(|x| context! { id => x.id, name => x.name, kind => x.kind.kind_slug() }),
            rule => rule.map(|r| context! { id => r.id, name => r.name }),
        },
    )
    .await
}

/// Reset a replayable delivery to a fresh pending attempt.
pub fn reset_for_replay(d: &mut Delivery, now: chrono::DateTime<chrono::Utc>) -> bool {
    if !d.status.replayable() {
        return false;
    }
    d.status = DeliveryStatus::Pending;
    d.attempts = 0;
    d.replays += 1;
    d.next_attempt_at = now;
    d.updated_at = now;
    d.last_error = None;
    d.push_event("replay requested");
    true
}

pub async fn replay(State(state): State<AppState>, Path((day, id)): Path<(String, String)>, f: AuthForm) -> AppResult {
    let ctx = &f.ctx;
    ctx.require(Role::Operator)?;
    if !util::is_day(&day) {
        return Err(AppError::NotFound);
    }
    let mut ok = false;
    let updated = state
        .repo
        .update_delivery(&ctx.ws, &day, &id, |cur| {
            let mut d = cur?;
            ok = reset_for_replay(&mut d, util::now());
            ok.then_some(d)
        })
        .await?;
    let back = format!("/deliveries/{day}/{id}");
    let Some(d) = updated else {
        if state.repo.delivery(&ctx.ws, &day, &id).await?.is_none() {
            return Err(AppError::NotFound);
        }
        return Ok(redirect_flash(&state, &back, "error", "Only failed, dead or unknown deliveries can be replayed."));
    };
    state.repo.put_outbox(&ctx.ws, &d).await?;
    state.repo.audit(&ctx.ws, ctx.uid(), "delivery.replayed", &id, &format!("replay #{}", d.replays)).await;
    Ok(redirect_flash(&state, &back, "success", "Delivery queued for replay."))
}
