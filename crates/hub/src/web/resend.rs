//! `/resend`: Resend account overview (domains, inboxes, segments, topics,
//! webhook registration, delivery stats) and shared picker data for forms.

use std::collections::HashMap;

use axum::extract::{Query, State};
use axum::http::HeaderMap;
use minijinja::{context, Value};
use secrecy::ExposeSecret;
use shared_types::HealthLevel;

use crate::auth::{AuthCtx, AuthForm};
use crate::models::*;
use crate::resend_api::{self, Account};
use crate::state::AppState;
use crate::ui::{self, redirect_flash};
use crate::util;
use crate::web::AppResult;

pub const RESTRICTED_HINT: &str = "This Resend API key is sending-only, so senders, segments and topics cannot be listed. Enter them manually, or save a full-access key in Settings to enable the pickers.";

fn level_slug(l: HealthLevel) -> &'static str {
    match l {
        HealthLevel::Ok => "ok",
        HealthLevel::Notice => "info",
        HealthLevel::Warning => "warn",
        HealthLevel::Error => "error",
    }
}

/// Health items as template rows.
pub fn health_rows(items: &[shared_types::HealthCheck]) -> Vec<Value> {
    items
        .iter()
        .map(|h| context! { level => level_slug(h.level), message => &h.message, wiki => &h.wiki_url })
        .collect()
}

fn segment_label(acc: &Account, s: &resend_client::Segment) -> String {
    match acc.segment_counts.get(&s.id) {
        Some((_, Some(subs))) => format!("{} ({subs} subscribed)", s.name),
        Some((Some(all), None)) => format!("{} ({all} contacts)", s.name),
        _ => s.name.clone(),
    }
}

/// Picker data for the destination / newsletter forms. Lists are empty when
/// the API is unusable; `hint` then explains the manual fallback.
pub fn picker_context(acc: Option<&Account>, has_key: bool) -> Value {
    let hint = match acc {
        None if !has_key => {
            Some("Save a Resend API key in Settings to pick senders, segments and topics from your account.".to_owned())
        }
        None => None,
        Some(a) if a.restricted => Some(RESTRICTED_HINT.to_owned()),
        Some(a) => {
            a.error.as_ref().map(|e| format!("Could not load your Resend account ({e}). Enter values manually."))
        }
    };
    let Some(acc) = acc.filter(|a| a.usable()) else {
        let empty: Vec<Value> = Vec::new();
        let ids: Vec<String> = Vec::new();
        return context! {
            usable => false, hint => hint, segments => empty.clone(), segment_ids => ids.clone(),
            topics => empty.clone(), topic_ids => ids.clone(), inboxes => empty.clone(), inbox_emails => ids, domains => empty,
        };
    };
    let segments: Vec<Value> = acc
        .segments
        .iter()
        .flatten()
        .map(|s| context! { id => &s.id, name => &s.name, label => segment_label(acc, s) })
        .collect();
    let segment_ids: Vec<String> = acc.segments.iter().flatten().map(|s| s.id.clone()).collect();
    let topics: Vec<Value> = acc.topics.iter().flatten().map(|t| context! { id => &t.id, name => &t.name }).collect();
    let topic_ids: Vec<String> = acc.topics.iter().flatten().map(|t| t.id.clone()).collect();
    let inboxes: Vec<Value> = acc
        .inboxes
        .iter()
        .flatten()
        .map(|i| context! { id => &i.id, sender => i.sender(), email => &i.email_address })
        .collect();
    let inbox_emails: Vec<String> = acc.inboxes.iter().flatten().map(|i| i.email_address.clone()).collect();
    let domains: Vec<Value> = acc.verified_domains().iter().map(|d| context! { name => &d.name }).collect();
    context! {
        usable => true, hint => hint, segments => segments, segment_ids => segment_ids, topics => topics,
        topic_ids => topic_ids, inboxes => inboxes, inbox_emails => inbox_emails, domains => domains,
    }
}

pub async fn overview(
    State(state): State<AppState>,
    ctx: AuthCtx,
    headers: HeaderMap,
    Query(q): Query<HashMap<String, String>>,
) -> AppResult {
    ctx.require(Role::Operator)?;
    if q.contains_key("refresh") {
        state.delivery.resend_cache.invalidate(&ctx.ws);
    }
    let settings = state.repo.settings(&ctx.ws).await?;
    let origin = state.origin();
    let dests: Vec<Destination> = state.repo.ws_list(&ctx.ws).await?;
    let acc = resend_api::account(&state.delivery, &ctx.ws, &settings).await;
    let health = resend_api::evaluate_health(&settings, acc.as_deref(), &dests, &origin, &ctx.ws);
    let activity = match acc.as_deref() {
        Some(a) if a.usable() => resend_api::activity(&state.delivery, &ctx.ws, &settings).await,
        _ => None,
    };
    let webhook_url = resend_api::webhook_url(&origin, &ctx.ws);
    let account = acc.as_deref().map(|a| {
        let hub_hook = resend_api::hub_webhook(a, &origin, &ctx.ws).map(|w| w.id.clone());
        let domains: Vec<_> = a
            .domains
            .iter()
            .flatten()
            .map(|d| {
                context! {
                    name => &d.name, status => &d.status, region => &d.region, verified => d.is_verified(),
                    sending => d.capabilities.as_ref().and_then(|c| c.sending.clone()),
                    receiving => d.capabilities.as_ref().and_then(|c| c.receiving.clone()),
                }
            })
            .collect();
        let inboxes: Vec<_> = a
            .inboxes
            .iter()
            .flatten()
            .map(|i| context! { name => &i.name, sender => i.sender() })
            .collect();
        let segments: Vec<_> = a
            .segments
            .iter()
            .flatten()
            .map(|s| {
                let (all, subs) = a.segment_counts.get(&s.id).copied().unwrap_or((None, None));
                context! { id => &s.id, name => &s.name, all => all, subscribers => subs }
            })
            .collect();
        let topics: Vec<_> = a
            .topics
            .iter()
            .flatten()
            .map(|t| {
                context! { id => &t.id, name => &t.name, description => &t.description, default => &t.default_subscription }
            })
            .collect();
        let webhooks: Vec<_> = a
            .webhooks
            .iter()
            .flatten()
            .map(|w| {
                context! {
                    endpoint => &w.endpoint, status => w.status.as_deref().unwrap_or("enabled"),
                    events => w.events.join(", "), is_hub => hub_hook.as_deref() == Some(w.id.as_str()),
                }
            })
            .collect();
        let metrics: Vec<_> = a
            .metrics
            .iter()
            .flat_map(|m| m.totals.iter())
            .map(|(k, v)| {
                let value = if k.ends_with("_rate") { format!("{v:.2}%") } else { format!("{v:.0}") };
                context! { name => k.replace('_', " "), value => value }
            })
            .collect();
        context! {
            usable => a.usable(), restricted => a.restricted, error => &a.error,
            domains => domains, domains_loaded => a.domains.is_some(),
            inboxes => inboxes, inboxes_loaded => a.inboxes.is_some(),
            segments => segments, segments_loaded => a.segments.is_some(),
            topics => topics, topics_loaded => a.topics.is_some(),
            webhooks => webhooks, webhooks_loaded => a.webhooks.is_some(), hub_webhook => hub_hook.is_some(),
            metrics => metrics,
        }
    });
    let activity = activity.map(|act| {
        let emails: Vec<_> = act
            .emails
            .iter()
            .flatten()
            .map(|e| {
                context! {
                    to => e.to.join(", "), subject => &e.subject, status => e.last_event.as_deref().unwrap_or("unknown"),
                    created_at => &e.created_at,
                }
            })
            .collect();
        let broadcasts: Vec<_> = act
            .broadcasts
            .iter()
            .flatten()
            .map(|b| {
                context! { name => &b.name, status => b.status.as_deref().unwrap_or("unknown"), sent_at => &b.sent_at, created_at => &b.created_at }
            })
            .collect();
        context! { emails => emails, broadcasts => broadcasts, suppressions => act.suppressions }
    });
    let lists: Vec<RecipientList> = state.repo.ws_list(&ctx.ws).await?;
    ui::page(
        &state,
        &ctx,
        &headers,
        "resend.html",
        "destinations",
        context! {
            has_key => settings.resend_api_key.is_some(), account => account, activity => activity,
            health => health_rows(&health), webhook_url => webhook_url, secret_stored => settings.resend_webhook_secret.is_some(),
            https_origin => origin.starts_with("https://"), restricted_hint => RESTRICTED_HINT, recipient_lists => lists.len(),
        },
    )
    .await
}

/// Register (or adopt) the Resend webhook pointing at this hub and store its
/// signing secret (encrypted, as `resend_webhook_secret`).
pub async fn register_webhook(State(state): State<AppState>, f: AuthForm) -> AppResult {
    let ctx = &f.ctx;
    ctx.require(Role::Admin)?;
    let fail = |msg: &str| Ok(redirect_flash(&state, "/resend", "error", msg));
    let mut settings = state.repo.settings(&ctx.ws).await?;
    let origin = state.origin();
    if !origin.starts_with("https://") {
        return fail("Resend only delivers webhooks to https URLs: set NOTIFYWIZARD_PUBLIC_URL to an https address.");
    }
    let Some(client) = resend_api::client(&state.delivery, &settings) else {
        return fail("Save a Resend API key in Settings first.");
    };
    let url = resend_api::webhook_url(&origin, &ctx.ws);
    let explain = |e: &resend_client::ResendError| {
        if e.is_restricted_key() {
            "Registering a webhook needs a full-access Resend API key. Add the webhook in the Resend dashboard and paste its signing secret in Settings instead.".to_owned()
        } else {
            format!("Could not register the webhook: {}.", resend_api::describe_error(e))
        }
    };
    let existing = match client.list_webhooks().await {
        Ok(hooks) => hooks.into_iter().find(|w| w.endpoint.trim_end_matches('/') == url),
        Err(e) => return fail(&explain(&e)),
    };
    let (secret, adopted) = match existing {
        Some(w) => (client.get_webhook_secret(&w.id).await, true),
        None => (client.create_webhook(&url, resend_api::WEBHOOK_EVENTS).await, false),
    };
    let secret = match secret {
        Ok(s) => s,
        Err(e) => return fail(&explain(&e)),
    };
    settings.resend_webhook_secret = Some(secret.signing_secret.expose_secret().to_owned());
    state.repo.put_settings(&ctx.ws, &settings).await?;
    let detail = if adopted {
        "resend_webhook_secret set (existing webhook)"
    } else {
        "resend_webhook_secret set (webhook registered)"
    };
    state.repo.audit(&ctx.ws, ctx.uid(), "settings.secret_changed", "settings", detail).await;
    state.delivery.resend_cache.invalidate(&ctx.ws);
    let msg = if adopted {
        "Found the existing Resend webhook for this hub and stored its signing secret."
    } else {
        "Registered the Resend webhook and stored its signing secret."
    };
    Ok(redirect_flash(&state, "/resend", "success", msg))
}

/// Short summary of a Resend destination's recipients for lists.
pub fn recipients_summary(to: &[String], r: &ResendRecipients, lists: &[RecipientList]) -> String {
    match r {
        ResendRecipients::Manual => to.join(", "),
        ResendRecipients::List { list_id } => match lists.iter().find(|l| &l.id == list_id) {
            Some(l) => format!("List \"{}\" ({} recipients)", l.name, l.emails.len()),
            None => "List (deleted)".into(),
        },
        ResendRecipients::Segment { segment_id, topic_id } => {
            let mut s = format!("Resend segment {}", util::truncate(segment_id, 64));
            if let Some(t) = topic_id {
                s.push_str(&format!(" · topic {}", util::truncate(t, 64)));
            }
            s
        }
    }
}
