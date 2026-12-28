//! `POST /webhooks/resend/{ws_id}`: Svix-signed delivery status callbacks.

use axum::body::Bytes;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};

use crate::models::*;
use crate::repo::{self, WorkspaceId};
use crate::state::AppState;
use crate::util;

pub const TOLERANCE_SECS: i64 = 300;

/// What a Resend event type means for a delivery.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Effect {
    Delivered,
    Failed,
    RecordOnly,
}

pub fn effect_of(event_type: &str) -> Effect {
    match event_type {
        "email.delivered" => Effect::Delivered,
        "email.bounced" | "email.failed" | "email.complained" | "email.suppressed" => Effect::Failed,
        _ => Effect::RecordOnly,
    }
}

/// Apply a provider event to a delivery (pure).
pub fn apply_provider_event(d: &mut Delivery, event_type: &str, now: chrono::DateTime<chrono::Utc>) {
    d.push_event(event_type.to_owned());
    d.updated_at = now;
    match effect_of(event_type) {
        Effect::Delivered => {
            // A later failure (e.g. complaint) still wins over delivered, never the reverse.
            if d.status != DeliveryStatus::Failed {
                d.status = DeliveryStatus::Delivered;
            }
        }
        Effect::Failed => {
            d.status = DeliveryStatus::Failed;
            d.last_error = Some(format!("provider reported {event_type}"));
        }
        Effect::RecordOnly => {}
    }
}

fn plain(status: StatusCode, msg: &'static str) -> Response {
    (status, msg).into_response()
}

pub async fn resend_webhook(
    State(state): State<AppState>,
    Path(ws_id): Path<String>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    match handle(&state, &ws_id, &headers, &body).await {
        Ok(r) => r,
        Err(e) => {
            tracing::error!(error = %format!("{e:#}"), "resend webhook error");
            plain(StatusCode::INTERNAL_SERVER_ERROR, "error")
        }
    }
}

async fn handle(state: &AppState, ws_id: &str, headers: &HeaderMap, body: &[u8]) -> anyhow::Result<Response> {
    if !repo::valid_id(ws_id) || state.repo.workspace(ws_id).await?.is_none() {
        return Ok(plain(StatusCode::NOT_FOUND, "not found"));
    }
    // Workspace scope is authorized by the signature check below.
    let ws = WorkspaceId::authorized(ws_id);
    let settings = state.repo.settings(&ws).await?;
    let Some(secret) = settings.resend_webhook_secret else {
        return Ok(plain(StatusCode::NOT_FOUND, "not found"));
    };
    let h = |n: &str| headers.get(n).and_then(|v| v.to_str().ok());
    let ev = match resend_client::verify_webhook(
        &secret,
        h("svix-id"),
        h("svix-timestamp"),
        h("svix-signature"),
        body,
        util::now().timestamp(),
        TOLERANCE_SECS,
    ) {
        Ok(ev) => ev,
        Err(e) => {
            tracing::warn!(ws = ws_id, error = %e, "rejected resend webhook");
            return Ok(plain(StatusCode::UNAUTHORIZED, "invalid signature"));
        }
    };
    let seen_key = util::sha256_hex(format!("{ws_id}|{}", ev.message_id));
    match state.repo.put_if(repo::SVIX_SEEN, &seen_key, None, &SvixSeen { at: util::now() }).await {
        Ok(_) => {}
        Err(objstore::StoreError::Conflict { .. }) => return Ok(plain(StatusCode::OK, "duplicate")),
        Err(e) => return Err(e.into()),
    }
    let Some(email_id) = ev.email_id.filter(|i| !i.is_empty() && i.len() <= 200) else {
        return Ok(plain(StatusCode::OK, "ignored"));
    };
    let Some(idx) = state.repo.provider_index(&ws, &email_id).await? else {
        return Ok(plain(StatusCode::OK, "unknown email"));
    };
    let now = util::now();
    let event_type = util::truncate(&ev.event_type, 64);
    state
        .repo
        .update_delivery(&ws, &idx.day, &idx.delivery_id, |cur| {
            let mut d = cur?;
            apply_provider_event(&mut d, &event_type, now);
            Some(d)
        })
        .await?;
    Ok(plain(StatusCode::OK, "ok"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn event_mapping() {
        assert_eq!(effect_of("email.delivered"), Effect::Delivered);
        for t in ["email.bounced", "email.failed", "email.complained", "email.suppressed"] {
            assert_eq!(effect_of(t), Effect::Failed);
        }
        assert_eq!(effect_of("email.delivery_delayed"), Effect::RecordOnly);
    }
}
