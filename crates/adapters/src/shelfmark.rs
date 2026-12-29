//! Shelfmark: no structured webhooks; polls requests and recognises its
//! Apprise notification titles.

use shared_types::{AppKind, EventKind, HealthCheck, Origin, PollState};

use crate::event::{s, EventCtx};
use crate::health::optional;
use crate::http::Api;
use crate::requests::{book_request_items, diff_requests};
use crate::servarr::common::PollOutput;
use crate::AdapterError;

const REQUESTS: &str = "/api/requests";

pub(crate) async fn poll(api: &Api<'_>, state: &mut PollState) -> Result<PollOutput, AdapterError> {
    let ctx = EventCtx { app: AppKind::Shelfmark, source_id: &api.spec.id, origin: Origin::Poll };
    let status = api.get("/api/status", &[]).await?;
    let version = s(&status, "version").map(str::to_owned);
    let mut warnings = Vec::new();
    let list = optional(api.get(REQUESTS, &[]).await, &mut warnings, "requests", "requests")?;
    let events = match list {
        Some(list) => {
            let primed = state.primed && state.snapshot.contains_key("requests");
            diff_requests(&ctx, state, primed, book_request_items(&list))
        }
        None => Vec::new(),
    };
    state.primed = true;
    Ok(PollOutput { events, version, warnings })
}

/// Health-side check of the requests endpoint (only permission problems are reported).
pub(crate) async fn probe_requests(api: &Api<'_>) -> Result<Vec<HealthCheck>, AdapterError> {
    let mut warnings = Vec::new();
    let _ = optional(api.get(REQUESTS, &[]).await, &mut warnings, "requests", "requests");
    Ok(warnings)
}

/// Recognise Shelfmark request/download notifications by their wording.
pub(crate) fn classify(title: &str, body: &str) -> Option<EventKind> {
    let t = format!("{title} {body}").to_ascii_lowercase();
    let has = |w: &str| t.contains(w);
    if has("request") {
        if has("approved") {
            return Some(EventKind::RequestApproved);
        }
        if has("denied") || has("declined") || has("rejected") {
            return Some(EventKind::RequestDeclined);
        }
        if has("new request") || has("submitted") || has("requested") || has("created") {
            return Some(EventKind::RequestCreated);
        }
    }
    if has("download") {
        if has("failed") || has("error") {
            return Some(EventKind::RequestFailed);
        }
        if has("complete") || has("finished") || has("ready") {
            return Some(EventKind::RequestAvailable);
        }
    }
    None
}
