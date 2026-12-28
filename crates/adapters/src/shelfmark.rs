//! Shelfmark: no structured webhooks; polls requests and recognises its
//! Apprise notification titles.

use shared_types::{AppKind, EventKind, Origin, PollState};

use crate::event::{s, EventCtx};
use crate::http::Api;
use crate::requests::{book_request_items, diff_requests};
use crate::servarr::common::PollOutput;
use crate::AdapterError;

pub(crate) async fn poll(api: &Api<'_>, state: &mut PollState) -> Result<PollOutput, AdapterError> {
    let ctx = EventCtx { app: AppKind::Shelfmark, source_id: &api.spec.id, origin: Origin::Poll };
    let status = api.get("/api/status", &[]).await?;
    let version = s(&status, "version").map(str::to_owned);
    let list = api.get("/api/requests", &[]).await?;
    let events = diff_requests(&ctx, state, state.primed, book_request_items(&list));
    state.primed = true;
    Ok(PollOutput { events, version })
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
