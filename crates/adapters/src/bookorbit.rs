//! BookOrbit: no structured webhooks; polls book requests (read-only).

use serde_json::Value;
use shared_types::{AppKind, Origin, PollState};

use crate::event::{s, EventCtx};
use crate::http::Api;
use crate::requests::{book_request_items, diff_requests};
use crate::servarr::common::PollOutput;
use crate::AdapterError;

pub(crate) async fn poll(api: &Api<'_>, state: &mut PollState) -> Result<PollOutput, AdapterError> {
    let ctx = EventCtx { app: AppKind::BookOrbit, source_id: &api.spec.id, origin: Origin::Poll };
    // Validates the key and reachability.
    let me: Value = api.get("/api/v1/auth/me", &[]).await?;
    let version = s(&me, "version").map(str::to_owned);
    let list = api.get("/api/v1/book-requests", &[]).await?;
    let events = diff_requests(&ctx, state, state.primed, book_request_items(&list));
    state.primed = true;
    Ok(PollOutput { events, version })
}
