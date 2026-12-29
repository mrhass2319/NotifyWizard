//! BookOrbit: no structured webhooks; polls book requests (read-only).
//!
//! `GET /api/v1/auth/me` validates the key. `GET /api/v1/book-requests` needs
//! the `book_request_access` permission; when the key lacks it (403) the poll
//! still succeeds and reports a warning health check instead.

use serde_json::Value;
use shared_types::{AppKind, HealthCheck, Origin, PollState};

use crate::event::{s, EventCtx};
use crate::health::optional;
use crate::http::Api;
use crate::requests::{book_request_items, diff_requests};
use crate::servarr::common::PollOutput;
use crate::AdapterError;

const REQUESTS: &str = "/api/v1/book-requests";
const WARNING_SOURCE: &str = "book_requests";
const WHAT: &str = "book requests";

pub(crate) async fn poll(api: &Api<'_>, state: &mut PollState) -> Result<PollOutput, AdapterError> {
    let ctx = EventCtx { app: AppKind::BookOrbit, source_id: &api.spec.id, origin: Origin::Poll };
    // Validates the key and reachability.
    let me: Value = api.get("/api/v1/auth/me", &[]).await?;
    let version = s(&me, "version").map(str::to_owned);
    let mut warnings = Vec::new();
    let list = optional(api.get(REQUESTS, &[]).await, &mut warnings, WARNING_SOURCE, WHAT)?;
    let events = match list {
        Some(list) => {
            // Requests never seen before (e.g. permission just granted) are a quiet snapshot.
            let primed = state.primed && state.snapshot.contains_key("requests");
            diff_requests(&ctx, state, primed, book_request_items(&list))
        }
        None => Vec::new(),
    };
    state.primed = true;
    Ok(PollOutput { events, version, warnings })
}

/// Health-side check of the optional requests endpoint (only permission problems are reported).
pub(crate) async fn probe_requests(api: &Api<'_>) -> Result<Vec<HealthCheck>, AdapterError> {
    let mut warnings = Vec::new();
    let _ = optional(api.get(REQUESTS, &[]).await, &mut warnings, WARNING_SOURCE, WHAT);
    Ok(warnings)
}
