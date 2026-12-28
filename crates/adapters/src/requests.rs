//! Generic request-status diffing used by Seerr, Ombi, BookOrbit and Shelfmark.

use chrono::Utc;
use serde_json::{json, Value};
use shared_types::{EventKind, NormalizedEvent, PollState};

use crate::event::{put, EventCtx, Fields};

/// Max request ids remembered per source.
const SNAPSHOT_MAX: usize = 1000;

pub(crate) struct RequestItem {
    /// Stable key fragment, e.g. `movie:12`.
    pub id: String,
    /// Normalised status (one of the `Status` names below or anything else).
    pub status: ReqStatus,
    pub title: String,
    pub fields: Fields,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ReqStatus {
    Pending,
    Approved,
    Declined,
    Available,
    Failed,
    Other,
}

impl ReqStatus {
    fn token(self) -> &'static str {
        match self {
            ReqStatus::Pending => "pending",
            ReqStatus::Approved => "approved",
            ReqStatus::Declined => "declined",
            ReqStatus::Available => "available",
            ReqStatus::Failed => "failed",
            ReqStatus::Other => "other",
        }
    }

    fn kind(self) -> Option<EventKind> {
        Some(match self {
            ReqStatus::Pending => EventKind::RequestCreated,
            ReqStatus::Approved => EventKind::RequestApproved,
            ReqStatus::Declined => EventKind::RequestDeclined,
            ReqStatus::Available => EventKind::RequestAvailable,
            ReqStatus::Failed => EventKind::RequestFailed,
            ReqStatus::Other => return None,
        })
    }

    /// Map free-form status words used by book apps.
    pub fn from_word(word: &str) -> Self {
        match word.trim().to_ascii_lowercase().replace([' ', '-'], "_").as_str() {
            "pending" | "requested" | "new" | "submitted" | "open" | "pending_approval" | "awaiting_approval" => {
                ReqStatus::Pending
            }
            "approved" | "accepted" | "queued" => ReqStatus::Approved,
            "declined" | "denied" | "rejected" | "cancelled" | "canceled" => ReqStatus::Declined,
            "available" | "completed" | "complete" | "fulfilled" | "downloaded" | "done" | "imported" => {
                ReqStatus::Available
            }
            "failed" | "error" | "errored" => ReqStatus::Failed,
            _ => ReqStatus::Other,
        }
    }
}

/// Dedup suffix shared by webhook and poll paths: `request:{id}:{kind}`.
pub(crate) fn request_key(id: &str, kind: EventKind) -> String {
    format!("request:{id}:{}", kind.slug())
}

pub(crate) fn summary_for(kind: EventKind) -> &'static str {
    match kind {
        EventKind::RequestCreated => "New request",
        EventKind::RequestApproved => "Request approved",
        EventKind::RequestDeclined => "Request declined",
        EventKind::RequestAvailable => "Now available",
        EventKind::RequestFailed => "Request failed",
        EventKind::IssueReported => "Issue reported",
        EventKind::IssueResolved => "Issue resolved",
        _ => "Request updated",
    }
}

pub(crate) fn diff_requests(
    ctx: &EventCtx<'_>,
    state: &mut PollState,
    primed: bool,
    items: Vec<RequestItem>,
) -> Vec<NormalizedEvent> {
    let mut snap = state.snapshot.get("requests").and_then(Value::as_object).cloned().unwrap_or_default();
    let mut out = Vec::new();
    let now = Utc::now();
    for item in items {
        let prev = snap.get(&item.id).and_then(Value::as_str).map(str::to_owned);
        let cur = item.status.token();
        if prev.as_deref() != Some(cur) && primed {
            if let Some(kind) = item.status.kind() {
                // A request already past "pending" when first seen still reports its current state.
                let mut fields = item.fields;
                put(&mut fields, "status", Some(cur));
                let key = request_key(&item.id, kind);
                let full = crate::event::dedup_key(ctx.source_id, ctx.app, &key);
                if !state.recent_keys.contains(&full) {
                    out.push(ctx.event(kind, &key, now, item.title, summary_for(kind), fields));
                }
            }
        }
        snap.insert(item.id, json!(cur));
    }
    while snap.len() > SNAPSHOT_MAX {
        let Some(k) = snap.keys().next().cloned() else { break };
        snap.remove(&k);
    }
    state.snapshot.insert("requests".into(), Value::Object(snap));
    out
}

/// Tolerant parsing of book-request lists (`[{id, status, title|book.title, user}]`).
pub(crate) fn book_request_items(list: &Value) -> Vec<RequestItem> {
    use crate::event::{as_list, id_str, s};
    let mut out = Vec::new();
    for r in as_list(list) {
        let Some(id) = id_str(r, "id") else { continue };
        let status = s(r, "status").or_else(|| s(r, "state")).map(ReqStatus::from_word).unwrap_or(ReqStatus::Other);
        let title = s(r, "title")
            .or_else(|| s(r, "book.title"))
            .or_else(|| s(r, "bookTitle"))
            .unwrap_or("Book request")
            .to_owned();
        let mut fields = Fields::new();
        put(&mut fields, "title", Some(title.clone()));
        put(&mut fields, "media_type", Some("book"));
        put(
            &mut fields,
            "author",
            s(r, "author").or_else(|| s(r, "book.author")).or_else(|| s(r, "authorName")).map(str::to_owned),
        );
        let user = s(r, "requestedBy.username")
            .or_else(|| s(r, "user.username"))
            .or_else(|| s(r, "username"))
            .or_else(|| s(r, "requestedBy").filter(|u| !u.contains('@')));
        put(&mut fields, "request_user", user.map(str::to_owned));
        out.push(RequestItem { id, status, title, fields });
    }
    out
}
