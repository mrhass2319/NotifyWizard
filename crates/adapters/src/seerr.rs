//! Seerr (Overseerr / Jellyseerr): default JSON webhook and request polling.

use chrono::Utc;
use serde_json::Value;
use shared_types::{AppKind, EventKind, NormalizedEvent, Origin, PollState};

use crate::event::{
    as_list, at, i64_at, id_str, minute_bucket, put, s, safe_https_url, short_hash, unique_suffix, EventCtx, Fields,
};
use crate::http::Api;
use crate::requests::{diff_requests, request_key, summary_for, ReqStatus, RequestItem};
use crate::servarr::common::PollOutput;
use crate::AdapterError;

fn media_type(raw: Option<&str>) -> Option<&'static str> {
    match raw?.to_ascii_lowercase().as_str() {
        "movie" => Some("movie"),
        "tv" | "series" => Some("tv"),
        _ => None,
    }
}

pub(crate) fn parse_webhook(source_id: &str, v: &Value) -> Result<Vec<NormalizedEvent>, AdapterError> {
    let nt = s(v, "notification_type").ok_or_else(|| AdapterError::Malformed("missing notification_type".into()))?;
    let ctx = EventCtx { app: AppKind::Seerr, source_id, origin: Origin::Webhook };
    let now = Utc::now();
    let kind = match nt {
        "MEDIA_PENDING" => EventKind::RequestCreated,
        "MEDIA_APPROVED" | "MEDIA_AUTO_APPROVED" => EventKind::RequestApproved,
        "MEDIA_DECLINED" => EventKind::RequestDeclined,
        "MEDIA_AVAILABLE" => EventKind::RequestAvailable,
        "MEDIA_FAILED" => EventKind::RequestFailed,
        "ISSUE_CREATED" | "ISSUE_COMMENT" => EventKind::IssueReported,
        "ISSUE_RESOLVED" => EventKind::IssueResolved,
        "TEST_NOTIFICATION" => EventKind::Test,
        _ => return Ok(Vec::new()),
    };
    let title = s(v, "subject").unwrap_or("Seerr").to_owned();
    let mut fields = Fields::new();
    put(&mut fields, "title", Some(title.clone()));
    put(&mut fields, "media_type", media_type(s(v, "media.media_type")));
    put(&mut fields, "poster_url", s(v, "image").and_then(safe_https_url));
    let key = match kind {
        EventKind::Test => format!("test:{}", unique_suffix()),
        EventKind::IssueReported | EventKind::IssueResolved => {
            put(&mut fields, "request_user", s(v, "issue.reportedBy_username").map(str::to_owned));
            put(&mut fields, "issue_type", s(v, "issue.issue_type").map(str::to_owned));
            let issue = id_str(v, "issue.issue_id").unwrap_or_else(|| short_hash(&title));
            if nt == "ISSUE_COMMENT" {
                let c = s(v, "comment.comment_message").unwrap_or_default();
                format!("issue:{issue}:comment:{}", short_hash(&format!("{c}{}", minute_bucket(now))))
            } else {
                format!("issue:{issue}:{}", kind.slug())
            }
        }
        _ => {
            put(&mut fields, "request_user", s(v, "request.requestedBy_username").map(str::to_owned));
            let id = id_str(v, "request.request_id").unwrap_or_else(|| short_hash(&title));
            request_key(&id, kind)
        }
    };
    let summary = match kind {
        EventKind::Test => "Webhook connection test succeeded".to_owned(),
        _ => s(v, "event").map(str::to_owned).unwrap_or_else(|| summary_for(kind).to_owned()),
    };
    Ok(vec![ctx.event(kind, &key, now, title, summary, fields)])
}

/// Seerr request status: 1 pending, 2 approved, 3 declined, 4 failed, 5 completed.
/// Media status 5 = available.
fn status_of(r: &Value) -> ReqStatus {
    if i64_at(r, "media.status") == Some(5) {
        return ReqStatus::Available;
    }
    match i64_at(r, "status") {
        Some(1) => ReqStatus::Pending,
        Some(2) => ReqStatus::Approved,
        Some(3) => ReqStatus::Declined,
        Some(4) => ReqStatus::Failed,
        Some(5) => ReqStatus::Available,
        _ => ReqStatus::Other,
    }
}

pub(crate) async fn poll(api: &Api<'_>, state: &mut PollState) -> Result<PollOutput, AdapterError> {
    let ctx = EventCtx { app: AppKind::Seerr, source_id: &api.spec.id, origin: Origin::Poll };
    let status = api.get("/api/v1/status", &[]).await?;
    let version = s(&status, "version").map(str::to_owned);
    let list = api.get("/api/v1/request", &[("take", "50"), ("sort", "modified")]).await?;
    let mut items = Vec::new();
    for r in as_list(&list) {
        let Some(id) = id_str(r, "id") else { continue };
        let mt = media_type(s(r, "type").or_else(|| s(r, "media.mediaType")));
        let title = at(r, "media.title")
            .and_then(Value::as_str)
            .map(str::to_owned)
            .unwrap_or_else(|| format!("{} request #{id}", if mt == Some("tv") { "Series" } else { "Movie" }));
        let mut fields = Fields::new();
        put(&mut fields, "title", Some(title.clone()));
        put(&mut fields, "media_type", mt);
        put(
            &mut fields,
            "request_user",
            s(r, "requestedBy.username").or_else(|| s(r, "requestedBy.displayName")).map(str::to_owned),
        );
        items.push(RequestItem { id, status: status_of(r), title, fields });
    }
    let events = diff_requests(&ctx, state, state.primed, items);
    state.primed = true;
    Ok(PollOutput { events, version, warnings: Vec::new() })
}
