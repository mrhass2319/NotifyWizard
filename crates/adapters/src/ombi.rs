//! Ombi: webhook notifications and request polling.

use chrono::Utc;
use serde_json::Value;
use shared_types::{AppKind, EventKind, NormalizedEvent, Origin, PollState};

use crate::event::{
    as_list, bool_at, get_ci, id_str, put, s, s_ci, safe_http_url, safe_https_url, short_hash, unique_suffix, EventCtx,
    Fields,
};
use crate::http::Api;
use crate::requests::{diff_requests, request_key, summary_for, ReqStatus, RequestItem};
use crate::servarr::common::PollOutput;
use crate::AdapterError;

fn media_type(raw: Option<&str>) -> &'static str {
    let t = raw.unwrap_or_default().to_ascii_lowercase();
    if t.contains("movie") {
        "movie"
    } else if t.contains("tv") || t.contains("show") || t.contains("series") {
        "tv"
    } else if t.contains("album") || t.contains("music") {
        "music"
    } else {
        "other"
    }
}

pub(crate) fn parse_webhook(source_id: &str, v: &Value) -> Result<Vec<NormalizedEvent>, AdapterError> {
    let nt = s_ci(v, "notificationType").ok_or_else(|| AdapterError::Malformed("missing notificationType".into()))?;
    let ctx = EventCtx { app: AppKind::Ombi, source_id, origin: Origin::Webhook };
    let now = Utc::now();
    let kind = match nt {
        "NewRequest" => EventKind::RequestCreated,
        "RequestApproved" => EventKind::RequestApproved,
        "RequestDeclined" => EventKind::RequestDeclined,
        "RequestAvailable" => EventKind::RequestAvailable,
        "ItemAddedToFaultQueue" => EventKind::RequestFailed,
        "Issue" | "IssueComment" => EventKind::IssueReported,
        "IssueResolved" => EventKind::IssueResolved,
        "Test" => EventKind::Test,
        _ => return Ok(Vec::new()),
    };
    let mt = media_type(s_ci(v, "type"));
    let title = s_ci(v, "title").unwrap_or("Ombi").to_owned();
    let mut fields = Fields::new();
    put(&mut fields, "title", Some(title.clone()));
    if mt != "other" {
        put(&mut fields, "media_type", Some(mt));
    }
    put(&mut fields, "year", s_ci(v, "year").map(str::to_owned));
    put(&mut fields, "request_user", s_ci(v, "requestedUser").or_else(|| s_ci(v, "userName")).map(str::to_owned));
    put(&mut fields, "poster_url", s_ci(v, "posterImage").and_then(safe_https_url));
    put(&mut fields, "app_url", s_ci(v, "applicationUrl").and_then(safe_http_url));
    let rid = get_ci(v, "requestId").and_then(|x| match x {
        Value::String(s) if !s.is_empty() => Some(s.clone()),
        Value::Number(n) => Some(n.to_string()),
        _ => None,
    });
    let key = match kind {
        EventKind::Test => format!("test:{}", unique_suffix()),
        EventKind::IssueReported | EventKind::IssueResolved => {
            put(&mut fields, "issue_type", s_ci(v, "issueCategory").map(str::to_owned));
            let subject = s_ci(v, "issueSubject").unwrap_or_default();
            format!("issue:{}:{}:{}", rid.as_deref().unwrap_or("0"), short_hash(&format!("{subject}{nt}")), kind.slug())
        }
        _ => request_key(&format!("{mt}:{}", rid.unwrap_or_else(|| short_hash(&title))), kind),
    };
    let summary = match kind {
        EventKind::Test => "Webhook connection test succeeded",
        k => summary_for(k),
    };
    Ok(vec![ctx.event(kind, &key, now, title, summary, fields)])
}

fn status_of(r: &Value) -> ReqStatus {
    if bool_at(r, "denied") == Some(true) {
        ReqStatus::Declined
    } else if bool_at(r, "available") == Some(true) {
        ReqStatus::Available
    } else if bool_at(r, "approved") == Some(true) {
        ReqStatus::Approved
    } else {
        ReqStatus::Pending
    }
}

fn item(mt: &str, id: String, r: &Value, title: &str) -> RequestItem {
    let mut fields = Fields::new();
    put(&mut fields, "title", Some(title.to_owned()));
    put(&mut fields, "media_type", Some(mt.to_owned()));
    put(
        &mut fields,
        "request_user",
        s(r, "requestedUser.userName").or_else(|| s(r, "requestedUser.alias")).map(str::to_owned),
    );
    RequestItem { id: format!("{mt}:{id}"), status: status_of(r), title: title.to_owned(), fields }
}

pub(crate) async fn poll(api: &Api<'_>, state: &mut PollState) -> Result<PollOutput, AdapterError> {
    let ctx = EventCtx { app: AppKind::Ombi, source_id: &api.spec.id, origin: Origin::Poll };
    let movies = api.get("/api/v1/Request/movie", &[]).await?;
    let tv = api.get("/api/v1/Request/tv", &[]).await?;
    let mut items = Vec::new();
    for r in as_list(&movies) {
        if let Some(id) = id_str(r, "id") {
            let title = s(r, "title").unwrap_or("Movie request").to_owned();
            items.push(item("movie", id, r, &title));
        }
    }
    for show in as_list(&tv) {
        let title = s(show, "title").unwrap_or("Series request").to_owned();
        for child in show.get("childRequests").and_then(Value::as_array).into_iter().flatten() {
            if let Some(id) = id_str(child, "id") {
                items.push(item("tv", id, child, &title));
            }
        }
    }
    let events = diff_requests(&ctx, state, state.primed, items);
    state.primed = true;
    Ok(PollOutput { events, version: None, warnings: Vec::new() })
}
