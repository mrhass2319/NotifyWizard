//! Recyclarr: sync job polling plus recognition of its Apprise notifications.

use chrono::Utc;
use serde_json::Value;
use shared_types::{AppKind, EventKind, NormalizedEvent, Origin, PollState};

use crate::event::{as_list, date_at, id_str, put, remember, s, EventCtx, Fields};
use crate::http::Api;
use crate::servarr::common::PollOutput;
use crate::AdapterError;

fn kind_for(status: &str) -> Option<EventKind> {
    match status.to_ascii_lowercase().as_str() {
        "completed" | "complete" | "succeeded" | "success" | "finished" => Some(EventKind::SyncCompleted),
        "failed" | "failure" | "error" | "errored" | "partial" => Some(EventKind::SyncFailed),
        _ => None,
    }
}

fn job_event(ctx: &EventCtx<'_>, job: &Value, kind: EventKind, id: &str) -> NormalizedEvent {
    let instance = s(job, "instance").or_else(|| s(job, "instanceName")).or_else(|| s(job, "name"));
    let mut fields = Fields::new();
    put(&mut fields, "instance", instance.map(str::to_owned));
    put(&mut fields, "job_id", Some(id.to_owned()));
    let title = match instance {
        Some(i) => format!("Recyclarr sync: {i}"),
        None => "Recyclarr sync".to_owned(),
    };
    let summary = if kind == EventKind::SyncCompleted { "Sync completed" } else { "Sync failed" };
    let when = date_at(job, "finishedAt").or_else(|| date_at(job, "completedAt")).unwrap_or_else(Utc::now);
    ctx.event(kind, &format!("sync:{id}:{}", kind.slug()), when, title, summary, fields)
}

pub(crate) async fn poll(api: &Api<'_>, state: &mut PollState) -> Result<PollOutput, AdapterError> {
    let ctx = EventCtx { app: AppKind::Recyclarr, source_id: &api.spec.id, origin: Origin::Poll };
    let primed = state.primed;
    let jobs = api.get("/api/v1/sync/jobs", &[]).await?;
    let mut events = Vec::new();
    for job in as_list(&jobs) {
        let (Some(id), Some(kind)) = (id_str(job, "id"), s(job, "status").and_then(kind_for)) else { continue };
        let ev = job_event(&ctx, job, kind, &id);
        if remember(state, &ev.dedup_key) && primed {
            events.push(ev);
        }
    }
    state.primed = true;
    Ok(PollOutput { events, version: None, warnings: Vec::new() })
}

/// Recognise Recyclarr's Apprise notifications.
pub(crate) fn classify(title: &str, body: &str) -> Option<EventKind> {
    let t = format!("{title} {body}").to_ascii_lowercase();
    if !t.contains("sync") {
        return None;
    }
    if t.contains("fail") || t.contains("error") {
        Some(EventKind::SyncFailed)
    } else if t.contains("complet") || t.contains("success") {
        Some(EventKind::SyncCompleted)
    } else {
        None
    }
}
