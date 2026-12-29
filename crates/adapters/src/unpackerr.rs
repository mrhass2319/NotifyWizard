//! Unpackerr: extraction webhooks and `/api/history` polling.

use chrono::Utc;
use serde_json::Value;
use shared_types::{AppKind, EventKind, NormalizedEvent, Origin, PollState};

use crate::event::{as_list, at, date_at, i64_at, put, remember, s, short_hash, EventCtx, Fields};
use crate::http::Api;
use crate::servarr::common::PollOutput;
use crate::AdapterError;

/// Map an Unpackerr status (word or numeric enum) to an event kind.
pub(crate) fn kind_for(status: &Value) -> Option<EventKind> {
    let word = match status {
        Value::Number(n) => match n.as_u64()? {
            2 => "extracting".to_owned(),
            3 => "extractfailed".to_owned(),
            4 => "extracted".to_owned(),
            _ => return None,
        },
        Value::String(s) => s.to_ascii_lowercase().replace([' ', '_', '-'], ""),
        _ => return None,
    };
    match word.as_str() {
        "extracting" => Some(EventKind::ExtractionStarted),
        "extracted" | "extractedawaitingimport" => Some(EventKind::ExtractionComplete),
        "extractfailed" | "extractionfailed" => Some(EventKind::ExtractionFailed),
        _ => None,
    }
}

/// Display name: the starr-supplied title, else the last path component only.
fn item_name(v: &Value) -> String {
    if let Some(t) = s(v, "ids.title").or_else(|| s(v, "name")).or_else(|| s(v, "title")) {
        return basename(t).to_owned();
    }
    s(v, "path").map(basename).unwrap_or("Download").to_owned()
}

fn basename(p: &str) -> &str {
    p.trim_end_matches(['/', '\\']).rsplit(['/', '\\']).next().unwrap_or(p)
}

fn summary_for(kind: EventKind) -> &'static str {
    match kind {
        EventKind::ExtractionStarted => "Extraction started",
        EventKind::ExtractionComplete => "Extraction complete",
        _ => "Extraction failed",
    }
}

fn build(ctx: &EventCtx<'_>, v: &Value, kind: EventKind) -> NormalizedEvent {
    let name = item_name(v);
    let identity = s(v, "path").or_else(|| s(v, "name")).unwrap_or(&name).to_owned();
    let mut fields = Fields::new();
    put(&mut fields, "title", Some(name.clone()));
    put(&mut fields, "source_app", s(v, "app").map(str::to_owned));
    put(&mut fields, "size_bytes", i64_at(v, "data.bytes").or_else(|| i64_at(v, "bytes")).filter(|b| *b > 0));
    put(&mut fields, "elapsed", s(v, "data.elapsed").or_else(|| s(v, "elapsed")).map(str::to_owned));
    let files = at(v, "data.files").or_else(|| at(v, "data.file")).and_then(Value::as_array).map(|a| a.len());
    put(&mut fields, "files", files.filter(|n| *n > 0));
    put(&mut fields, "retries", i64_at(v, "retries").filter(|r| *r > 0));
    let key = format!("extract:{}:{}", short_hash(&identity), kind.slug());
    let when = date_at(v, "time").unwrap_or_else(Utc::now);
    ctx.event(kind, &key, when, name, summary_for(kind), fields)
}

pub(crate) fn parse_webhook(source_id: &str, v: &Value) -> Result<Vec<NormalizedEvent>, AdapterError> {
    let status = v
        .get("unpackerr_eventtype")
        .or_else(|| v.get("event"))
        .ok_or_else(|| AdapterError::Malformed("missing unpackerr_eventtype".into()))?;
    let ctx = EventCtx { app: AppKind::Unpackerr, source_id, origin: Origin::Webhook };
    Ok(kind_for(status).map(|k| build(&ctx, v, k)).into_iter().collect())
}

pub(crate) async fn poll(api: &Api<'_>, state: &mut PollState) -> Result<PollOutput, AdapterError> {
    let ctx = EventCtx { app: AppKind::Unpackerr, source_id: &api.spec.id, origin: Origin::Poll };
    let primed = state.primed;
    let history = api.get("/api/history", &[]).await?;
    let version = s(&history, "version").map(str::to_owned);
    let mut items: Vec<&Value> = as_list(&history);
    if items.is_empty() {
        // Some versions return a map keyed by item name.
        if let Some(map) = history.get("items").or(Some(&history)).and_then(Value::as_object) {
            items = map.values().filter(|v| v.is_object()).collect();
        }
    }
    let mut events = Vec::new();
    for item in items {
        let Some(kind) = item.get("status").or_else(|| item.get("unpackerr_eventtype")).and_then(kind_for) else {
            continue;
        };
        let ev = build(&ctx, item, kind);
        if remember(state, &ev.dedup_key) && primed {
            events.push(ev);
        }
    }
    state.primed = true;
    Ok(PollOutput { events, version, warnings: Vec::new() })
}
