//! Audiobookshelf: polls recently added library items and recognises its
//! default Apprise notification titles.

use chrono::{TimeZone, Utc};
use serde_json::{json, Value};
use shared_types::{AppKind, EventKind, NormalizedEvent, Origin, PollState};

use crate::event::{as_list, i64_at, put, s, EventCtx, Fields};
use crate::http::Api;
use crate::servarr::common::PollOutput;
use crate::AdapterError;

/// Library ids are interpolated into a path; only allow plain identifiers.
fn valid_id(id: &str) -> bool {
    !id.is_empty() && id.len() <= 64 && id.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
}

fn book_event(ctx: &EventCtx<'_>, item: &Value, library: &str) -> Option<NormalizedEvent> {
    let id = s(item, "id").filter(|i| valid_id(i))?;
    let title = s(item, "media.metadata.title").unwrap_or("New item").to_owned();
    let mut fields = Fields::new();
    put(&mut fields, "title", Some(title.clone()));
    put(&mut fields, "author", s(item, "media.metadata.authorName").map(str::to_owned));
    put(&mut fields, "narrator", s(item, "media.metadata.narratorName").map(str::to_owned));
    put(&mut fields, "library", Some(library.to_owned()));
    let when = i64_at(item, "addedAt").and_then(|ms| Utc.timestamp_millis_opt(ms).single()).unwrap_or_else(Utc::now);
    let summary = match fields.get("author").and_then(Value::as_str) {
        Some(a) => format!("Added to {library} — by {a}"),
        None => format!("Added to {library}"),
    };
    Some(ctx.event(EventKind::BookAdded, &format!("book_added:{id}"), when, title, summary, fields))
}

pub(crate) async fn poll(api: &Api<'_>, state: &mut PollState) -> Result<PollOutput, AdapterError> {
    let ctx = EventCtx { app: AppKind::Audiobookshelf, source_id: &api.spec.id, origin: Origin::Poll };
    let primed = state.primed;
    // Public endpoint exposing the server version; failure is not fatal.
    let version = match api.get("/status", &[]).await {
        Ok(v) => s(&v, "serverVersion").map(str::to_owned),
        Err(_) => None,
    };
    let libs = api.get("/api/libraries", &[]).await?;
    let previous = state.snapshot.get("abs_added").and_then(Value::as_object).cloned().unwrap_or_default();
    let mut current = serde_json::Map::new();
    let mut events = Vec::new();
    for lib in as_list(&libs) {
        let Some(lib_id) = s(lib, "id").filter(|i| valid_id(i)) else { continue };
        if s(lib, "mediaType") == Some("podcast") {
            continue; // podcast episodes arrive via Apprise ingest
        }
        let name = s(lib, "name").unwrap_or("Library");
        let items = api
            .get(&format!("/api/libraries/{lib_id}/items"), &[("sort", "addedAt"), ("desc", "1"), ("limit", "25")])
            .await?;
        let since = previous.get(lib_id).and_then(Value::as_i64);
        let mut newest = since.unwrap_or(0);
        for item in as_list(&items) {
            let added = i64_at(item, "addedAt").unwrap_or(0);
            newest = newest.max(added);
            if primed && since.is_some_and(|w| added > w) {
                events.extend(book_event(&ctx, item, name));
            }
        }
        current.insert(lib_id.to_owned(), json!(newest));
    }
    state.snapshot.insert("abs_added".into(), Value::Object(current));
    state.primed = true;
    Ok(PollOutput { events, version, warnings: Vec::new() })
}

/// Recognise Audiobookshelf's default notification titles.
pub(crate) fn classify(title: &str) -> Option<EventKind> {
    let t = title.trim().to_ascii_lowercase();
    if t.starts_with("new ") && t.ends_with("episode!") {
        Some(EventKind::PodcastEpisodeDownloaded)
    } else if t.contains("backup failed") {
        Some(EventKind::BackupFailed)
    } else if t.contains("backup completed") || t.contains("backup created") {
        Some(EventKind::BackupCompleted)
    } else if t.contains("rss feed") && (t.contains("failed") || t.contains("disabled")) {
        Some(EventKind::FeedFailed)
    } else {
        None
    }
}
