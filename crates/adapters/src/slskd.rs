//! Soulseek via slskd (read-only, `X-API-Key` header).
//!
//! * `GET /api/v0/application` → version and update information.
//! * `GET /api/v0/transfers/downloads` → `[{username, directories: [{directory, files: [...]}]}]`.
//!   Files are grouped per remote directory (usually one album); only the
//!   last path segment is shown and the remote username is never emitted.
//! * `GET /api/v0/server` → `{isConnected, isLoggedIn, state}` for health.
//!
//! File states are slskd's `TransferStates` flags rendered as strings, e.g.
//! `"Completed, Succeeded"`, `"Completed, Errored"`, `"InProgress"`,
//! `"Queued, Remotely"`.

use chrono::Utc;
use serde_json::Value;
use shared_types::{AppKind, HealthCheck, HealthLevel, Origin, PollState};

use crate::downloads::{diff_downloads, leaf, DownloadItem, Phase};
use crate::event::{as_list, at, bool_at, i64_at, put, s, short_hash, EventCtx};
use crate::health::check;
use crate::http::Api;
use crate::servarr::common::PollOutput;
use crate::AdapterError;

/// slskd has no "stalled" notion we can rely on; queued-remotely is normal.
const STALL_AFTER_SECS: i64 = i64::MAX;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FileState {
    Succeeded,
    Failed,
    Cancelled,
    Pending,
}

fn file_state(raw: &str) -> FileState {
    let l = raw.to_ascii_lowercase();
    if !l.contains("completed") {
        return FileState::Pending;
    }
    if l.contains("succeeded") {
        FileState::Succeeded
    } else if l.contains("cancelled") || l.contains("canceled") {
        FileState::Cancelled
    } else if l.contains("errored") || l.contains("rejected") || l.contains("timedout") || l.contains("failed") {
        FileState::Failed
    } else {
        FileState::Pending
    }
}

pub(crate) fn version_of(app: &Value) -> Option<String> {
    s(app, "version.full")
        .or_else(|| s(app, "version.current"))
        .or_else(|| s(app, "version"))
        .map(|v| v.chars().take(40).collect())
}

/// Group transfers per (user, directory) into download items.
pub(crate) fn transfer_items(list: &Value) -> Vec<DownloadItem> {
    let mut out = Vec::new();
    for user in as_list(list) {
        let username = s(user, "username").unwrap_or_default();
        let dirs = at(user, "directories").and_then(Value::as_array).cloned().unwrap_or_default();
        for dir in &dirs {
            let directory = s(dir, "directory").unwrap_or_default();
            let files = at(dir, "files").and_then(Value::as_array).cloned().unwrap_or_default();
            if files.is_empty() {
                continue;
            }
            let states: Vec<FileState> = files.iter().map(|f| file_state(s(f, "state").unwrap_or_default())).collect();
            let pending = states.contains(&FileState::Pending);
            let failed = states.iter().filter(|s| **s == FileState::Failed).count();
            let phase = if pending {
                Phase::Active
            } else if failed > 0 {
                Phase::Failed
            } else if states.iter().all(|s| *s == FileState::Cancelled) {
                Phase::Cancelled
            } else {
                Phase::Done
            };
            let mut title = leaf(directory).to_owned();
            if title.is_empty() {
                title =
                    files.first().and_then(|f| s(f, "filename")).map(leaf).unwrap_or("Soulseek download").to_owned();
            }
            let size: i64 = files.iter().filter_map(|f| i64_at(f, "size")).sum();
            let id = short_hash(&format!("{username}\u{1f}{directory}"));
            let mut item = DownloadItem::new(id, phase, title).size(Some(size));
            put(&mut item.fields, "files", Some(files.len()));
            put(&mut item.fields, "download_client", Some("slskd"));
            if phase == Phase::Failed {
                item.reason = Some(format!("{failed} of {} files failed", files.len()));
            }
            out.push(item);
        }
    }
    out
}

pub(crate) async fn poll(api: &Api<'_>, state: &mut PollState) -> Result<PollOutput, AdapterError> {
    let ctx = EventCtx { app: AppKind::Slskd, source_id: &api.spec.id, origin: Origin::Poll };
    let app = api.get("/api/v0/application", &[]).await?;
    let list = api.get("/api/v0/transfers/downloads", &[]).await?;
    let events = diff_downloads(&ctx, state, state.primed, transfer_items(&list), STALL_AFTER_SECS, Utc::now());
    state.primed = true;
    Ok(PollOutput { events, version: version_of(&app), warnings: Vec::new() })
}

pub(crate) fn health_from(server: &Value, app: Option<&Value>) -> Vec<HealthCheck> {
    let mut out = Vec::new();
    match (bool_at(server, "isConnected"), bool_at(server, "isLoggedIn")) {
        (Some(false), _) => {
            out.push(check("server", HealthLevel::Error, "Not connected to the Soulseek server", None));
        }
        (Some(true), Some(false)) => {
            out.push(check("server", HealthLevel::Warning, "Connected but not logged in to Soulseek", None));
        }
        (Some(true), _) => out.push(check("server", HealthLevel::Ok, "Connected to the Soulseek server", None)),
        _ => {}
    }
    if app.and_then(|a| bool_at(a, "version.isUpdateAvailable")) == Some(true) {
        let msg = match app.and_then(|a| s(a, "version.latest")) {
            Some(l) => format!("Update available ({l})"),
            None => "Update available".to_owned(),
        };
        out.push(check("update", HealthLevel::Notice, &msg, None));
    }
    out
}

pub(crate) async fn health(api: &Api<'_>) -> Result<Vec<HealthCheck>, AdapterError> {
    let server = api.get("/api/v0/server", &[]).await?;
    let app = api.get("/api/v0/application", &[]).await.ok();
    Ok(health_from(&server, app.as_ref()))
}
