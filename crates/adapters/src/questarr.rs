//! Questarr (*arr-style game manager, <https://github.com/Doezer/Questarr>), read-only.
//!
//! Uses the documented Integration API, which accepts a scoped integration
//! key (`qsr_…`, scope `read` is enough) in the `X-Api-Key` header:
//! * `GET /api/integration/ping` → `{service, version, apiVersion, ...}`.
//! * `GET /api/integration/library` → `{games: [{id, title, igdbId, status,
//!   releaseStatus, releaseDate, coverUrl, platforms, genres, addedAt}], count}`.
//! * `GET /api/ready` (public) → `{status, checks: {database, igdb}}` for health
//!   (503 when a check fails).
//!
//! Game statuses are `wanted`, `downloading`, `owned`, `playing`, `shelved`,
//! `completed`. Events are derived from status transitions (assumption: the
//! download pipeline moves `wanted → downloading → owned` and back to
//! `wanted` when a download fails):
//! new game → `MediaAdded`, `→ downloading` → `Grab`, `downloading → owned`
//! → `Imported`, `downloading → wanted` → `DownloadFailed`.
//! Questarr can also send Apprise (API mode) notifications to the ingest.

use chrono::Utc;
use serde_json::{json, Value};
use shared_types::{AppKind, EventKind, HealthCheck, HealthLevel, NormalizedEvent, Origin, PollState};

use crate::event::{as_list, at, dedup_key, id_str, put, remember, s, safe_https_url, EventCtx, Fields};
use crate::health::check;
use crate::http::Api;
use crate::servarr::common::PollOutput;
use crate::AdapterError;

const SNAPSHOT_KEY: &str = "games";
const SNAPSHOT_MAX: usize = 5000;

fn game_fields(g: &Value, title: &str) -> Fields {
    let mut fields = Fields::new();
    put(&mut fields, "title", Some(title.to_owned()));
    put(&mut fields, "poster_url", s(g, "coverUrl").and_then(safe_https_url));
    let list = |key: &str| -> Option<Value> {
        let v: Vec<Value> = at(g, key)?
            .as_array()?
            .iter()
            .filter_map(|x| x.as_str().or_else(|| s(x, "name")).map(|n| json!(n)))
            .take(10)
            .collect();
        (!v.is_empty()).then_some(Value::Array(v))
    };
    put(&mut fields, "genres", list("genres"));
    put(&mut fields, "platforms", list("platforms"));
    put(&mut fields, "release_date", s(g, "releaseDate").map(str::to_owned));
    fields
}

pub(crate) fn diff_games(
    ctx: &EventCtx<'_>,
    state: &mut PollState,
    primed: bool,
    list: &Value,
) -> Vec<NormalizedEvent> {
    let previous = state.snapshot.get(SNAPSHOT_KEY).and_then(Value::as_object).cloned().unwrap_or_default();
    let mut current = serde_json::Map::new();
    let mut out = Vec::new();
    let now = Utc::now();
    let games = match list.get("games") {
        Some(g) => as_list(g),
        None => as_list(list),
    };
    for g in games {
        if current.len() >= SNAPSHOT_MAX {
            break;
        }
        let Some(id) = id_str(g, "id").filter(|i| i.len() <= 64) else { continue };
        let status = s(g, "status").unwrap_or("wanted").to_ascii_lowercase();
        let prev = previous.get(&id).and_then(Value::as_str).map(str::to_owned);
        current.insert(id.clone(), json!(status));
        if !primed {
            continue;
        }
        let kind = match (prev.as_deref(), status.as_str()) {
            (None, _) => Some((EventKind::MediaAdded, format!("added:{id}"), "Added to Questarr".to_owned())),
            (Some(p), "downloading") if p != "downloading" => {
                Some((EventKind::Grab, format!("grab:{id}:{}", now.timestamp() / 60), "Download started".to_owned()))
            }
            (Some("downloading"), "owned") => {
                Some((EventKind::Imported, format!("imported:{id}"), "Downloaded and imported".to_owned()))
            }
            (Some("downloading"), "wanted") => Some((
                EventKind::DownloadFailed,
                format!("download_failed:{id}:{}", now.timestamp() / 60),
                "Download failed; game is wanted again".to_owned(),
            )),
            _ => None,
        };
        let Some((kind, key, summary)) = kind else { continue };
        if !remember(state, &dedup_key(ctx.source_id, ctx.app, &key)) {
            continue;
        }
        let title = s(g, "title").unwrap_or("Game").to_owned();
        let mut fields = game_fields(g, &title);
        put(&mut fields, "status", Some(status.clone()));
        out.push(ctx.event(kind, &key, now, title, summary, fields));
    }
    state.snapshot.insert(SNAPSHOT_KEY.into(), Value::Object(current));
    out
}

pub(crate) async fn poll(api: &Api<'_>, state: &mut PollState) -> Result<PollOutput, AdapterError> {
    let ctx = EventCtx { app: AppKind::Questarr, source_id: &api.spec.id, origin: Origin::Poll };
    let ping = api.get("/api/integration/ping", &[]).await?;
    let version = s(&ping, "version").map(|v| v.chars().take(40).collect());
    let library = api.get("/api/integration/library", &[]).await?;
    let events = diff_games(&ctx, state, state.primed, &library);
    state.primed = true;
    Ok(PollOutput { events, version })
}

pub(crate) fn health_from(ready: &Value) -> Vec<HealthCheck> {
    let mut out = Vec::new();
    if let Some(checks) = ready.get("checks").and_then(Value::as_object) {
        for (name, v) in checks {
            let ok = v.as_str().map(|x| x.eq_ignore_ascii_case("ok")).or_else(|| s(v, "status").map(|x| x == "ok"));
            let label = match name.as_str() {
                "database" => "Database",
                "igdb" => "IGDB metadata service",
                _ => "Dependency",
            };
            if ok == Some(false) {
                let level = if name == "database" { HealthLevel::Error } else { HealthLevel::Warning };
                out.push(check(name, level, &format!("{label} check failing"), None));
            }
        }
    }
    if out.is_empty() && s(ready, "status").is_some_and(|x| x != "ok") {
        out.push(check("ready", HealthLevel::Error, "Questarr reports it is not ready", None));
    }
    out
}

pub(crate) async fn health(api: &Api<'_>) -> Result<Vec<HealthCheck>, AdapterError> {
    // `/api/ready` answers 503 with a JSON body when a check fails.
    let f = api.get_raw("/api/ready", &[], &[], 64 * 1024).await?;
    match f.status {
        200 | 503 => Ok(health_from(&f.json()?)),
        401 | 403 => Err(AdapterError::Unauthorized),
        other => Err(AdapterError::Status(other)),
    }
}
