//! Questarr (*arr-style game manager, <https://github.com/Doezer/Questarr>).
//!
//! Uses the documented Integration API, which accepts a scoped integration
//! key (`qsr_…`, scope `read` is enough) in the `X-Api-Key` header:
//! * `GET /api/integration/ping` → `{service, version, apiVersion, scope,
//!   expiresAt, ...}`; an expired key answers 401 `API_KEY_EXPIRED`.
//! * `GET /api/integration/library` → `{games: [{id, title, igdbId, status,
//!   releaseStatus, releaseDate, coverUrl, platforms, genres, addedAt}], count}`
//!   (not allowed for `requests`-only keys).
//! * `GET /api/ready` (public) → `{status, checks: {database, igdb}}` for health
//!   (503 when a check fails).
//!
//! Game statuses are `wanted`, `downloading`, `owned`, `playing`, `shelved`,
//! `completed`. Poll events are derived from status transitions (assumption:
//! the download pipeline moves `wanted → downloading → owned` and back to
//! `wanted` when a download fails):
//! new game → `MediaAdded`, `→ downloading` → `Grab`, `downloading → owned`
//! → `Imported`, `downloading → wanted` → `DownloadFailed`. When the source
//! receives webhooks, `Imported`/`DownloadFailed` come from the webhook only.
//!
//! Outbound webhooks (`{id, type, createdAt, data}`, HMAC-signed and verified
//! by the connector) map to: `download.completed` → `Imported`,
//! `download.failed` → `DownloadFailed`, `import.failed` → `ImportFailed`,
//! `game.released` → `RequestAvailable`, `game.delayed` → `Generic`,
//! `webhook.test` → `Test`.
//! Questarr can also send Apprise (API mode) notifications to the ingest.

use chrono::{DateTime, Utc};
use serde_json::{json, Value};
use shared_types::{AppKind, EventKind, HealthCheck, HealthLevel, NormalizedEvent, Origin, PollState};

use crate::event::{
    as_list, at, dedup_key, id_str, parse_date, put, remember, s, safe_https_url, short_hash, truncate, EventCtx,
    Fields,
};
use crate::health::check;
use crate::http::{check_status, Api};
use crate::servarr::common::PollOutput;
use crate::AdapterError;

const SNAPSHOT_KEY: &str = "games";
const SNAPSHOT_MAX: usize = 5000;

/// Library statuses in pipeline order (for the stats summary).
const STATUSES: [&str; 6] = ["wanted", "downloading", "owned", "playing", "shelved", "completed"];
/// Warn when the integration key expires within this many days.
const EXPIRY_WARN_DAYS: i64 = 14;

fn game_fields(g: &Value, title: &str) -> Fields {
    let mut fields = Fields::new();
    put(&mut fields, "title", Some(title.to_owned()));
    put(&mut fields, "game", Some(title.to_owned()));
    put(&mut fields, "poster_url", s(g, "coverUrl").and_then(safe_https_url));
    let list = |key: &str| -> Option<Vec<Value>> {
        let v: Vec<Value> = at(g, key)?
            .as_array()?
            .iter()
            .filter_map(|x| x.as_str().or_else(|| s(x, "name")).map(|n| json!(n)))
            .take(10)
            .collect();
        (!v.is_empty()).then_some(v)
    };
    let platforms = list("platforms");
    let joined = platforms.as_ref().map(|p| p.iter().filter_map(Value::as_str).collect::<Vec<_>>().join(", "));
    put(&mut fields, "platform", joined.filter(|j| !j.is_empty()));
    put(&mut fields, "genres", list("genres").map(Value::Array));
    put(&mut fields, "platforms", platforms.map(Value::Array));
    put(&mut fields, "release_date", s(g, "releaseDate").map(str::to_owned));
    fields
}

/// Diff the library against the last snapshot. With `webhook` set, the
/// `Imported`/`DownloadFailed` transitions are left to the signed webhook
/// (`download.completed` / `download.failed`) so they are not sent twice;
/// `Grab` has no webhook counterpart and is always derived here.
pub(crate) fn diff_games(
    ctx: &EventCtx<'_>,
    state: &mut PollState,
    primed: bool,
    webhook: bool,
    list: &Value,
) -> Vec<NormalizedEvent> {
    let previous = state.snapshot.get(SNAPSHOT_KEY).and_then(Value::as_object).cloned().unwrap_or_default();
    let mut current = serde_json::Map::new();
    let mut out = Vec::new();
    let now = Utc::now();
    for g in games(list) {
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
            (Some("downloading"), "owned") if !webhook => {
                Some((EventKind::Imported, format!("imported:{id}"), "Downloaded and imported".to_owned()))
            }
            (Some("downloading"), "wanted") if !webhook => Some((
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

pub(crate) fn games(list: &Value) -> Vec<&Value> {
    match list.get("games") {
        Some(g) => as_list(g),
        None => as_list(list),
    }
}

/// "Library: 120 games (15 wanted, 2 downloading, …)" as a notice.
pub(crate) fn library_stats(list: &Value) -> HealthCheck {
    let games = games(list);
    let mut counts = [0usize; STATUSES.len()];
    let mut other = 0usize;
    for g in &games {
        let st = s(g, "status").unwrap_or("wanted").to_ascii_lowercase();
        match STATUSES.iter().position(|x| *x == st) {
            Some(i) => counts[i] += 1,
            None => other += 1,
        }
    }
    let mut parts: Vec<String> =
        STATUSES.iter().zip(counts).filter(|(_, n)| *n > 0).map(|(st, n)| format!("{n} {st}")).collect();
    if other > 0 {
        parts.push(format!("{other} other"));
    }
    let noun = if games.len() == 1 { "game" } else { "games" };
    let mut msg = format!("Library: {} {noun}", games.len());
    if !parts.is_empty() {
        msg.push_str(&format!(" ({})", parts.join(", ")));
    }
    check("library", HealthLevel::Notice, &msg, None)
}

/// `GET /api/integration/ping`, mapping an expired key to a clear error.
async fn ping(api: &Api<'_>) -> Result<Value, AdapterError> {
    let f = api.get_raw("/api/integration/ping", &[], &[], 64 * 1024).await?;
    if f.status == 401 && f.json().ok().is_some_and(|v| s(&v, "code") == Some("API_KEY_EXPIRED")) {
        return Err(AdapterError::ApiKeyExpired);
    }
    let f = check_status(f)?;
    if !f.is_json() {
        return Err(AdapterError::Malformed("upstream did not return JSON".into()));
    }
    f.json()
}

/// Key expiry and scope checks from the ping response.
pub(crate) fn key_checks(ping: &Value, now: DateTime<Utc>) -> Vec<HealthCheck> {
    let mut out = Vec::new();
    if let Some(exp) = s(ping, "expiresAt").and_then(parse_date) {
        if exp <= now {
            out.push(check(
                "api_key",
                HealthLevel::Error,
                "The Questarr API key has expired; create a new key and update the source",
                None,
            ));
        } else if exp - now <= chrono::Duration::days(EXPIRY_WARN_DAYS) {
            let days = (exp - now).num_days();
            let when = if days < 1 { "within a day".to_owned() } else { format!("in {days} days") };
            out.push(check(
                "api_key",
                HealthLevel::Warning,
                &format!("The Questarr API key expires {when} ({}); create a new key soon", exp.format("%Y-%m-%d")),
                None,
            ));
        }
    }
    if s(ping, "scope").is_some_and(|sc| sc.eq_ignore_ascii_case("requests")) {
        out.push(check(
            "api_key",
            HealthLevel::Warning,
            "The Questarr API key has the 'requests' scope and cannot read the library; use a key with the 'read' scope",
            None,
        ));
    }
    out
}

pub(crate) async fn poll(api: &Api<'_>, state: &mut PollState) -> Result<PollOutput, AdapterError> {
    let ctx = EventCtx { app: AppKind::Questarr, source_id: &api.spec.id, origin: Origin::Poll };
    let ping = ping(api).await?;
    let version = s(&ping, "version").map(|v| v.chars().take(40).collect());
    // A key without library access (scope `requests`) is reported by the health check.
    let library = match api.get_large("/api/integration/library", &[]).await {
        Ok(v) => v,
        Err(AdapterError::Forbidden(_)) => return Ok(PollOutput { events: Vec::new(), version, warnings: Vec::new() }),
        Err(e) => return Err(e),
    };
    let events = diff_games(&ctx, state, state.primed, api.spec.webhook_enabled, &library);
    state.primed = true;
    Ok(PollOutput { events, version, warnings: vec![library_stats(&library)] })
}

/// Parse a signed outbound webhook (`{id, type, createdAt, data}`). The
/// connector has already verified `X-Questarr-Signature`; `id` equals the
/// `X-Questarr-Delivery` header and is stable across retries.
pub(crate) fn parse_webhook(source_id: &str, v: &Value) -> Result<Vec<NormalizedEvent>, AdapterError> {
    let ty = s(v, "type").ok_or_else(|| AdapterError::Malformed("missing type".into()))?;
    let ctx = EventCtx { app: AppKind::Questarr, source_id, origin: Origin::Webhook };
    let empty = json!({});
    let data = v.get("data").filter(|d| d.is_object()).unwrap_or(&empty);
    let text = |k: &str| s(data, k).map(str::trim).filter(|x| !x.is_empty()).map(|x| truncate(x, 300));
    let game = text("gameTitle");
    let download = text("downloadTitle");
    let reason = text("reason").map(|r| truncate(&r, 500));
    let release = text("releaseDate").map(|r| truncate(&r, 40));
    let name = game.clone().or_else(|| download.clone()).unwrap_or_else(|| "Game".to_owned());
    let (kind, title, summary) = match ty {
        "download.completed" => (
            EventKind::Imported,
            name.clone(),
            download.as_ref().map_or("Download completed".to_owned(), |d| format!("Download completed: {d}")),
        ),
        "download.failed" => (
            EventKind::DownloadFailed,
            name.clone(),
            reason.as_ref().map_or("Download failed".to_owned(), |r| format!("Download failed: {r}")),
        ),
        "import.failed" => (
            EventKind::ImportFailed,
            name.clone(),
            reason.as_ref().map_or("Import failed".to_owned(), |r| format!("Import failed: {r}")),
        ),
        "game.released" => (
            EventKind::RequestAvailable,
            name.clone(),
            release.as_ref().map_or("Game released".to_owned(), |d| format!("Game released ({d})")),
        ),
        "game.delayed" => (
            EventKind::Generic,
            format!("Release delayed: {name}"),
            release.as_ref().map_or("Release date changed".to_owned(), |d| format!("New release date: {d}")),
        ),
        "webhook.test" => {
            (EventKind::Test, "Questarr test webhook".to_owned(), "Test webhook from Questarr".to_owned())
        }
        _ => return Ok(Vec::new()),
    };
    let delivery = id_str(v, "id")
        .filter(|i| !i.is_empty() && i.len() <= 64)
        .unwrap_or_else(|| short_hash(&format!("{ty}\u{1f}{}\u{1f}{}", s(v, "createdAt").unwrap_or(""), data)));
    let occurred = s(v, "createdAt").and_then(parse_date).unwrap_or_else(Utc::now);
    let mut fields = Fields::new();
    put(&mut fields, "event_type", Some(truncate(ty, 40)));
    if kind != EventKind::Test {
        put(&mut fields, "title", Some(name.clone()));
        put(&mut fields, "game", game);
        put(&mut fields, "download_title", download);
        put(&mut fields, "reason", reason);
        put(&mut fields, "release_date", release);
        put(&mut fields, "game_id", id_str(data, "gameId").filter(|i| i.len() <= 64));
        put(&mut fields, "download_id", id_str(data, "downloadId").filter(|i| i.len() <= 64));
    }
    if kind == EventKind::Generic {
        put(&mut fields, "message", Some(summary.clone()));
    }
    Ok(vec![ctx.event(kind, &format!("webhook:{delivery}"), occurred, title, summary, fields)])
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
    let mut out = match ping(api).await {
        Ok(p) => key_checks(&p, Utc::now()),
        Err(AdapterError::ApiKeyExpired) => vec![check(
            "api_key",
            HealthLevel::Error,
            "The Questarr API key has expired; create a new key and update the source",
            None,
        )],
        Err(e) => return Err(e),
    };
    // `/api/ready` answers 503 with a JSON body when a check fails.
    let f = api.get_raw("/api/ready", &[], &[], 64 * 1024).await?;
    match f.status {
        200 | 503 => out.extend(health_from(&f.json()?)),
        _ => {
            check_status(f)?;
        }
    }
    Ok(out)
}
