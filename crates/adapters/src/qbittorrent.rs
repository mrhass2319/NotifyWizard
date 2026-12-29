//! qBittorrent WebUI API v2 (read-only).
//!
//! * API key (qBittorrent 5.2+): when `api_key` is configured it is sent as
//!   `Authorization: Bearer <key>` on every request and no login is made.
//! * Otherwise login: `POST /api/v2/auth/login` (form `username`/`password`),
//!   a documented read-safe call. It may answer `200 Ok.` or `204` with an
//!   empty body. The session cookie (`SID`, or `QBT_SID_<port>` on newer
//!   releases) is kept in process memory only, never persisted or logged.
//!   A failed login (401/403/`Fails.`) pauses further logins for this source
//!   and credentials for [`LOGIN_BACKOFF`], because qBittorrent bans IPs after
//!   repeated failures. Without a username the adapter assumes "bypass
//!   authentication for clients on localhost/whitelisted subnets" is enabled.
//! * Version: `GET /api/v2/app/version` (text/plain).
//! * Torrents: `GET /api/v2/torrents/info?sort=added_on&reverse=true&limit=500`.
//! * Health: `GET /api/v2/transfer/info` (`connection_status`) and
//!   `GET /api/v2/sync/maindata` (`server_state.free_space_on_disk`).

use std::collections::HashMap;
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

use chrono::Utc;
use reqwest::header::{HeaderName, HeaderValue, COOKIE, SET_COOKIE};
use secrecy::{ExposeSecret, SecretString};
use serde_json::Value;
use shared_types::{AppKind, HealthCheck, HealthLevel, Origin, PollState};

use crate::downloads::{diff_downloads, DownloadItem, Phase};
use crate::event::{as_list, human_size, i64_at, put, s, short_hash, EventCtx};
use crate::health::check;
use crate::http::{check_status, secret_header, Api, Fetched, MAX_LIBRARY_BYTES, MAX_RESPONSE_BYTES};
use crate::servarr::common::PollOutput;
use crate::AdapterError;

/// A torrent stalled while downloading for this long is reported once.
const STALL_AFTER_SECS: i64 = 30 * 60;

/// How long logins are paused after a failed one (qBittorrent bans IPs after repeated failures).
pub(crate) const LOGIN_BACKOFF: Duration = Duration::from_secs(15 * 60);

type Sessions = Mutex<HashMap<String, (String, SecretString)>>;
type Backoffs = Mutex<HashMap<String, (String, Instant)>>;

/// In-memory session cookies keyed by source id: `(fingerprint, "name=value")`.
fn sessions() -> &'static Sessions {
    static S: OnceLock<Sessions> = OnceLock::new();
    S.get_or_init(Default::default)
}

/// Last failed login per source id: `(fingerprint, when)`.
fn backoffs() -> &'static Backoffs {
    static B: OnceLock<Backoffs> = OnceLock::new();
    B.get_or_init(Default::default)
}

/// Time left before another login may be attempted after a failure at `failed_at`.
fn backoff_left(failed_at: Instant, now: Instant) -> Option<Duration> {
    LOGIN_BACKOFF.checked_sub(now.saturating_duration_since(failed_at)).filter(|d| !d.is_zero())
}

/// Remaining backoff for this source, ignored when the credentials changed.
fn login_paused(id: &str, fp: &str) -> Option<Duration> {
    let mut map = backoffs().lock().unwrap_or_else(|e| e.into_inner());
    let (f, at) = map.get(id)?;
    match backoff_left(*at, Instant::now()).filter(|_| f == fp) {
        Some(left) => Some(left),
        None => {
            map.remove(id);
            None
        }
    }
}

/// True when the cookie login is used (no API key, a username configured).
fn uses_login(api: &Api<'_>) -> bool {
    api.spec.api_key.is_none() && api.spec.username.is_some()
}

fn fingerprint(api: &Api<'_>) -> String {
    let pass = api.spec.password.as_ref().map(|p| short_hash(p.expose_secret())).unwrap_or_default();
    short_hash(&format!(
        "{}\u{1f}{}\u{1f}{pass}",
        api.spec.base_url.as_str(),
        api.spec.username.as_deref().unwrap_or_default()
    ))
}

/// Pick the session cookie (`*SID*`) from `Set-Cookie` headers as `name=value`.
pub(crate) fn session_cookie(f: &Fetched) -> Option<String> {
    f.headers.get_all(SET_COOKIE).iter().filter_map(|v| v.to_str().ok()).find_map(|raw| {
        let pair = raw.split(';').next()?.trim();
        let (name, value) = pair.split_once('=')?;
        let ok_name = name.to_ascii_uppercase().contains("SID")
            && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-');
        let ok_value = !value.is_empty() && value.chars().all(|c| c.is_ascii_graphic() && c != ';' && c != ',');
        (ok_name && ok_value).then(|| pair.to_owned())
    })
}

async fn login(api: &Api<'_>) -> Result<Option<SecretString>, AdapterError> {
    let Some(user) = api.spec.username.as_deref() else { return Ok(None) };
    let fp = fingerprint(api);
    if let Some(left) = login_paused(&api.spec.id, &fp) {
        return Err(AdapterError::LoginBackoff { retry_in_secs: left.as_secs() });
    }
    let pass = api.spec.password.as_ref().map(|p| p.expose_secret().to_owned()).unwrap_or_default();
    let body = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("username", user)
        .append_pair("password", &pass)
        .finish();
    let f =
        api.post_raw("/api/v2/auth/login", "application/x-www-form-urlencoded", body.into_bytes(), &[], 4096).await?;
    let checked = match check_status(f) {
        Ok(f) if f.text().trim().eq_ignore_ascii_case("fails.") => Err(AdapterError::Unauthorized),
        other => other,
    };
    let f = match checked {
        Ok(f) => f,
        Err(e) => {
            if matches!(e, AdapterError::Unauthorized | AdapterError::Forbidden(_)) {
                backoffs().lock().unwrap_or_else(|e| e.into_inner()).insert(api.spec.id.clone(), (fp, Instant::now()));
                sessions().lock().unwrap_or_else(|e| e.into_inner()).remove(&api.spec.id);
            }
            return Err(e);
        }
    };
    backoffs().lock().unwrap_or_else(|e| e.into_inner()).remove(&api.spec.id);
    let cookie = session_cookie(&f).map(SecretString::from);
    let mut map = sessions().lock().unwrap_or_else(|e| e.into_inner());
    match &cookie {
        Some(c) => {
            map.insert(api.spec.id.clone(), (fp, c.clone()));
        }
        None => {
            map.remove(&api.spec.id);
        }
    }
    Ok(cookie)
}

async fn session(api: &Api<'_>, force: bool) -> Result<Option<SecretString>, AdapterError> {
    if !uses_login(api) {
        return Ok(None);
    }
    if !force {
        let fp = fingerprint(api);
        let map = sessions().lock().unwrap_or_else(|e| e.into_inner());
        if let Some((f, c)) = map.get(&api.spec.id) {
            if *f == fp {
                return Ok(Some(c.clone()));
            }
        }
    }
    login(api).await
}

fn cookie_headers(cookie: &Option<SecretString>) -> Result<Vec<(HeaderName, HeaderValue)>, AdapterError> {
    Ok(match cookie {
        Some(c) => vec![(COOKIE, secret_header(c.expose_secret())?)],
        None => Vec::new(),
    })
}

/// GET with the session cookie, re-logging in once when the session expired.
async fn get(api: &Api<'_>, path: &str, query: &[(&str, &str)], max: usize) -> Result<Fetched, AdapterError> {
    let cookie = session(api, false).await?;
    let f = api.get_raw(path, query, &cookie_headers(&cookie)?, max).await?;
    if f.status == 403 && uses_login(api) {
        let cookie = session(api, true).await?;
        return check_status(api.get_raw(path, query, &cookie_headers(&cookie)?, max).await?);
    }
    check_status(f)
}

async fn get_json(api: &Api<'_>, path: &str, query: &[(&str, &str)], max: usize) -> Result<Value, AdapterError> {
    get(api, path, query, max).await?.json()
}

pub(crate) fn phase_of(state: &str, progress: f64) -> (Phase, bool) {
    match state {
        "error" | "missingFiles" => (Phase::Failed, false),
        "uploading" | "stalledUP" | "pausedUP" | "stoppedUP" | "queuedUP" | "forcedUP" | "checkingUP" => {
            (Phase::Done, false)
        }
        "stalledDL" => (Phase::Active, true),
        _ if progress >= 1.0 => (Phase::Done, false),
        _ => (Phase::Active, false),
    }
}

/// Map `/api/v2/torrents/info` into download items (no paths, no trackers).
pub(crate) fn torrent_items(list: &Value) -> Vec<DownloadItem> {
    let mut out = Vec::new();
    for t in as_list(list) {
        let name = s(t, "name").unwrap_or("Torrent").to_owned();
        let id = match s(t, "hash").filter(|h| h.len() <= 64 && h.chars().all(|c| c.is_ascii_hexdigit())) {
            Some(h) => h.to_ascii_lowercase(),
            None => short_hash(&format!("{name}{}", i64_at(t, "added_on").unwrap_or_default())),
        };
        let state = s(t, "state").unwrap_or_default();
        let progress = t.get("progress").and_then(Value::as_f64).unwrap_or(0.0);
        let (phase, stalled) = phase_of(state, progress);
        let mut item = DownloadItem::new(id, phase, name).size(i64_at(t, "size").or_else(|| i64_at(t, "total_size")));
        item.stalled = stalled;
        put(&mut item.fields, "category", s(t, "category").map(str::to_owned));
        put(&mut item.fields, "download_client", Some("qBittorrent"));
        put(&mut item.fields, "progress_percent", Some((progress * 100.0).clamp(0.0, 100.0).round() as i64));
        if phase == Phase::Failed {
            item.reason = Some(if state == "missingFiles" { "files missing" } else { "error" }.to_owned());
        }
        out.push(item);
    }
    out
}

pub(crate) async fn poll(api: &Api<'_>, state: &mut PollState) -> Result<PollOutput, AdapterError> {
    let ctx = EventCtx { app: AppKind::Qbittorrent, source_id: &api.spec.id, origin: Origin::Poll };
    let version = get(api, "/api/v2/app/version", &[], 4096).await?.text().trim().chars().take(40).collect::<String>();
    let list = get_json(
        api,
        "/api/v2/torrents/info",
        &[("sort", "added_on"), ("reverse", "true"), ("limit", "500")],
        MAX_RESPONSE_BYTES,
    )
    .await?;
    let events = diff_downloads(&ctx, state, state.primed, torrent_items(&list), STALL_AFTER_SECS, Utc::now());
    state.primed = true;
    Ok(PollOutput { events, version: Some(version).filter(|v| !v.is_empty()), warnings: Vec::new() })
}

pub(crate) fn health_from(transfer: &Value, maindata: Option<&Value>) -> Vec<HealthCheck> {
    let mut out = Vec::new();
    match s(transfer, "connection_status") {
        Some("connected") => out.push(check("connection", HealthLevel::Ok, "Connected", None)),
        Some("firewalled") => out.push(check(
            "connection",
            HealthLevel::Warning,
            "Firewalled: incoming peer connections are blocked",
            None,
        )),
        Some("disconnected") => {
            out.push(check("connection", HealthLevel::Error, "Disconnected from the network", None))
        }
        _ => {}
    }
    if let Some(free) = maindata.and_then(|m| i64_at(m, "server_state.free_space_on_disk")) {
        let level = if free < 1 << 30 {
            HealthLevel::Error
        } else if free < 10 << 30 {
            HealthLevel::Warning
        } else {
            HealthLevel::Ok
        };
        out.push(check("disk_space", level, &format!("{} free in the download folder", human_size(free)), None));
    }
    out
}

pub(crate) async fn health(api: &Api<'_>) -> Result<Vec<HealthCheck>, AdapterError> {
    let transfer = get_json(api, "/api/v2/transfer/info", &[], MAX_RESPONSE_BYTES).await?;
    // Full maindata includes every torrent; tolerate failures (e.g. huge libraries).
    let maindata = get_json(api, "/api/v2/sync/maindata", &[("rid", "0")], MAX_LIBRARY_BYTES).await.ok();
    Ok(health_from(&transfer, maindata.as_ref()))
}

/// Category names (`/api/v2/torrents/categories` → `{name: {name, savePath}}`; paths dropped)
/// and tags (`/api/v2/torrents/tags` → `["a", ...]`). Missing endpoints (old versions) → empty.
pub(crate) async fn categories_and_tags(api: &Api<'_>) -> Result<(Vec<String>, Vec<String>), AdapterError> {
    let soft = |r: Result<Value, AdapterError>| match r {
        Ok(v) => Ok(v),
        Err(AdapterError::Status(_) | AdapterError::Malformed(_) | AdapterError::Forbidden(_)) => Ok(Value::Null),
        Err(e) => Err(e),
    };
    let cats = soft(get_json(api, "/api/v2/torrents/categories", &[], MAX_RESPONSE_BYTES).await)?;
    let tags = soft(get_json(api, "/api/v2/torrents/tags", &[], MAX_RESPONSE_BYTES).await)?;
    let categories = cats.as_object().map(|m| m.keys().cloned().collect()).unwrap_or_default();
    let tags =
        tags.as_array().map(|a| a.iter().filter_map(Value::as_str).map(str::to_owned).collect()).unwrap_or_default();
    Ok((categories, tags))
}

pub(crate) async fn version(api: &Api<'_>) -> Result<Option<String>, AdapterError> {
    let f = get(api, "/api/v2/app/version", &[], 4096).await?;
    let v = f.text();
    let v = v.trim();
    Ok((!v.is_empty()).then(|| v.chars().take(40).collect()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn backoff_window() {
        let t0 = Instant::now();
        assert_eq!(backoff_left(t0, t0), Some(LOGIN_BACKOFF));
        assert_eq!(backoff_left(t0, t0 + Duration::from_secs(60)), Some(LOGIN_BACKOFF - Duration::from_secs(60)));
        assert_eq!(backoff_left(t0, t0 + LOGIN_BACKOFF), None);
        assert_eq!(backoff_left(t0, t0 + LOGIN_BACKOFF + Duration::from_secs(1)), None);
    }
}
