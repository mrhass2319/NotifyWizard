//! JDownloader 2 via its local "Deprecated API" REST interface (read-only).
//!
//! Assumptions (JDownloader exposes no versioned public spec for the local API):
//! * The API is enabled in *Settings → Advanced → `RemoteAPI: Deprecated API`*
//!   and listens on port 3128 by default; the base URL points at it.
//! * `GET /jd/version` (fallback `GET /jd/getCoreRevision`) returns a JSON
//!   number or string; responses may be wrapped as `{"data": ...}`.
//! * `POST /downloadsV2/queryPackages` is a read-only query. The local API
//!   expects positional parameters wrapped as `{"params": [PackageQuery]}`
//!   (a bare JSON array is answered with HTTP 500); the answer is
//!   `{"data": [{uuid, name, finished, status, bytesTotal, bytesLoaded, childCount}]}`.
//! * The local API has no authentication of its own; when a username and
//!   password are configured they are sent as HTTP Basic credentials (for a
//!   reverse proxy in front of JDownloader).
//!
//! * Health (optional, skipped on 404): `GET /downloadcontroller/getCurrentState`
//!   (a JSON string) and `GET /system/getSystemInfos` (`heapUsed`/`heapMax`).
//!
//! Package `saveTo` folders are never requested or emitted.

use chrono::Utc;
use serde_json::{json, Value};
use shared_types::{AppKind, HealthCheck, HealthLevel, Origin, PollState};

use crate::downloads::{diff_downloads, DownloadItem, Phase};
use crate::event::{as_list, bool_at, human_size, i64_at, id_str, put, s, short_hash, EventCtx};
use crate::health::{check, SYNTH_DOWNLOADS, SYNTH_MEMORY};
use crate::http::{check_status, Api, Fetched, MAX_RESPONSE_BYTES};
use crate::servarr::common::PollOutput;
use crate::AdapterError;

const STALL_AFTER_SECS: i64 = i64::MAX;
const MAX_PACKAGES: i64 = 500;

/// Parse a JSON body regardless of the (often missing) content type and unwrap `{"data": ...}`.
fn lenient_json(f: Fetched) -> Result<Value, AdapterError> {
    let f = check_status(f)?;
    let v = f.json()?;
    Ok(match v {
        Value::Object(ref m) if m.contains_key("data") && m.len() <= 2 => m.get("data").cloned().unwrap_or(Value::Null),
        other => other,
    })
}

async fn version(api: &Api<'_>) -> Result<Option<String>, AdapterError> {
    let f = api.get_raw("/jd/version", &[], &[], 64 * 1024).await?;
    let v = if f.status == 404 {
        lenient_json(api.get_raw("/jd/getCoreRevision", &[], &[], 64 * 1024).await?)?
    } else {
        lenient_json(f)?
    };
    Ok(match v {
        Value::Number(n) => Some(n.to_string()),
        Value::String(s) if !s.trim().is_empty() => Some(s.trim().chars().take(40).collect()),
        _ => None,
    })
}

fn query_body() -> Vec<u8> {
    let query = json!({
        "bytesLoaded": true,
        "bytesTotal": true,
        "childCount": true,
        "enabled": true,
        "finished": true,
        "running": true,
        "status": true,
        "saveTo": false,
        "startAt": 0,
        "maxResults": MAX_PACKAGES,
    });
    serde_json::to_vec(&json!({ "params": [query] })).unwrap_or_default()
}

pub(crate) fn package_items(list: &Value) -> Vec<DownloadItem> {
    let mut out = Vec::new();
    for p in as_list(list) {
        let name = s(p, "name").unwrap_or("JDownloader package").to_owned();
        let id = id_str(p, "uuid").filter(|u| u.len() <= 40).unwrap_or_else(|| short_hash(&name));
        let status = s(p, "status").unwrap_or_default().to_ascii_lowercase();
        let total = i64_at(p, "bytesTotal");
        let loaded = i64_at(p, "bytesLoaded");
        let failed = ["error", "fail", "offline", "not found", "aborted"].iter().any(|w| status.contains(w));
        let finished = bool_at(p, "finished") == Some(true)
            || (total.is_some_and(|t| t > 0) && total == loaded && status.contains("finished"));
        let phase = if failed {
            Phase::Failed
        } else if finished {
            Phase::Done
        } else {
            Phase::Active
        };
        let mut item = DownloadItem::new(id, phase, name).size(total);
        put(&mut item.fields, "files", i64_at(p, "childCount").filter(|n| *n > 0));
        put(&mut item.fields, "download_client", Some("JDownloader"));
        if failed {
            item.reason = s(p, "status").map(|r| crate::event::truncate(r, 120));
        }
        out.push(item);
    }
    out
}

async fn packages(api: &Api<'_>) -> Result<Value, AdapterError> {
    lenient_json(
        api.post_raw("/downloadsV2/queryPackages", "application/json", query_body(), &[], MAX_RESPONSE_BYTES).await?,
    )
}

pub(crate) async fn poll(api: &Api<'_>, state: &mut PollState) -> Result<PollOutput, AdapterError> {
    let ctx = EventCtx { app: AppKind::Jdownloader, source_id: &api.spec.id, origin: Origin::Poll };
    let version = version(api).await?;
    let list = packages(api).await?;
    let events = diff_downloads(&ctx, state, state.primed, package_items(&list), STALL_AFTER_SECS, Utc::now());
    state.primed = true;
    Ok(PollOutput { events, version, warnings: Vec::new() })
}

/// Optional read-only GET; 404/odd payloads (older JDownloader builds) are skipped.
async fn optional_get(api: &Api<'_>, path: &str) -> Result<Option<Value>, AdapterError> {
    match api.get_raw(path, &[], &[], 64 * 1024).await.and_then(lenient_json) {
        Ok(v) => Ok(Some(v)),
        Err(AdapterError::Status(_) | AdapterError::Malformed(_) | AdapterError::Forbidden(_)) => Ok(None),
        Err(e) => Err(e),
    }
}

/// `/downloadcontroller/getCurrentState` (`"RUNNING"`, `"IDLE"`, `"PAUSE"`, `"STOPPED_STATE"`...)
/// and `/system/getSystemInfos` (`heapUsed`, `heapMax`).
pub(crate) fn health_from(state: Option<&Value>, infos: Option<&Value>) -> Vec<HealthCheck> {
    let mut out = Vec::new();
    if let Some(st) = state.and_then(Value::as_str).map(str::to_ascii_uppercase) {
        if st.contains("PAUSE") {
            out.push(check(SYNTH_DOWNLOADS, HealthLevel::Notice, "Downloads are paused", None));
        }
    }
    if let Some(i) = infos {
        if let (Some(used), Some(max)) = (i64_at(i, "heapUsed"), i64_at(i, "heapMax").filter(|m| *m > 0)) {
            let pct = used.saturating_mul(100) / max;
            if pct >= 90 {
                out.push(check(
                    SYNTH_MEMORY,
                    HealthLevel::Warning,
                    &format!("Java heap {pct}% used ({} of {})", human_size(used), human_size(max)),
                    None,
                ));
            }
        }
    }
    out
}

pub(crate) async fn health(api: &Api<'_>) -> Result<Vec<HealthCheck>, AdapterError> {
    version(api).await?;
    let state = optional_get(api, "/downloadcontroller/getCurrentState").await?;
    let infos = optional_get(api, "/system/getSystemInfos").await?;
    Ok(health_from(state.as_ref(), infos.as_ref()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn query_body_wraps_params() {
        let v: Value = serde_json::from_slice(&query_body()).unwrap_or_default();
        let q = v.get("params").and_then(Value::as_array).and_then(|a| a.first()).cloned().unwrap_or_default();
        assert_eq!(v.get("params").and_then(Value::as_array).map(Vec::len), Some(1));
        assert_eq!(q.get("saveTo"), Some(&json!(false)));
        assert_eq!(q.get("maxResults"), Some(&json!(MAX_PACKAGES)));
    }
}
