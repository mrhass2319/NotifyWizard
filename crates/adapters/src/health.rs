//! Upstream health collection (read-only).
//!
//! Healthy apps without a dedicated health endpoint return an empty list
//! after a cheap reachability call; errors propagate so the caller can mark
//! the source unreachable.

use chrono::{DateTime, Utc};
use serde_json::Value;
use shared_types::{AppKind, HealthCheck, HealthLevel};

use crate::event::{as_list, bool_at, date_at, human_size, i64_at, s, safe_https_url, truncate};
use crate::http::Api;
use crate::AdapterError;

const MESSAGE_MAX: usize = 300;

/// Prefix of health items NotifyWizard derives itself (vs. the app's own health list).
pub const SYNTH_PREFIX: &str = "nw.";
pub(crate) const SYNTH_DISK: &str = "nw.disk_space";
pub(crate) const SYNTH_UPDATE: &str = "nw.update";
pub(crate) const SYNTH_TASKS: &str = "nw.tasks";
pub(crate) const SYNTH_QUEUE: &str = "nw.queue";
pub(crate) const SYNTH_PROVIDERS: &str = "nw.providers";
pub(crate) const SYNTH_DOWNLOADS: &str = "nw.download_state";
pub(crate) const SYNTH_MEMORY: &str = "nw.memory";
pub(crate) const SYNTH_LIBRARIES: &str = "nw.libraries";

const GIB: i64 = 1 << 30;

/// Treat "endpoint missing / not readable / odd payload" as "skip" so older
/// app versions keep working. Auth and connectivity failures still propagate.
pub(crate) fn soft(r: Result<Value, AdapterError>) -> Result<Option<Value>, AdapterError> {
    match r {
        Ok(v) => Ok(Some(v)),
        Err(AdapterError::Status(_) | AdapterError::Malformed(_) | AdapterError::Forbidden(_)) => Ok(None),
        Err(e) => Err(e),
    }
}

/// Servarr `/diskspace` → `[{path, label, freeSpace, totalSpace}]`. Only the
/// leaf folder name is shown, never the full path.
pub(crate) fn disk_checks(v: &Value) -> Vec<HealthCheck> {
    let mut out = Vec::new();
    for d in as_list(v) {
        let (Some(free), Some(total)) = (i64_at(d, "freeSpace"), i64_at(d, "totalSpace")) else { continue };
        // Tiny/system mounts (boot, tmpfs, snaps) are noise.
        if total < 2 * GIB {
            continue;
        }
        let path = s(d, "path").unwrap_or_default();
        let leaf = crate::downloads::leaf(path);
        let name = if leaf.is_empty() { s(d, "label").filter(|l| !l.trim().is_empty()).unwrap_or("/") } else { leaf };
        let level = if free < GIB {
            HealthLevel::Error
        } else if free.saturating_mul(20) < total && free < 20 * GIB {
            HealthLevel::Warning
        } else {
            continue;
        };
        out.push(check(
            SYNTH_DISK,
            level,
            &format!("Low disk space on {}: {} free of {}", truncate(name, 60), human_size(free), human_size(total)),
            None,
        ));
    }
    // One item per level keeps the hysteresis key stable.
    out.sort_by_key(|c| std::cmp::Reverse(c.level as u8));
    if out.len() > 1 {
        let n = out.len();
        let level = out[0].level;
        let first = out[0].message.clone();
        out = vec![check(SYNTH_DISK, level, &format!("{first} (+{} more)", n - 1), None)];
    }
    out
}

/// Servarr `/update` → `[{version, installed, latest, installable}]`.
pub(crate) fn update_check(v: &Value) -> Option<HealthCheck> {
    let list = as_list(v);
    if list.iter().any(|u| bool_at(u, "latest") == Some(true) && bool_at(u, "installed") == Some(true)) {
        return None;
    }
    let latest = list.iter().find(|u| bool_at(u, "latest") == Some(true) && bool_at(u, "installed") != Some(true))?;
    let version = s(latest, "version").map(|v| truncate(v, 40));
    let msg = match version {
        Some(v) => format!("Update available: {v}"),
        None => "Update available".to_owned(),
    };
    Some(check(SYNTH_UPDATE, HealthLevel::Notice, &msg, None))
}

/// Servarr `/system/task` → scheduled tasks overdue by more than one interval (min 1h).
pub(crate) fn task_check(v: &Value, now: DateTime<Utc>) -> Option<HealthCheck> {
    let mut late: Vec<String> = Vec::new();
    for t in as_list(v) {
        let Some(interval) = i64_at(t, "interval").filter(|i| *i > 0) else { continue };
        let Some(next) = date_at(t, "nextExecution") else { continue };
        let grace = chrono::Duration::minutes(interval.max(60));
        if next + grace < now {
            late.push(truncate(s(t, "name").unwrap_or("task"), 60));
        }
    }
    if late.is_empty() {
        return None;
    }
    let n = late.len();
    late.truncate(5);
    Some(check(SYNTH_TASKS, HealthLevel::Warning, &format!("{n} scheduled task(s) overdue: {}", late.join(", ")), None))
}

async fn servarr_extras(api: &Api<'_>, prefix: &str) -> Result<Vec<HealthCheck>, AdapterError> {
    let mut out = Vec::new();
    if let Some(d) = soft(api.get(&format!("{prefix}/diskspace"), &[]).await)? {
        out.extend(disk_checks(&d));
    }
    if let Some(u) = soft(api.get(&format!("{prefix}/update"), &[]).await)? {
        out.extend(update_check(&u));
    }
    if let Some(t) = soft(api.get(&format!("{prefix}/system/task"), &[]).await)? {
        out.extend(task_check(&t, Utc::now()));
    }
    Ok(out)
}

/// Bazarr `/api/badges` → `{providers, status, ...}`: throttled providers and
/// health issue count (only the former adds information).
pub(crate) fn bazarr_badge_check(v: &Value) -> Option<HealthCheck> {
    let n = i64_at(v, "providers").or_else(|| i64_at(v, "data.providers")).filter(|n| *n > 0)?;
    Some(check(SYNTH_PROVIDERS, HealthLevel::Warning, &format!("{n} subtitle provider(s) throttled"), None))
}

/// Audiobookshelf `/api/libraries` → `{libraries: [...]}`.
pub(crate) fn abs_library_check(v: &Value) -> Option<HealthCheck> {
    let list = v.get("libraries").map(as_list).unwrap_or_else(|| as_list(v));
    list.is_empty().then(|| check(SYNTH_LIBRARIES, HealthLevel::Notice, "No libraries configured", None))
}

/// Build a check with a truncated message and an https-only wiki link.
pub(crate) fn check(source: &str, level: HealthLevel, message: &str, wiki: Option<&str>) -> HealthCheck {
    HealthCheck {
        source: truncate(source.trim(), 100),
        level,
        message: truncate(message.trim(), MESSAGE_MAX),
        wiki_url: wiki.and_then(safe_https_url),
    }
}

/// Warning for an optional endpoint the credentials may not read.
/// `what` names the data in plural, e.g. "book requests".
pub(crate) fn permission_warning(source: &str, reason: Option<&str>, what: &str) -> HealthCheck {
    let perm = reason
        .and_then(|r| {
            let lower = r.to_ascii_lowercase();
            let i = lower.find("missing permission")?;
            r.get(i + "missing permission".len()..)
        })
        .map(|rest| rest.trim_start_matches([':', ' ']))
        .and_then(|rest| {
            rest.split(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.' | ':'))).next()
        })
        .map(|p| p.trim_end_matches(['.', ':']))
        .filter(|p| !p.is_empty() && p.len() <= 64);
    let message = match perm {
        Some(p) => format!("API key lacks {p} permission; {what} are not monitored"),
        None => format!("API key is not allowed to read {what}; {what} are not monitored"),
    };
    check(source, HealthLevel::Warning, &message, None)
}

/// Treat `Forbidden` from an optional endpoint as a warning instead of a failure.
pub(crate) fn optional<T>(
    r: Result<T, AdapterError>,
    warnings: &mut Vec<HealthCheck>,
    source: &str,
    what: &str,
) -> Result<Option<T>, AdapterError> {
    match r {
        Ok(v) => Ok(Some(v)),
        Err(AdapterError::Forbidden(reason)) => {
            warnings.push(permission_warning(source, reason.as_deref(), what));
            Ok(None)
        }
        Err(e) => Err(e),
    }
}

pub(crate) fn level_from(raw: &str) -> HealthLevel {
    match raw.trim().to_ascii_lowercase().as_str() {
        "ok" => HealthLevel::Ok,
        "notice" | "info" => HealthLevel::Notice,
        "error" | "critical" | "fatal" => HealthLevel::Error,
        _ => HealthLevel::Warning,
    }
}

/// Servarr `[{source, type, message, wikiUrl}]`.
pub(crate) fn servarr_checks(v: &Value) -> Vec<HealthCheck> {
    as_list(v)
        .into_iter()
        .filter_map(|item| {
            let message = s(item, "message")?;
            Some(check(
                s(item, "source").unwrap_or("unknown"),
                level_from(s(item, "type").unwrap_or("warning")),
                message,
                s(item, "wikiUrl"),
            ))
        })
        .collect()
}

/// Seerr `/api/v1/status`.
pub(crate) fn seerr_checks(v: &Value) -> Vec<HealthCheck> {
    let mut out = Vec::new();
    if bool_at(v, "restartRequired") == Some(true) {
        out.push(check("restart", HealthLevel::Warning, "A restart is required to apply settings", None));
    }
    if bool_at(v, "updateAvailable") == Some(true) {
        let msg = match i64_at(v, "commitsBehind").filter(|n| *n > 0) {
            Some(n) => format!("Update available ({n} commits behind)"),
            None => "Update available".to_owned(),
        };
        out.push(check("update", HealthLevel::Notice, &msg, None));
    }
    out
}

/// Bazarr `/api/system/health` → `{data: [{object, issue}]}`.
pub(crate) fn bazarr_checks(v: &Value) -> Vec<HealthCheck> {
    as_list(v)
        .into_iter()
        .filter_map(|h| Some(check(s(h, "object").unwrap_or("bazarr"), HealthLevel::Warning, s(h, "issue")?, None)))
        .collect()
}

pub(crate) async fn collect(api: &Api<'_>) -> Result<Vec<HealthCheck>, AdapterError> {
    if let Some(p) = crate::servarr::profile(api.spec.app) {
        // Status first: proves reachability and the key even when health is empty.
        api.get(&format!("{}/system/status", p.api), &[]).await?;
        let h = api.get(&format!("{}/health", p.api), &[]).await?;
        let mut out = servarr_checks(&h);
        out.extend(servarr_extras(api, p.api).await?);
        return Ok(out);
    }
    match api.spec.app {
        AppKind::Seerr => Ok(seerr_checks(&api.get("/api/v1/status", &[]).await?)),
        AppKind::Bazarr => {
            let mut out = bazarr_checks(&api.get("/api/system/health", &[]).await?);
            if let Some(b) = soft(api.get("/api/badges", &[]).await)? {
                out.extend(bazarr_badge_check(&b));
            }
            Ok(out)
        }
        AppKind::Audiobookshelf => {
            let ping = api.get("/ping", &[]).await?;
            if bool_at(&ping, "success") == Some(false) {
                return Ok(vec![check("ping", HealthLevel::Error, "Server did not report success", None)]);
            }
            let mut out = Vec::new();
            if let Some(l) = soft(api.get("/api/libraries", &[]).await)? {
                out.extend(abs_library_check(&l));
            }
            Ok(out)
        }
        AppKind::Qbittorrent => crate::qbittorrent::health(api).await,
        AppKind::Slskd => crate::slskd::health(api).await,
        AppKind::Jdownloader => crate::jdownloader::health(api).await,
        AppKind::Questarr => crate::questarr::health(api).await,
        AppKind::Ombi => api.get("/api/v1/Status", &[]).await.map(|_| Vec::new()),
        AppKind::Unpackerr => api.get("/api/history", &[]).await.map(|_| Vec::new()),
        AppKind::Recyclarr => api.get("/api/v1/sync/jobs", &[]).await.map(|_| Vec::new()),
        AppKind::BookOrbit => {
            api.get("/api/v1/auth/me", &[]).await?;
            crate::bookorbit::probe_requests(api).await
        }
        AppKind::Shelfmark => {
            api.get("/api/status", &[]).await?;
            crate::shelfmark::probe_requests(api).await
        }
        // Custom (ingest only) and the Servarr family handled above.
        _ => Ok(Vec::new()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn servarr_mapping() {
        let long = "x".repeat(500);
        let v = json!([
            {"source": "IndexerStatusCheck", "type": "warning", "message": "Indexers unavailable", "wikiUrl": "https://wiki.servarr.com/sonarr/system#indexers"},
            {"source": "UpdateCheck", "type": "notice", "message": long, "wikiUrl": "http://insecure/x"},
            {"source": "DownloadClientCheck", "type": "error", "message": "Unable to communicate"},
            {"source": "Empty", "type": "error"}
        ]);
        let c = servarr_checks(&v);
        assert_eq!(c.len(), 3);
        assert_eq!(c[0].level, HealthLevel::Warning);
        assert!(c[0].wiki_url.as_deref().is_some_and(|u| u.starts_with("https://wiki.servarr.com")));
        assert_eq!(c[1].level, HealthLevel::Notice);
        assert_eq!(c[1].message.chars().count(), 300);
        assert!(c[1].wiki_url.is_none());
        assert_eq!(c[2].level, HealthLevel::Error);
    }

    #[test]
    fn seerr_and_bazarr_mapping() {
        let c = seerr_checks(
            &json!({"version": "2.0", "updateAvailable": true, "commitsBehind": 3, "restartRequired": true}),
        );
        assert_eq!(c.len(), 2);
        assert_eq!(c[1].message, "Update available (3 commits behind)");
        assert!(seerr_checks(&json!({"version": "2.0", "updateAvailable": false})).is_empty());
        let b = bazarr_checks(&json!({"data": [{"object": "Sonarr", "issue": "Cannot connect"}]}));
        assert_eq!(b.len(), 1);
        assert_eq!(b[0].source, "Sonarr");
    }

    #[test]
    fn permission_warning_names_the_missing_permission() {
        let w = permission_warning("book_requests", Some("Missing permission: book_request_access"), "book requests");
        assert_eq!(w.level, HealthLevel::Warning);
        assert_eq!(w.message, "API key lacks book_request_access permission; book requests are not monitored");
        let w = permission_warning("book_requests", None, "book requests");
        assert_eq!(w.message, "API key is not allowed to read book requests; book requests are not monitored");
        let mut warnings = Vec::new();
        let r: Result<Option<()>, _> = optional(Err(AdapterError::Unauthorized), &mut warnings, "x", "y");
        assert!(matches!(r, Err(AdapterError::Unauthorized)) && warnings.is_empty());
    }
}
