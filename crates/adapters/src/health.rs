//! Upstream health collection (read-only).
//!
//! Healthy apps without a dedicated health endpoint return an empty list
//! after a cheap reachability call; errors propagate so the caller can mark
//! the source unreachable.

use serde_json::Value;
use shared_types::{AppKind, HealthCheck, HealthLevel};

use crate::event::{as_list, bool_at, i64_at, s, safe_https_url, truncate};
use crate::http::Api;
use crate::AdapterError;

const MESSAGE_MAX: usize = 300;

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
        return Ok(servarr_checks(&h));
    }
    match api.spec.app {
        AppKind::Seerr => Ok(seerr_checks(&api.get("/api/v1/status", &[]).await?)),
        AppKind::Bazarr => Ok(bazarr_checks(&api.get("/api/system/health", &[]).await?)),
        AppKind::Audiobookshelf => {
            let ping = api.get("/ping", &[]).await?;
            if bool_at(&ping, "success") == Some(false) {
                return Ok(vec![check("ping", HealthLevel::Error, "Server did not report success", None)]);
            }
            Ok(Vec::new())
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
