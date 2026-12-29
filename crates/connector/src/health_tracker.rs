//! Health-transition tracking with hysteresis.
//!
//! Turns per-poll observations into `HealthIssue` / `HealthRestored` /
//! `ApplicationUpdate` events only on *transitions*:
//! * a source failing [`FAIL_THRESHOLD`] polls in a row (unreachable, auth
//!   failure, access denied) and its first success afterwards;
//! * a health warning/error present on [`HEALTH_THRESHOLD`] consecutive health
//!   refreshes, and absent on as many refreshes afterwards;
//! * a new "update available" notice (once per version text).
//!
//! State is persisted in the poll snapshot so restarts don't re-alert.

use std::collections::BTreeMap;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use shared_types::{
    health_category as cat, AppKind, EventKind, HealthCheck, HealthLevel, NormalizedEvent, Origin, PollState, Severity,
};

pub const SNAPSHOT_KEY: &str = "_nw_tracker";
/// Consecutive failed polls before a source is reported down.
pub const FAIL_THRESHOLD: u32 = 2;
/// Consecutive health refreshes before an item is reported (or cleared).
pub const HEALTH_THRESHOLD: u32 = 2;
const MAX_ITEMS: usize = 50;

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
struct Conn {
    failures: u32,
    since: Option<DateTime<Utc>>,
    /// `(health_category, status)` once alerted.
    alerted: Option<(String, String)>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
struct Item {
    level: HealthLevel,
    message: String,
    seen: u32,
    missing: u32,
    since: Option<DateTime<Utc>>,
    alerted: Option<HealthLevel>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct Tracker {
    #[serde(default)]
    conn: Conn,
    #[serde(default)]
    items: BTreeMap<String, Item>,
    #[serde(default)]
    update_notified: Option<String>,
}

/// Identity of the source the events are about.
pub struct Subject<'a> {
    pub source_id: &'a str,
    pub source_name: &'a str,
    pub app: AppKind,
}

/// Map a poll error to `(health_category, status)`; `None` = not a source problem.
pub fn classify(e: &adapters::AdapterError) -> Option<(&'static str, &'static str)> {
    use adapters::AdapterError::*;
    match e {
        Unsupported(_) => None,
        Unauthorized | ApiKeyExpired | LoginBackoff { .. } => Some((cat::SOURCE_AUTH, "auth_failed")),
        Forbidden(_) => Some((cat::SOURCE_AUTH, "access_denied")),
        Unreachable(_) | Status(_) | Malformed(_) => Some((cat::SOURCE_UNREACHABLE, "unreachable")),
    }
}

fn hash(s: &str) -> String {
    hex::encode(&Sha256::digest(s.as_bytes())[..6])
}

fn level_slug(l: HealthLevel) -> &'static str {
    match l {
        HealthLevel::Ok => "ok",
        HealthLevel::Notice => "notice",
        HealthLevel::Warning => "warning",
        HealthLevel::Error => "error",
    }
}

fn is_update(c: &HealthCheck) -> bool {
    c.level == HealthLevel::Notice && (c.source == "update" || c.source.ends_with(".update"))
}

struct Ev<'a> {
    kind: EventKind,
    category: &'a str,
    status: &'a str,
    key: String,
    title: String,
    summary: String,
    since: Option<DateTime<Utc>>,
    extra: Vec<(&'static str, Value)>,
}

fn build(sub: &Subject<'_>, now: DateTime<Utc>, ev: Ev<'_>) -> NormalizedEvent {
    let mut fields: BTreeMap<String, Value> = BTreeMap::new();
    fields.insert("app".into(), json!(sub.app.display_name()));
    fields.insert("source_name".into(), json!(sub.source_name));
    fields.insert("status".into(), json!(ev.status));
    fields.insert("health_category".into(), json!(ev.category));
    if let Some(since) = ev.since {
        fields.insert("since".into(), json!(since.to_rfc3339()));
        if ev.kind == EventKind::HealthRestored {
            let mins = (now - since).num_minutes().max(0);
            fields.insert("downtime_minutes".into(), json!(mins));
        }
    }
    for (k, v) in ev.extra {
        fields.insert(k.into(), v);
    }
    let severity = match (ev.kind, ev.status) {
        (EventKind::HealthRestored, _) => Severity::Success,
        (_, "error" | "unreachable" | "auth_failed" | "access_denied") => Severity::Failure,
        (k, _) => k.default_severity(),
    };
    NormalizedEvent {
        dedup_key: format!("{}:{}:nwhealth:{}", sub.source_id, sub.app.slug(), ev.key),
        source_id: sub.source_id.to_owned(),
        app: sub.app,
        kind: ev.kind,
        severity,
        origin: Origin::Poll,
        occurred_at: now,
        title: ev.title,
        summary: ev.summary,
        fields,
        sensitive: false,
    }
}

impl Tracker {
    pub fn load(state: &PollState) -> Self {
        state.snapshot.get(SNAPSHOT_KEY).and_then(|v| serde_json::from_value(v.clone()).ok()).unwrap_or_default()
    }

    pub fn store(&self, state: &mut PollState) {
        if let Ok(v) = serde_json::to_value(self) {
            state.snapshot.insert(SNAPSHOT_KEY.into(), v);
        }
    }

    /// A poll failed with `(category, status)` and a sanitized `reason`.
    pub fn poll_failed(
        &mut self,
        sub: &Subject<'_>,
        (category, status): (&str, &str),
        reason: &str,
        now: DateTime<Utc>,
    ) -> Vec<NormalizedEvent> {
        self.conn.failures = self.conn.failures.saturating_add(1);
        let since = *self.conn.since.get_or_insert(now);
        if self.conn.failures < FAIL_THRESHOLD {
            return Vec::new();
        }
        if self.conn.alerted.as_ref().is_some_and(|(c, s)| c == category && s == status) {
            return Vec::new();
        }
        self.conn.alerted = Some((category.to_owned(), status.to_owned()));
        let what = match status {
            "auth_failed" => "authentication failed",
            "access_denied" => "access denied",
            _ => "unreachable",
        };
        vec![build(
            sub,
            now,
            Ev {
                kind: EventKind::HealthIssue,
                category,
                status,
                key: format!("{category}:{status}:{}", since.timestamp()),
                title: format!("{} {what}", sub.source_name),
                summary: reason.to_owned(),
                since: Some(since),
                extra: vec![
                    ("reason", json!(reason)),
                    ("message", json!(reason)),
                    ("level", json!("error")),
                    ("failures", json!(self.conn.failures)),
                ],
            },
        )]
    }

    /// A poll succeeded.
    pub fn poll_ok(&mut self, sub: &Subject<'_>, now: DateTime<Utc>) -> Vec<NormalizedEvent> {
        let conn = std::mem::take(&mut self.conn);
        let Some((category, status)) = conn.alerted else { return Vec::new() };
        let since = conn.since.unwrap_or(now);
        let what = if category == cat::SOURCE_AUTH { "access restored" } else { "reachable again" };
        vec![build(
            sub,
            now,
            Ev {
                kind: EventKind::HealthRestored,
                category: &category,
                status: "ok",
                key: format!("{category}:{status}:{}:restored", since.timestamp()),
                title: format!("{} {what}", sub.source_name),
                summary: format!("{} is responding normally again", sub.source_name),
                since: Some(since),
                extra: vec![("previous_status", json!(status)), ("level", json!("ok"))],
            },
        )]
    }

    /// A health refresh completed with `checks`. Items already notified by the
    /// app's own poll diff are skipped (see [`adapters::health_evented_by_poll`]).
    pub fn health_refreshed(
        &mut self,
        sub: &Subject<'_>,
        checks: &[HealthCheck],
        now: DateTime<Utc>,
    ) -> Vec<NormalizedEvent> {
        let mut out = Vec::new();
        let mut present: BTreeMap<String, &HealthCheck> = BTreeMap::new();
        for c in checks {
            if is_update(c) {
                if self.update_notified.as_deref() != Some(c.message.as_str()) {
                    self.update_notified = Some(c.message.clone());
                    out.push(build(
                        sub,
                        now,
                        Ev {
                            kind: EventKind::ApplicationUpdate,
                            category: cat::APP_UPDATE,
                            status: "update_available",
                            key: format!("update:{}", hash(&c.message)),
                            title: format!("{} update available", sub.source_name),
                            summary: c.message.clone(),
                            since: None,
                            extra: vec![("message", json!(c.message)), ("check", json!(c.source))],
                        },
                    ));
                }
                continue;
            }
            if !matches!(c.level, HealthLevel::Warning | HealthLevel::Error)
                || adapters::health_evented_by_poll(sub.app, &c.source)
            {
                continue;
            }
            // Keep the worst level per check source.
            let e = present.entry(c.source.clone()).or_insert(c);
            if c.level > e.level {
                *e = c;
            }
        }
        for (key, c) in &present {
            if !self.items.contains_key(key) && self.items.len() >= MAX_ITEMS {
                continue;
            }
            let item = self.items.entry(key.clone()).or_default();
            item.seen = item.seen.saturating_add(1);
            item.missing = 0;
            item.level = c.level;
            item.message = c.message.clone();
            let since = *item.since.get_or_insert(now);
            if item.seen >= HEALTH_THRESHOLD && item.alerted.is_none_or(|a| c.level > a) {
                item.alerted = Some(c.level);
                let level = level_slug(c.level);
                out.push(build(
                    sub,
                    now,
                    Ev {
                        kind: EventKind::HealthIssue,
                        category: cat::APP_HEALTH,
                        status: level,
                        key: format!("app_health:{}:{level}:{}", hash(key), since.timestamp()),
                        title: format!("{} health {level}", sub.source_name),
                        summary: c.message.clone(),
                        since: Some(since),
                        extra: vec![
                            ("check", json!(key)),
                            ("health_type", json!(key)),
                            ("level", json!(level)),
                            ("message", json!(c.message)),
                            ("reason", json!(c.message)),
                            ("wiki_url", json!(c.wiki_url)),
                        ],
                    },
                ));
            }
        }
        let gone: Vec<String> = self.items.keys().filter(|k| !present.contains_key(*k)).cloned().collect();
        for key in gone {
            let Some(item) = self.items.get_mut(&key) else { continue };
            item.missing = item.missing.saturating_add(1);
            item.seen = 0;
            if item.missing < HEALTH_THRESHOLD {
                continue;
            }
            let Some(item) = self.items.remove(&key) else { continue };
            if item.alerted.is_none() {
                continue;
            }
            let since = item.since.unwrap_or(now);
            out.push(build(
                sub,
                now,
                Ev {
                    kind: EventKind::HealthRestored,
                    category: cat::APP_HEALTH,
                    status: "ok",
                    key: format!("app_health:{}:{}:restored", hash(&key), since.timestamp()),
                    title: format!("{} health restored", sub.source_name),
                    summary: format!("Cleared: {}", item.message),
                    since: Some(since),
                    extra: vec![
                        ("check", json!(key)),
                        ("health_type", json!(key)),
                        ("level", json!("ok")),
                        ("message", json!(item.message)),
                        ("previous_status", json!(level_slug(item.level))),
                    ],
                },
            ));
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sub() -> Subject<'static> {
        Subject { source_id: "s1", source_name: "Living room Sonarr", app: AppKind::Qbittorrent }
    }

    fn t(min: i64) -> DateTime<Utc> {
        DateTime::<Utc>::from_timestamp(1_700_000_000 + min * 60, 0).unwrap_or_default()
    }

    fn hc(source: &str, level: HealthLevel, msg: &str) -> HealthCheck {
        HealthCheck { source: source.into(), level, message: msg.into(), wiki_url: None }
    }

    #[test]
    fn unreachable_needs_two_failures_and_restores_once() {
        let mut tr = Tracker::default();
        let s = sub();
        let unreach = (cat::SOURCE_UNREACHABLE, "unreachable");
        assert!(tr.poll_failed(&s, unreach, "upstream unreachable", t(0)).is_empty());
        let ev = tr.poll_failed(&s, unreach, "upstream unreachable", t(1));
        assert_eq!(ev.len(), 1);
        assert_eq!(ev[0].kind, EventKind::HealthIssue);
        assert_eq!(ev[0].fields["health_category"], json!(cat::SOURCE_UNREACHABLE));
        assert_eq!(ev[0].fields["since"], json!(t(0).to_rfc3339()));
        assert_eq!(ev[0].fields["source_name"], json!("Living room Sonarr"));
        assert!(tr.poll_failed(&s, unreach, "upstream unreachable", t(2)).is_empty(), "no repeat");
        // Category change while down (now auth) alerts once more.
        let auth = tr.poll_failed(&s, (cat::SOURCE_AUTH, "auth_failed"), "auth failed", t(3));
        assert_eq!(auth.len(), 1);
        assert_eq!(auth[0].fields["status"], json!("auth_failed"));
        let ok = tr.poll_ok(&s, t(10));
        assert_eq!(ok.len(), 1);
        assert_eq!(ok[0].kind, EventKind::HealthRestored);
        assert_eq!(ok[0].fields["downtime_minutes"], json!(10));
        assert!(tr.poll_ok(&s, t(11)).is_empty());
    }

    #[test]
    fn single_blip_is_silent() {
        let mut tr = Tracker::default();
        let s = sub();
        assert!(tr.poll_failed(&s, (cat::SOURCE_UNREACHABLE, "unreachable"), "x", t(0)).is_empty());
        assert!(tr.poll_ok(&s, t(1)).is_empty());
        assert!(tr.poll_failed(&s, (cat::SOURCE_UNREACHABLE, "unreachable"), "x", t(2)).is_empty());
    }

    #[test]
    fn health_items_need_two_refreshes_and_survive_persistence() {
        let s = sub();
        let mut state = PollState::default();
        let warn = [hc("connection", HealthLevel::Warning, "Firewalled")];
        let mut tr = Tracker::load(&state);
        assert!(tr.health_refreshed(&s, &warn, t(0)).is_empty());
        tr.store(&mut state);
        let mut tr = Tracker::load(&state);
        let ev = tr.health_refreshed(&s, &warn, t(5));
        assert_eq!(ev.len(), 1);
        assert_eq!(ev[0].fields["health_category"], json!(cat::APP_HEALTH));
        assert!(tr.health_refreshed(&s, &warn, t(10)).is_empty(), "no repeat while present");
        // Escalation to error alerts again.
        let err = [hc("connection", HealthLevel::Error, "Disconnected")];
        let ev = tr.health_refreshed(&s, &err, t(15));
        assert_eq!((ev.len(), ev[0].severity), (1, Severity::Failure));
        // One clean refresh is not enough to clear.
        assert!(tr.health_refreshed(&s, &[], t(20)).is_empty());
        let ev = tr.health_refreshed(&s, &[], t(25));
        assert_eq!(ev.len(), 1);
        assert_eq!(ev[0].kind, EventKind::HealthRestored);
        assert!(tr.health_refreshed(&s, &[], t(30)).is_empty());
    }

    #[test]
    fn flapping_item_never_alerts_and_notices_are_ignored() {
        let mut tr = Tracker::default();
        let s = sub();
        let warn = [hc("disk", HealthLevel::Warning, "low")];
        for i in 0..4 {
            let checks: &[HealthCheck] = if i % 2 == 0 { &warn } else { &[] };
            assert!(tr.health_refreshed(&s, checks, t(i)).is_empty());
        }
        let notice = [hc("x", HealthLevel::Notice, "fyi")];
        assert!(tr.health_refreshed(&s, &notice, t(5)).is_empty());
        assert!(tr.health_refreshed(&s, &notice, t(6)).is_empty());
    }

    #[test]
    fn updates_notify_once_per_version_and_servarr_native_items_are_skipped() {
        let mut tr = Tracker::default();
        let s = Subject { source_id: "s", source_name: "Sonarr", app: AppKind::Sonarr };
        let checks = [
            hc("nw.update", HealthLevel::Notice, "Update available: 4.1"),
            hc("IndexerStatusCheck", HealthLevel::Warning, "native"),
        ];
        let ev = tr.health_refreshed(&s, &checks, t(0));
        assert_eq!(ev.len(), 1);
        assert_eq!(ev[0].kind, EventKind::ApplicationUpdate);
        assert!(tr.health_refreshed(&s, &checks, t(1)).is_empty());
        assert!(tr.health_refreshed(&s, &checks, t(2)).is_empty(), "native health is evented by polling");
        let newer = [hc("nw.update", HealthLevel::Notice, "Update available: 4.2")];
        assert_eq!(tr.health_refreshed(&s, &newer, t(3)).len(), 1);
    }

    #[test]
    fn error_classification() {
        use adapters::AdapterError::*;
        assert_eq!(classify(&Unauthorized), Some((cat::SOURCE_AUTH, "auth_failed")));
        assert_eq!(classify(&Forbidden(None)), Some((cat::SOURCE_AUTH, "access_denied")));
        assert_eq!(classify(&Unreachable("x".into())), Some((cat::SOURCE_UNREACHABLE, "unreachable")));
        assert_eq!(classify(&Unsupported("x")), None);
    }
}
