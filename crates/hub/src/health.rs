//! Hub-side status transitions: connectors going offline / online (heartbeat) and
//! destinations failing / recovering. Source and app health transitions are
//! produced by the connector (`connector::health_tracker`) and arrive as events.
//!
//! Every transition is emitted once (hysteresis + persisted state), stored as a
//! normal event and routed through the rules engine. They carry a
//! `health_category` field, so only rules that select their event types (for
//! example the managed "Send health notifications" rule) receive them.

use std::collections::BTreeMap;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use shared_types::{health_category as hc, AppKind, EventKind, NormalizedEvent, Origin, Severity};

use crate::models::{Connector, Destination, HealthNotify, Rule, StoredEvent, TemplateRef};
use crate::repo::{self, Repo, WorkspaceId};
use crate::routing::{FieldFilter, RuleExt};
use crate::util;

/// A connector reports status every 60 s; it is "offline" after 5 missed reports.
pub const OFFLINE_SECS: i64 = 300;
/// Consecutive failed delivery attempts before a destination is reported failing.
pub const DEST_FAIL_THRESHOLD: u32 = 3;
/// How often the hub checks connector heartbeats.
pub const CHECK_INTERVAL_SECS: u64 = 60;
/// Id of the rule managed by the "Send health notifications" setting.
pub const MANAGED_RULE_ID: &str = "health-default";

const STATE_COLL: &str = "health_state";

/// Persisted transition state of one hub-tracked subject.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct HealthState {
    pub name: String,
    /// True while an issue has been announced and not yet restored.
    pub alerted: bool,
    /// Consecutive failures (destinations).
    pub failures: u32,
    /// Start of the current problem.
    pub since: Option<DateTime<Utc>>,
    /// Sanitized reason of the last failure.
    pub reason: Option<String>,
    pub updated_at: Option<DateTime<Utc>>,
}

/// Destination health, as exposed to other hub modules (e.g. Resend status pages).
#[derive(Debug, Clone, Serialize)]
pub struct DestinationHealth {
    pub destination_id: String,
    pub name: String,
    pub failing: bool,
    pub consecutive_failures: u32,
    pub since: Option<DateTime<Utc>>,
    pub reason: Option<String>,
}

fn coll(ws: &WorkspaceId) -> String {
    repo::ws_coll(ws, STATE_COLL)
}

fn connector_key(id: &str) -> String {
    format!("connector:{id}")
}

fn destination_key(id: &str) -> String {
    format!("destination:{id}")
}

/// Strip URLs (may carry credentials) and control characters; bound the length.
pub fn sanitize_reason(raw: &str) -> String {
    let words: Vec<&str> =
        raw.split_whitespace().map(|w| if w.contains("://") || w.contains('@') { "[redacted]" } else { w }).collect();
    let clean: String = words.join(" ").chars().filter(|c| !c.is_control()).collect();
    util::truncate(&clean, 200)
}

struct Transition<'a> {
    subject_id: String,
    label: &'a str,
    name: &'a str,
    kind: EventKind,
    category: &'a str,
    status: &'a str,
    since: Option<DateTime<Utc>>,
    reason: Option<String>,
    title: String,
    summary: String,
    extra: Vec<(&'static str, Value)>,
}

fn build_event(t: Transition<'_>, now: DateTime<Utc>) -> NormalizedEvent {
    let mut fields: BTreeMap<String, Value> = BTreeMap::new();
    fields.insert("app".into(), json!(t.label));
    fields.insert("source_name".into(), json!(t.name));
    fields.insert("status".into(), json!(t.status));
    fields.insert("health_category".into(), json!(t.category));
    if let Some(since) = t.since {
        fields.insert("since".into(), json!(since.to_rfc3339()));
        if t.kind == EventKind::HealthRestored {
            fields.insert("downtime_minutes".into(), json!((now - since).num_minutes().max(0)));
        }
    }
    if let Some(r) = &t.reason {
        fields.insert("reason".into(), json!(r));
    }
    for (k, v) in t.extra {
        fields.insert(k.into(), v);
    }
    let severity = if t.kind == EventKind::HealthRestored { Severity::Success } else { Severity::Failure };
    let stamp = t.since.unwrap_or(now).timestamp();
    let phase = if t.kind == EventKind::HealthRestored { "restored" } else { "issue" };
    NormalizedEvent {
        dedup_key: format!("{}:nwhealth:{}:{stamp}:{phase}", t.subject_id, t.category),
        source_id: t.subject_id,
        app: AppKind::Custom,
        kind: t.kind,
        severity,
        origin: Origin::Poll,
        occurred_at: now,
        title: t.title,
        summary: t.summary,
        fields,
        sensitive: false,
    }
}

/// Store and route a hub-generated event (deduplicated by its key).
pub async fn emit(repo: &Repo, ws: &WorkspaceId, ev: NormalizedEvent) -> anyhow::Result<bool> {
    let stored = StoredEvent { event: ev, received_at: util::now() };
    let Some(r) = repo.insert_event(ws, &stored).await? else { return Ok(false) };
    if let Err(e) = crate::routing::route_event(repo, ws, &stored.event, &r).await {
        tracing::error!(error = %format!("{e:#}"), "routing health event failed");
    }
    Ok(true)
}

async fn load(repo: &Repo, ws: &WorkspaceId, key: &str) -> anyhow::Result<HealthState> {
    Ok(repo.get_value::<HealthState>(&coll(ws), key).await?.unwrap_or_default())
}

fn offline_minutes(last_seen: DateTime<Utc>, now: DateTime<Utc>) -> i64 {
    (now - last_seen).num_minutes().max(0)
}

/// Check every connector of `ws`; announce those whose heartbeat stopped.
pub async fn check_connectors(repo: &Repo, ws: &WorkspaceId, now: DateTime<Utc>) -> anyhow::Result<usize> {
    let mut emitted = 0;
    for c in repo.ws_list::<Connector>(ws).await? {
        if c.revoked {
            continue;
        }
        let Some(last) = c.last_seen else { continue };
        if (now - last).num_seconds() <= OFFLINE_SECS {
            continue;
        }
        let key = connector_key(&c.id);
        let mut st = load(repo, ws, &key).await?;
        if st.alerted {
            continue;
        }
        st.alerted = true;
        st.since = Some(last);
        st.name = c.name.clone();
        st.updated_at = Some(now);
        repo.put(&coll(ws), &key, &st).await?;
        let mins = offline_minutes(last, now);
        let ev = build_event(
            Transition {
                subject_id: key,
                label: "NotifyWizard connector",
                name: &c.name,
                kind: EventKind::HealthIssue,
                category: hc::CONNECTOR_OFFLINE,
                status: "offline",
                since: Some(last),
                reason: Some(format!("No heartbeat for {mins} minutes")),
                title: format!("Connector {} is offline", c.name),
                summary: format!("No heartbeat from connector {} for {mins} minutes.", c.name),
                extra: vec![("connector_version", json!(c.version))],
            },
            now,
        );
        if emit(repo, ws, ev).await? {
            emitted += 1;
        }
    }
    Ok(emitted)
}

/// Called when a connector reports in after a gap: announce recovery if it was offline.
pub async fn connector_seen(repo: &Repo, ws: &WorkspaceId, c: &Connector) -> anyhow::Result<bool> {
    let key = connector_key(&c.id);
    let st = load(repo, ws, &key).await?;
    if !st.alerted {
        return Ok(false);
    }
    let now = util::now();
    repo.put(&coll(ws), &key, &HealthState { name: c.name.clone(), updated_at: Some(now), ..Default::default() })
        .await?;
    let mins = st.since.map(|s| offline_minutes(s, now)).unwrap_or(0);
    let ev = build_event(
        Transition {
            subject_id: key,
            label: "NotifyWizard connector",
            name: &c.name,
            kind: EventKind::HealthRestored,
            category: hc::CONNECTOR_OFFLINE,
            status: "online",
            since: st.since,
            reason: None,
            title: format!("Connector {} is back online", c.name),
            summary: format!("Connector {} is reporting again after {mins} minutes.", c.name),
            extra: vec![("previous_status", json!("offline")), ("connector_version", json!(c.version))],
        },
        now,
    );
    emit(repo, ws, ev).await
}

/// Record one delivery attempt to a destination (hook from `delivery::process_entry`).
/// Announces "failing" after [`DEST_FAIL_THRESHOLD`] consecutive failures and
/// "recovered" on the next success.
pub async fn record_delivery(
    repo: &Repo,
    ws: &WorkspaceId,
    dest: &Destination,
    ok: bool,
    reason: Option<&str>,
) -> anyhow::Result<bool> {
    let key = destination_key(&dest.id);
    let st = load(repo, ws, &key).await?;
    let now = util::now();
    if ok {
        if st.failures == 0 && !st.alerted {
            return Ok(false);
        }
        repo.put(
            &coll(ws),
            &key,
            &HealthState { name: dest.name.clone(), updated_at: Some(now), ..Default::default() },
        )
        .await?;
        if !st.alerted {
            return Ok(false);
        }
        let ev = build_event(
            Transition {
                subject_id: key,
                label: "Destination",
                name: &dest.name,
                kind: EventKind::HealthRestored,
                category: hc::DESTINATION_FAILING,
                status: "ok",
                since: st.since,
                reason: None,
                title: format!("Destination {} recovered", dest.name),
                summary: format!("Deliveries to {} succeed again.", dest.name),
                extra: vec![("previous_status", json!("failing")), ("failures", json!(st.failures))],
            },
            now,
        );
        return emit(repo, ws, ev).await;
    }
    let mut next = st.clone();
    next.name = dest.name.clone();
    next.failures = st.failures.saturating_add(1);
    next.since = st.since.or(Some(now));
    next.reason = reason.map(sanitize_reason);
    next.updated_at = Some(now);
    let announce = !st.alerted && next.failures >= DEST_FAIL_THRESHOLD;
    next.alerted |= announce;
    repo.put(&coll(ws), &key, &next).await?;
    if !announce {
        return Ok(false);
    }
    let ev = build_event(
        Transition {
            subject_id: key,
            label: "Destination",
            name: &dest.name,
            kind: EventKind::HealthIssue,
            category: hc::DESTINATION_FAILING,
            status: "failing",
            since: next.since,
            reason: next.reason.clone(),
            title: format!("Destination {} is failing", dest.name),
            summary: format!("{} consecutive deliveries to {} failed.", next.failures, dest.name),
            extra: vec![("failures", json!(next.failures))],
        },
        now,
    );
    emit(repo, ws, ev).await
}

/// Health of every destination with recorded failures (integration point for
/// destination status displays, e.g. Resend).
pub async fn destination_health(repo: &Repo, ws: &WorkspaceId) -> anyhow::Result<Vec<DestinationHealth>> {
    let mut out = Vec::new();
    for (id, _, st) in repo.list::<HealthState>(&coll(ws)).await? {
        let Some(dest_id) = id.strip_prefix("destination:") else { continue };
        if st.failures == 0 && !st.alerted {
            continue;
        }
        out.push(DestinationHealth {
            destination_id: dest_id.to_owned(),
            name: st.name,
            failing: st.alerted,
            consecutive_failures: st.failures,
            since: st.since,
            reason: st.reason,
        });
    }
    Ok(out)
}

/// Create, update or disable the managed rule behind "Send health notifications".
pub async fn apply_managed_rule(repo: &Repo, ws: &WorkspaceId, cfg: &HealthNotify) -> anyhow::Result<()> {
    let existing: Option<Rule> = repo.ws_get(ws, MANAGED_RULE_ID).await?;
    if !cfg.enabled {
        if let Some(mut r) = existing.filter(|r| r.enabled) {
            r.enabled = false;
            repo.ws_put(ws, MANAGED_RULE_ID, &r).await?;
        }
        return Ok(());
    }
    let mut rule = existing.unwrap_or_else(|| Rule {
        id: MANAGED_RULE_ID.into(),
        name: "Health notifications".into(),
        enabled: true,
        source_ids: Vec::new(),
        apps: Vec::new(),
        kinds: Vec::new(),
        min_severity: Severity::Info,
        destination_ids: Vec::new(),
        template: TemplateRef::Builtin,
        ext: RuleExt { order: -100, ..Default::default() },
    });
    rule.enabled = true;
    rule.kinds = vec![EventKind::HealthIssue, EventKind::HealthRestored, EventKind::ApplicationUpdate];
    rule.destination_ids = cfg.destination_ids.clone();
    rule.ext.field_filters.retain(|f| f.field != "health_category");
    rule.ext.field_filters.push(FieldFilter { field: "health_category".into(), values: cfg.categories.clone() });
    repo.ws_put(ws, MANAGED_RULE_ID, &rule).await?;
    Ok(())
}

/// Resend account checks run every this many heartbeat ticks (10 minutes).
const RESEND_EVERY_TICKS: u64 = 10;
/// Consecutive failing Resend checks before announcing (hysteresis).
const RESEND_FAIL_THRESHOLD: u32 = 2;
const RESEND_KEY: &str = "resend:account";

/// Turn the current Resend account health into issue / restored transitions.
/// Only warnings and errors count; an issue is announced after
/// [`RESEND_FAIL_THRESHOLD`] consecutive failing checks, re-announced when the
/// set of problems changes, and restored on the first clean check.
pub async fn record_resend(
    repo: &Repo,
    ws: &WorkspaceId,
    checks: &[shared_types::HealthCheck],
    now: DateTime<Utc>,
) -> anyhow::Result<bool> {
    use shared_types::HealthLevel;
    let mut problems: Vec<String> = checks
        .iter()
        .filter(|c| matches!(c.level, HealthLevel::Warning | HealthLevel::Error))
        .map(|c| sanitize_reason(&c.message))
        .collect();
    problems.sort();
    problems.dedup();
    let st = load(repo, ws, RESEND_KEY).await?;
    if problems.is_empty() {
        if st.failures == 0 && !st.alerted {
            return Ok(false);
        }
        repo.put(
            &coll(ws),
            RESEND_KEY,
            &HealthState { name: "Resend".into(), updated_at: Some(now), ..Default::default() },
        )
        .await?;
        if !st.alerted {
            return Ok(false);
        }
        let ev = build_event(
            Transition {
                subject_id: RESEND_KEY.into(),
                label: "Resend",
                name: "Resend account",
                kind: EventKind::HealthRestored,
                category: hc::RESEND_ACCOUNT,
                status: "ok",
                since: st.since,
                reason: None,
                title: "Resend account is healthy again".into(),
                summary: "All Resend account checks pass again.".into(),
                extra: vec![("previous_status", json!("issue"))],
            },
            now,
        );
        return emit(repo, ws, ev).await;
    }
    let reason = util::truncate(&problems.join("; "), 300);
    let errors = checks.iter().any(|c| c.level == HealthLevel::Error);
    let mut next = st.clone();
    next.name = "Resend".into();
    next.failures = st.failures.saturating_add(1);
    next.since = st.since.or(Some(now));
    next.updated_at = Some(now);
    let changed = st.alerted && st.reason.as_deref() != Some(reason.as_str());
    let announce = (!st.alerted && next.failures >= RESEND_FAIL_THRESHOLD) || changed;
    next.alerted |= announce;
    next.reason = Some(reason.clone());
    repo.put(&coll(ws), RESEND_KEY, &next).await?;
    if !announce {
        return Ok(false);
    }
    let mut ev = build_event(
        Transition {
            subject_id: RESEND_KEY.into(),
            label: "Resend",
            name: "Resend account",
            kind: EventKind::HealthIssue,
            category: hc::RESEND_ACCOUNT,
            status: if errors { "error" } else { "warning" },
            since: next.since,
            reason: Some(reason.clone()),
            title: format!("Resend account: {} issue{}", problems.len(), if problems.len() == 1 { "" } else { "s" }),
            summary: reason,
            extra: vec![("issues", json!(problems))],
        },
        now,
    );
    if changed {
        // A changed problem set is a new announcement, not a retry of the old one.
        ev.dedup_key = format!("{}:{}", ev.dedup_key, now.timestamp());
    }
    emit(repo, ws, ev).await
}

/// Periodic checks across all workspaces: connector heartbeats every tick,
/// Resend account health every [`RESEND_EVERY_TICKS`] ticks.
pub async fn run_checker(ctx: crate::delivery::DeliveryCtx, origin: String) {
    let repo = ctx.repo.clone();
    let mut tick = tokio::time::interval(std::time::Duration::from_secs(CHECK_INTERVAL_SECS));
    let mut n: u64 = 0;
    loop {
        tick.tick().await;
        n = n.wrapping_add(1);
        let check_resend = n % RESEND_EVERY_TICKS == 1;
        let ids = match repo.list_ids(repo::WORKSPACES).await {
            Ok(ids) => ids,
            Err(e) => {
                tracing::warn!(error = %e, "health checker: listing workspaces failed");
                continue;
            }
        };
        for id in ids {
            let ws = WorkspaceId::authorized(id);
            if let Err(e) = check_connectors(&repo, &ws, util::now()).await {
                tracing::warn!(error = %format!("{e:#}"), "health checker failed");
            }
            if check_resend {
                let has_key = repo.settings(&ws).await.map(|s| s.resend_api_key.is_some()).unwrap_or(false);
                if has_key {
                    let checks = crate::resend_api::resend_health(&ctx, &ws, &origin).await;
                    if let Err(e) = record_resend(&repo, &ws, &checks, util::now()).await {
                        tracing::warn!(error = %format!("{e:#}"), "resend health check failed");
                    }
                }
            }
        }
    }
}
