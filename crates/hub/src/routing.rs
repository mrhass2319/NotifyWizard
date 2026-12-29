//! Event → delivery routing.
//!
//! A [`Rule`] matches an event when every configured condition passes (empty
//! filters match everything). Advanced conditions live in [`RuleExt`] which is
//! stored with `#[serde(default)]` so rules saved by older versions keep
//! working unchanged.

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::sync::{LazyLock, Mutex};

use chrono::{DateTime, Timelike, Utc};
use serde::{Deserialize, Serialize};
use shared_types::{NormalizedEvent, Origin, Severity};

use crate::models::{Delivery, DeliveryStatus, Destination, EventRef, Rule, TemplateRef};
use crate::repo::{Repo, WorkspaceId};
use crate::util;

/// Maximum number of keywords per keyword list.
pub const MAX_KEYWORDS: usize = 20;
/// Maximum length (chars) of a single keyword.
pub const MAX_KEYWORD_LEN: usize = 100;
/// Upper bounds for throttling settings.
pub const MAX_THROTTLE_COUNT: u32 = 10_000;
pub const MAX_THROTTLE_WINDOW_SECS: u32 = 7 * 24 * 3600;

/// Origins selectable in the rule builder.
pub const ORIGINS: [Origin; 6] =
    [Origin::Webhook, Origin::Poll, Origin::AppriseIngest, Origin::NtfyIngest, Origin::Manual, Origin::Newsletter];

pub fn origin_slug(o: Origin) -> &'static str {
    match o {
        Origin::Webhook => "webhook",
        Origin::Poll => "poll",
        Origin::AppriseIngest => "apprise_ingest",
        Origin::NtfyIngest => "ntfy_ingest",
        Origin::Manual => "manual",
        Origin::Newsletter => "newsletter",
    }
}

pub fn origin_label(o: Origin) -> &'static str {
    match o {
        Origin::Webhook => "Webhook",
        Origin::Poll => "Polling",
        Origin::AppriseIngest => "Apprise ingest",
        Origin::NtfyIngest => "ntfy ingest",
        Origin::Manual => "Manual / test",
        Origin::Newsletter => "Newsletter",
    }
}

pub fn origin_from_slug(s: &str) -> Option<Origin> {
    ORIGINS.into_iter().find(|o| origin_slug(*o) == s)
}

/// Quiet hours: while active, the rule does not match (optionally except failures).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct QuietHours {
    /// Minutes after local midnight (0..1440).
    pub start_min: u16,
    /// Minutes after local midnight (0..1440). `end < start` spans midnight.
    pub end_min: u16,
    /// Offset of the local time zone from UTC in minutes (-720..=840).
    pub utc_offset_min: i16,
    /// Failures are still delivered during quiet hours.
    pub allow_failures: bool,
}

impl QuietHours {
    /// True if `now` falls inside the quiet window.
    pub fn active_at(&self, now: DateTime<Utc>) -> bool {
        if self.start_min == self.end_min {
            return false;
        }
        let utc_min = i32::try_from(now.hour() * 60 + now.minute()).unwrap_or(0);
        let local = (utc_min + i32::from(self.utc_offset_min)).rem_euclid(1440);
        let (s, e) = (i32::from(self.start_min), i32::from(self.end_min));
        if s < e {
            local >= s && local < e
        } else {
            local >= s || local < e
        }
    }
}

/// At most `max` deliveries per destination within `window_secs` for this rule.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Throttle {
    pub max: u32,
    pub window_secs: u32,
}

/// Advanced rule conditions/actions (all optional, backward compatible).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct RuleExt {
    /// Case-insensitive substrings; the event's title or summary must contain at least one.
    pub contains: Vec<String>,
    /// Case-insensitive substrings; the event is rejected if title or summary contains any.
    pub exclude: Vec<String>,
    /// Allowed origins (empty = any).
    pub origins: Vec<Origin>,
    pub quiet_hours: Option<QuietHours>,
    pub throttle: Option<Throttle>,
    /// Evaluation order: lower values are evaluated first (ties sorted by name).
    pub order: i32,
    /// Event field filters (e.g. tags, quality profile, category); all must match.
    pub field_filters: Vec<FieldFilter>,
}

/// Matches when the event field (string or list) equals any value, case-insensitively.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct FieldFilter {
    pub field: String,
    pub values: Vec<String>,
}

pub const MAX_FIELD_FILTERS: usize = 12;
pub const MAX_FILTER_VALUES: usize = 50;

/// Fields rule filters may test: metadata-backed fields plus the health category.
pub fn filter_fields() -> impl Iterator<Item = (&'static str, &'static str)> {
    shared_types::SourceMetadata::FILTER_FIELDS.iter().copied().chain([("health_category", "Health category")])
}

pub fn filter_field_label(field: &str) -> Option<&'static str> {
    filter_fields().find(|(f, _)| *f == field).map(|(_, l)| l)
}

impl FieldFilter {
    pub fn matches(&self, ev: &NormalizedEvent) -> bool {
        let Some(v) = ev.fields.get(&self.field) else { return false };
        let hit = |s: &str| self.values.iter().any(|w| w.eq_ignore_ascii_case(s.trim()));
        match v {
            serde_json::Value::String(s) => hit(s),
            serde_json::Value::Array(a) => a.iter().any(|x| x.as_str().is_some_and(hit)),
            serde_json::Value::Number(n) => hit(&n.to_string()),
            _ => false,
        }
    }
}

/// Normalize a user-supplied keyword list: trimmed, lowercased, deduplicated, bounded.
pub fn normalize_keywords(raw: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for part in raw.split([',', '\n']) {
        let k: String = part.trim().to_lowercase().chars().take(MAX_KEYWORD_LEN).collect();
        if !k.is_empty() && !out.contains(&k) {
            out.push(k);
        }
        if out.len() >= MAX_KEYWORDS {
            break;
        }
    }
    out
}

/// Result of one condition check (for the "Test rule" explanation).
#[derive(Debug, Clone, Serialize)]
pub struct Check {
    pub label: &'static str,
    pub passed: bool,
    pub detail: String,
}

fn or_list(items: &[String]) -> String {
    match items.len() {
        0 => String::new(),
        1 => items[0].clone(),
        n => format!("{} or {}", items[..n - 1].join(", "), items[n - 1]),
    }
}

fn text_contains(ev: &NormalizedEvent, kw: &str) -> bool {
    ev.title.to_lowercase().contains(kw) || ev.summary.to_lowercase().contains(kw)
}

/// NotifyWizard-generated status transitions (connector/source/destination health)
/// are opt-in: catch-all rules ("any event type") don't receive them.
pub fn is_status_transition(ev: &NormalizedEvent) -> bool {
    ev.fields.contains_key("health_category")
}

/// Evaluate each condition of `rule` against `ev` at time `now`.
pub fn explain(rule: &Rule, ev: &NormalizedEvent, now: DateTime<Utc>) -> Vec<Check> {
    let mut out = Vec::new();
    let x = &rule.ext;
    out.push(Check {
        label: "Enabled",
        passed: rule.enabled,
        detail: if rule.enabled { "Rule is enabled.".into() } else { "Rule is disabled.".into() },
    });
    if !rule.source_ids.is_empty() {
        let ok = rule.source_ids.iter().any(|s| s == &ev.source_id);
        out.push(Check {
            label: "Source",
            passed: ok,
            detail: if ok { "Event source is selected.".into() } else { "Event source is not selected.".into() },
        });
    }
    if !rule.apps.is_empty() {
        let ok = rule.apps.contains(&ev.app);
        let names: Vec<String> = rule.apps.iter().map(|a| a.display_name().to_owned()).collect();
        out.push(Check {
            label: "App",
            passed: ok,
            detail: format!(
                "{} {} {}.",
                ev.app.display_name(),
                if ok { "is one of" } else { "is not" },
                or_list(&names)
            ),
        });
    }
    if rule.kinds.is_empty() && is_status_transition(ev) {
        out.push(Check {
            label: "Event",
            passed: false,
            detail: "Status notifications (health category set) only match rules that select their event types.".into(),
        });
    }
    if !rule.kinds.is_empty() {
        let ok = rule.kinds.contains(&ev.kind);
        let names: Vec<String> = rule.kinds.iter().map(|k| k.label()).collect();
        out.push(Check {
            label: "Event",
            passed: ok,
            detail: format!("{} {} {}.", ev.kind.label(), if ok { "is one of" } else { "is not" }, or_list(&names)),
        });
    }
    let sev_ok = ev.severity >= rule.min_severity;
    out.push(Check {
        label: "Severity",
        passed: sev_ok,
        detail: format!(
            "{} {} {}.",
            ev.severity.slug(),
            if sev_ok { "is at least" } else { "is below" },
            rule.min_severity.slug()
        ),
    });
    if !x.origins.is_empty() {
        let ok = x.origins.contains(&ev.origin);
        out.push(Check {
            label: "Origin",
            passed: ok,
            detail: format!(
                "Received via {} ({}).",
                origin_label(ev.origin),
                if ok { "allowed" } else { "not allowed" }
            ),
        });
    }
    if !x.contains.is_empty() {
        let hit = x.contains.iter().find(|k| text_contains(ev, k));
        out.push(Check {
            label: "Contains",
            passed: hit.is_some(),
            detail: match hit {
                Some(k) => format!("Title/summary contains \"{k}\"."),
                None => format!("Title/summary contains none of: {}.", x.contains.join(", ")),
            },
        });
    }
    if !x.exclude.is_empty() {
        let hit = x.exclude.iter().find(|k| text_contains(ev, k));
        out.push(Check {
            label: "Exclude",
            passed: hit.is_none(),
            detail: match hit {
                Some(k) => format!("Title/summary contains excluded keyword \"{k}\"."),
                None => "No excluded keyword found.".into(),
            },
        });
    }
    for f in x.field_filters.iter().filter(|f| !f.values.is_empty()) {
        let ok = f.matches(ev);
        let label = filter_field_label(&f.field).unwrap_or("Field");
        out.push(Check {
            label: "Field",
            passed: ok,
            detail: format!("{label} {} {}.", if ok { "is one of" } else { "is not" }, or_list(&f.values)),
        });
    }
    if let Some(q) = &x.quiet_hours {
        let active = q.active_at(now);
        let bypass = active && q.allow_failures && ev.severity == Severity::Failure;
        out.push(Check {
            label: "Quiet hours",
            passed: !active || bypass,
            detail: if !active {
                "Outside quiet hours.".into()
            } else if bypass {
                "Inside quiet hours, but failures are allowed.".into()
            } else {
                "Inside quiet hours.".into()
            },
        });
    }
    out
}

/// True if the rule applies to the event at time `now`.
pub fn rule_matches_at(rule: &Rule, ev: &NormalizedEvent, now: DateTime<Utc>) -> bool {
    explain(rule, ev, now).iter().all(|c| c.passed)
}

/// True if the rule applies to the event right now (empty filters match everything).
pub fn rule_matches(rule: &Rule, ev: &NormalizedEvent) -> bool {
    rule_matches_at(rule, ev, util::now())
}

/// Rules in evaluation order: `ext.order` ascending, then name, then id.
pub fn sort_rules(rules: &mut [&Rule]) {
    rules.sort_by(|a, b| a.ext.order.cmp(&b.ext.order).then_with(|| a.name.cmp(&b.name)).then_with(|| a.id.cmp(&b.id)));
}

/// Planned deliveries: destination id → (rule id, template). One per
/// destination even if several rules match; the first matching rule (rules
/// sorted by order, then name, then id) wins.
pub fn plan(
    rules: &[Rule],
    destinations: &[Destination],
    ev: &NormalizedEvent,
) -> BTreeMap<String, (String, TemplateRef)> {
    plan_at(rules, destinations, ev, util::now())
}

pub fn plan_at(
    rules: &[Rule],
    destinations: &[Destination],
    ev: &NormalizedEvent,
    now: DateTime<Utc>,
) -> BTreeMap<String, (String, TemplateRef)> {
    let mut sorted: Vec<&Rule> = rules.iter().collect();
    sort_rules(&mut sorted);
    let mut out = BTreeMap::new();
    for rule in sorted.into_iter().filter(|r| rule_matches_at(r, ev, now)) {
        for dest_id in &rule.destination_ids {
            let enabled = destinations.iter().any(|d| &d.id == dest_id && d.enabled);
            if enabled && !out.contains_key(dest_id) {
                out.insert(dest_id.clone(), (rule.id.clone(), rule.template.clone()));
            }
        }
    }
    out
}

/// In-memory sliding-window throttle (per process). Keys are bounded.
#[derive(Default)]
pub struct Throttler {
    hits: Mutex<HashMap<String, VecDeque<DateTime<Utc>>>>,
}

const MAX_THROTTLE_KEYS: usize = 10_000;

impl Throttler {
    /// Record a delivery for `key` and return true if it is within the limit.
    pub fn allow(&self, key: &str, t: Throttle, now: DateTime<Utc>) -> bool {
        if t.max == 0 || t.window_secs == 0 {
            return true;
        }
        let mut map = self.hits.lock().unwrap_or_else(|e| e.into_inner());
        let cutoff = now - chrono::Duration::seconds(i64::from(t.window_secs));
        if map.len() >= MAX_THROTTLE_KEYS && !map.contains_key(key) {
            map.retain(|_, q| q.back().is_some_and(|last| *last > cutoff));
            if map.len() >= MAX_THROTTLE_KEYS {
                map.clear();
            }
        }
        let q = map.entry(key.to_owned()).or_default();
        while q.front().is_some_and(|f| *f <= cutoff) {
            q.pop_front();
        }
        let cap = usize::try_from(t.max).unwrap_or(usize::MAX);
        if q.len() >= cap {
            return false;
        }
        q.push_back(now);
        true
    }
}

static THROTTLE: LazyLock<Throttler> = LazyLock::new(Throttler::default);

/// Human-readable summary, e.g.
/// "When Sonarr or Radarr sends Imported or Upgraded with severity ≥ success → Discord, Email".
pub fn describe(rule: &Rule, source_name: impl Fn(&str) -> String, dest_name: impl Fn(&str) -> String) -> String {
    let mut s = String::from("When ");
    let who: Vec<String> = if !rule.source_ids.is_empty() {
        rule.source_ids.iter().map(|id| source_name(id)).collect()
    } else {
        rule.apps.iter().map(|a| a.display_name().to_owned()).collect()
    };
    if who.is_empty() {
        s.push_str("any app");
    } else {
        s.push_str(&or_list(&who));
    }
    s.push_str(" sends ");
    if rule.kinds.is_empty() {
        s.push_str("any event");
    } else {
        let k: Vec<String> = rule.kinds.iter().map(|k| k.label()).collect();
        s.push_str(&or_list(&k));
    }
    if rule.min_severity != Severity::Info {
        s.push_str(&format!(" with severity ≥ {}", rule.min_severity.slug()));
    }
    let x = &rule.ext;
    if !x.origins.is_empty() {
        let o: Vec<String> = x.origins.iter().map(|o| origin_label(*o).to_owned()).collect();
        s.push_str(&format!(" via {}", or_list(&o)));
    }
    if !x.contains.is_empty() {
        let q: Vec<String> = x.contains.iter().map(|k| format!("\"{k}\"")).collect();
        s.push_str(&format!(" mentioning {}", or_list(&q)));
    }
    if !x.exclude.is_empty() {
        let q: Vec<String> = x.exclude.iter().map(|k| format!("\"{k}\"")).collect();
        s.push_str(&format!(" but not {}", or_list(&q)));
    }
    for f in x.field_filters.iter().filter(|f| !f.values.is_empty()) {
        let label = filter_field_label(&f.field).unwrap_or("field").to_lowercase();
        s.push_str(&format!(" where {label} is {}", or_list(&f.values)));
    }
    if let Some(q) = &x.quiet_hours {
        if q.start_min != q.end_min {
            s.push_str(&format!(
                ", outside {:02}:{:02}–{:02}:{:02} (UTC{}{:02}:{:02})",
                q.start_min / 60,
                q.start_min % 60,
                q.end_min / 60,
                q.end_min % 60,
                if q.utc_offset_min < 0 { '−' } else { '+' },
                q.utc_offset_min.unsigned_abs() / 60,
                q.utc_offset_min.unsigned_abs() % 60
            ));
        }
    }
    s.push_str(" → ");
    let d: Vec<String> = rule.destination_ids.iter().map(|id| dest_name(id)).collect();
    s.push_str(&d.join(", "));
    if let Some(t) = &x.throttle {
        if t.max > 0 && t.window_secs > 0 {
            s.push_str(&format!(" (max {} per {})", t.max, fmt_window(t.window_secs)));
        }
    }
    s
}

fn fmt_window(secs: u32) -> String {
    if secs % 3600 == 0 {
        format!("{} h", secs / 3600)
    } else if secs % 60 == 0 {
        format!("{} min", secs / 60)
    } else {
        format!("{secs} s")
    }
}

/// Create deliveries + outbox entries for a newly stored event.
pub async fn route_event(
    repo: &Repo,
    ws: &WorkspaceId,
    ev: &NormalizedEvent,
    event_ref: &EventRef,
) -> anyhow::Result<usize> {
    let rules: Vec<Rule> = repo.ws_list(ws).await?;
    if rules.is_empty() {
        return Ok(0);
    }
    let dests: Vec<Destination> = repo.ws_list(ws).await?;
    let now = util::now();
    let planned = plan_at(&rules, &dests, ev, now);
    let mut n = 0;
    for (dest_id, (rule_id, template)) in planned {
        let throttle = rules.iter().find(|r| r.id == rule_id).and_then(|r| r.ext.throttle);
        if let Some(t) = throttle {
            let key = format!("{}/{rule_id}/{dest_id}", ws.as_str());
            if !THROTTLE.allow(&key, t, now) {
                tracing::info!(rule = %rule_id, destination = %dest_id, "delivery throttled by rule");
                continue;
            }
        }
        let d = Delivery {
            id: util::new_id(),
            event_ref: event_ref.clone(),
            destination_id: dest_id,
            rule_id,
            template,
            status: DeliveryStatus::Pending,
            attempts: 0,
            replays: 0,
            next_attempt_at: now,
            last_error: None,
            provider_id: None,
            provider_events: Vec::new(),
            created_at: now,
            updated_at: now,
        };
        repo.enqueue_delivery(ws, &d).await?;
        n += 1;
    }
    Ok(n)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::DestinationKind;
    use chrono::TimeZone;
    use shared_types::{AppKind, EventKind, Origin, Severity};

    pub(crate) fn ev(app: AppKind, kind: EventKind, sev: Severity) -> NormalizedEvent {
        NormalizedEvent {
            dedup_key: "k".into(),
            source_id: "src1".into(),
            app,
            kind,
            severity: sev,
            origin: Origin::Webhook,
            occurred_at: util::now(),
            title: "t".into(),
            summary: "s".into(),
            fields: Default::default(),
            sensitive: false,
        }
    }

    fn rule(id: &str, dests: &[&str]) -> Rule {
        Rule {
            id: id.into(),
            name: id.into(),
            enabled: true,
            source_ids: vec![],
            apps: vec![],
            kinds: vec![],
            min_severity: Severity::Info,
            destination_ids: dests.iter().map(|s| s.to_string()).collect(),
            template: TemplateRef::Builtin,
            ext: RuleExt::default(),
        }
    }

    fn dest(id: &str, enabled: bool) -> Destination {
        Destination {
            id: id.into(),
            name: id.into(),
            kind: DestinationKind::Resend {
                from: "a@b.c".into(),
                to: vec![],
                reply_to: None,
                recipients: Default::default(),
            },
            allow_sensitive: false,
            allow_remote_images: false,
            enabled,
            created_at: util::now(),
        }
    }

    fn at(h: u32, m: u32) -> DateTime<Utc> {
        Utc.with_ymd_and_hms(2026, 1, 1, h, m, 0).single().unwrap_or_default()
    }

    #[test]
    fn matching_filters() {
        let e = ev(AppKind::Sonarr, EventKind::Imported, Severity::Success);
        let mut r = rule("r", &["d"]);
        assert!(rule_matches(&r, &e));
        r.apps = vec![AppKind::Radarr];
        assert!(!rule_matches(&r, &e));
        r.apps = vec![AppKind::Sonarr];
        r.kinds = vec![EventKind::Grab];
        assert!(!rule_matches(&r, &e));
        r.kinds = vec![EventKind::Imported];
        r.min_severity = Severity::Warning;
        assert!(!rule_matches(&r, &e));
        r.min_severity = Severity::Success;
        r.source_ids = vec!["other".into()];
        assert!(!rule_matches(&r, &e));
        r.source_ids = vec!["src1".into()];
        assert!(rule_matches(&r, &e));
        r.enabled = false;
        assert!(!rule_matches(&r, &e));
    }

    #[test]
    fn one_delivery_per_destination_first_rule_wins() {
        let e = ev(AppKind::Sonarr, EventKind::Imported, Severity::Success);
        let mut a = rule("a", &["d1", "d2"]);
        a.template = TemplateRef::Custom("t1".into());
        let b = rule("b", &["d2", "d3", "d4"]);
        let p = plan(&[b, a], &[dest("d1", true), dest("d2", true), dest("d3", false)], &e);
        assert_eq!(p.len(), 2);
        assert_eq!(p["d1"].0, "a");
        assert_eq!(p["d2"], ("a".to_string(), TemplateRef::Custom("t1".into())));
    }

    #[test]
    fn order_overrides_name() {
        let e = ev(AppKind::Sonarr, EventKind::Imported, Severity::Success);
        let a = rule("a", &["d1"]);
        let mut b = rule("b", &["d1"]);
        b.ext.order = -1;
        let p = plan(&[a, b], &[dest("d1", true)], &e);
        assert_eq!(p["d1"].0, "b");
    }

    #[test]
    fn field_filters_and_status_transition_opt_in() {
        let mut e = ev(AppKind::Sonarr, EventKind::Imported, Severity::Success);
        e.fields.insert("tags".into(), serde_json::json!(["Anime", "4k"]));
        e.fields.insert("quality_profile".into(), serde_json::json!("HD-1080p"));
        let mut r = rule("r", &["d"]);
        r.ext.field_filters = vec![FieldFilter { field: "tags".into(), values: vec!["anime".into()] }];
        assert!(rule_matches(&r, &e));
        r.ext.field_filters.push(FieldFilter { field: "quality_profile".into(), values: vec!["UHD".into()] });
        assert!(!rule_matches(&r, &e));
        r.ext.field_filters[1].values.push("hd-1080p".into());
        assert!(rule_matches(&r, &e));
        r.ext.field_filters.push(FieldFilter { field: "genres".into(), values: vec!["Drama".into()] });
        assert!(!rule_matches(&r, &e), "missing field never matches");
        assert!(describe(&r, |s| s.into(), |d| d.into()).contains("where tags is anime"));

        let mut h = ev(AppKind::Sonarr, EventKind::HealthIssue, Severity::Failure);
        assert!(rule_matches(&rule("r", &["d"]), &h), "native app health still reaches catch-all rules");
        h.fields.insert("health_category".into(), serde_json::json!("source_unreachable"));
        assert!(!rule_matches(&rule("r", &["d"]), &h));
        let mut r = rule("r", &["d"]);
        r.kinds = vec![EventKind::HealthIssue];
        assert!(rule_matches(&r, &h));
        r.ext.field_filters =
            vec![FieldFilter { field: "health_category".into(), values: vec!["connector_offline".into()] }];
        assert!(!rule_matches(&r, &h));
    }

    #[test]
    fn keyword_and_origin_conditions() {
        let mut e = ev(AppKind::Sonarr, EventKind::Imported, Severity::Success);
        e.title = "The Expanse S01E01".into();
        e.summary = "Imported in 4K HDR".into();
        let mut r = rule("r", &["d"]);
        r.ext.contains = normalize_keywords("expanse, andor");
        assert!(rule_matches(&r, &e));
        r.ext.contains = normalize_keywords("andor");
        assert!(!rule_matches(&r, &e));
        r.ext.contains.clear();
        r.ext.exclude = normalize_keywords("hdr");
        let checks = explain(&r, &e, util::now());
        assert!(checks.iter().any(|c| c.label == "Exclude" && !c.passed));
        r.ext.exclude.clear();
        r.ext.origins = vec![Origin::Poll];
        assert!(!rule_matches(&r, &e));
        r.ext.origins.push(Origin::Webhook);
        assert!(rule_matches(&r, &e));
    }

    #[test]
    fn keywords_are_bounded_and_normalized() {
        let long = "x".repeat(500);
        let raw = format!("A, a ,b,,{long}\n{}", (0..50).map(|i| i.to_string()).collect::<Vec<_>>().join(","));
        let k = normalize_keywords(&raw);
        assert_eq!(k[0], "a");
        assert_eq!(k[1], "b");
        assert_eq!(k[2].len(), MAX_KEYWORD_LEN);
        assert_eq!(k.len(), MAX_KEYWORDS);
    }

    #[test]
    fn quiet_hours_overnight_with_offset() {
        let e = ev(AppKind::Sonarr, EventKind::Imported, Severity::Success);
        let mut r = rule("r", &["d"]);
        // 22:00–07:00 at UTC+02:00.
        r.ext.quiet_hours =
            Some(QuietHours { start_min: 22 * 60, end_min: 7 * 60, utc_offset_min: 120, allow_failures: true });
        assert!(!rule_matches_at(&r, &e, at(21, 0))); // 23:00 local
        assert!(!rule_matches_at(&r, &e, at(4, 59))); // 06:59 local
        assert!(rule_matches_at(&r, &e, at(5, 0))); // 07:00 local
        assert!(rule_matches_at(&r, &e, at(12, 0)));
        let fail = ev(AppKind::Sonarr, EventKind::DownloadFailed, Severity::Failure);
        assert!(rule_matches_at(&r, &fail, at(21, 0)));
    }

    #[test]
    fn throttle_sliding_window() {
        let t = Throttler::default();
        let lim = Throttle { max: 2, window_secs: 60 };
        assert!(t.allow("k", lim, at(10, 0)));
        assert!(t.allow("k", lim, at(10, 0)));
        assert!(!t.allow("k", lim, at(10, 0)));
        assert!(t.allow("other", lim, at(10, 0)));
        assert!(t.allow("k", lim, at(10, 1)));
    }

    #[test]
    fn old_rules_deserialize_and_describe() {
        let json = r#"{"id":"r","name":"n","enabled":true,"apps":["sonarr","radarr"],"kinds":["imported","upgraded"],"min_severity":"success","destination_ids":["d1","d2"]}"#;
        let r: Rule = serde_json::from_str(json).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(r.ext, RuleExt::default());
        let s = describe(&r, |s| s.to_owned(), |d| if d == "d1" { "Discord".into() } else { "Email".into() });
        assert_eq!(s, "When Sonarr or Radarr sends Imported or Upgraded with severity ≥ success → Discord, Email");
    }
}
