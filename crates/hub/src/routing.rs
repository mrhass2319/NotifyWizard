//! Event → delivery routing.

use std::collections::BTreeMap;

use shared_types::NormalizedEvent;

use crate::models::{Delivery, DeliveryStatus, Destination, EventRef, Rule, TemplateRef};
use crate::repo::{Repo, WorkspaceId};
use crate::util;

/// True if the rule applies to the event (empty filters match everything).
pub fn rule_matches(rule: &Rule, ev: &NormalizedEvent) -> bool {
    rule.enabled
        && (rule.source_ids.is_empty() || rule.source_ids.iter().any(|s| s == &ev.source_id))
        && (rule.apps.is_empty() || rule.apps.contains(&ev.app))
        && (rule.kinds.is_empty() || rule.kinds.contains(&ev.kind))
        && ev.severity >= rule.min_severity
}

/// Planned deliveries: destination id → (rule id, template). One per
/// destination even if several rules match; the first matching rule (rules
/// sorted by name, then id) wins.
pub fn plan(
    rules: &[Rule],
    destinations: &[Destination],
    ev: &NormalizedEvent,
) -> BTreeMap<String, (String, TemplateRef)> {
    let mut sorted: Vec<&Rule> = rules.iter().collect();
    sorted.sort_by(|a, b| a.name.cmp(&b.name).then_with(|| a.id.cmp(&b.id)));
    let mut out = BTreeMap::new();
    for rule in sorted.into_iter().filter(|r| rule_matches(r, ev)) {
        for dest_id in &rule.destination_ids {
            let enabled = destinations.iter().any(|d| &d.id == dest_id && d.enabled);
            if enabled && !out.contains_key(dest_id) {
                out.insert(dest_id.clone(), (rule.id.clone(), rule.template.clone()));
            }
        }
    }
    out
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
    let planned = plan(&rules, &dests, ev);
    let now = util::now();
    let mut n = 0;
    for (dest_id, (rule_id, template)) in planned {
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
        }
    }

    fn dest(id: &str, enabled: bool) -> Destination {
        Destination {
            id: id.into(),
            name: id.into(),
            kind: DestinationKind::Resend { from: "a@b.c".into(), to: vec![], reply_to: None },
            allow_sensitive: false,
            allow_remote_images: false,
            enabled,
            created_at: util::now(),
        }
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
}
