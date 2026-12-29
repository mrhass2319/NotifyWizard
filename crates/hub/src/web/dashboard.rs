//! Dashboard: hero + quick stats, app tiles, activity feed, upcoming
//! newsletters, quick actions and an onboarding checklist.

use std::collections::HashMap;

use axum::extract::State;
use axum::http::HeaderMap;
use minijinja::context;
use minijinja::value::Serde;

use crate::auth::AuthCtx;
use crate::models::*;
use crate::newsletter::{self, Newsletter};
use crate::state::AppState;
use crate::ui;
use crate::util;
use crate::web::AppResult;

/// A connector is "online" if it polled within this many seconds.
const ONLINE_SECS: i64 = 180;

pub async fn dashboard(State(state): State<AppState>, ctx: AuthCtx, headers: HeaderMap) -> AppResult {
    let repo = &state.repo;
    let now = util::now();
    let since = now - chrono::Duration::hours(24);
    let days = [util::day_of(now), util::day_of(since)];
    let days: &[String] = if days[0] == days[1] { &days[..1] } else { &days[..] };

    let mut stats = std::collections::BTreeMap::<&str, usize>::new();
    let mut deliveries = Vec::new();
    for d in days {
        for del in repo.deliveries_for_day(&ctx.ws, d).await? {
            if del.created_at >= since {
                *stats.entry(del.status.slug()).or_default() += 1;
                deliveries.push(del);
            }
        }
    }
    let n = |k: &str| stats.get(k).copied().unwrap_or(0);
    let sent = n("accepted") + n("delivered");
    let failed = n("failed") + n("dead");

    let mut events = Vec::new();
    for d in days {
        events.extend(repo.events_for_day(&ctx.ws, d).await?);
    }
    let events_24h = events.iter().filter(|(_, e)| e.received_at >= since).count();
    events.sort_by_key(|(_, e)| std::cmp::Reverse(e.received_at));

    let sources: Vec<Source> = repo.ws_list(&ctx.ws).await?;
    let connectors: Vec<Connector> = repo.ws_list(&ctx.ws).await?;
    let destinations: Vec<Destination> = repo.ws_list(&ctx.ws).await?;
    let rules: Vec<Rule> = repo.ws_list(&ctx.ws).await?;
    let newsletters: Vec<Newsletter> = repo.ws_list(&ctx.ws).await?;

    let active_connectors: Vec<&Connector> = connectors.iter().filter(|c| !c.revoked).collect();
    let online = active_connectors
        .iter()
        .filter(|c| c.last_seen.is_some_and(|t| (now - t).num_seconds() <= ONLINE_SECS))
        .count();
    let source_name: HashMap<&str, &Source> = sources.iter().map(|s| (s.id.as_str(), s)).collect();

    let access_denied = sources.iter().filter(|s| s.enabled && super::connections::access_denied(s)).count();
    let mut tiles: Vec<&Source> = sources.iter().collect();
    tiles.sort_by_key(|a| a.name.to_lowercase());
    let tiles: Vec<_> = tiles
        .iter()
        .map(|s| {
            let st = s.status.as_ref();
            let h = if s.enabled {
                source_health_summary(s)
            } else {
                HealthSummary { level: "muted", count: 0, label: "disabled".into() }
            };
            context! {
                id => &s.id, name => &s.name, app => s.app.display_name(), slug => s.app.slug(),
                health => h.level, health_label => h.label,
                version => st.and_then(|x| x.app_version.clone()),
                last_ok => Serde(st.and_then(|x| x.last_ok_at)),
                access_denied => s.enabled && super::connections::access_denied(s),
            }
        })
        .collect();

    let title_of = |e: &StoredEvent| {
        if e.event.sensitive {
            format!("{} ({})", e.event.kind.label(), e.event.app.display_name())
        } else {
            e.event.title.clone()
        }
    };
    let event_rows: Vec<_> = events
        .iter()
        .take(12)
        .map(|(_, e)| {
            context! {
                received_at => Serde(e.received_at), app => e.event.app.display_name(), slug => e.event.app.slug(),
                kind => e.event.kind.label(), severity => e.event.severity.slug(),
                title => title_of(e),
                source => source_name.get(e.event.source_id.as_str()).map(|s| s.name.clone()),
            }
        })
        .collect();

    let event_by_id: HashMap<&str, &StoredEvent> = events.iter().map(|(id, e)| (id.as_str(), e)).collect();
    deliveries.sort_by_key(|d| std::cmp::Reverse(d.created_at));
    let delivery_rows: Vec<_> = deliveries
        .iter()
        .take(8)
        .map(|d| {
            let ev = event_by_id.get(d.event_ref.id.as_str());
            context! {
                day => d.day(), id => &d.id, status => d.status.slug(), at => Serde(d.updated_at),
                destination => destinations.iter().find(|x| x.id == d.destination_id).map(|x| x.name.clone()).unwrap_or_else(|| "(deleted)".into()),
                title => ev.map(|e| title_of(e)), slug => ev.map(|e| e.event.app.slug()),
            }
        })
        .collect();

    let mut upcoming: Vec<_> =
        newsletters.iter().filter_map(|nl| newsletter::next_run(nl, now).map(|t| (t, nl))).collect();
    upcoming.sort_by_key(|(t, _)| *t);
    let upcoming: Vec<_> =
        upcoming.iter().take(4).map(|(t, nl)| context! { id => &nl.id, name => &nl.name, next => Serde(t) }).collect();

    let any_delivery = sent > 0 || deliveries.iter().any(|d| d.status != DeliveryStatus::Pending);
    let steps = [
        (
            "Enroll a connector",
            "Runs on your network and reaches your apps.",
            "/connections",
            !active_connectors.is_empty(),
        ),
        ("Add a source", "Sonarr, Radarr, qBittorrent, …", "/connections/sources/new", !sources.is_empty()),
        ("Add a destination", "Discord, ntfy, Telegram, email, …", "/destinations/new", !destinations.is_empty()),
        ("Create a rule", "Decide which events go where.", "/rules/new", !rules.is_empty()),
        ("Send a test", "Use “Send test” on a destination.", "/destinations", any_delivery),
    ];
    let done = steps.iter().filter(|s| s.3).count();
    let onboarding: Vec<_> =
        steps.iter().map(|(t, d, h, ok)| context! { title => *t, text => *d, href => *h, done => ok }).collect();

    ui::page(
        &state,
        &ctx,
        &headers,
        "dashboard.html",
        "dashboard",
        context! {
            tiles => tiles, access_denied => access_denied,
            onboarding => onboarding, onboarding_done => done, onboarding_total => steps.len(),
            show_onboarding => done < steps.len(),
            stats => context! {
                events => events_24h, sent => sent, failed => failed,
                pending => n("pending") + n("sending"), unknown => n("unknown"),
                sources => sources.iter().filter(|s| s.enabled).count(), sources_total => sources.len(),
                online => online, connectors => active_connectors.len(),
            },
            events => event_rows,
            deliveries => delivery_rows,
            upcoming => upcoming,
            has_newsletters => !newsletters.is_empty(),
        },
    )
    .await
}
