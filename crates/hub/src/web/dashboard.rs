//! Dashboard: source health, 24h delivery stats, recent events.

use axum::extract::State;
use axum::http::HeaderMap;
use minijinja::context;

use crate::auth::AuthCtx;
use crate::models::*;
use crate::state::AppState;
use crate::ui;
use crate::util;
use crate::web::AppResult;

pub async fn dashboard(State(state): State<AppState>, ctx: AuthCtx, headers: HeaderMap) -> AppResult {
    let repo = &state.repo;
    let now = util::now();
    let since = now - chrono::Duration::hours(24);
    let days = [util::day_of(now), util::day_of(since)];

    let mut stats = std::collections::BTreeMap::<&str, usize>::new();
    for d in if days[0] == days[1] { &days[..1] } else { &days[..] } {
        for del in repo.deliveries_for_day(&ctx.ws, d).await? {
            if del.created_at >= since {
                *stats.entry(del.status.slug()).or_default() += 1;
            }
        }
    }
    let accepted = stats.get("accepted").copied().unwrap_or(0) + stats.get("delivered").copied().unwrap_or(0);

    let mut events = Vec::new();
    for d in &days {
        events.extend(repo.events_for_day(&ctx.ws, d).await?.into_iter().map(|(_, e)| e));
        if events.len() >= 20 {
            break;
        }
    }
    events.sort_by_key(|a| std::cmp::Reverse(a.received_at));
    events.truncate(20);

    let sources: Vec<Source> = repo.ws_list(&ctx.ws).await?;
    let connectors: Vec<Connector> = repo.ws_list(&ctx.ws).await?;
    let source_cards: Vec<_> = sources
        .iter()
        .map(|s| {
            let st = s.status.as_ref();
            let health = match (s.enabled, st) {
                (false, _) => "disabled",
                (true, None) => "unknown",
                (true, Some(st)) if st.reachable && st.last_error.is_none() => "ok",
                (true, Some(st)) if st.reachable => "warn",
                _ => "error",
            };
            context! {
                id => s.id, name => s.name, app => s.app.display_name(), health => health,
                version => st.and_then(|x| x.app_version.clone()),
                last_ok => st.and_then(|x| x.last_ok_at),
                last_error => st.and_then(|x| x.last_error.clone()),
            }
        })
        .collect();
    let event_rows: Vec<_> = events
        .iter()
        .map(|e| {
            context! {
                received_at => e.received_at, app => e.event.app.display_name(), kind => e.event.kind.label(),
                severity => e.event.severity.slug(), title => if e.event.sensitive { "(sensitive)".to_string() } else { e.event.title.clone() },
                summary => if e.event.sensitive { String::new() } else { e.event.summary.clone() },
            }
        })
        .collect();
    ui::page(
        &state,
        &ctx,
        &headers,
        "dashboard.html",
        "dashboard",
        context! {
            sources => source_cards,
            connectors_count => connectors.iter().filter(|c| !c.revoked).count(),
            stats => context! {
                accepted => accepted,
                failed => stats.get("failed").copied().unwrap_or(0),
                dead => stats.get("dead").copied().unwrap_or(0),
                unknown => stats.get("unknown").copied().unwrap_or(0),
                pending => stats.get("pending").copied().unwrap_or(0) + stats.get("sending").copied().unwrap_or(0),
            },
            events => event_rows,
        },
    )
    .await
}
