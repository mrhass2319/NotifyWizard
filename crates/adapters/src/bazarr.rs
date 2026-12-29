//! Bazarr: polled status/health/history; Apprise ingest is mapped to
//! `SubtitleDownloaded`.

use chrono::Utc;
use serde_json::{json, Value};
use shared_types::{AppKind, EventKind, NormalizedEvent, Origin, PollState};

use crate::event::{as_list, i64_at, id_str, put, remember, s, short_hash, EventCtx, Fields};
use crate::http::Api;
use crate::servarr::common::{diff_health, PollOutput};
use crate::AdapterError;

/// History actions that represent a newly acquired subtitle
/// (1 downloaded, 2 manual, 3 upgraded, 4 uploaded, 6 translated).
fn is_download(action: Option<i64>) -> bool {
    matches!(action, Some(1 | 2 | 3 | 4 | 6))
}

fn history_events(
    ctx: &EventCtx<'_>,
    list: &Value,
    movies: bool,
    state: &mut PollState,
    primed: bool,
) -> Vec<NormalizedEvent> {
    let mut out = Vec::new();
    for h in as_list(list) {
        if !is_download(i64_at(h, "action")) {
            continue;
        }
        let media_id = if movies { id_str(h, "radarrId") } else { id_str(h, "sonarrEpisodeId") }.unwrap_or_default();
        let lang = s(h, "language.code2").or_else(|| s(h, "language.name")).unwrap_or("und");
        let identity = match id_str(h, "id") {
            Some(id) => id,
            None => short_hash(&format!(
                "{}|{}|{}|{}",
                s(h, "provider").unwrap_or_default(),
                s(h, "subs_id").unwrap_or_default(),
                id_str(h, "score").unwrap_or_default(),
                i64_at(h, "action").unwrap_or_default()
            )),
        };
        let kind_tag = if movies { "movie" } else { "episode" };
        let key = format!("subtitle:{kind_tag}:{media_id}:{lang}:{identity}");
        let full = crate::event::dedup_key(ctx.source_id, ctx.app, &key);
        if !remember(state, &full) || !primed {
            continue;
        }
        let title = if movies {
            s(h, "title").unwrap_or("Movie").to_owned()
        } else {
            let series = s(h, "seriesTitle").unwrap_or("Series");
            match s(h, "episode_number") {
                Some(n) => format!("{series} {n}"),
                None => series.to_owned(),
            }
        };
        let mut fields = Fields::new();
        put(
            &mut fields,
            if movies { "movie" } else { "series" },
            Some(if movies { title.clone() } else { s(h, "seriesTitle").unwrap_or("Series").to_owned() }),
        );
        put(&mut fields, "episode_title", s(h, "episodeTitle").map(str::to_owned));
        let language = s(h, "language.name").map(str::to_owned);
        put(&mut fields, "language", language.clone());
        put(&mut fields, "provider", s(h, "provider").map(str::to_owned));
        let summary = match language {
            Some(l) => format!("{l} subtitles downloaded"),
            None => "Subtitles downloaded".to_owned(),
        };
        out.push(ctx.event(EventKind::SubtitleDownloaded, &key, Utc::now(), title, summary, fields));
    }
    out
}

pub(crate) async fn poll(api: &Api<'_>, state: &mut PollState) -> Result<PollOutput, AdapterError> {
    let ctx = EventCtx { app: AppKind::Bazarr, source_id: &api.spec.id, origin: Origin::Poll };
    let primed = state.primed;
    let status = api.get("/api/system/status", &[]).await?;
    let version = s(&status, "data.bazarr_version").map(str::to_owned);
    let health = api.get("/api/system/health", &[]).await?;
    let normalized: Vec<Value> = as_list(&health)
        .into_iter()
        .map(|h| json!({"source": s(h, "object").unwrap_or("bazarr"), "type": "warning", "message": s(h, "issue").unwrap_or_default()}))
        .collect();
    let mut events = diff_health(&ctx, &Value::Array(normalized), state, primed);
    let eps = api.get("/api/episodes/history", &[("start", "0"), ("length", "50")]).await?;
    events.extend(history_events(&ctx, &eps, false, state, primed));
    let movies = api.get("/api/movies/history", &[("start", "0"), ("length", "50")]).await?;
    events.extend(history_events(&ctx, &movies, true, state, primed));
    state.primed = true;
    Ok(PollOutput { events, version, warnings: Vec::new() })
}
