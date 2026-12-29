//! Shared webhook parsing and polling for the Servarr family
//! (Sonarr, Radarr, Lidarr, Prowlarr, Whisparr v2/Eros).

use std::collections::{BTreeMap, BTreeSet};

use chrono::{DateTime, Utc};
use serde_json::{json, Value};
use shared_types::{AppKind, EventKind, NormalizedEvent, Origin, PollState};

use crate::event::{
    as_list, at, bool_at, date_at, human_size, i64_at, id_str, minute_bucket, put, remember, s, safe_http_url,
    safe_https_url, short_hash, unique_suffix, EventCtx, Fields,
};
use crate::http::Api;
use crate::AdapterError;

/// Media model of an app; decides payload shapes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Flavor {
    Episode,
    Movie,
    Music,
    Indexer,
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct Profile {
    pub app: AppKind,
    pub flavor: Flavor,
    /// API prefix, e.g. `/api/v3`.
    pub api: &'static str,
}

impl Profile {
    fn media_noun(&self) -> &'static str {
        match self.flavor {
            Flavor::Episode => "series",
            Flavor::Movie => "movie",
            Flavor::Music => "artist",
            Flavor::Indexer => "indexer",
        }
    }

    fn include_query(&self) -> &'static [(&'static str, &'static str)] {
        match self.flavor {
            Flavor::Episode => &[("includeSeries", "true"), ("includeEpisode", "true")],
            Flavor::Movie => &[("includeMovie", "true")],
            Flavor::Music => &[("includeArtist", "true"), ("includeAlbum", "true")],
            Flavor::Indexer => &[],
        }
    }
}

// ---- shared descriptors ----------------------------------------------------

struct Media {
    title: String,
    media_id: String,
    fields: Fields,
}

fn poster(images: Option<&Value>, preferred: &[&str]) -> Option<String> {
    let images = images?.as_array()?;
    for kind in preferred {
        for img in images {
            if s(img, "coverType").is_some_and(|c| c.eq_ignore_ascii_case(kind)) {
                if let Some(u) = s(img, "remoteUrl").and_then(safe_https_url) {
                    return Some(u);
                }
            }
        }
    }
    None
}

fn positive(v: Option<i64>) -> Option<i64> {
    v.filter(|n| *n > 0)
}

/// Tags (labels from webhooks, ids from the API — resolved by the connector), genres and
/// quality profile id of the series/movie/artist, used by rule filters.
fn library_fields(flavor: Flavor, v: &Value, fields: &mut Fields) {
    let obj = match flavor {
        Flavor::Episode => at(v, "series"),
        Flavor::Movie => at(v, "movie"),
        Flavor::Music => at(v, "artist"),
        Flavor::Indexer => None,
    };
    let Some(obj) = obj else { return };
    let tags: Vec<Value> = obj
        .get("tags")
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .filter(|t| t.is_string() || t.is_u64() || t.is_i64())
                .take(50)
                .map(|t| match t {
                    Value::String(s) => Value::String(crate::event::truncate(s, 100)),
                    other => other.clone(),
                })
                .collect()
        })
        .unwrap_or_default();
    if !tags.is_empty() {
        fields.insert("tags".into(), Value::Array(tags));
    }
    let genres: Vec<Value> = obj
        .get("genres")
        .and_then(Value::as_array)
        .map(|a| {
            a.iter().filter_map(Value::as_str).take(20).map(|g| Value::String(crate::event::truncate(g, 100))).collect()
        })
        .unwrap_or_default();
    if !genres.is_empty() && !fields.contains_key("genres") {
        fields.insert("genres".into(), Value::Array(genres));
    }
    put(fields, "quality_profile_id", positive(i64_at(obj, "qualityProfileId")));
}

fn media_of(flavor: Flavor, v: &Value) -> Media {
    let mut media = media_core(flavor, v);
    library_fields(flavor, v, &mut media.fields);
    media
}

fn media_core(flavor: Flavor, v: &Value) -> Media {
    let mut fields = Fields::new();
    match flavor {
        Flavor::Episode => {
            let series = s(v, "series.title").unwrap_or("Unknown series").to_owned();
            put(&mut fields, "series", Some(series.clone()));
            put(&mut fields, "year", positive(i64_at(v, "series.year")));
            put(&mut fields, "poster_url", poster(at(v, "series.images"), &["poster"]));
            let episodes: Vec<&Value> =
                at(v, "episodes").and_then(Value::as_array).map(|a| a.iter().collect()).unwrap_or_default();
            let ids: Vec<i64> = episodes.iter().filter_map(|e| i64_at(e, "id")).collect();
            let media_id = ids
                .iter()
                .min()
                .map(i64::to_string)
                .unwrap_or_else(|| id_str(v, "series.id").unwrap_or_else(|| "0".into()));
            let mut title = series;
            if let Some(first) = episodes.first() {
                let season = i64_at(first, "seasonNumber").unwrap_or(0);
                let mut nums: Vec<i64> = episodes.iter().filter_map(|e| i64_at(e, "episodeNumber")).collect();
                nums.sort_unstable();
                nums.dedup();
                put(&mut fields, "season", Some(season));
                if let (Some(lo), Some(hi)) = (nums.first(), nums.last()) {
                    title = if lo == hi {
                        format!("{title} S{season:02}E{lo:02}")
                    } else {
                        format!("{title} S{season:02}E{lo:02}-E{hi:02}")
                    };
                    put(&mut fields, "episode", Some(if lo == hi { json!(lo) } else { json!(nums) }));
                }
                put(&mut fields, "episode_title", s(first, "title").map(str::to_owned));
            }
            Media { title, media_id, fields }
        }
        Flavor::Movie => {
            let name = s(v, "movie.title").or_else(|| s(v, "remoteMovie.title")).unwrap_or("Unknown movie").to_owned();
            let year = positive(i64_at(v, "movie.year").or_else(|| i64_at(v, "remoteMovie.year")));
            put(&mut fields, "movie", Some(name.clone()));
            put(&mut fields, "year", year);
            put(&mut fields, "poster_url", poster(at(v, "movie.images"), &["poster"]));
            let title = match year {
                Some(y) => format!("{name} ({y})"),
                None => name,
            };
            let media_id = id_str(v, "movie.id").unwrap_or_else(|| "0".into());
            Media { title, media_id, fields }
        }
        Flavor::Music => {
            let artist = s(v, "artist.name").unwrap_or("Unknown artist").to_owned();
            let album_v = at(v, "album").or_else(|| at(v, "albums.0"));
            let album = album_v.and_then(|a| s(a, "title")).map(str::to_owned);
            put(&mut fields, "artist", Some(artist.clone()));
            put(&mut fields, "album", album.clone());
            let tracks = at(v, "tracks")
                .or_else(|| at(v, "trackFiles"))
                .and_then(Value::as_array)
                .map(|a| a.len())
                .filter(|n| *n > 0);
            put(&mut fields, "tracks", tracks);
            put(
                &mut fields,
                "poster_url",
                poster(album_v.and_then(|a| a.get("images")), &["cover", "poster"])
                    .or_else(|| poster(at(v, "artist.images"), &["poster", "cover"])),
            );
            let title = match &album {
                Some(a) => format!("{artist} – {a}"),
                None => artist,
            };
            let media_id =
                album_v.and_then(|a| id_str(a, "id")).or_else(|| id_str(v, "artist.id")).unwrap_or_else(|| "0".into());
            Media { title, media_id, fields }
        }
        Flavor::Indexer => {
            Media { title: s(v, "release.releaseTitle").unwrap_or("Release").to_owned(), media_id: "0".into(), fields }
        }
    }
}

/// Quality / release / size / indexer / client fields.
fn release_fields(flavor: Flavor, v: &Value, fields: &mut Fields) {
    let file = at(v, "episodeFile").or_else(|| at(v, "movieFile")).or_else(|| at(v, "trackFiles.0"));
    let fs = |p: &str| file.and_then(|f| s(f, p));
    let quality = s(v, "release.quality")
        .or_else(|| fs("quality"))
        .or_else(|| s(v, "downloadInfo.quality"))
        .or_else(|| s(v, "quality"));
    put(fields, "quality", quality.map(str::to_owned));
    put(fields, "release_group", s(v, "release.releaseGroup").or_else(|| fs("releaseGroup")).map(str::to_owned));
    let size = positive(i64_at(v, "release.size"))
        .or_else(|| file.and_then(|f| positive(i64_at(f, "size"))))
        .or_else(|| positive(i64_at(v, "downloadInfo.size")));
    put(fields, "size_bytes", size);
    put(fields, "indexer", s(v, "release.indexer").or_else(|| s(v, "downloadInfo.indexer")).map(str::to_owned));
    put(fields, "download_client", s(v, "downloadClient").map(str::to_owned));
    if flavor == Flavor::Indexer || flavor == Flavor::Music {
        put(fields, "release", s(v, "release.releaseTitle").or_else(|| s(v, "releaseTitle")).map(str::to_owned));
    }
}

fn health_key(source: &str, level: &str, message: &str) -> String {
    format!("{}:{}:{}", source, level.to_ascii_lowercase(), short_hash(message))
}

fn qualifier(fields: &Fields) -> String {
    let q = fields.get("quality").and_then(Value::as_str);
    let size = fields.get("size_bytes").and_then(Value::as_i64).map(human_size);
    match (q, size) {
        (Some(q), Some(sz)) => format!("{q}, {sz}"),
        (Some(q), None) => q.to_owned(),
        (None, Some(sz)) => sz,
        (None, None) => String::new(),
    }
}

fn with_suffix(base: &str, extra: &str) -> String {
    if extra.is_empty() {
        base.to_owned()
    } else {
        format!("{base} ({extra})")
    }
}

// ---- webhooks --------------------------------------------------------------

pub(crate) fn parse_webhook(p: &Profile, source_id: &str, v: &Value) -> Result<Vec<NormalizedEvent>, AdapterError> {
    let et = s(v, "eventType").ok_or_else(|| AdapterError::Malformed("missing eventType".into()))?;
    let ctx = EventCtx { app: p.app, source_id, origin: Origin::Webhook };
    let now = Utc::now();
    let app_name = p.app.display_name();
    let media = media_of(p.flavor, v);
    let mut fields = media.fields.clone();
    put(&mut fields, "app_url", s(v, "applicationUrl").and_then(safe_http_url));
    let dl = s(v, "downloadId").map(str::to_owned);
    let mid = media.media_id.as_str();
    let f = p.flavor;

    let ev = match et {
        "Test" => ctx.event(
            EventKind::Test,
            &format!("test:{}", unique_suffix()),
            now,
            format!("{app_name} test notification"),
            "Webhook connection test succeeded",
            fields,
        ),
        "Grab" => {
            release_fields(f, v, &mut fields);
            let key = match &dl {
                Some(d) => format!("grab:{d}"),
                None => format!("grab:h{}", short_hash(&format!("{}{}", media.title, minute_bucket(now)))),
            };
            let indexer =
                fields.get("indexer").and_then(Value::as_str).map(|i| format!(" from {i}")).unwrap_or_default();
            let summary = with_suffix(&format!("Grabbed{indexer}"), &qualifier(&fields));
            ctx.event(EventKind::Grab, &key, now, media.title, summary, fields)
        }
        "Download" | "AlbumDownload" => {
            release_fields(f, v, &mut fields);
            let upgrade = bool_at(v, "isUpgrade").unwrap_or(false);
            let kind = if upgrade { EventKind::Upgraded } else { EventKind::Imported };
            let key = match &dl {
                Some(d) => format!("imported:{d}:{mid}"),
                None => {
                    let file_id = id_str(v, "episodeFile.id")
                        .or_else(|| id_str(v, "movieFile.id"))
                        .or_else(|| id_str(v, "trackFiles.0.id"));
                    format!("imported:nodl:{mid}:{}", file_id.unwrap_or_else(|| minute_bucket(now).to_string()))
                }
            };
            let verb = if upgrade { "Upgraded" } else { "Imported" };
            ctx.event(kind, &key, now, media.title, with_suffix(verb, &qualifier(&fields)), fields)
        }
        "ImportComplete" if f == Flavor::Episode => {
            release_fields(f, v, &mut fields);
            let count = at(v, "episodeFiles").and_then(Value::as_array).map(|a| a.len()).unwrap_or(0);
            put(&mut fields, "file_count", Some(count));
            let key = format!("import_complete:{}:{mid}", dl.as_deref().unwrap_or("nodl"));
            ctx.event(
                EventKind::ImportComplete,
                &key,
                now,
                media.title,
                format!("Import complete ({count} file(s))"),
                fields,
            )
        }
        "Rename" if f != Flavor::Indexer => {
            let owner = id_str(v, &format!("{}.id", p.media_noun())).unwrap_or_else(|| mid.to_owned());
            let key = format!("renamed:{owner}:{}", minute_bucket(now));
            let title = match f {
                Flavor::Episode => fields.get("series").and_then(Value::as_str).unwrap_or("Series").to_owned(),
                Flavor::Music => fields.get("artist").and_then(Value::as_str).unwrap_or("Artist").to_owned(),
                _ => media.title,
            };
            fields.remove("episode");
            fields.remove("episode_title");
            fields.remove("season");
            ctx.event(EventKind::Renamed, &key, now, title, "Files renamed", fields)
        }
        "Retag" | "TrackRetag" if f == Flavor::Music => {
            let key = format!(
                "retagged:{}:{}",
                id_str(v, "trackFile.id").unwrap_or_else(|| mid.to_owned()),
                minute_bucket(now)
            );
            ctx.event(EventKind::Retagged, &key, now, media.title, "Track tags updated", fields)
        }
        "SeriesAdd" | "MovieAdded" | "ArtistAdd"
            if matches!(
                (et, f),
                ("SeriesAdd", Flavor::Episode) | ("MovieAdded", Flavor::Movie) | ("ArtistAdd", Flavor::Music)
            ) =>
        {
            let owner = id_str(v, &format!("{}.id", p.media_noun())).unwrap_or_default();
            let title = owner_title(f, &fields, media.title);
            strip_episode(&mut fields);
            ctx.event(
                EventKind::MediaAdded,
                &format!("added:{owner}"),
                now,
                title,
                format!("Added to {app_name}"),
                fields,
            )
        }
        "SeriesDelete" | "MovieDelete" | "ArtistDelete"
            if matches!(
                (et, f),
                ("SeriesDelete", Flavor::Episode) | ("MovieDelete", Flavor::Movie) | ("ArtistDelete", Flavor::Music)
            ) =>
        {
            let owner = id_str(v, &format!("{}.id", p.media_noun())).unwrap_or_default();
            let title = owner_title(f, &fields, media.title);
            strip_episode(&mut fields);
            if f == Flavor::Music {
                fields.remove("album");
            }
            ctx.event(
                EventKind::MediaDeleted,
                &format!("deleted:{owner}"),
                now,
                title,
                format!("Removed from {app_name}"),
                fields,
            )
        }
        "AlbumDelete" if f == Flavor::Music => {
            let key = format!("deleted:album:{}", id_str(v, "album.id").unwrap_or_default());
            ctx.event(EventKind::MediaDeleted, &key, now, media.title, format!("Album removed from {app_name}"), fields)
        }
        "EpisodeFileDelete" | "MovieFileDelete"
            if matches!((et, f), ("EpisodeFileDelete", Flavor::Episode) | ("MovieFileDelete", Flavor::Movie)) =>
        {
            release_fields(f, v, &mut fields);
            let file_id = id_str(v, "episodeFile.id").or_else(|| id_str(v, "movieFile.id")).unwrap_or_default();
            let reason = s(v, "deleteReason").map(str::to_owned);
            put(&mut fields, "reason", reason.clone());
            let summary = match reason {
                Some(r) => format!("File deleted ({r})"),
                None => "File deleted".to_owned(),
            };
            ctx.event(EventKind::FileDeleted, &format!("file_deleted:{file_id}"), now, media.title, summary, fields)
        }
        "DownloadFailure" if f == Flavor::Music => {
            release_fields(f, v, &mut fields);
            let key = format!("download_failed:{}", dl.as_deref().unwrap_or("nodl"));
            ctx.event(EventKind::DownloadFailed, &key, now, media.title, "Download failed", fields)
        }
        "ImportFailure" if f == Flavor::Music => {
            release_fields(f, v, &mut fields);
            let key = format!("import_failed:{}:{mid}", dl.as_deref().unwrap_or("nodl"));
            ctx.event(EventKind::ImportFailed, &key, now, media.title, "Import failed", fields)
        }
        "ManualInteractionRequired" if matches!(f, Flavor::Episode | Flavor::Movie) => {
            release_fields(f, v, &mut fields);
            put(&mut fields, "download_status", s(v, "downloadStatus").map(str::to_owned));
            let key = format!("manual:{}", dl.as_deref().unwrap_or(mid));
            ctx.event(
                EventKind::ManualInteractionRequired,
                &key,
                now,
                media.title,
                "Manual interaction required to import",
                fields,
            )
        }
        "Health" | "HealthRestored" => {
            let restored = et == "HealthRestored";
            let message = s(v, "message").unwrap_or("Health check changed").to_owned();
            let source = s(v, "type").unwrap_or("unknown").to_owned();
            let level = s(v, "level").unwrap_or("warning").to_ascii_lowercase();
            let mut fields = Fields::new();
            put(&mut fields, "app_url", s(v, "applicationUrl").and_then(safe_http_url));
            health_event(&ctx, restored, &source, &level, &message, s(v, "wikiUrl"), now, fields)
        }
        "ApplicationUpdate" => {
            let old = s(v, "previousVersion").map(str::to_owned);
            let new = s(v, "newVersion").map(str::to_owned);
            let mut fields = Fields::new();
            put(&mut fields, "app_url", s(v, "applicationUrl").and_then(safe_http_url));
            put(&mut fields, "version_old", old.clone());
            put(&mut fields, "version_new", new.clone());
            let summary = match (&old, &new) {
                (Some(o), Some(n)) => format!("Updated from {o} to {n}"),
                (None, Some(n)) => format!("Updated to {n}"),
                _ => "Application updated".to_owned(),
            };
            let key = format!("update:{}", new.as_deref().unwrap_or("unknown"));
            ctx.event(EventKind::ApplicationUpdate, &key, now, format!("{app_name} updated"), summary, fields)
        }
        _ => return Ok(Vec::new()),
    };
    Ok(vec![ev])
}

fn owner_title(f: Flavor, fields: &Fields, fallback: String) -> String {
    let key = match f {
        Flavor::Episode => "series",
        Flavor::Music => "artist",
        _ => return fallback,
    };
    fields.get(key).and_then(Value::as_str).map(str::to_owned).unwrap_or(fallback)
}

fn strip_episode(fields: &mut Fields) {
    for k in ["season", "episode", "episode_title", "tracks"] {
        fields.remove(k);
    }
}

#[allow(clippy::too_many_arguments)]
fn health_event(
    ctx: &EventCtx<'_>,
    restored: bool,
    source: &str,
    level: &str,
    message: &str,
    wiki: Option<&str>,
    at: DateTime<Utc>,
    mut fields: Fields,
) -> NormalizedEvent {
    let app_name = ctx.app.display_name();
    put(&mut fields, "message", Some(message.to_owned()));
    put(&mut fields, "health_type", Some(source.to_owned()));
    put(&mut fields, "level", Some(level.to_owned()));
    put(&mut fields, "wiki_url", wiki.and_then(safe_https_url));
    let hk = health_key(source, level, message);
    if restored {
        ctx.event(
            EventKind::HealthRestored,
            &format!("health_restored:{hk}"),
            at,
            format!("{app_name} health restored"),
            message,
            fields,
        )
    } else {
        ctx.event(
            EventKind::HealthIssue,
            &format!("health:{hk}"),
            at,
            format!("{app_name} health issue"),
            message,
            fields,
        )
    }
}

// ---- polling ---------------------------------------------------------------

pub(crate) struct PollOutput {
    pub events: Vec<NormalizedEvent>,
    pub version: Option<String>,
    /// Non-fatal problems found while polling (e.g. an optional endpoint was forbidden).
    pub warnings: Vec<shared_types::HealthCheck>,
}

pub(crate) async fn poll(p: &Profile, api: &Api<'_>, state: &mut PollState) -> Result<PollOutput, AdapterError> {
    let ctx = EventCtx { app: p.app, source_id: &api.spec.id, origin: Origin::Poll };
    let status = api.get(&format!("{}/system/status", p.api), &[]).await?;
    let version = s(&status, "version").map(str::to_owned);
    let primed = state.primed;
    let mut events = Vec::new();
    let mut warnings = Vec::new();

    let health = api.get(&format!("{}/health", p.api), &[]).await?;
    events.extend(diff_health(&ctx, &health, state, primed));

    if p.flavor == Flavor::Indexer {
        let statuses = api.get(&format!("{}/indexerstatus", p.api), &[]).await?;
        events.extend(diff_indexers(&ctx, api, p, &statuses, state, primed).await?);
    } else {
        if primed {
            let since = state.watermark.clone().unwrap_or_else(|| Utc::now().to_rfc3339());
            let mut q: Vec<(&str, &str)> = vec![("date", since.as_str())];
            q.extend_from_slice(p.include_query());
            let history = api.get(&format!("{}/history/since", p.api), &q).await?;
            events.extend(history_events(p, &ctx, &history, state));
        } else {
            state.watermark = Some(Utc::now().to_rfc3339());
        }
        let mut q: Vec<(&str, &str)> = vec![("page", "1"), ("pageSize", "200")];
        q.extend_from_slice(p.include_query());
        let queue = api.get(&format!("{}/queue", p.api), &q).await?;
        events.extend(queue_events(p, &ctx, &queue, state, primed));
        if let Some(w) = queue_warning(state) {
            warnings.push(w);
        }
    }

    for e in &events {
        remember(state, &e.dedup_key);
    }
    state.primed = true;
    Ok(PollOutput { events, version, warnings })
}

/// Aggregate health item for queue entries flagged on at least two consecutive polls.
fn queue_warning(state: &PollState) -> Option<shared_types::HealthCheck> {
    let n = state
        .snapshot
        .get("queue_warn")
        .and_then(Value::as_object)
        .map(|m| m.values().filter(|c| c.as_u64().unwrap_or(0) >= 2).count())
        .unwrap_or(0);
    (n > 0).then(|| {
        let noun = if n == 1 { "download needs" } else { "downloads need" };
        crate::health::check(
            crate::health::SYNTH_QUEUE,
            shared_types::HealthLevel::Warning,
            &format!("{n} queued {noun} attention (stalled or warning)"),
            None,
        )
    })
}

/// Diff `[{source,type,message,wikiUrl}]` against the stored snapshot.
pub(crate) fn diff_health(
    ctx: &EventCtx<'_>,
    health: &Value,
    state: &mut PollState,
    primed: bool,
) -> Vec<NormalizedEvent> {
    let now = Utc::now();
    let mut current = serde_json::Map::new();
    for item in as_list(health) {
        let message = s(item, "message").unwrap_or_default();
        let source = s(item, "source").unwrap_or("unknown");
        let level = s(item, "type").unwrap_or("warning").to_ascii_lowercase();
        if message.is_empty() || level == "ok" {
            continue;
        }
        current.insert(
            health_key(source, &level, message),
            json!({"source": source, "type": level, "message": message, "wikiUrl": s(item, "wikiUrl")}),
        );
    }
    let previous = state.snapshot.get("health").and_then(Value::as_object).cloned().unwrap_or_default();
    let mut out = Vec::new();
    if primed {
        for (k, item) in &current {
            if !previous.contains_key(k) {
                out.push(health_from_snapshot(ctx, false, item, now));
            }
        }
        for (k, item) in &previous {
            if !current.contains_key(k) {
                out.push(health_from_snapshot(ctx, true, item, now));
            }
        }
    }
    state.snapshot.insert("health".into(), Value::Object(current));
    out
}

fn health_from_snapshot(ctx: &EventCtx<'_>, restored: bool, item: &Value, now: DateTime<Utc>) -> NormalizedEvent {
    health_event(
        ctx,
        restored,
        s(item, "source").unwrap_or("unknown"),
        s(item, "type").unwrap_or("warning"),
        s(item, "message").unwrap_or_default(),
        s(item, "wikiUrl"),
        now,
        Fields::new(),
    )
}

/// Reshape a history/queue record into webhook-like JSON so `media_of` and
/// `release_fields` can be reused (and produce identical titles/keys).
fn synth_from_records(p: &Profile, records: &[&Value]) -> Value {
    let first = records.first().copied().unwrap_or(&Value::Null);
    let quality = s(first, "quality.quality.name");
    let size = i64_at(first, "data.size").or_else(|| i64_at(first, "size"));
    let client = s(first, "data.downloadClientName")
        .or_else(|| s(first, "data.downloadClient"))
        .or_else(|| s(first, "downloadClientName"))
        .or_else(|| s(first, "downloadClient"));
    let mut v = json!({
        "release": {
            "quality": quality,
            "releaseGroup": s(first, "data.releaseGroup"),
            "indexer": s(first, "data.indexer").or_else(|| s(first, "indexer")),
            "size": size,
            "releaseTitle": s(first, "sourceTitle").or_else(|| s(first, "title")),
        },
        "downloadClient": client,
        "downloadId": s(first, "downloadId"),
    });
    match p.flavor {
        Flavor::Episode => {
            let mut series = first.get("series").cloned().unwrap_or_else(|| json!({}));
            if series.get("id").is_none() {
                series["id"] = first.get("seriesId").cloned().unwrap_or(Value::Null);
            }
            let mut seen = BTreeSet::new();
            let episodes: Vec<Value> = records
                .iter()
                .filter_map(|r| {
                    let id = i64_at(r, "episodeId")?;
                    if !seen.insert(id) {
                        return None;
                    }
                    let mut e = r.get("episode").cloned().unwrap_or_else(|| json!({}));
                    e["id"] = json!(id);
                    Some(e)
                })
                .collect();
            v["series"] = series;
            v["episodes"] = Value::Array(episodes);
        }
        Flavor::Movie => {
            let mut movie = first.get("movie").cloned().unwrap_or_else(|| json!({}));
            movie["id"] =
                first.get("movieId").cloned().unwrap_or_else(|| movie.get("id").cloned().unwrap_or(Value::Null));
            v["movie"] = movie;
        }
        Flavor::Music => {
            v["artist"] = first.get("artist").cloned().unwrap_or_else(|| json!({}));
            let mut album = first.get("album").cloned().unwrap_or_else(|| json!({}));
            album["id"] =
                first.get("albumId").cloned().unwrap_or_else(|| album.get("id").cloned().unwrap_or(Value::Null));
            v["album"] = album;
        }
        Flavor::Indexer => {}
    }
    v
}

fn history_events(p: &Profile, ctx: &EventCtx<'_>, history: &Value, state: &mut PollState) -> Vec<NormalizedEvent> {
    let mut records = as_list(history);
    records.sort_by_key(|r| date_at(r, "date"));
    // Group records that represent one logical event (multi-episode files, season grabs).
    let mut groups: Vec<(String, Vec<&Value>)> = Vec::new();
    let mut index: BTreeMap<String, usize> = BTreeMap::new();
    let mut watermark = state.watermark.as_deref().and_then(crate::event::parse_date);
    for r in records {
        if let Some(d) = date_at(r, "date") {
            watermark = Some(watermark.map_or(d, |w| w.max(d)));
        }
        let et = s(r, "eventType").unwrap_or_default();
        let dl = s(r, "downloadId").unwrap_or_default();
        let rid = id_str(r, "id").unwrap_or_default();
        let disc = match et {
            "grabbed" | "downloadFailed" if !dl.is_empty() => String::new(),
            "downloadFolderImported" if !dl.is_empty() => {
                id_str(r, "data.fileId").or_else(|| s(r, "data.importedPath").map(short_hash)).unwrap_or(rid)
            }
            "downloadImported" | "albumImportIncomplete" if !dl.is_empty() => id_str(r, "albumId").unwrap_or(rid),
            _ => rid,
        };
        let gk = format!("{et}|{dl}|{disc}");
        match index.get(&gk) {
            Some(i) => groups[*i].1.push(r),
            None => {
                index.insert(gk.clone(), groups.len());
                groups.push((gk, vec![r]));
            }
        }
    }
    if let Some(w) = watermark {
        state.watermark = Some(w.to_rfc3339());
    }

    let mut out = Vec::new();
    for (_, recs) in groups {
        let Some(first) = recs.first().copied() else { continue };
        let et = s(first, "eventType").unwrap_or_default();
        let occurred = date_at(first, "date").unwrap_or_else(Utc::now);
        let synth = synth_from_records(p, &recs);
        let media = media_of(p.flavor, &synth);
        let mut fields = media.fields.clone();
        release_fields(p.flavor, &synth, &mut fields);
        let dl = s(first, "downloadId");
        let rid = id_str(first, "id").unwrap_or_default();
        let mid = media.media_id.as_str();
        let (kind, key, summary) = match et {
            "grabbed" => {
                let indexer =
                    fields.get("indexer").and_then(Value::as_str).map(|i| format!(" from {i}")).unwrap_or_default();
                let key = dl.map(|d| format!("grab:{d}")).unwrap_or_else(|| format!("grab:hist{rid}"));
                (EventKind::Grab, key, with_suffix(&format!("Grabbed{indexer}"), &qualifier(&fields)))
            }
            "downloadFolderImported" | "downloadImported" => {
                let key = dl
                    .map(|d| format!("imported:{d}:{mid}"))
                    .unwrap_or_else(|| format!("imported:nodl:{mid}:hist{rid}"));
                (EventKind::Imported, key, with_suffix("Imported", &qualifier(&fields)))
            }
            "downloadFailed" => {
                let key =
                    dl.map(|d| format!("download_failed:{d}")).unwrap_or_else(|| format!("download_failed:hist{rid}"));
                let reason = s(first, "data.message").filter(|m| !m.contains('/') && !m.contains('\\'));
                put(&mut fields, "reason", reason.map(str::to_owned));
                (EventKind::DownloadFailed, key, "Download failed".to_owned())
            }
            "albumImportIncomplete" => {
                let key = format!("import_failed:{}:{mid}", dl.unwrap_or("nodl"));
                (EventKind::ImportFailed, key, "Import incomplete".to_owned())
            }
            _ => continue,
        };
        // `history/since` is inclusive of the watermark, so skip what we already emitted.
        let full = crate::event::dedup_key(ctx.source_id, ctx.app, &key);
        if state.recent_keys.contains(&full) {
            continue;
        }
        out.push(ctx.event(kind, &key, occurred, media.title, summary, fields));
    }
    out
}

fn queue_events(
    p: &Profile,
    ctx: &EventCtx<'_>,
    queue: &Value,
    state: &mut PollState,
    primed: bool,
) -> Vec<NormalizedEvent> {
    let previous = state.snapshot.get("queue_warn").and_then(Value::as_object).cloned().unwrap_or_default();
    let mut current = serde_json::Map::new();
    let mut out = Vec::new();
    for item in as_list(queue) {
        let tracked = s(item, "trackedDownloadStatus").unwrap_or_default().to_ascii_lowercase();
        let status = s(item, "status").unwrap_or_default().to_ascii_lowercase();
        let flagged = matches!(tracked.as_str(), "warning" | "error") || status == "warning";
        if !flagged {
            continue;
        }
        let Some(qkey) =
            s(item, "downloadId").map(str::to_owned).or_else(|| id_str(item, "id").map(|i| format!("q{i}")))
        else {
            continue;
        };
        let count = previous.get(&qkey).and_then(Value::as_u64).unwrap_or(0) + 1;
        current.insert(qkey.clone(), json!(count));
        if !primed || count < 2 {
            continue;
        }
        let key = format!("queue_stalled:{qkey}");
        if !remember(state, &crate::event::dedup_key(ctx.source_id, ctx.app, &key)) {
            continue;
        }
        let synth = synth_from_records(p, &[item]);
        let media = media_of(p.flavor, &synth);
        let mut fields = media.fields.clone();
        release_fields(p.flavor, &synth, &mut fields);
        put(&mut fields, "download_status", Some(if tracked.is_empty() { status.clone() } else { tracked.clone() }));
        put(&mut fields, "download_state", s(item, "trackedDownloadState").map(str::to_owned));
        let summary = match s(item, "trackedDownloadState") {
            Some(st) => format!("Download stalled ({st})"),
            None => "Download stalled and needs attention".to_owned(),
        };
        out.push(ctx.event(EventKind::QueueStalled, &key, Utc::now(), media.title, summary, fields));
    }
    state.snapshot.insert("queue_warn".into(), Value::Object(current));
    out
}

async fn diff_indexers(
    ctx: &EventCtx<'_>,
    api: &Api<'_>,
    p: &Profile,
    statuses: &Value,
    state: &mut PollState,
    primed: bool,
) -> Result<Vec<NormalizedEvent>, AdapterError> {
    let now = Utc::now();
    let previous = state.snapshot.get("indexers_down").and_then(Value::as_object).cloned().unwrap_or_default();
    let mut down: BTreeMap<String, String> = BTreeMap::new();
    for st in as_list(statuses) {
        let Some(id) = id_str(st, "indexerId") else { continue };
        let disabled = date_at(st, "disabledTill").is_some_and(|d| d > now);
        if disabled {
            let since = s(st, "initialFailure").or_else(|| s(st, "mostRecentFailure")).unwrap_or_default().to_owned();
            down.insert(id, since);
        }
    }
    let mut names: BTreeMap<String, String> = BTreeMap::new();
    if down.keys().any(|k| !previous.contains_key(k)) {
        let indexers = api.get(&format!("{}/indexer", p.api), &[]).await?;
        for ix in as_list(&indexers) {
            if let (Some(id), Some(name)) = (id_str(ix, "id"), s(ix, "name")) {
                names.insert(id, name.to_owned());
            }
        }
    }
    let mut current = serde_json::Map::new();
    let mut out = Vec::new();
    for (id, since) in &down {
        let prev = previous.get(id);
        let name = prev
            .and_then(|p| s(p, "name"))
            .map(str::to_owned)
            .or_else(|| names.get(id).cloned())
            .unwrap_or_else(|| format!("Indexer {id}"));
        let since = prev.and_then(|p| s(p, "since")).map(str::to_owned).unwrap_or_else(|| since.clone());
        if primed && prev.is_none() {
            let mut fields = Fields::new();
            put(&mut fields, "indexer", Some(name.clone()));
            let key = format!("indexer_down:{id}:{}", short_hash(&since));
            out.push(ctx.event(
                EventKind::IndexerDown,
                &key,
                now,
                format!("{name} is unavailable"),
                "Indexer disabled after repeated failures",
                fields,
            ));
        }
        current.insert(id.clone(), json!({"name": name, "since": since}));
    }
    if primed {
        for (id, prev) in &previous {
            if down.contains_key(id) {
                continue;
            }
            let name = s(prev, "name").unwrap_or("Indexer").to_owned();
            let mut fields = Fields::new();
            put(&mut fields, "indexer", Some(name.clone()));
            let key = format!("indexer_recovered:{id}:{}", short_hash(s(prev, "since").unwrap_or_default()));
            out.push(ctx.event(
                EventKind::IndexerRecovered,
                &key,
                now,
                format!("{name} recovered"),
                "Indexer is available again",
                fields,
            ));
        }
    }
    state.snapshot.insert("indexers_down".into(), Value::Object(current));
    Ok(out)
}
