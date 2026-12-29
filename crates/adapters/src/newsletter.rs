//! Newsletter data collection (read-only GETs only).
//!
//! Each app maps its library/history/calendar into [`NewsletterItem`]s with
//! only public https artwork and links (never the app's own URL, LAN hosts or
//! `/MediaCover` paths). Items are filtered by `job.categories`, sorted
//! (newest first; `ComingSoon` soonest first), counted (`total`) and then
//! truncated to `min(job.max_items, 100)`. Optional fields not listed in
//! `job.details` are cleared.
//!
//! Assumptions for apps without a documented "library" API:
//! * BookOrbit: `GET /api/v1/books` (list of books with `addedAt`/`createdAt`)
//!   for `NewBooks`, falling back to fulfilled requests; requests come from
//!   `GET /api/v1/book-requests`.
//! * Shelfmark: completed downloads from `GET /api/status` buckets
//!   (`done`/`completed`/`available`) that carry a timestamp, falling back to
//!   fulfilled requests; requests come from `GET /api/requests`.
//! * Fulfilled requests are those with an available/completed status whose
//!   `completedAt|fulfilledAt|updatedAt|modifiedAt` lies in the period.

use std::collections::{BTreeMap, BTreeSet};

use chrono::{DateTime, Duration, TimeZone, Utc};
use serde_json::Value;
use shared_types::{
    AppKind, NewsletterDetail, NewsletterItem, NewsletterJob, NewsletterSection, NewsletterSectionReport,
};

use crate::event::{as_list, at, i64_at, id_str, parse_date, s, safe_https_url, truncate};
use crate::http::Api;
use crate::requests::ReqStatus;
use crate::AdapterError;

/// Hard cap on items per section regardless of the job.
pub const MAX_ITEMS: u32 = 100;
const TITLE_MAX: usize = 200;
const OVERVIEW_MAX: usize = 400;
/// Bounded paging for Audiobookshelf libraries.
const ABS_PAGE: usize = 100;
const ABS_MAX_PAGES: usize = 5;

/// Job-derived options shared by every mapper.
pub(crate) struct Opts {
    pub since: DateTime<Utc>,
    pub until: DateTime<Utc>,
    pub ahead_until: DateTime<Utc>,
    pub details: BTreeSet<NewsletterDetail>,
    pub cats: Vec<String>,
    pub cap: usize,
    /// Host of the upstream app; artwork/links pointing there are dropped.
    pub app_host: Option<String>,
}

impl Opts {
    pub fn new(job: &NewsletterJob, base: Option<&url::Url>) -> Self {
        let days = i64::from(job.lookahead_days.min(365));
        Self {
            since: job.since,
            until: job.until,
            ahead_until: job.until + Duration::days(days),
            details: job.details.iter().copied().collect(),
            cats: job.categories.iter().map(|c| c.trim().to_lowercase()).filter(|c| !c.is_empty()).collect(),
            cap: job.max_items.min(MAX_ITEMS) as usize,
            app_host: base.and_then(|b| b.host_str()).map(str::to_ascii_lowercase),
        }
    }

    fn in_period(&self, d: DateTime<Utc>) -> bool {
        d >= self.since && d < self.until
    }

    fn in_lookahead(&self, d: DateTime<Utc>) -> bool {
        d >= self.until && d < self.ahead_until
    }

    /// Public https URL that does not point at the app itself or a LAN host.
    fn public_url(&self, raw: &str) -> Option<String> {
        let u = url::Url::parse(&safe_https_url(raw)?).ok()?;
        let url::Host::Domain(host) = u.host()? else { return None };
        let host = host.to_ascii_lowercase();
        let lan = !host.contains('.')
            || [".local", ".lan", ".home", ".internal", ".localdomain", ".localhost", ".home.arpa", ".corp"]
                .iter()
                .any(|sfx| host.ends_with(sfx));
        if lan
            || self.app_host.as_deref() == Some(host.as_str())
            || u.path().to_ascii_lowercase().contains("/mediacover")
        {
            return None;
        }
        Some(u.to_string())
    }
}

/// An item plus extra category tags (library name, tags) and its sort date.
pub(crate) struct Entry {
    pub item: NewsletterItem,
    pub tags: Vec<String>,
}

impl Entry {
    fn new(item: NewsletterItem) -> Self {
        Self { item, tags: Vec::new() }
    }
}

fn matches_categories(e: &Entry, cats: &[String]) -> bool {
    cats.is_empty()
        || e.item.genres.iter().chain(e.tags.iter()).any(|g| {
            let g = g.trim().to_lowercase();
            cats.contains(&g)
        })
}

fn strip_details(item: &mut NewsletterItem, d: &BTreeSet<NewsletterDetail>) {
    use NewsletterDetail::*;
    if !d.contains(&Poster) {
        item.poster_url = None;
    }
    if !d.contains(&Overview) {
        item.overview = None;
    }
    if !d.contains(&Genres) {
        item.genres.clear();
    }
    if !d.contains(&Rating) {
        item.rating = None;
    }
    if !d.contains(&Year) {
        item.year = None;
    }
    if !d.contains(&Runtime) {
        item.runtime_minutes = None;
    }
    if !d.contains(&Network) {
        item.network = None;
    }
    if !d.contains(&Quality) {
        item.quality = None;
    }
    if !d.contains(&Link) {
        item.link = None;
    }
}

fn sanitize(item: &mut NewsletterItem) {
    item.title = truncate(item.title.trim(), TITLE_MAX);
    item.subtitle = item.subtitle.take().map(|s| truncate(s.trim(), TITLE_MAX)).filter(|s| !s.is_empty());
    item.overview = item.overview.take().map(|o| truncate(&plain_text(&o), OVERVIEW_MAX)).filter(|o| !o.is_empty());
    item.genres = item.genres.iter().map(|g| truncate(g.trim(), 50)).filter(|g| !g.is_empty()).take(8).collect();
    item.network = item.network.take().map(|n| truncate(n.trim(), 100));
    item.quality = item.quality.take().map(|q| truncate(q.trim(), 60));
    item.status = item.status.take().map(|q| truncate(q.trim(), 40)).filter(|q| !q.is_empty());
    item.rating = item.rating.filter(|r| r.is_finite() && *r > 0.0).map(|r| r.min(10.0));
}

/// Filter, sort, count and truncate one section.
pub(crate) fn finish(
    section: NewsletterSection,
    entries: Vec<Entry>,
    opts: &Opts,
    soonest_first: bool,
) -> NewsletterSectionReport {
    let mut items: Vec<NewsletterItem> =
        entries.into_iter().filter(|e| matches_categories(e, &opts.cats)).map(|e| e.item).collect();
    items.sort_by(|a, b| if soonest_first { a.date.cmp(&b.date) } else { b.date.cmp(&a.date) });
    let total = u32::try_from(items.len()).unwrap_or(u32::MAX);
    items.truncate(opts.cap);
    for it in &mut items {
        sanitize(it);
        strip_details(it, &opts.details);
    }
    NewsletterSectionReport { section: Some(section), items, total }
}

/// Very small HTML-to-text pass for descriptions (tags dropped, common entities decoded).
pub(crate) fn plain_text(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut in_tag = false;
    for c in raw.chars() {
        match c {
            '<' => {
                in_tag = true;
                out.push(' ');
            }
            '>' if in_tag => in_tag = false,
            _ if !in_tag => out.push(c),
            _ => {}
        }
    }
    let decoded = out
        .replace("&nbsp;", " ")
        .replace("&quot;", "\"")
        .replace("&#39;", "'")
        .replace("&apos;", "'")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&amp;", "&");
    decoded.split_whitespace().collect::<Vec<_>>().join(" ")
}

// ---- shared metadata helpers ------------------------------------------------

fn date_any(v: &Value, paths: &[&str]) -> Option<DateTime<Utc>> {
    paths.iter().find_map(|p| match at(v, p)? {
        Value::String(x) => parse_date(x.trim()).or_else(|| {
            chrono::NaiveDate::parse_from_str(x.trim(), "%Y-%m-%d")
                .ok()
                .and_then(|d| d.and_hms_opt(0, 0, 0))
                .map(|n| n.and_utc())
        }),
        Value::Number(n) => {
            let n = n.as_i64()?;
            if n > 100_000_000_000 {
                Utc.timestamp_millis_opt(n).single()
            } else if n > 0 {
                Utc.timestamp_opt(n, 0).single()
            } else {
                None
            }
        }
        _ => None,
    })
}

fn str_list(v: Option<&Value>) -> Vec<String> {
    v.and_then(Value::as_array)
        .map(|a| a.iter().filter_map(|x| x.as_str().or_else(|| s(x, "name"))).map(str::to_owned).collect())
        .unwrap_or_default()
}

fn year_of(v: &Value, path: &str) -> Option<i32> {
    i64_at(v, path).filter(|y| (1800..=3000).contains(y)).and_then(|y| i32::try_from(y).ok())
}

fn rating_of(v: &Value) -> Option<f32> {
    ["ratings.tmdb.value", "ratings.imdb.value", "ratings.value"]
        .iter()
        .find_map(|p| at(v, p).and_then(Value::as_f64).filter(|r| *r > 0.0))
        .map(|r| r as f32)
}

fn runtime_of(v: &Value, path: &str) -> Option<u32> {
    i64_at(v, path).filter(|m| *m > 0).and_then(|m| u32::try_from(m).ok())
}

fn poster(opts: &Opts, images: Option<&Value>, kinds: &[&str]) -> Option<String> {
    let images = images?.as_array()?;
    kinds.iter().find_map(|k| {
        images
            .iter()
            .filter(|img| s(img, "coverType").is_some_and(|c| c.eq_ignore_ascii_case(k)))
            .find_map(|img| s(img, "remoteUrl").and_then(|u| opts.public_url(u)))
    })
}

fn ident(raw: Option<&str>, ok: impl Fn(char) -> bool) -> Option<&str> {
    raw.filter(|x| !x.is_empty() && x.len() <= 64 && x.chars().all(&ok))
}

fn imdb_link(v: &Value) -> Option<String> {
    let id = ident(s(v, "imdbId"), |c| c.is_ascii_alphanumeric()).filter(|i| i.starts_with("tt"))?;
    Some(format!("https://www.imdb.com/title/{id}/"))
}

fn positive_id(v: &Value, path: &str) -> Option<i64> {
    i64_at(v, path).filter(|n| *n > 0)
}

fn isbn_of(v: &Value) -> Option<String> {
    ["isbn", "isbn13", "isbn_13", "isbn10", "isbn_10", "media.metadata.isbn", "book.isbn", "metadata.isbn"]
        .iter()
        .find_map(|p| s(v, p))
        .map(|raw| raw.chars().filter(|c| c.is_ascii_alphanumeric()).collect::<String>().to_ascii_uppercase())
        .filter(|i| {
            (i.len() == 10 || i.len() == 13)
                && i.char_indices().all(|(n, c)| c.is_ascii_digit() || (c == 'X' && n == i.len() - 1))
        })
}

fn openlibrary(isbn: &str) -> String {
    format!("https://openlibrary.org/isbn/{isbn}")
}

fn openlibrary_cover(isbn: &str) -> String {
    format!("https://covers.openlibrary.org/b/isbn/{isbn}-M.jpg")
}

// ---- Sonarr -----------------------------------------------------------------

fn series_item(opts: &Opts, series: &Value) -> NewsletterItem {
    NewsletterItem {
        title: s(series, "title").unwrap_or("Unknown series").to_owned(),
        year: year_of(series, "year"),
        overview: s(series, "overview").map(str::to_owned),
        genres: str_list(series.get("genres")),
        rating: rating_of(series),
        runtime_minutes: runtime_of(series, "runtime"),
        network: s(series, "network").map(str::to_owned),
        poster_url: poster(opts, series.get("images"), &["poster"]),
        link: imdb_link(series).or_else(|| {
            positive_id(series, "tvdbId").map(|id| format!("https://www.thetvdb.com/dereferrer/series/{id}"))
        }),
        ..Default::default()
    }
}

fn episode_label(season: i64, nums: &[i64]) -> String {
    match (nums.first(), nums.last()) {
        (Some(lo), Some(hi)) if lo == hi => format!("S{season:02}E{lo:02}"),
        (Some(lo), Some(hi)) => format!("S{season:02}E{lo:02}–E{hi:02}"),
        _ => format!("Season {season}"),
    }
}

/// History records (`downloadFolderImported`) grouped per series.
pub(crate) fn sonarr_episodes(opts: &Opts, history: &Value) -> Vec<Entry> {
    struct Group<'a> {
        series: &'a Value,
        eps: BTreeMap<(i64, i64), Option<String>>,
        latest: Option<DateTime<Utc>>,
        quality: Option<String>,
    }
    let mut groups: BTreeMap<String, Group<'_>> = BTreeMap::new();
    for r in as_list(history) {
        if s(r, "eventType").is_some_and(|e| e != "downloadFolderImported") {
            continue;
        }
        let Some(date) = date_any(r, &["date"]).filter(|d| opts.in_period(*d)) else { continue };
        let Some(series) = r.get("series").filter(|v| v.is_object()) else { continue };
        let sid = id_str(r, "seriesId").or_else(|| id_str(series, "id")).unwrap_or_default();
        let g = groups.entry(sid).or_insert(Group { series, eps: BTreeMap::new(), latest: None, quality: None });
        if let Some(ep) = r.get("episode") {
            let key = (i64_at(ep, "seasonNumber").unwrap_or(0), i64_at(ep, "episodeNumber").unwrap_or(0));
            g.eps.insert(key, s(ep, "title").map(str::to_owned));
        } else if let Some(eid) = i64_at(r, "episodeId") {
            g.eps.insert((-1, eid), None);
        }
        if g.latest.is_none_or(|l| date >= l) {
            g.latest = Some(date);
            g.quality = s(r, "quality.quality.name").map(str::to_owned);
        }
    }
    groups
        .into_values()
        .map(|g| {
            let mut item = series_item(opts, g.series);
            let count = g.eps.len();
            let seasons: BTreeSet<i64> = g.eps.keys().map(|k| k.0).collect();
            item.subtitle = if count == 1 {
                g.eps.iter().next().map(|((season, num), title)| {
                    if *season < 0 {
                        "1 episode".to_owned()
                    } else {
                        match title {
                            Some(t) => format!("{} · {t}", episode_label(*season, &[*num])),
                            None => episode_label(*season, &[*num]),
                        }
                    }
                })
            } else if seasons.len() == 1 && seasons.iter().all(|s| *s >= 0) {
                let season = seasons.iter().next().copied().unwrap_or(0);
                let nums: Vec<i64> = g.eps.keys().map(|k| k.1).collect();
                let contiguous = nums.windows(2).all(|w| w[1] == w[0] + 1);
                Some(if contiguous { episode_label(season, &nums) } else { format!("{count} episodes") })
            } else {
                Some(format!("{count} episodes"))
            };
            item.count = u32::try_from(count).ok();
            item.date = g.latest;
            item.quality = g.quality;
            Entry::new(item)
        })
        .collect()
}

/// Series whose `added` date lies in the period.
pub(crate) fn sonarr_new_series(opts: &Opts, list: &Value) -> Vec<Entry> {
    as_list(list)
        .into_iter()
        .filter_map(|sr| {
            let added = date_any(sr, &["added"]).filter(|d| opts.in_period(*d))?;
            let mut item = series_item(opts, sr);
            item.date = Some(added);
            let seasons = i64_at(sr, "statistics.seasonCount").filter(|n| *n > 0);
            item.subtitle = seasons.map(|n| if n == 1 { "1 season".to_owned() } else { format!("{n} seasons") });
            Some(Entry::new(item))
        })
        .collect()
}

pub(crate) fn sonarr_calendar(opts: &Opts, list: &Value) -> Vec<Entry> {
    as_list(list)
        .into_iter()
        .filter_map(|ep| {
            let when = date_any(ep, &["airDateUtc", "airDate"]).filter(|d| opts.in_lookahead(*d))?;
            let series = ep.get("series").filter(|v| v.is_object())?;
            let mut item = series_item(opts, series);
            let label =
                episode_label(i64_at(ep, "seasonNumber").unwrap_or(0), &[i64_at(ep, "episodeNumber").unwrap_or(0)]);
            item.subtitle = Some(match s(ep, "title").filter(|t| *t != "TBA") {
                Some(t) => format!("{label} · {t}"),
                None => label,
            });
            item.date = Some(when);
            Some(Entry::new(item))
        })
        .collect()
}

/// Imported movie: `(movie_id, latest import, quality, movie object)`.
pub(crate) type MovieImport = (i64, DateTime<Utc>, Option<String>, Option<Value>);

// ---- Radarr -----------------------------------------------------------------

fn movie_item(opts: &Opts, m: &Value) -> NewsletterItem {
    let poster_url =
        poster(opts, m.get("images"), &["poster"]).or_else(|| s(m, "remotePoster").and_then(|u| opts.public_url(u)));
    NewsletterItem {
        title: s(m, "title").unwrap_or("Unknown movie").to_owned(),
        year: year_of(m, "year"),
        overview: s(m, "overview").map(str::to_owned),
        genres: str_list(m.get("genres")),
        rating: rating_of(m),
        runtime_minutes: runtime_of(m, "runtime"),
        network: s(m, "studio").map(str::to_owned),
        poster_url,
        link: imdb_link(m)
            .or_else(|| positive_id(m, "tmdbId").map(|id| format!("https://www.themoviedb.org/movie/{id}"))),
        ..Default::default()
    }
}

/// Imported movies grouped per movie id: `(movie_id, latest, quality, movie)`.
pub(crate) fn radarr_import_groups(opts: &Opts, history: &Value) -> Vec<MovieImport> {
    let mut groups: BTreeMap<i64, MovieImport> = BTreeMap::new();
    for r in as_list(history) {
        if s(r, "eventType").is_some_and(|e| e != "downloadFolderImported") {
            continue;
        }
        let Some(date) = date_any(r, &["date"]).filter(|d| opts.in_period(*d)) else { continue };
        let Some(id) = positive_id(r, "movieId").or_else(|| positive_id(r, "movie.id")) else { continue };
        let movie = r.get("movie").filter(|m| m.is_object()).cloned();
        let quality = s(r, "quality.quality.name").map(str::to_owned);
        let e = groups.entry(id).or_insert((id, date, quality.clone(), None));
        if date >= e.1 {
            e.1 = date;
            e.2 = quality;
        }
        if e.3.is_none() {
            e.3 = movie;
        }
    }
    groups.into_values().collect()
}

pub(crate) fn radarr_movies(opts: &Opts, groups: &[MovieImport]) -> Vec<Entry> {
    groups
        .iter()
        .filter_map(|(_, date, quality, movie)| {
            let mut item = movie_item(opts, movie.as_ref()?);
            item.date = Some(*date);
            item.quality = quality.clone();
            Some(Entry::new(item))
        })
        .collect()
}

pub(crate) fn radarr_calendar(opts: &Opts, list: &Value) -> Vec<Entry> {
    as_list(list)
        .into_iter()
        .filter_map(|m| {
            let (when, label) = [
                ("inCinemas", "In cinemas"),
                ("digitalRelease", "Digital release"),
                ("physicalRelease", "Physical release"),
            ]
            .iter()
            .filter_map(|(k, label)| date_any(m, &[k]).filter(|d| opts.in_lookahead(*d)).map(|d| (d, *label)))
            .min_by_key(|(d, _)| *d)?;
            let mut item = movie_item(opts, m);
            item.subtitle = Some(label.to_owned());
            item.date = Some(when);
            Some(Entry::new(item))
        })
        .collect()
}

// ---- Lidarr -----------------------------------------------------------------

fn mb_id(raw: Option<&str>) -> Option<&str> {
    ident(raw, |c| c.is_ascii_hexdigit() || c == '-')
}

fn album_item(opts: &Opts, album: &Value, artist: Option<&Value>) -> NewsletterItem {
    let artist = artist.or_else(|| album.get("artist")).filter(|a| a.is_object());
    let artist_name = artist.and_then(|a| s(a, "artistName"));
    let tracks = i64_at(album, "statistics.trackCount")
        .or_else(|| i64_at(album, "statistics.totalTrackCount"))
        .filter(|n| *n > 0);
    let parts: Vec<String> = [
        artist_name.map(str::to_owned),
        s(album, "albumType").map(str::to_owned),
        tracks.map(|n| if n == 1 { "1 track".to_owned() } else { format!("{n} tracks") }),
    ]
    .into_iter()
    .flatten()
    .collect();
    let mut genres = str_list(album.get("genres"));
    if genres.is_empty() {
        genres = artist.map(|a| str_list(a.get("genres"))).unwrap_or_default();
    }
    NewsletterItem {
        title: s(album, "title").unwrap_or("Unknown album").to_owned(),
        subtitle: (!parts.is_empty()).then(|| parts.join(" · ")),
        year: date_any(album, &["releaseDate"]).map(|d| chrono::Datelike::year(&d)),
        overview: s(album, "overview").map(str::to_owned),
        genres,
        rating: rating_of(album),
        runtime_minutes: i64_at(album, "duration").filter(|ms| *ms > 0).and_then(|ms| u32::try_from(ms / 60_000).ok()),
        poster_url: poster(opts, album.get("images"), &["cover", "poster"])
            .or_else(|| poster(opts, artist.and_then(|a| a.get("images")), &["poster", "cover"])),
        link: mb_id(s(album, "foreignAlbumId")).map(|id| format!("https://musicbrainz.org/release-group/{id}")),
        ..Default::default()
    }
}

pub(crate) fn lidarr_albums(opts: &Opts, history: &Value) -> Vec<Entry> {
    let mut groups: BTreeMap<String, (DateTime<Utc>, Option<String>, &Value)> = BTreeMap::new();
    for r in as_list(history) {
        if s(r, "eventType").is_some_and(|e| e != "downloadImported" && e != "trackFileImported") {
            continue;
        }
        let Some(date) = date_any(r, &["date"]).filter(|d| opts.in_period(*d)) else { continue };
        if r.get("album").is_none_or(|a| !a.is_object()) {
            continue;
        }
        let id = id_str(r, "albumId").or_else(|| id_str(r, "album.id")).unwrap_or_default();
        let quality = s(r, "quality.quality.name").map(str::to_owned);
        let e = groups.entry(id).or_insert((date, quality.clone(), r));
        if date >= e.0 {
            e.0 = date;
            e.1 = quality;
        }
    }
    groups
        .into_values()
        .map(|(date, quality, r)| {
            let album = r.get("album").unwrap_or(&Value::Null);
            let mut item = album_item(opts, album, r.get("artist"));
            item.date = Some(date);
            item.quality = quality;
            let mut e = Entry::new(item);
            if let Some(a) = r.get("artist") {
                e.tags = str_list(a.get("genres"));
            }
            e
        })
        .collect()
}

pub(crate) fn lidarr_new_artists(opts: &Opts, list: &Value) -> Vec<Entry> {
    as_list(list)
        .into_iter()
        .filter_map(|a| {
            let added = date_any(a, &["added"]).filter(|d| opts.in_period(*d))?;
            let item = NewsletterItem {
                title: s(a, "artistName").unwrap_or("Unknown artist").to_owned(),
                subtitle: s(a, "disambiguation").or_else(|| s(a, "artistType")).map(str::to_owned),
                overview: s(a, "overview").map(str::to_owned),
                genres: str_list(a.get("genres")),
                rating: rating_of(a),
                poster_url: poster(opts, a.get("images"), &["poster", "cover", "fanart"]),
                link: mb_id(s(a, "foreignArtistId")).map(|id| format!("https://musicbrainz.org/artist/{id}")),
                date: Some(added),
                ..Default::default()
            };
            Some(Entry::new(item))
        })
        .collect()
}

pub(crate) fn lidarr_calendar(opts: &Opts, list: &Value) -> Vec<Entry> {
    as_list(list)
        .into_iter()
        .filter_map(|album| {
            let when = date_any(album, &["releaseDate"]).filter(|d| opts.in_lookahead(*d))?;
            let mut item = album_item(opts, album, None);
            item.date = Some(when);
            Some(Entry::new(item))
        })
        .collect()
}

// ---- Audiobookshelf -----------------------------------------------------------

fn abs_has_audio(item: &Value) -> bool {
    ["media.numAudioFiles", "media.numTracks"].iter().any(|p| i64_at(item, p).is_some_and(|n| n > 0))
        || at(item, "media.duration").and_then(Value::as_f64).is_some_and(|d| d > 0.0)
        || at(item, "media.audioFiles").and_then(Value::as_array).is_some_and(|a| !a.is_empty())
}

/// Library items → (`NewBooks` ebook-only, `NewAudiobooks`) entries.
pub(crate) fn abs_items(opts: &Opts, items: &Value, library: &str) -> (Vec<Entry>, Vec<Entry>) {
    let mut books = Vec::new();
    let mut audio = Vec::new();
    for it in as_list(items) {
        let Some(added) = date_any(it, &["addedAt"]).filter(|d| opts.in_period(*d)) else { continue };
        let meta = at(it, "media.metadata").unwrap_or(&Value::Null);
        let has_audio = abs_has_audio(it);
        let isbn = isbn_of(meta);
        let asin = ident(s(meta, "asin"), |c| c.is_ascii_alphanumeric()).filter(|a| a.len() == 10);
        let author = s(meta, "authorName").or_else(|| at(meta, "authors.0.name").and_then(Value::as_str));
        let mut sub = Vec::new();
        if let Some(a) = author {
            sub.push(format!("by {a}"));
        }
        if has_audio {
            if let Some(n) = s(meta, "narratorName") {
                sub.push(format!("narrated by {n}"));
            }
        }
        let link = isbn.as_deref().map(openlibrary).or_else(|| {
            if has_audio {
                asin.map(|a| format!("https://www.audible.com/pd/{}", a.to_ascii_uppercase()))
            } else {
                None
            }
        });
        let item = NewsletterItem {
            title: s(meta, "title").unwrap_or("Untitled").to_owned(),
            subtitle: (!sub.is_empty()).then(|| sub.join(" · ")),
            year: s(meta, "publishedYear").and_then(|y| y.get(..4)?.parse().ok()).filter(|y| (1000..=3000).contains(y)),
            overview: s(meta, "description").map(str::to_owned),
            genres: str_list(meta.get("genres")),
            runtime_minutes: at(it, "media.duration")
                .and_then(Value::as_f64)
                .filter(|d| *d > 0.0)
                .map(|d| (d / 60.0).round() as u32),
            poster_url: isbn.as_deref().map(openlibrary_cover),
            link,
            date: Some(added),
            ..Default::default()
        };
        let mut e = Entry::new(item);
        e.tags = str_list(at(it, "media.tags"));
        e.tags.push(library.to_owned());
        if has_audio {
            audio.push(e);
        } else {
            books.push(e);
        }
    }
    (books, audio)
}

/// Recent podcast episodes grouped per podcast.
pub(crate) fn abs_episodes(opts: &Opts, list: &Value, library: &str) -> Vec<Entry> {
    let episodes = match list.get("episodes") {
        Some(e) => as_list(e),
        None => as_list(list),
    };
    let mut groups: BTreeMap<String, (Vec<&Value>, DateTime<Utc>)> = BTreeMap::new();
    for ep in episodes {
        let Some(when) = date_any(ep, &["addedAt", "publishedAt"]).filter(|d| opts.in_period(*d)) else { continue };
        let key = id_str(ep, "libraryItemId")
            .or_else(|| id_str(ep, "podcastId"))
            .or_else(|| s(ep, "podcast.metadata.title").map(str::to_owned))
            .unwrap_or_default();
        let g = groups.entry(key).or_insert((Vec::new(), when));
        g.0.push(ep);
        g.1 = g.1.max(when);
    }
    groups
        .into_values()
        .filter_map(|(eps, latest)| {
            let first = *eps.first()?;
            let pod = at(first, "podcast.metadata").unwrap_or(&Value::Null);
            let count = eps.len();
            let item = NewsletterItem {
                title: s(pod, "title").or_else(|| s(first, "podcastTitle")).unwrap_or("Podcast").to_owned(),
                subtitle: Some(if count == 1 {
                    s(first, "title").unwrap_or("New episode").to_owned()
                } else {
                    format!("{count} new episodes")
                }),
                overview: if count == 1 {
                    s(first, "description").or_else(|| s(first, "subtitle"))
                } else {
                    s(pod, "description")
                }
                .map(str::to_owned),
                genres: str_list(pod.get("genres")),
                date: Some(latest),
                count: u32::try_from(count).ok(),
                ..Default::default()
            };
            let mut e = Entry::new(item);
            e.tags.push(library.to_owned());
            Some(e)
        })
        .collect()
}

// ---- BookOrbit / Shelfmark ------------------------------------------------------

fn book_item(opts: &Opts, v: &Value, date: DateTime<Utc>) -> NewsletterItem {
    let book = v.get("book").filter(|b| b.is_object()).unwrap_or(v);
    let pick = |paths: &[&str]| paths.iter().find_map(|p| s(v, p).or_else(|| s(book, p))).map(str::to_owned);
    let author = pick(&["author", "authorName", "authors.0", "authors.0.name", "author.name"]);
    let isbn = isbn_of(v).or_else(|| isbn_of(book));
    let cover = pick(&["coverUrl", "cover_url", "cover", "imageUrl", "image", "preview", "thumbnail"])
        .and_then(|u| opts.public_url(&u))
        .or_else(|| isbn.as_deref().map(openlibrary_cover));
    let mut genres = str_list(v.get("genres").or_else(|| book.get("genres")));
    if genres.is_empty() {
        genres = str_list(v.get("categories").or_else(|| book.get("categories")));
    }
    NewsletterItem {
        title: pick(&["title", "bookTitle", "name"]).unwrap_or_else(|| "Untitled".to_owned()),
        subtitle: author.map(|a| format!("by {a}")),
        year: ["year", "publishedYear", "publishYear", "publish_year", "published_year"]
            .iter()
            .find_map(|p| year_of(v, p).or_else(|| year_of(book, p))),
        overview: pick(&["description", "summary", "overview"]),
        genres,
        poster_url: cover,
        link: isbn.as_deref().map(openlibrary),
        date: Some(date),
        ..Default::default()
    }
}

const DONE_DATES: [&str; 8] = [
    "completedAt",
    "completed_at",
    "fulfilledAt",
    "fulfilled_at",
    "updatedAt",
    "updated_at",
    "modifiedAt",
    "modified_at",
];
const ADDED_DATES: [&str; 8] =
    ["addedAt", "added_at", "createdAt", "created_at", "completedAt", "completed_at", "timestamp", "date"];

pub(crate) fn fulfilled_requests(opts: &Opts, list: &Value) -> Vec<Entry> {
    as_list(list)
        .into_iter()
        .filter_map(|r| {
            let status = s(r, "status").or_else(|| s(r, "state")).map(ReqStatus::from_word)?;
            if status != ReqStatus::Available {
                return None;
            }
            let when = date_any(r, &DONE_DATES).filter(|d| opts.in_period(*d))?;
            Some(Entry::new(book_item(opts, r, when)))
        })
        .collect()
}

pub(crate) fn dated_books(opts: &Opts, list: &Value) -> Vec<Entry> {
    as_list(list)
        .into_iter()
        .filter_map(|b| {
            let when = date_any(b, &ADDED_DATES).filter(|d| opts.in_period(*d))?;
            Some(Entry::new(book_item(opts, b, when)))
        })
        .collect()
}

/// Shelfmark `/api/status` → items from finished buckets (map or list).
pub(crate) fn shelfmark_done(opts: &Opts, status: &Value) -> Vec<Entry> {
    let mut out = Vec::new();
    for bucket in ["done", "completed", "complete", "available", "finished"] {
        let Some(b) = status.get(bucket).or_else(|| at(status, &format!("data.{bucket}"))) else { continue };
        let items: Vec<&Value> = match b {
            Value::Object(m) => m.values().collect(),
            Value::Array(a) => a.iter().collect(),
            _ => continue,
        };
        for it in items {
            if let Some(when) = date_any(it, &ADDED_DATES).filter(|d| opts.in_period(*d)) {
                out.push(Entry::new(book_item(opts, it, when)));
            }
        }
    }
    out
}

// ---- Questarr -------------------------------------------------------------------

fn game_item(opts: &Opts, g: &Value, date: DateTime<Utc>) -> Entry {
    let platforms = str_list(g.get("platforms"));
    let genres = str_list(g.get("genres"));
    let join = |v: &[String], n: usize| v.iter().take(n).map(String::as_str).collect::<Vec<_>>().join(", ");
    let subtitle = [join(&platforms, 4), join(&genres, 3)].into_iter().filter(|p| !p.is_empty()).collect::<Vec<_>>();
    let status = s(g, "status").map(str::trim).filter(|x| !x.is_empty()).map(|x| {
        let mut c = x.chars();
        c.next().map(|f| f.to_uppercase().chain(c.flat_map(char::to_lowercase)).collect::<String>()).unwrap_or_default()
    });
    let steam = positive_id(g, "steamAppId").map(|id| format!("https://store.steampowered.com/app/{id}/"));
    let item = NewsletterItem {
        title: s(g, "title").unwrap_or("Untitled").to_owned(),
        subtitle: (!subtitle.is_empty()).then(|| subtitle.join(" · ")),
        year: date_any(g, &["releaseDate"]).map(|d| chrono::Datelike::year(&d)).filter(|y| (1950..=3000).contains(y)),
        poster_url: s(g, "coverUrl").and_then(|u| opts.public_url(u)),
        link: steam,
        date: Some(date),
        status,
        ..Default::default()
    };
    // Genres are already in the subtitle; keep them as tags for category filters.
    Entry { item, tags: genres }
}

fn games_list(list: &Value) -> Vec<&Value> {
    match list.get("games") {
        Some(g) => as_list(g),
        None => as_list(list),
    }
}

/// Games added to the Questarr library in the period (`addedAt`).
pub(crate) fn questarr_new_games(opts: &Opts, list: &Value) -> Vec<Entry> {
    games_list(list)
        .into_iter()
        .filter_map(|g| {
            let added = date_any(g, &["addedAt"]).filter(|d| opts.in_period(*d))?;
            Some(game_item(opts, g, added))
        })
        .collect()
}

fn release_pending(g: &Value) -> bool {
    s(g, "releaseStatus").is_some_and(|r| r.eq_ignore_ascii_case("delayed") || r.eq_ignore_ascii_case("tbd"))
}

/// Games whose release date falls in the period (and that were not delayed).
pub(crate) fn questarr_released(opts: &Opts, list: &Value) -> Vec<Entry> {
    games_list(list)
        .into_iter()
        .filter(|g| !release_pending(g))
        .filter_map(|g| {
            let when = date_any(g, &["releaseDate"]).filter(|d| opts.in_period(*d))?;
            Some(game_item(opts, g, when))
        })
        .collect()
}

/// Games releasing in the look-ahead window (usually still wanted).
pub(crate) fn questarr_coming_soon(opts: &Opts, list: &Value) -> Vec<Entry> {
    games_list(list)
        .into_iter()
        .filter_map(|g| {
            let when = date_any(g, &["releaseDate"]).filter(|d| opts.in_lookahead(*d))?;
            Some(game_item(opts, g, when))
        })
        .collect()
}

// ---- collection ----------------------------------------------------------------

fn rfc(d: DateTime<Utc>) -> String {
    d.to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
}

fn valid_id(id: &str) -> bool {
    !id.is_empty() && id.len() <= 64 && id.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
}

async fn section(
    api: &Api<'_>,
    opts: &Opts,
    section: NewsletterSection,
    abs_libs: &Option<Value>,
    games: &Option<Value>,
) -> Result<NewsletterSectionReport, AdapterError> {
    use NewsletterSection::*;
    let since = rfc(opts.since);
    let start = rfc(opts.until);
    let end = rfc(opts.ahead_until);
    let app = api.spec.app;
    let newest = |entries| Ok(finish(section, entries, opts, false));
    match (app, section) {
        (AppKind::Sonarr, NewEpisodes) => {
            let q = [
                ("date", since.as_str()),
                ("eventType", "downloadFolderImported"),
                ("includeSeries", "true"),
                ("includeEpisode", "true"),
            ];
            newest(sonarr_episodes(opts, &api.get_large("/api/v3/history/since", &q).await?))
        }
        (AppKind::Sonarr, NewSeries) => newest(sonarr_new_series(opts, &api.get_large("/api/v3/series", &[]).await?)),
        (AppKind::Sonarr, ComingSoon) => {
            let q = [("start", start.as_str()), ("end", end.as_str()), ("includeSeries", "true")];
            Ok(finish(section, sonarr_calendar(opts, &api.get_large("/api/v3/calendar", &q).await?), opts, true))
        }
        (AppKind::Radarr, NewMovies) => {
            let q = [("date", since.as_str()), ("eventType", "downloadFolderImported"), ("includeMovie", "true")];
            let mut groups = radarr_import_groups(opts, &api.get_large("/api/v3/history/since", &q).await?);
            // Older Radarr builds ignore `includeMovie`; fetch the newest missing movies one by one.
            groups.sort_by_key(|g| std::cmp::Reverse(g.1));
            for g in groups.iter_mut().filter(|g| g.3.is_none()).take(opts.cap) {
                g.3 = api.get(&format!("/api/v3/movie/{}", g.0), &[]).await.ok();
            }
            newest(radarr_movies(opts, &groups))
        }
        (AppKind::Radarr, ComingSoon) => {
            let q = [("start", start.as_str()), ("end", end.as_str())];
            Ok(finish(section, radarr_calendar(opts, &api.get_large("/api/v3/calendar", &q).await?), opts, true))
        }
        (AppKind::Lidarr, NewAlbums) => {
            let q = [
                ("date", since.as_str()),
                ("eventType", "downloadImported"),
                ("includeAlbum", "true"),
                ("includeArtist", "true"),
            ];
            newest(lidarr_albums(opts, &api.get_large("/api/v1/history/since", &q).await?))
        }
        (AppKind::Lidarr, NewArtists) => newest(lidarr_new_artists(opts, &api.get_large("/api/v1/artist", &[]).await?)),
        (AppKind::Lidarr, ComingSoon) => {
            let q = [("start", start.as_str()), ("end", end.as_str()), ("includeArtist", "true")];
            Ok(finish(section, lidarr_calendar(opts, &api.get_large("/api/v1/calendar", &q).await?), opts, true))
        }
        (AppKind::Audiobookshelf, NewBooks | NewAudiobooks | NewPodcastEpisodes) => {
            let libs = abs_libs.as_ref().ok_or_else(|| AdapterError::Malformed("no libraries".into()))?;
            let mut entries = Vec::new();
            for lib in as_list(libs) {
                let Some(id) = s(lib, "id").filter(|i| valid_id(i)) else { continue };
                let name = s(lib, "name").unwrap_or("Library");
                let podcast = s(lib, "mediaType") == Some("podcast");
                if section == NewPodcastEpisodes {
                    if podcast {
                        let v = api
                            .get(&format!("/api/libraries/{id}/recent-episodes"), &[("limit", "100"), ("page", "0")])
                            .await?;
                        entries.extend(abs_episodes(opts, &v, name));
                    }
                    continue;
                }
                if podcast {
                    continue;
                }
                for page in 0..ABS_MAX_PAGES {
                    let page_s = page.to_string();
                    let limit = ABS_PAGE.to_string();
                    let q = [("sort", "addedAt"), ("desc", "1"), ("limit", limit.as_str()), ("page", page_s.as_str())];
                    let v = api.get(&format!("/api/libraries/{id}/items"), &q).await?;
                    let raw = as_list(&v);
                    let oldest = raw.iter().filter_map(|i| date_any(i, &["addedAt"])).min();
                    let (books, audio) = abs_items(opts, &v, name);
                    entries.extend(if section == NewAudiobooks { audio } else { books });
                    if raw.len() < ABS_PAGE || oldest.is_none_or(|o| o < opts.since) {
                        break;
                    }
                }
            }
            newest(entries)
        }
        (AppKind::BookOrbit, RequestsFulfilled) => {
            newest(fulfilled_requests(opts, &api.get("/api/v1/book-requests", &[]).await?))
        }
        (AppKind::BookOrbit, NewBooks) => match api.get_large("/api/v1/books", &[]).await {
            Ok(v) => newest(dated_books(opts, &v)),
            Err(AdapterError::Status(_) | AdapterError::Malformed(_)) => {
                newest(fulfilled_requests(opts, &api.get("/api/v1/book-requests", &[]).await?))
            }
            Err(e) => Err(e),
        },
        (AppKind::Shelfmark, RequestsFulfilled) => {
            newest(fulfilled_requests(opts, &api.get("/api/requests", &[]).await?))
        }
        (AppKind::Shelfmark, NewBooks) => {
            let mut entries = shelfmark_done(opts, &api.get("/api/status", &[]).await?);
            if entries.is_empty() {
                entries = fulfilled_requests(opts, &api.get("/api/requests", &[]).await?);
            }
            newest(entries)
        }
        (AppKind::Questarr, NewGames | GamesReleased | ComingSoon) => {
            let lib = games.as_ref().ok_or_else(|| AdapterError::Malformed("no library".into()))?;
            match section {
                NewGames => newest(questarr_new_games(opts, lib)),
                GamesReleased => newest(questarr_released(opts, lib)),
                _ => Ok(finish(section, questarr_coming_soon(opts, lib), opts, true)),
            }
        }
        _ => Err(AdapterError::Unsupported("newsletter section")),
    }
}

/// Collect every supported, requested section. Fails only when all sections fail.
pub(crate) async fn collect(api: &Api<'_>, job: &NewsletterJob) -> Result<Vec<NewsletterSectionReport>, AdapterError> {
    let supported = NewsletterSection::for_app(api.spec.app);
    if supported.is_empty() {
        return Err(AdapterError::Unsupported("newsletters"));
    }
    if job.until <= job.since {
        return Err(AdapterError::Malformed("empty newsletter period".into()));
    }
    let opts = Opts::new(job, Some(&api.spec.base_url));
    let mut wanted: Vec<NewsletterSection> = Vec::new();
    for s in &job.sections {
        if supported.contains(s) && !wanted.contains(s) {
            wanted.push(*s);
        }
    }
    let abs_libs = if api.spec.app == AppKind::Audiobookshelf && !wanted.is_empty() {
        Some(api.get("/api/libraries", &[]).await?)
    } else {
        None
    };
    // One library fetch serves every Questarr section.
    let games = if api.spec.app == AppKind::Questarr && !wanted.is_empty() {
        Some(api.get_large("/api/integration/library", &[]).await?)
    } else {
        None
    };
    let mut out = Vec::new();
    let mut first_err = None;
    let mut failed = 0usize;
    for sec in &wanted {
        match section(api, &opts, *sec, &abs_libs, &games).await {
            Ok(r) => out.push(r),
            Err(e) => {
                tracing::warn!(source_id = %api.spec.id, section = %sec.slug(), error = %e, "newsletter section failed");
                failed += 1;
                out.push(NewsletterSectionReport { section: Some(*sec), items: Vec::new(), total: 0 });
                first_err.get_or_insert(e);
            }
        }
    }
    match first_err {
        Some(e) if failed == wanted.len() => Err(e),
        _ => Ok(out),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn fixture(name: &str) -> Value {
        let path = format!("{}/tests/fixtures/{name}", env!("CARGO_MANIFEST_DIR"));
        serde_json::from_str(&std::fs::read_to_string(path).expect("fixture")).expect("json")
    }

    fn job(sections: Vec<NewsletterSection>) -> NewsletterJob {
        NewsletterJob {
            job_id: "n1:2025-w10".into(),
            source_id: "src1".into(),
            sections,
            details: NewsletterDetail::ALL.to_vec(),
            since: "2025-03-01T00:00:00Z".parse().expect("date"),
            until: "2025-03-08T00:00:00Z".parse().expect("date"),
            lookahead_days: 7,
            max_items: 20,
            categories: Vec::new(),
        }
    }

    fn opts(job: &NewsletterJob) -> Opts {
        Opts::new(job, Some(&url::Url::parse("http://sonarr.lan:8989").expect("url")))
    }

    #[test]
    fn sonarr_episodes_grouped_per_series() {
        let j = job(vec![NewsletterSection::NewEpisodes]);
        let o = opts(&j);
        let r = finish(
            NewsletterSection::NewEpisodes,
            sonarr_episodes(&o, &fixture("newsletter_sonarr_history.json")),
            &o,
            false,
        );
        assert_eq!(r.total, 2, "out-of-range and grabbed records are ignored");
        let local = &r.items[0];
        assert_eq!(local.title, "Local Show");
        assert_eq!(local.subtitle.as_deref(), Some("S01E01 · Pilot"));
        assert_eq!(local.poster_url, None, "http artwork is dropped");
        assert_eq!(local.link.as_deref(), Some("https://www.thetvdb.com/dereferrer/series/555"));
        let sev = &r.items[1];
        assert_eq!(sev.title, "Severance");
        assert_eq!(sev.subtitle.as_deref(), Some("S02E03–E05"));
        assert_eq!(sev.count, Some(3));
        assert_eq!(sev.date, Some("2025-03-05T10:00:00Z".parse().expect("date")));
        assert_eq!(sev.poster_url.as_deref(), Some("https://artworks.thetvdb.com/banners/posters/371980-1.jpg"));
        assert_eq!(sev.link.as_deref(), Some("https://www.imdb.com/title/tt11280740/"));
        assert_eq!(sev.network.as_deref(), Some("Apple TV+"));
        assert_eq!(sev.rating, Some(8.7));
        assert_eq!(sev.runtime_minutes, Some(55));
        assert_eq!(sev.genres, vec!["Drama", "Mystery"]);
    }

    #[test]
    fn details_categories_and_truncation() {
        let mut j = job(vec![NewsletterSection::NewEpisodes]);
        j.details = vec![NewsletterDetail::Poster];
        j.categories = vec![" COMEDY ".into()];
        let o = opts(&j);
        let r = finish(
            NewsletterSection::NewEpisodes,
            sonarr_episodes(&o, &fixture("newsletter_sonarr_history.json")),
            &o,
            false,
        );
        assert_eq!(r.total, 1);
        assert_eq!(r.items[0].title, "Local Show");
        assert!(r.items[0].genres.is_empty() && r.items[0].link.is_none() && r.items[0].overview.is_none());

        let mut j = job(vec![NewsletterSection::NewEpisodes]);
        j.max_items = 1;
        let o = opts(&j);
        let r = finish(
            NewsletterSection::NewEpisodes,
            sonarr_episodes(&o, &fixture("newsletter_sonarr_history.json")),
            &o,
            false,
        );
        assert_eq!((r.total, r.items.len()), (2, 1));
        assert_eq!(r.items[0].title, "Local Show", "newest first");

        let mut j = job(vec![]);
        j.max_items = 10_000;
        assert_eq!(opts(&j).cap, 100);
    }

    #[test]
    fn long_text_is_truncated() {
        let j = job(vec![NewsletterSection::NewSeries]);
        let o = opts(&j);
        let list = json!([{"title": "x".repeat(500), "overview": "y".repeat(900), "added": "2025-03-02T00:00:00Z"}]);
        let r = finish(NewsletterSection::NewSeries, sonarr_new_series(&o, &list), &o, false);
        assert!(r.items[0].title.chars().count() <= TITLE_MAX);
        assert!(r.items[0].overview.as_ref().is_some_and(|o| o.chars().count() <= OVERVIEW_MAX));
    }

    #[test]
    fn sonarr_new_series_and_calendar() {
        let j = job(vec![NewsletterSection::NewSeries, NewsletterSection::ComingSoon]);
        let o = opts(&j);
        let list = json!([
            {"title": "New", "added": "2025-03-02T00:00:00Z", "statistics": {"seasonCount": 2}},
            {"title": "Old", "added": "2024-01-01T00:00:00Z"}
        ]);
        let r = finish(NewsletterSection::NewSeries, sonarr_new_series(&o, &list), &o, false);
        assert_eq!(r.total, 1);
        assert_eq!(r.items[0].subtitle.as_deref(), Some("2 seasons"));

        let cal = json!([
            {"seasonNumber": 1, "episodeNumber": 2, "title": "Later", "airDateUtc": "2025-03-12T01:00:00Z", "series": {"title": "B"}},
            {"seasonNumber": 3, "episodeNumber": 1, "title": "TBA", "airDateUtc": "2025-03-09T01:00:00Z", "series": {"title": "A"}},
            {"seasonNumber": 1, "episodeNumber": 1, "airDateUtc": "2025-04-30T01:00:00Z", "series": {"title": "Too far"}}
        ]);
        let r = finish(NewsletterSection::ComingSoon, sonarr_calendar(&o, &cal), &o, true);
        assert_eq!(r.total, 2);
        assert_eq!(r.items[0].title, "A", "soonest first");
        assert_eq!(r.items[0].subtitle.as_deref(), Some("S03E01"));
        assert_eq!(r.items[1].subtitle.as_deref(), Some("S01E02 · Later"));
    }

    #[test]
    fn radarr_movies_from_history() {
        let j = job(vec![NewsletterSection::NewMovies]);
        let o = opts(&j);
        let mut groups = radarr_import_groups(&o, &fixture("newsletter_radarr_history.json"));
        assert_eq!(groups.len(), 2);
        assert!(groups.iter().any(|g| g.0 == 43 && g.3.is_none()), "missing movie is fetched separately");
        if let Some(g) = groups.iter_mut().find(|g| g.0 == 43) {
            g.3 = Some(json!({"title": "Fetched", "tmdbId": 99, "remotePoster": "https://image.tmdb.org/t/p/x.jpg"}));
        }
        let r = finish(NewsletterSection::NewMovies, radarr_movies(&o, &groups), &o, false);
        assert_eq!(r.total, 2);
        assert_eq!(r.items[0].title, "Fetched");
        assert_eq!(r.items[0].link.as_deref(), Some("https://www.themoviedb.org/movie/99"));
        assert_eq!(r.items[0].poster_url.as_deref(), Some("https://image.tmdb.org/t/p/x.jpg"));
        let dune = &r.items[1];
        assert_eq!(dune.rating, Some(8.2));
        assert_eq!(dune.quality.as_deref(), Some("Bluray-1080p"));
        assert_eq!(dune.network.as_deref(), Some("Legendary Pictures"));
        assert_eq!(dune.link.as_deref(), Some("https://www.imdb.com/title/tt15239678/"));

        let cal =
            json!([{"title": "Soon", "inCinemas": "2025-01-01T00:00:00Z", "digitalRelease": "2025-03-10T00:00:00Z"}]);
        let r = finish(NewsletterSection::ComingSoon, radarr_calendar(&o, &cal), &o, true);
        assert_eq!(r.items[0].subtitle.as_deref(), Some("Digital release"));
    }

    #[test]
    fn lidarr_albums_and_artists() {
        let j = job(vec![NewsletterSection::NewAlbums]);
        let o = opts(&j);
        let r = finish(
            NewsletterSection::NewAlbums,
            lidarr_albums(&o, &fixture("newsletter_lidarr_history.json")),
            &o,
            false,
        );
        assert_eq!(r.total, 1, "tracks grouped per album");
        let a = &r.items[0];
        assert_eq!(a.subtitle.as_deref(), Some("Billie Eilish · Album · 10 tracks"));
        assert_eq!(a.year, Some(2024));
        assert_eq!(
            a.link.as_deref(),
            Some("https://musicbrainz.org/release-group/8f2bd2a4-8a5e-4d3c-a4b8-3c2b0e1a1f00")
        );
        assert_eq!(a.poster_url.as_deref(), Some("https://coverartarchive.org/release/abc/front.jpg"));

        let artists = json!([{"artistName": "New", "foreignArtistId": "abc-123", "added": "2025-03-03T00:00:00Z"}]);
        let r = finish(NewsletterSection::NewArtists, lidarr_new_artists(&o, &artists), &o, false);
        assert_eq!(r.items[0].link.as_deref(), Some("https://musicbrainz.org/artist/abc-123"));
    }

    #[test]
    fn audiobookshelf_books_and_audiobooks() {
        let j = job(vec![NewsletterSection::NewBooks]);
        let o = opts(&j);
        let (books, audio) = abs_items(&o, &fixture("newsletter_abs_items.json"), "Audiobooks");
        let audio = finish(NewsletterSection::NewAudiobooks, audio, &o, false);
        assert_eq!(audio.total, 1);
        let phm = &audio.items[0];
        assert_eq!(phm.subtitle.as_deref(), Some("by Andy Weir · narrated by Ray Porter"));
        assert_eq!(phm.link.as_deref(), Some("https://openlibrary.org/isbn/9780593135204"));
        assert_eq!(phm.poster_url.as_deref(), Some("https://covers.openlibrary.org/b/isbn/9780593135204-M.jpg"));
        assert_eq!(phm.overview.as_deref(), Some("A lone astronaut must save the earth."));
        assert_eq!(phm.runtime_minutes, Some(600));
        let books = finish(NewsletterSection::NewBooks, books, &o, false);
        assert_eq!(books.total, 1);
        assert_eq!(books.items[0].title, "The Hobbit");
        assert_eq!(books.items[0].link, None, "ASIN links only for audiobooks");
        assert_eq!(books.items[0].poster_url, None, "LAN covers are never used");

        let mut j = job(vec![NewsletterSection::NewAudiobooks]);
        j.categories = vec!["audiobooks".into()];
        let o = opts(&j);
        let (_, audio) = abs_items(&o, &fixture("newsletter_abs_items.json"), "Audiobooks");
        assert_eq!(finish(NewsletterSection::NewAudiobooks, audio, &o, false).total, 1, "library name matches");
    }

    #[test]
    fn audiobookshelf_podcast_episodes() {
        let j = job(vec![NewsletterSection::NewPodcastEpisodes]);
        let o = opts(&j);
        let v = json!({"episodes": [
            {"libraryItemId": "p1", "title": "Ep 1", "publishedAt": 1741000000000u64, "podcast": {"metadata": {"title": "Pod"}}},
            {"libraryItemId": "p1", "title": "Ep 2", "publishedAt": 1741100000000u64, "podcast": {"metadata": {"title": "Pod"}}},
            {"libraryItemId": "p2", "title": "Solo", "description": "<b>hi</b>", "publishedAt": 1741000000000u64}
        ]});
        let r = finish(NewsletterSection::NewPodcastEpisodes, abs_episodes(&o, &v, "Podcasts"), &o, false);
        assert_eq!(r.total, 2);
        assert_eq!(r.items[0].subtitle.as_deref(), Some("2 new episodes"));
        assert_eq!(r.items[1].overview.as_deref(), Some("hi"));
    }

    #[test]
    fn book_requests_and_shelfmark_status() {
        let j = job(vec![NewsletterSection::RequestsFulfilled]);
        let o = opts(&j);
        let reqs = json!([
            {"id": 1, "status": "available", "title": "Dune", "author": "Frank Herbert", "isbn": "9780441013593", "completedAt": "2025-03-02T00:00:00Z"},
            {"id": 2, "status": "pending", "title": "Pending", "updatedAt": "2025-03-02T00:00:00Z"},
            {"id": 3, "status": "available", "title": "Old", "completedAt": "2024-03-02T00:00:00Z"}
        ]);
        let r = finish(NewsletterSection::RequestsFulfilled, fulfilled_requests(&o, &reqs), &o, false);
        assert_eq!(r.total, 1);
        assert_eq!(r.items[0].subtitle.as_deref(), Some("by Frank Herbert"));
        assert_eq!(r.items[0].link.as_deref(), Some("https://openlibrary.org/isbn/9780441013593"));

        let status = json!({"done": {"a": {"title": "Fresh", "completed_at": 1741000000}, "b": {"title": "Undated"}}});
        let r = finish(NewsletterSection::NewBooks, shelfmark_done(&o, &status), &o, false);
        assert_eq!(r.total, 1);
        assert_eq!(r.items[0].title, "Fresh");
    }

    #[test]
    fn public_url_rejects_lan_and_app_host() {
        let o = opts(&job(vec![]));
        assert!(o.public_url("https://image.tmdb.org/a.jpg").is_some());
        for bad in [
            "http://image.tmdb.org/a.jpg",
            "https://sonarr.lan/x.jpg",
            "https://nas/x.jpg",
            "https://192.168.1.2/x.jpg",
            "https://cdn.example.com/MediaCover/1/poster.jpg",
        ] {
            assert!(o.public_url(bad).is_none(), "{bad}");
        }
    }
}
