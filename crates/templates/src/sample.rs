//! Realistic synthetic events for previews and test sends.

use std::collections::BTreeMap;

use serde_json::{json, Value};
use shared_types::{AppKind, EventKind, NormalizedEvent, Origin};

type Fields = Vec<(&'static str, Value)>;

/// App-specific base title, summary detail and fields.
fn app_base(app: AppKind) -> (&'static str, &'static str, Fields) {
    match app {
        AppKind::Sonarr => (
            "Severance S02E03",
            "WEBDL-1080p",
            vec![
                ("series", json!("Severance")),
                ("season", json!(2)),
                ("episode", json!(3)),
                ("episode_title", json!("Who Is Alive?")),
                ("quality", json!("WEBDL-1080p")),
                ("release_group", json!("FLUX")),
                ("size_bytes", json!(2_684_354_560u64)),
                ("indexer", json!("NZBgeek")),
                ("download_client", json!("SABnzbd")),
                ("app_url", json!("https://sonarr.example.com/series/severance")),
                ("poster_url", json!("https://artworks.thetvdb.com/banners/v4/series/371980/posters/sample.jpg")),
            ],
        ),
        AppKind::Radarr => (
            "Dune: Part Two (2024)",
            "Bluray-2160p",
            vec![
                ("movie", json!("Dune: Part Two")),
                ("year", json!(2024)),
                ("quality", json!("Bluray-2160p")),
                ("release_group", json!("FraMeSToR")),
                ("size_bytes", json!(64_424_509_440u64)),
                ("indexer", json!("DrunkenSlug")),
                ("download_client", json!("qBittorrent")),
                ("app_url", json!("https://radarr.example.com/movie/693134")),
                ("poster_url", json!("https://image.tmdb.org/t/p/w500/sample-dune.jpg")),
            ],
        ),
        AppKind::Lidarr => (
            "Radiohead – In Rainbows",
            "FLAC",
            vec![
                ("artist", json!("Radiohead")),
                ("album", json!("In Rainbows")),
                ("track_count", json!(10)),
                ("quality", json!("FLAC")),
                ("release_group", json!("WEB")),
                ("size_bytes", json!(314_572_800u64)),
                ("indexer", json!("RED")),
                ("download_client", json!("Deluge")),
                ("app_url", json!("https://lidarr.example.com/artist/radiohead")),
                ("poster_url", json!("https://coverartarchive.org/release/sample/front-250.jpg")),
            ],
        ),
        AppKind::Prowlarr => (
            "NZBgeek",
            "indexer",
            vec![
                ("indexer", json!("NZBgeek")),
                ("release_title", json!("Severance.S02E03.1080p.WEB.H264-FLUX")),
                ("source_app", json!("Sonarr")),
                ("size_bytes", json!(2_684_354_560u64)),
                ("app_url", json!("https://prowlarr.example.com/indexers")),
            ],
        ),
        AppKind::WhisparrV2 | AppKind::WhisparrEros => (
            "Example Site – Sample Scene Title",
            "WEBDL-1080p",
            vec![
                ("site", json!("Example Site")),
                ("quality", json!("WEBDL-1080p")),
                ("size_bytes", json!(1_610_612_736u64)),
                ("app_url", json!("https://whisparr.example.com/")),
            ],
        ),
        AppKind::BookOrbit => (
            "Project Hail Mary",
            "EPUB",
            vec![
                ("book", json!("Project Hail Mary")),
                ("author", json!("Andy Weir")),
                ("format", json!("EPUB")),
                ("request_user", json!("alice")),
                ("app_url", json!("https://bookorbit.example.com/books/project-hail-mary")),
                ("poster_url", json!("https://covers.openlibrary.org/b/id/sample-L.jpg")),
            ],
        ),
        AppKind::Audiobookshelf => (
            "The Way of Kings",
            "Audiobooks",
            vec![
                ("library", json!("Audiobooks")),
                ("book", json!("The Way of Kings")),
                ("author", json!("Brandon Sanderson")),
                ("podcast", json!("Hardcore History")),
                ("episode_title", json!("Episode 72 – Mania for Subjugation III")),
                ("app_url", json!("https://abs.example.com/library/audiobooks")),
                ("poster_url", json!("https://abs.example.com/sample-cover.jpg")),
            ],
        ),
        AppKind::Shelfmark => (
            "The Left Hand of Darkness",
            "EPUB",
            vec![
                ("book", json!("The Left Hand of Darkness")),
                ("author", json!("Ursula K. Le Guin")),
                ("format", json!("EPUB")),
                ("request_user", json!("bob")),
                ("app_url", json!("https://shelfmark.example.com/requests")),
                ("poster_url", json!("https://covers.openlibrary.org/b/id/sample2-L.jpg")),
            ],
        ),
        AppKind::Seerr | AppKind::Ombi => (
            "The Bear (2022)",
            "TV",
            vec![
                ("media_title", json!("The Bear")),
                ("media_type", json!("tv")),
                ("year", json!(2022)),
                ("request_user", json!("alice")),
                ("app_url", json!("https://requests.example.com/tv/136315")),
                ("poster_url", json!("https://image.tmdb.org/t/p/w500/sample-bear.jpg")),
            ],
        ),
        AppKind::Bazarr => (
            "Shōgun S01E01",
            "English",
            vec![
                ("media_title", json!("Shōgun S01E01")),
                ("language", json!("English")),
                ("provider", json!("opensubtitlescom")),
                ("score", json!("96.5%")),
                ("app_url", json!("https://bazarr.example.com/series")),
            ],
        ),
        AppKind::Unpackerr => (
            "Severance.S02E03.1080p.WEB.H264-FLUX",
            "rar",
            vec![
                ("name", json!("Severance.S02E03.1080p.WEB.H264-FLUX")),
                ("files_count", json!(1)),
                ("size_bytes", json!(2_684_354_560u64)),
                ("elapsed", json!("42s")),
                ("source_app", json!("Sonarr")),
            ],
        ),
        AppKind::Recyclarr => (
            "sonarr-main",
            "TRaSH guides",
            vec![
                ("instance", json!("sonarr-main")),
                ("cf_created", json!(3)),
                ("cf_updated", json!(12)),
                ("profiles_updated", json!(2)),
            ],
        ),
        AppKind::Qbittorrent => (
            "Dune.Part.Two.2024.2160p.UHD.BluRay.x265-FraMeSToR",
            "radarr",
            vec![
                ("name", json!("Dune.Part.Two.2024.2160p.UHD.BluRay.x265-FraMeSToR")),
                ("category", json!("radarr")),
                ("tags", json!("4k, movies")),
                ("size_bytes", json!(64_424_509_440u64)),
                ("ratio", json!("1.24")),
                ("tracker", json!("tracker.example.org")),
                ("state", json!("uploading")),
                ("eta", json!("12m")),
                ("app_url", json!("https://qbittorrent.example.com/")),
            ],
        ),
        AppKind::Slskd => (
            "Radiohead - In Rainbows (2007) [FLAC]",
            "FLAC",
            vec![
                ("filename", json!("01 - 15 Step.flac")),
                ("username", json!("vinyl_digger")),
                ("files_count", json!(10)),
                ("size_bytes", json!(314_572_800u64)),
                ("app_url", json!("https://slskd.example.com/downloads")),
            ],
        ),
        AppKind::Jdownloader => (
            "Blender Open Movie – Sprite Fright",
            "4 files",
            vec![
                ("package", json!("Blender Open Movie – Sprite Fright")),
                ("name", json!("sprite_fright_1080p.mp4")),
                ("files_count", json!(4)),
                ("size_bytes", json!(1_181_116_006u64)),
                ("host", json!("download.blender.org")),
            ],
        ),
        AppKind::Questarr => (
            "Hollow Knight: Silksong",
            "PC",
            vec![
                ("game", json!("Hollow Knight: Silksong")),
                ("platform", json!("PC")),
                ("year", json!(2025)),
                ("quality", json!("GOG")),
                ("size_bytes", json!(7_516_192_768u64)),
                ("indexer", json!("Prowlarr")),
                ("download_client", json!("qBittorrent")),
                ("request_user", json!("alice")),
                ("app_url", json!("https://questarr.example.com/games/silksong")),
                ("poster_url", json!("https://images.igdb.com/igdb/image/upload/t_cover_big/sample.jpg")),
            ],
        ),
        AppKind::Custom => {
            ("Backup job finished", "nightly", vec![("message", json!("Nightly backup completed in 4m 12s"))])
        }
    }
}

/// Kind-specific generic fields.
fn kind_fields(app: AppKind, kind: EventKind) -> Fields {
    use EventKind::*;
    let slug = app.slug();
    match kind {
        Test => vec![("message", json!("This is a test notification from NotifyWizard."))],
        HealthIssue | HealthRestored if !is_servarr(app) => {
            let restored = kind == HealthRestored;
            let mut v = vec![
                ("message", json!(health_message(app))),
                ("health_type", json!("ConnectionCheck")),
                ("source_name", json!(format!("{} (home)", app.display_name()))),
                ("status", json!(if restored { "reachable" } else { "unreachable" })),
                ("health_category", json!("source_unreachable")),
                ("since", json!("2025-01-01T08:00:00+00:00")),
            ];
            if restored {
                v.push(("downtime_minutes", json!(12)));
            } else {
                v.push(("reason", json!("connection refused")));
            }
            v
        }
        HealthIssue | HealthRestored => vec![
            ("message", json!("Indexers unavailable due to failures for more than 6 hours: NZBgeek")),
            ("health_type", json!("IndexerLongTermStatusCheck")),
            ("wiki_url", json!(format!("https://wiki.servarr.com/{slug}/system#indexers-are-unavailable-due-to-failures"))),
        ],
        ApplicationUpdate => vec![
            ("version_old", json!("4.0.10.2544")),
            ("version_new", json!("4.0.11.2680")),
            ("message", json!("Updated automatically")),
        ],
        MissingDigest | QueueStalled => vec![
            ("count", json!(3)),
            ("items", stalled_items(app)),
            ("message", json!(if kind == QueueStalled { "Downloads stalled for more than 1 hour" } else { "Missing items detected" })),
        ],
        RequestCreated | RequestApproved | RequestDeclined | RequestAvailable | RequestFailed => {
            let mut v = vec![("request_user", json!("alice")), ("media_type", json!("tv"))];
            if kind == RequestDeclined {
                v.push(("message", json!("Already available in another library")));
            } else if kind == RequestFailed {
                v.push(("message", json!("No suitable release found")));
            }
            v
        }
        IssueReported | IssueResolved => vec![
            ("issue_type", json!("video")),
            ("request_user", json!("bob")),
            ("message", json!("Audio is out of sync from 12:30 onwards")),
        ],
        ManualInteractionRequired => vec![("message", json!("Found matching series via grab history, but release was matched to series by ID. Manual import required."))],
        DownloadFailed | ImportFailed | IndexerDown | ExtractionFailed | SyncFailed | BackupFailed | FeedFailed => {
            vec![("message", json!(failure_message(kind)))]
        }
        IndexerRecovered => vec![("message", json!("Indexer is responding again"))],
        Generic => vec![("message", json!("Free-form notification body"))],
        DownloadAdded => vec![("state", json!("downloading")), ("eta", json!("25m"))],
        DownloadCompleted => vec![("state", json!("completed"))],
        _ => Vec::new(),
    }
}

fn is_servarr(app: AppKind) -> bool {
    matches!(
        app,
        AppKind::Sonarr
            | AppKind::Radarr
            | AppKind::Lidarr
            | AppKind::Prowlarr
            | AppKind::WhisparrV2
            | AppKind::WhisparrEros
    )
}

fn health_message(app: AppKind) -> &'static str {
    match app {
        AppKind::Qbittorrent => "Connection status is firewalled: incoming connections are blocked",
        AppKind::Slskd => "Disconnected from the Soulseek server; retrying in 30s",
        AppKind::Jdownloader => "Download folder is almost full (2.1 GB free)",
        _ => "The application reported a problem with one of its checks",
    }
}

fn stalled_items(app: AppKind) -> Value {
    match app {
        AppKind::Qbittorrent => json!(["Severance.S02E04.1080p.WEB", "The.Bear.S03E01.720p", "Shogun.S01E05.2160p"]),
        AppKind::Slskd => json!(["Boards of Canada – Geogaddi", "Burial – Untrue", "Aphex Twin – Drukqs"]),
        AppKind::Jdownloader => json!(["Linux ISO collection", "Blender demo files", "Podcast archive 2024"]),
        _ => json!(["Severance S02E04", "The Bear S03E01", "Shōgun S01E05"]),
    }
}

fn failure_message(kind: EventKind) -> &'static str {
    match kind {
        EventKind::DownloadFailed => "Download client reported the download as failed",
        EventKind::ImportFailed => "No files found are eligible for import",
        EventKind::IndexerDown => "Query failed: HTTP 503 Service Unavailable",
        EventKind::ExtractionFailed => "CRC error in archive part .r03",
        EventKind::SyncFailed => "Quality profile 'HD-1080p' not found",
        EventKind::BackupFailed => "Not enough disk space to write backup",
        EventKind::FeedFailed => "RSS feed returned HTTP 404",
        _ => "Operation failed",
    }
}

pub(crate) fn event(app: AppKind, kind: EventKind) -> NormalizedEvent {
    let (title, detail, base) = app_base(app);
    let mut fields: BTreeMap<String, Value> = base.into_iter().map(|(k, v)| (k.to_owned(), v)).collect();
    for (k, v) in kind_fields(app, kind) {
        fields.insert(k.to_owned(), v);
    }
    let title = match kind {
        EventKind::HealthIssue | EventKind::HealthRestored if is_servarr(app) => "Indexers unavailable".to_owned(),
        EventKind::HealthIssue | EventKind::HealthRestored => "Connection problem".to_owned(),
        EventKind::ApplicationUpdate => format!("{} updated", app.display_name()),
        EventKind::MissingDigest | EventKind::QueueStalled => format!("{} items", 3),
        EventKind::Test => "Test notification".to_owned(),
        _ => title.to_owned(),
    };
    use EventKind::*;
    let media_kind = matches!(
        kind,
        Grab | Imported
            | Upgraded
            | ImportComplete
            | Renamed
            | MediaAdded
            | Retagged
            | SubtitleDownloaded
            | BookAdded
            | PodcastEpisodeDownloaded
            | RequestCreated
            | RequestApproved
            | RequestDeclined
            | RequestAvailable
            | ExtractionComplete
            | SyncCompleted
            | DownloadAdded
            | DownloadCompleted
    );
    let summary = if media_kind { format!("{} · {detail}", kind.label()) } else { kind.label() };
    NormalizedEvent {
        dedup_key: format!("sample:{}:{}", app.slug(), kind.slug()),
        source_id: "sample".to_owned(),
        app,
        kind,
        severity: kind.default_severity(),
        origin: Origin::Manual,
        occurred_at: chrono::Utc::now(),
        title,
        summary,
        fields,
        sensitive: app.sensitive_by_default(),
    }
}
