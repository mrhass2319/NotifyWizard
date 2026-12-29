//! Fixture-based webhook parsing tests (payloads modelled on upstream
//! Servarr/Seerr/Ombi/Unpackerr serializers).

use adapters::{from_apprise_ingest, parse_webhook, AdapterError};
use apprise_rs::ingest::IngestPayload;
use apprise_rs::NotifyType;
use shared_types::{AppKind, EventKind, NormalizedEvent, Origin, Severity};

const SRC: &str = "src1";

fn fixture(name: &str) -> Vec<u8> {
    let path = format!("{}/tests/fixtures/{name}.json", env!("CARGO_MANIFEST_DIR"));
    std::fs::read(&path).unwrap_or_else(|e| panic!("read {path}: {e}"))
}

fn one(app: AppKind, name: &str) -> NormalizedEvent {
    let mut evs = parse_webhook(app, SRC, &fixture(name)).unwrap_or_else(|e| panic!("{name}: {e}"));
    assert_eq!(evs.len(), 1, "{name}: expected one event");
    let ev = evs.remove(0);
    assert_safe(&ev);
    ev
}

/// No filesystem paths, e-mail addresses or private client details may leak.
fn assert_safe(ev: &NormalizedEvent) {
    let json = serde_json::to_string(ev).expect("serialize");
    for bad in ["/downloads", "/tv/", "/movies/", "/music/", "testpath", "@example.com", "MediaCover", "sourcePath"] {
        assert!(!json.contains(bad), "event leaks {bad}: {json}");
    }
    assert_eq!(ev.origin, Origin::Webhook);
    assert!(ev.dedup_key.starts_with(&format!("{SRC}:{}:", ev.app.slug())), "{}", ev.dedup_key);
    assert_eq!(ev.severity, ev.kind.default_severity());
}

fn field<'a>(ev: &'a NormalizedEvent, k: &str) -> &'a serde_json::Value {
    ev.fields.get(k).unwrap_or_else(|| panic!("missing field {k} in {:?}", ev.fields))
}

#[test]
fn sonarr_events() {
    let g = one(AppKind::Sonarr, "sonarr_grab");
    assert_eq!(g.kind, EventKind::Grab);
    assert_eq!(g.title, "Severance S02E03");
    assert_eq!(g.dedup_key, "src1:sonarr:grab:SABnzbd_nzo_abc123");
    assert_eq!(field(&g, "quality"), "WEBDL-1080p");
    assert_eq!(field(&g, "release_group"), "NTb");
    assert_eq!(field(&g, "indexer"), "NZBgeek (Prowlarr)");
    assert_eq!(field(&g, "download_client"), "SABnzbd");
    assert_eq!(field(&g, "size_bytes"), 2147483648_i64);
    assert_eq!(field(&g, "season"), 2);
    assert_eq!(field(&g, "episode"), 3);
    assert_eq!(field(&g, "episode_title"), "Who Is Alive?");
    assert_eq!(field(&g, "year"), 2022);
    assert_eq!(field(&g, "app_url"), "http://sonarr.lan:8989/");
    assert_eq!(field(&g, "poster_url"), "https://artworks.thetvdb.com/banners/posters/371980-1.jpg");
    assert!(!g.sensitive);

    let d = one(AppKind::Sonarr, "sonarr_download");
    assert_eq!(d.kind, EventKind::Imported);
    assert_eq!(d.dedup_key, "src1:sonarr:imported:SABnzbd_nzo_abc123:1203");
    assert_eq!(d.severity, Severity::Success);
    let u = one(AppKind::Sonarr, "sonarr_download_upgrade");
    assert_eq!(u.kind, EventKind::Upgraded);
    assert_eq!(u.dedup_key, d.dedup_key, "upgrade and import share identity");
    assert_eq!(field(&u, "quality"), "Bluray-1080p");

    let h = one(AppKind::Sonarr, "sonarr_health");
    assert_eq!(h.kind, EventKind::HealthIssue);
    assert!(h.dedup_key.starts_with("src1:sonarr:health:IndexerLongTermStatusCheck:warning:"));
    assert_eq!(field(&h, "health_type"), "IndexerLongTermStatusCheck");
    assert!(field(&h, "wiki_url").as_str().is_some_and(|u| u.starts_with("https://wiki.servarr.com/")));
    let hr = one(AppKind::Sonarr, "sonarr_health_restored");
    assert_eq!(hr.kind, EventKind::HealthRestored);

    let m = one(AppKind::Sonarr, "sonarr_manual_interaction");
    assert_eq!(m.kind, EventKind::ManualInteractionRequired);
    assert_eq!(m.dedup_key, "src1:sonarr:manual:A1B2C3D4E5");
    assert_eq!(m.severity, Severity::Warning);

    let t = one(AppKind::Sonarr, "sonarr_test");
    assert_eq!(t.kind, EventKind::Test);
    assert!(!t.fields.contains_key("app_url"));

    let up = one(AppKind::Sonarr, "sonarr_application_update");
    assert_eq!(up.kind, EventKind::ApplicationUpdate);
    assert_eq!(field(&up, "version_old"), "4.0.14.2939");
    assert_eq!(field(&up, "version_new"), "4.0.15.2941");
}

#[test]
fn radarr_events() {
    let g = one(AppKind::Radarr, "radarr_grab");
    assert_eq!((g.kind, g.title.as_str()), (EventKind::Grab, "Dune: Part Two (2024)"));
    assert_eq!(field(&g, "movie"), "Dune: Part Two");
    assert_eq!(g.dedup_key, "src1:radarr:grab:F00DBABE");
    let d = one(AppKind::Radarr, "radarr_download");
    assert_eq!(d.kind, EventKind::Imported);
    assert_eq!(d.dedup_key, "src1:radarr:imported:F00DBABE:42");
    assert_eq!(field(&d, "app_url"), "https://radarr.example.org/");
    let h = one(AppKind::Radarr, "radarr_health");
    assert_eq!(h.kind, EventKind::HealthIssue);
    assert_eq!(field(&h, "level"), "error");
    let m = one(AppKind::Radarr, "radarr_manual_interaction");
    assert_eq!(m.kind, EventKind::ManualInteractionRequired);
    assert_eq!(one(AppKind::Radarr, "radarr_test").kind, EventKind::Test);
}

#[test]
fn lidarr_events() {
    let g = one(AppKind::Lidarr, "lidarr_grab");
    assert_eq!(g.kind, EventKind::Grab);
    assert_eq!(g.title, "Radiohead – OK Computer");
    assert_eq!(field(&g, "artist"), "Radiohead");
    let d = one(AppKind::Lidarr, "lidarr_download");
    assert_eq!(d.kind, EventKind::Imported);
    assert_eq!(field(&d, "tracks"), 12);
    assert_eq!(d.dedup_key, "src1:lidarr:imported:DEADBEEF01:88");
    assert_eq!(field(&d, "poster_url"), "https://coverartarchive.org/release/x/front.jpg");
    assert_eq!(one(AppKind::Lidarr, "lidarr_health").kind, EventKind::HealthIssue);
    let f = one(AppKind::Lidarr, "lidarr_download_failure");
    assert_eq!((f.kind, f.severity), (EventKind::DownloadFailed, Severity::Failure));
    assert_eq!(f.dedup_key, "src1:lidarr:download_failed:DEADBEEF01");
    assert_eq!(one(AppKind::Lidarr, "lidarr_test").kind, EventKind::Test);
}

#[test]
fn prowlarr_events() {
    let g = one(AppKind::Prowlarr, "prowlarr_grab");
    assert_eq!(g.kind, EventKind::Grab);
    assert_eq!(field(&g, "indexer"), "LinuxTracker");
    assert_eq!(field(&g, "release"), "Some.Linux.ISO.2024.x64");
    assert_eq!(one(AppKind::Prowlarr, "prowlarr_health").kind, EventKind::HealthIssue);
    assert_eq!(one(AppKind::Prowlarr, "prowlarr_test").kind, EventKind::Test);
    let u = one(AppKind::Prowlarr, "prowlarr_application_update");
    assert_eq!(field(&u, "version_new"), "1.21.2.4649");
    // Prowlarr has no manual-interaction event.
    let evs = parse_webhook(AppKind::Prowlarr, SRC, &fixture("sonarr_manual_interaction")).expect("parse");
    assert!(evs.is_empty());
}

#[test]
fn whisparr_events_are_sensitive() {
    for (app, name, kind) in [
        (AppKind::WhisparrV2, "whisparr_v2_grab", EventKind::Grab),
        (AppKind::WhisparrV2, "whisparr_v2_download", EventKind::Imported),
        (AppKind::WhisparrEros, "whisparr_eros_grab", EventKind::Grab),
        (AppKind::WhisparrEros, "whisparr_eros_download", EventKind::Imported),
        (AppKind::WhisparrEros, "whisparr_eros_manual_interaction", EventKind::ManualInteractionRequired),
    ] {
        let ev = one(app, name);
        assert_eq!(ev.kind, kind, "{name}");
        assert!(ev.sensitive, "{name}");
    }
    assert_eq!(one(AppKind::WhisparrV2, "sonarr_test").kind, EventKind::Test);
    assert_eq!(one(AppKind::WhisparrEros, "radarr_health").kind, EventKind::HealthIssue);
}

#[test]
fn seerr_events() {
    let p = one(AppKind::Seerr, "seerr_media_pending");
    assert_eq!(p.kind, EventKind::RequestCreated);
    assert_eq!(p.dedup_key, "src1:seerr:request:31:request_created");
    assert_eq!(field(&p, "request_user"), "alice");
    assert_eq!(field(&p, "media_type"), "movie");
    assert_eq!(field(&p, "title"), "Dune: Part Two (2024)");
    assert_eq!(one(AppKind::Seerr, "seerr_media_auto_approved").kind, EventKind::RequestApproved);
    assert_eq!(one(AppKind::Seerr, "seerr_media_available").kind, EventKind::RequestAvailable);
    let i = one(AppKind::Seerr, "seerr_issue_created");
    assert_eq!((i.kind, field(&i, "request_user").as_str()), (EventKind::IssueReported, Some("bob")));
    assert_eq!(one(AppKind::Seerr, "seerr_test").kind, EventKind::Test);
}

#[test]
fn ombi_events() {
    let n = one(AppKind::Ombi, "ombi_new_request");
    assert_eq!(n.kind, EventKind::RequestCreated);
    assert_eq!(n.dedup_key, "src1:ombi:request:tv:17:request_created");
    assert_eq!(field(&n, "request_user"), "carol");
    assert_eq!(one(AppKind::Ombi, "ombi_request_approved").kind, EventKind::RequestApproved);
    assert_eq!(one(AppKind::Ombi, "ombi_test").kind, EventKind::Test);
    // PascalCase keys (Newtonsoft dictionary serialisation) are accepted too.
    let body =
        br#"{"NotificationType":"RequestDeclined","RequestId":"9","Title":"Heat","Type":"Movie","UserName":"dan"}"#;
    let evs = parse_webhook(AppKind::Ombi, SRC, body).expect("parse");
    assert_eq!(evs[0].kind, EventKind::RequestDeclined);
    assert_eq!(evs[0].dedup_key, "src1:ombi:request:movie:9:request_declined");
}

#[test]
fn unpackerr_events() {
    let x = one(AppKind::Unpackerr, "unpackerr_extracted");
    assert_eq!(x.kind, EventKind::ExtractionComplete);
    assert_eq!(x.title, "Severance.S02E03.1080p.ATVP.WEB-DL");
    assert_eq!(field(&x, "size_bytes"), 2147483648_i64);
    assert_eq!(field(&x, "files"), 1);
    let f = one(AppKind::Unpackerr, "unpackerr_extract_failed");
    assert_eq!(f.kind, EventKind::ExtractionFailed);
    assert!(!f.fields.contains_key("error"));
    assert_eq!(one(AppKind::Unpackerr, "unpackerr_extracting").kind, EventKind::ExtractionStarted);
    let q = parse_webhook(AppKind::Unpackerr, SRC, &fixture("unpackerr_queued")).expect("parse");
    assert!(q.is_empty());
}

#[test]
fn unsupported_and_malformed() {
    for app in [AppKind::Audiobookshelf, AppKind::Shelfmark, AppKind::Bazarr, AppKind::BookOrbit, AppKind::Recyclarr] {
        assert!(matches!(parse_webhook(app, SRC, b"{}"), Err(AdapterError::Unsupported(_))));
    }
    assert!(matches!(parse_webhook(AppKind::Sonarr, SRC, b"not json"), Err(AdapterError::Malformed(_))));
    assert!(matches!(parse_webhook(AppKind::Sonarr, SRC, b"{}"), Err(AdapterError::Malformed(_))));
    assert!(parse_webhook(AppKind::Sonarr, SRC, br#"{"eventType":"SomethingNew"}"#).is_ok_and(|v| v.is_empty()));
}

fn ingest(app: AppKind, title: &str, body: &str, t: NotifyType) -> NormalizedEvent {
    let p = IngestPayload { title: title.into(), body: body.into(), notify_type: t, ..Default::default() };
    from_apprise_ingest(app, SRC, &p)
}

#[test]
fn apprise_ingest_mapping() {
    let e = ingest(
        AppKind::Audiobookshelf,
        "New Darknet Diaries Episode!",
        "Ep 150 has been added to Podcasts library.",
        NotifyType::Info,
    );
    assert_eq!((e.kind, e.origin), (EventKind::PodcastEpisodeDownloaded, Origin::AppriseIngest));
    assert_eq!(ingest(AppKind::Audiobookshelf, "Backup Failed", "x", NotifyType::Info).kind, EventKind::BackupFailed);
    assert_eq!(
        ingest(AppKind::Audiobookshelf, "Backup Completed", "x", NotifyType::Info).kind,
        EventKind::BackupCompleted
    );
    assert_eq!(
        ingest(AppKind::Audiobookshelf, "RSS Feed Request Failed", "x", NotifyType::Info).kind,
        EventKind::FeedFailed
    );
    assert_eq!(
        ingest(AppKind::Audiobookshelf, "Podcast RSS Feed Disabled", "x", NotifyType::Info).kind,
        EventKind::FeedFailed
    );
    assert_eq!(
        ingest(AppKind::Bazarr, "Bazarr", "Severance (2022) - S02E03 - English subtitles downloaded", NotifyType::Info)
            .kind,
        EventKind::SubtitleDownloaded
    );
    assert_eq!(
        ingest(AppKind::Shelfmark, "Download complete", "Dune is ready", NotifyType::Success).kind,
        EventKind::RequestAvailable
    );
    assert_eq!(
        ingest(AppKind::Recyclarr, "Recyclarr Sync Failed", "", NotifyType::Failure).kind,
        EventKind::SyncFailed
    );

    let g = ingest(AppKind::Sonarr, "Hello", "World", NotifyType::Warning);
    assert_eq!((g.kind, g.severity), (EventKind::Generic, Severity::Warning));
    assert!(g.dedup_key.starts_with("src1:sonarr:ingest:"));
    let g2 = ingest(AppKind::Sonarr, "Hello", "World", NotifyType::Warning);
    let g3 = ingest(AppKind::Sonarr, "Hello", "World!", NotifyType::Warning);
    // Same content within the same minute dedups (allow for a minute rollover between calls).
    assert!(g.dedup_key == g2.dedup_key || g.occurred_at.timestamp() / 60 != g2.occurred_at.timestamp() / 60);
    assert_ne!(g.dedup_key, g3.dedup_key);
}

#[test]
fn capabilities_are_consistent() {
    for app in AppKind::ALL {
        let c = adapters::capabilities(app);
        // Custom is ingest-only (Apprise/ntfy); everything else can be polled.
        assert_eq!(c.poll, app != AppKind::Custom);
        assert!(c.poll || c.apprise_ingest || c.ntfy_ingest);
        assert!(!c.events.is_empty());
        assert_eq!(
            c.webhook,
            parse_webhook(app, SRC, b"{}").map_or_else(|e| !matches!(e, AdapterError::Unsupported(_)), |_| true)
        );
    }
}

#[test]
fn questarr_webhooks() {
    let parse = |ty: &str, data: serde_json::Value| {
        let body = serde_json::json!({"id": "7f9c1c2e-delivery", "type": ty, "createdAt": "2025-03-01T12:00:00.000Z", "data": data});
        parse_webhook(AppKind::Questarr, SRC, body.to_string().as_bytes()).unwrap_or_else(|e| panic!("{ty}: {e}"))
    };
    let dl = serde_json::json!({"gameId": "g1", "gameTitle": "Hades II", "downloadId": "d1", "downloadTitle": "Hades.II-GOG"});
    let ev = &parse("download.completed", dl.clone())[0];
    assert_safe(ev);
    assert_eq!((ev.kind, ev.origin, ev.title.as_str()), (EventKind::Imported, Origin::Webhook, "Hades II"));
    assert_eq!(ev.summary, "Download completed: Hades.II-GOG");
    assert_eq!(ev.fields["game"], "Hades II");
    assert_eq!(ev.fields["download_title"], "Hades.II-GOG");
    assert!(ev.dedup_key.ends_with("webhook:7f9c1c2e-delivery"), "{}", ev.dedup_key);
    assert_eq!(ev.occurred_at, "2025-03-01T12:00:00Z".parse::<chrono::DateTime<chrono::Utc>>().expect("date"));

    let mut failed = dl.clone();
    failed["reason"] = "Tracker error".into();
    let ev = &parse("download.failed", failed)[0];
    assert_eq!((ev.kind, ev.fields["reason"].as_str()), (EventKind::DownloadFailed, Some("Tracker error")));
    // import.failed may lack the game: fall back to the download title.
    let ev = &parse(
        "import.failed",
        serde_json::json!({"downloadId": "d1", "gameId": null, "downloadTitle": "X.Y", "reason": "No files"}),
    )[0];
    assert_eq!(
        (ev.kind, ev.title.as_str(), ev.summary.as_str()),
        (EventKind::ImportFailed, "X.Y", "Import failed: No files")
    );
    let rel = serde_json::json!({"gameId": "g2", "gameTitle": "Silksong", "releaseDate": "2025-09-04"});
    let ev = &parse("game.released", rel.clone())[0];
    assert_eq!((ev.kind, ev.fields["release_date"].as_str()), (EventKind::RequestAvailable, Some("2025-09-04")));
    let ev = &parse("game.delayed", rel)[0];
    assert_eq!((ev.kind, ev.title.as_str()), (EventKind::Generic, "Release delayed: Silksong"));
    assert_eq!(ev.summary, "New release date: 2025-09-04");
    assert_eq!(parse("webhook.test", serde_json::json!({"message": "hi"}))[0].kind, EventKind::Test);
    assert!(parse("game.unknown", serde_json::json!({})).is_empty());
    assert!(matches!(parse_webhook(AppKind::Questarr, SRC, br#"{"data":{}}"#), Err(AdapterError::Malformed(_))));
}
