//! Read-only polling tests against a mock upstream (wiremock).

use adapters::{poll, AdapterError, SourceSpec};
use secrecy::SecretString;
use serde_json::{json, Value};
use shared_types::{AppKind, EventKind, PollState};
use wiremock::matchers::{body_string_contains, header, method, path, query_param};
use wiremock::{Mock, MockServer, ResponseTemplate};

const KEY: &str = "0123456789abcdef0123456789abcdef";

fn spec(server: &MockServer, app: AppKind) -> SourceSpec {
    SourceSpec {
        id: "src1".into(),
        app,
        base_url: url::Url::parse(&server.uri()).expect("url"),
        api_key: Some(SecretString::from(KEY.to_owned())),
        username: None,
        password: None,
    }
}

fn client() -> reqwest::Client {
    reqwest::Client::builder().redirect(reqwest::redirect::Policy::none()).build().expect("client")
}

async fn get(server: &MockServer, p: &str, hdr: (&'static str, &'static str), body: Value) {
    Mock::given(method("GET"))
        .and(path(p))
        .and(header(hdr.0, hdr.1))
        .respond_with(ResponseTemplate::new(200).set_body_json(body))
        .mount(server)
        .await;
}

async fn servarr(server: &MockServer, api: &str, health: Value, history: Value) {
    server.reset().await;
    let h = ("x-api-key", KEY);
    get(server, &format!("{api}/system/status"), h, json!({"appName": "Sonarr", "version": "4.0.15.2941"})).await;
    get(server, &format!("{api}/health"), h, health).await;
    get(server, &format!("{api}/history/since"), h, history).await;
    get(server, &format!("{api}/queue"), h, json!({"page": 1, "pageSize": 200, "totalRecords": 0, "records": []}))
        .await;
}

/// API key must only ever travel in a header.
async fn assert_key_only_in_headers(server: &MockServer) {
    let reqs = server.received_requests().await.expect("recording enabled");
    assert!(!reqs.is_empty());
    for r in reqs {
        assert_eq!(r.method.as_str(), "GET", "polling must be read-only");
        assert!(!r.url.as_str().contains(KEY), "API key leaked into URL {}", r.url);
        let has_header = r.headers.values().any(|v| v.to_str().is_ok_and(|s| s.contains(KEY)));
        assert!(has_header, "API key header missing for {}", r.url);
    }
}

fn history_import() -> Value {
    json!([{
        "id": 5001, "episodeId": 1203, "seriesId": 7,
        "sourceTitle": "Severance.S02E03.1080p.ATVP.WEB-DL.DDP5.1.H.264-NTb",
        "quality": {"quality": {"id": 3, "name": "WEBDL-1080p"}, "revision": {"version": 1}},
        "date": "2030-01-31T03:10:00Z",
        "downloadId": "SABnzbd_nzo_abc123",
        "eventType": "downloadFolderImported",
        "data": {"fileId": "991", "droppedPath": "/downloads/x.mkv", "importedPath": "/tv/x.mkv", "downloadClient": "SABnzbd", "downloadClientName": "SABnzbd", "releaseGroup": "NTb", "size": "2147483000"},
        "series": {"id": 7, "title": "Severance", "year": 2022, "path": "/tv/Severance", "images": []},
        "episode": {"id": 1203, "seriesId": 7, "seasonNumber": 2, "episodeNumber": 3, "title": "Who Is Alive?"}
    }])
}

#[tokio::test]
async fn sonarr_prime_then_import_and_health_diff() {
    let server = MockServer::start().await;
    let spec = spec(&server, AppKind::Sonarr);
    let client = client();
    let mut state = PollState::default();

    // 1st poll primes quietly even though history/health have content.
    let issue = json!([{"source": "IndexerStatusCheck", "type": "warning", "message": "Indexers unavailable due to failures: NZBgeek", "wikiUrl": "https://wiki.servarr.com/sonarr/system#indexers-are-unavailable-due-to-failures"}]);
    servarr(&server, "/api/v3", json!([]), history_import()).await;
    let r = poll(&client, &spec, &mut state).await.expect("prime");
    assert!(r.events.is_empty());
    assert!(state.primed);
    assert!(state.watermark.is_some());
    assert_eq!(r.status.app_version.as_deref(), Some("4.0.15.2941"));
    assert!(r.status.reachable && r.status.capabilities.webhook);
    assert_key_only_in_headers(&server).await;

    // 2nd poll: new import in history + new health issue.
    servarr(&server, "/api/v3", issue.clone(), history_import()).await;
    let r = poll(&client, &spec, &mut state).await.expect("poll 2");
    let kinds: Vec<_> = r.events.iter().map(|e| e.kind).collect();
    assert!(kinds.contains(&EventKind::Imported), "{kinds:?}");
    assert!(kinds.contains(&EventKind::HealthIssue), "{kinds:?}");
    let imported = r.events.iter().find(|e| e.kind == EventKind::Imported).expect("imported");
    // Same identity as the equivalent webhook (see fixtures/sonarr_download.json).
    let body =
        std::fs::read(format!("{}/tests/fixtures/sonarr_download.json", env!("CARGO_MANIFEST_DIR"))).expect("fixture");
    let hook = adapters::parse_webhook(AppKind::Sonarr, "src1", &body).expect("webhook");
    assert_eq!(imported.dedup_key, hook[0].dedup_key);
    assert_eq!(imported.title, "Severance S02E03");
    let leaked = serde_json::to_string(imported).expect("json");
    assert!(!leaked.contains("/downloads") && !leaked.contains("/tv/"), "{leaked}");
    let health = r.events.iter().find(|e| e.kind == EventKind::HealthIssue).expect("health");
    let hook = adapters::parse_webhook(
        AppKind::Sonarr,
        "src1",
        br#"{"eventType":"Health","level":"warning","message":"Indexers unavailable due to failures: NZBgeek","type":"IndexerStatusCheck"}"#,
    )
    .expect("webhook");
    assert_eq!(health.dedup_key, hook[0].dedup_key);
    assert_eq!(state.watermark.as_deref(), Some("2030-01-31T03:10:00+00:00"));
    assert_key_only_in_headers(&server).await;

    // 3rd poll: issue resolved; inclusive history window must not re-emit the import.
    servarr(&server, "/api/v3", json!([]), history_import()).await;
    let r = poll(&client, &spec, &mut state).await.expect("poll 3");
    let kinds: Vec<_> = r.events.iter().map(|e| e.kind).collect();
    assert_eq!(kinds, vec![EventKind::HealthRestored]);
}

#[tokio::test]
async fn sonarr_queue_stalled_after_two_polls() {
    let server = MockServer::start().await;
    let spec = spec(&server, AppKind::Sonarr);
    let client = client();
    let mut state = PollState::default();
    let queue = json!({"records": [{"id": 9, "downloadId": "QBIT1", "title": "Show.S01E01", "status": "completed", "trackedDownloadStatus": "warning", "trackedDownloadState": "importBlocked", "statusMessages": [{"title": "/downloads/x", "messages": ["path"]}], "series": {"title": "Show"}, "episode": {"seasonNumber": 1, "episodeNumber": 1}, "episodeId": 1, "quality": {"quality": {"name": "HDTV-720p"}}}]});
    mount_queue(&server, queue.clone()).await;
    assert!(poll(&client, &spec, &mut state).await.expect("prime").events.is_empty());
    mount_queue(&server, queue.clone()).await;
    let r = poll(&client, &spec, &mut state).await.expect("poll 2");
    assert_eq!(r.events.len(), 1);
    assert_eq!(r.events[0].kind, EventKind::QueueStalled);
    assert_eq!(r.events[0].title, "Show S01E01");
    mount_queue(&server, queue).await;
    assert!(poll(&client, &spec, &mut state).await.expect("poll 3").events.is_empty(), "stalled reported once");
}

async fn mount_queue(server: &MockServer, queue: Value) {
    servarr(server, "/api/v3", json!([]), json!([])).await;
    Mock::given(method("GET"))
        .and(path("/api/v3/queue"))
        .respond_with(ResponseTemplate::new(200).set_body_json(queue))
        .with_priority(1)
        .mount(server)
        .await;
}

#[tokio::test]
async fn prowlarr_indexer_down_and_recovered() {
    let server = MockServer::start().await;
    let spec = spec(&server, AppKind::Prowlarr);
    let client = client();
    let mut state = PollState::default();
    let h = ("x-api-key", KEY);
    let mount = |statuses: Value| {
        let server = &server;
        async move {
            server.reset().await;
            get(server, "/api/v1/system/status", h, json!({"version": "1.21.2.4649"})).await;
            get(server, "/api/v1/health", h, json!([])).await;
            get(server, "/api/v1/indexerstatus", h, statuses).await;
            get(server, "/api/v1/indexer", h, json!([{"id": 3, "name": "LinuxTracker"}, {"id": 4, "name": "Other"}]))
                .await;
        }
    };
    mount(json!([])).await;
    assert!(poll(&client, &spec, &mut state).await.expect("prime").events.is_empty());

    let down = json!([{"id": 1, "indexerId": 3, "initialFailure": "2030-01-01T00:00:00Z", "mostRecentFailure": "2030-01-01T01:00:00Z", "disabledTill": "2999-01-01T00:00:00Z"},
                      {"id": 2, "indexerId": 4, "initialFailure": "2020-01-01T00:00:00Z", "disabledTill": "2020-01-02T00:00:00Z"}]);
    mount(down.clone()).await;
    let r = poll(&client, &spec, &mut state).await.expect("poll 2");
    assert_eq!(r.events.len(), 1, "{:?}", r.events);
    assert_eq!(r.events[0].kind, EventKind::IndexerDown);
    assert_eq!(r.events[0].title, "LinuxTracker is unavailable");
    assert_eq!(r.events[0].fields.get("indexer").and_then(Value::as_str), Some("LinuxTracker"));

    mount(down).await;
    assert!(poll(&client, &spec, &mut state).await.expect("poll 3").events.is_empty());

    mount(json!([])).await;
    let r = poll(&client, &spec, &mut state).await.expect("poll 4");
    assert_eq!(r.events.iter().map(|e| e.kind).collect::<Vec<_>>(), vec![EventKind::IndexerRecovered]);
    assert_key_only_in_headers(&server).await;
}

#[tokio::test]
async fn audiobookshelf_new_item() {
    let server = MockServer::start().await;
    let spec = spec(&server, AppKind::Audiobookshelf);
    let client = client();
    let mut state = PollState::default();
    let bearer: &'static str = "Bearer 0123456789abcdef0123456789abcdef";
    let h = ("authorization", bearer);
    let item = |id: &str, added: i64, title: &str| json!({"id": id, "addedAt": added, "mediaType": "book", "path": "/audiobooks/x", "media": {"metadata": {"title": title, "authorName": "Frank Herbert"}}});
    let mount = |items: Value| {
        let server = &server;
        async move {
            server.reset().await;
            get(server, "/api/libraries", h, json!({"libraries": [{"id": "lib_abc", "name": "Audiobooks", "mediaType": "book"}, {"id": "../etc", "name": "Bad", "mediaType": "book"}, {"id": "lib_pod", "name": "Podcasts", "mediaType": "podcast"}]})).await;
            get(server, "/api/libraries/lib_abc/items", h, items).await;
        }
    };
    mount(json!({"results": [item("li_1", 1000, "Dune")], "total": 1})).await;
    assert!(poll(&client, &spec, &mut state).await.expect("prime").events.is_empty());
    mount(json!({"results": [item("li_2", 2000, "Dune Messiah"), item("li_1", 1000, "Dune")], "total": 2})).await;
    let r = poll(&client, &spec, &mut state).await.expect("poll 2");
    assert_eq!(r.events.len(), 1);
    let ev = &r.events[0];
    assert_eq!((ev.kind, ev.title.as_str()), (EventKind::BookAdded, "Dune Messiah"));
    assert_eq!(ev.fields.get("author").and_then(Value::as_str), Some("Frank Herbert"));
    assert!(!serde_json::to_string(ev).expect("json").contains("/audiobooks"));
    let reqs = server.received_requests().await.expect("recording");
    assert!(reqs.iter().all(|r| !r.url.path().contains("..") && !r.url.as_str().contains(KEY)));
}

#[tokio::test]
async fn unauthorized_maps_to_error() {
    let server = MockServer::start().await;
    Mock::given(method("GET")).respond_with(ResponseTemplate::new(401)).mount(&server).await;
    let mut state = PollState::default();
    let r = poll(&client(), &spec(&server, AppKind::Radarr), &mut state).await;
    assert!(matches!(r, Err(AdapterError::Unauthorized)));
}

#[tokio::test]
async fn non_json_and_oversized_responses_are_rejected() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/api/v3/system/status"))
        .respond_with(ResponseTemplate::new(200).set_body_string("<html>"))
        .mount(&server)
        .await;
    let mut state = PollState::default();
    let r = poll(&client(), &spec(&server, AppKind::Sonarr), &mut state).await;
    assert!(matches!(r, Err(AdapterError::Malformed(_))));

    server.reset().await;
    let big = vec![b' '; adapters::http::MAX_RESPONSE_BYTES + 10];
    Mock::given(method("GET"))
        .respond_with(ResponseTemplate::new(200).set_body_raw(big, "application/json"))
        .mount(&server)
        .await;
    let r = poll(&client(), &spec(&server, AppKind::Sonarr), &mut state).await;
    assert!(matches!(r, Err(AdapterError::Malformed(_))));
}

#[tokio::test]
async fn cross_host_urls_are_refused() {
    let server = MockServer::start().await;
    let other = MockServer::start().await;
    Mock::given(method("GET")).respond_with(ResponseTemplate::new(200).set_body_json(json!({}))).mount(&other).await;
    let spec = spec(&server, AppKind::Sonarr);
    let target = url::Url::parse(&format!("{}/api/v3/system/status", other.uri())).expect("url");
    let r = adapters::http::get_json(&client(), &spec, target).await;
    assert!(matches!(r, Err(AdapterError::Malformed(_))));
    let evil = url::Url::parse("http://evil.example/steal").expect("url");
    assert!(adapters::http::get_json(&client(), &spec, evil).await.is_err());
    assert!(other.received_requests().await.expect("recording").is_empty(), "no request may reach another host");
}

// ---- download clients, Questarr, health, newsletter -------------------------

fn kinds(events: &[shared_types::NormalizedEvent]) -> Vec<EventKind> {
    events.iter().map(|e| e.kind).collect()
}

#[tokio::test]
async fn qbittorrent_login_cookie_and_transitions() {
    let server = MockServer::start().await;
    let mut s = spec(&server, AppKind::Qbittorrent);
    s.id = "qbit-login-test".into();
    s.api_key = None;
    s.username = Some("admin".into());
    s.password = Some(SecretString::from("hunter2-secret".to_owned()));
    Mock::given(method("POST"))
        .and(path("/api/v2/auth/login"))
        .and(body_string_contains("password=hunter2-secret"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("set-cookie", "SID=abc123; HttpOnly; path=/")
                .set_body_string("Ok."),
        )
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/api/v2/app/version"))
        .and(header("cookie", "SID=abc123"))
        .respond_with(ResponseTemplate::new(200).set_body_string("v5.0.4"))
        .mount(&server)
        .await;
    let torrents = |state: &str, progress: f64| {
        json!([{"hash": "ABCDEF0123", "name": "Ubuntu 24.04", "state": state, "progress": progress, "size": 6_000_000_000i64,
                "category": "linux", "save_path": "/data/secret"}])
    };
    let mount = |body: Value| {
        Mock::given(method("GET"))
            .and(path("/api/v2/torrents/info"))
            .and(header("cookie", "SID=abc123"))
            .respond_with(ResponseTemplate::new(200).set_body_json(body))
    };
    mount(json!([])).up_to_n_times(1).mount(&server).await;
    let mut state = PollState::default();
    let r = poll(&client(), &s, &mut state).await.expect("prime");
    assert!(r.events.is_empty());
    assert_eq!(r.status.app_version.as_deref(), Some("v5.0.4"));

    mount(torrents("downloading", 0.5)).up_to_n_times(1).mount(&server).await;
    let r = poll(&client(), &s, &mut state).await.expect("added");
    assert_eq!(kinds(&r.events), vec![EventKind::DownloadAdded]);

    mount(torrents("stalledUP", 1.0)).mount(&server).await;
    let r = poll(&client(), &s, &mut state).await.expect("completed");
    assert_eq!(kinds(&r.events), vec![EventKind::DownloadCompleted]);
    assert_eq!(r.events[0].title, "Ubuntu 24.04");
    let text = serde_json::to_string(&r.events).expect("json");
    assert!(!text.contains("/data/secret"));

    let reqs = server.received_requests().await.expect("recording");
    let logins = reqs.iter().filter(|r| r.url.path() == "/api/v2/auth/login").count();
    assert_eq!(logins, 1, "session cookie is reused");
    for r in &reqs {
        assert!(!r.url.as_str().contains("hunter2"), "password leaked into URL");
        if r.url.path() != "/api/v2/auth/login" {
            assert_eq!(r.method.as_str(), "GET");
        }
    }
    assert!(!serde_json::to_string(&state).expect("json").contains("abc123"), "cookie never persisted");
}

#[tokio::test]
async fn qbittorrent_failed_login_is_unauthorized() {
    let server = MockServer::start().await;
    let mut s = spec(&server, AppKind::Qbittorrent);
    s.id = "qbit-fail-test".into();
    s.username = Some("admin".into());
    s.password = Some(SecretString::from("wrong".to_owned()));
    Mock::given(method("POST"))
        .and(path("/api/v2/auth/login"))
        .respond_with(ResponseTemplate::new(200).set_body_string("Fails."))
        .mount(&server)
        .await;
    let err = poll(&client(), &s, &mut PollState::default()).await.err();
    assert!(matches!(err, Some(AdapterError::Unauthorized)));
}

#[tokio::test]
async fn slskd_completed_and_failed_transfers() {
    let server = MockServer::start().await;
    let s = spec(&server, AppKind::Slskd);
    let h = ("x-api-key", KEY);
    get(&server, "/api/v0/application", h, json!({"version": {"full": "0.21.4", "isUpdateAvailable": false}})).await;
    let transfers = |a: &str, b: &str| {
        json!([{"username": "peer-user", "directories": [
            {"directory": "Music\\Artist\\Album (2020)", "files": [
                {"filename": "Music\\Artist\\Album (2020)\\01.flac", "state": a, "size": 1000},
                {"filename": "Music\\Artist\\Album (2020)\\02.flac", "state": "Completed, Succeeded", "size": 1000}]},
            {"directory": "Other\\Broken", "files": [{"filename": "Other\\Broken\\x.mp3", "state": b, "size": 5}]}
        ]}])
    };
    let mount = |body: Value| {
        Mock::given(method("GET"))
            .and(path("/api/v0/transfers/downloads"))
            .and(header("x-api-key", KEY))
            .respond_with(ResponseTemplate::new(200).set_body_json(body))
    };
    mount(transfers("InProgress", "Queued, Remotely")).up_to_n_times(1).mount(&server).await;
    let mut state = PollState::default();
    let r = poll(&client(), &s, &mut state).await.expect("prime");
    assert_eq!(r.status.app_version.as_deref(), Some("0.21.4"));
    mount(transfers("Completed, Succeeded", "Completed, Errored")).mount(&server).await;
    let r = poll(&client(), &s, &mut state).await.expect("poll");
    let mut k = kinds(&r.events);
    k.sort_by_key(|k| format!("{k:?}"));
    assert_eq!(k, vec![EventKind::DownloadCompleted, EventKind::DownloadFailed]);
    assert!(r.events.iter().any(|e| e.title == "Album (2020)"));
    assert!(!serde_json::to_string(&r.events).expect("json").contains("peer-user"), "usernames are never emitted");
    assert_key_only_in_headers(&server).await;
}

#[tokio::test]
async fn jdownloader_packages_with_basic_auth() {
    let server = MockServer::start().await;
    let mut s = spec(&server, AppKind::Jdownloader);
    s.api_key = None;
    s.username = Some("jd".into());
    s.password = Some(SecretString::from("pw".to_owned()));
    // base64("jd:pw")
    let auth = ("authorization", "Basic amQ6cHc=");
    get(&server, "/jd/version", auth, json!({"data": 48632})).await;
    let mount = |body: Value| {
        Mock::given(method("POST"))
            .and(path("/downloadsV2/queryPackages"))
            .and(header(auth.0, auth.1))
            .and(body_string_contains("\"saveTo\":false"))
            .respond_with(ResponseTemplate::new(200).set_body_json(body))
    };
    mount(json!({"data": [{"uuid": 17, "name": "Linux ISOs", "finished": false, "bytesTotal": 10, "bytesLoaded": 3}]}))
        .up_to_n_times(1)
        .mount(&server)
        .await;
    let mut state = PollState::default();
    let r = poll(&client(), &s, &mut state).await.expect("prime");
    assert_eq!(r.status.app_version.as_deref(), Some("48632"));
    mount(json!([
        {"uuid": 17, "name": "Linux ISOs", "finished": true, "bytesTotal": 10, "bytesLoaded": 10, "status": "Finished"},
        {"uuid": 18, "name": "Gone", "finished": false, "status": "File not found"}
    ]))
    .mount(&server)
    .await;
    let r = poll(&client(), &s, &mut state).await.expect("poll");
    let k = kinds(&r.events);
    assert!(k.contains(&EventKind::DownloadCompleted) && k.contains(&EventKind::DownloadFailed), "{k:?}");
}

#[tokio::test]
async fn questarr_library_transitions() {
    let server = MockServer::start().await;
    let s = spec(&server, AppKind::Questarr);
    let h = ("x-api-key", KEY);
    get(&server, "/api/integration/ping", h, json!({"service": "questarr", "version": "1.4.0", "apiVersion": 1})).await;
    let lib = |status: &str| {
        json!({"games": [
            {"id": "g1", "title": "Hades II", "status": status, "coverUrl": "https://images.igdb.com/x.jpg", "genres": ["Roguelike"]},
        ], "count": 1})
    };
    let mount = |body: Value| {
        Mock::given(method("GET"))
            .and(path("/api/integration/library"))
            .and(header("x-api-key", KEY))
            .respond_with(ResponseTemplate::new(200).set_body_json(body))
    };
    mount(json!({"games": [], "count": 0})).up_to_n_times(1).mount(&server).await;
    let mut state = PollState::default();
    poll(&client(), &s, &mut state).await.expect("prime");
    mount(lib("downloading")).up_to_n_times(1).mount(&server).await;
    let r = poll(&client(), &s, &mut state).await.expect("added");
    assert_eq!(kinds(&r.events), vec![EventKind::MediaAdded]);
    mount(lib("owned")).mount(&server).await;
    let r = poll(&client(), &s, &mut state).await.expect("imported");
    assert_eq!(kinds(&r.events), vec![EventKind::Imported]);
    assert_eq!(r.status.app_version.as_deref(), Some("1.4.0"));
    assert_key_only_in_headers(&server).await;
}

#[tokio::test]
async fn health_checks_are_mapped() {
    let server = MockServer::start().await;
    let h = ("x-api-key", KEY);
    get(&server, "/api/v3/system/status", h, json!({"version": "4.0.0"})).await;
    get(
        &server,
        "/api/v3/health",
        h,
        json!([{"source": "IndexerStatusCheck", "type": "warning", "message": "x".repeat(500),
                "wikiUrl": "http://wiki.servarr.com/x"}]),
    )
    .await;
    let checks = adapters::health(&client(), &spec(&server, AppKind::Sonarr)).await.expect("health");
    assert_eq!(checks.len(), 1);
    assert_eq!(checks[0].level, shared_types::HealthLevel::Warning);
    assert!(checks[0].message.chars().count() <= 300);
    assert_eq!(checks[0].wiki_url, None, "non-https wiki links are dropped");

    let server = MockServer::start().await;
    let mut s = spec(&server, AppKind::Qbittorrent);
    s.id = "qbit-health".into();
    get(&server, "/api/v2/transfer/info", ("x-api-key", KEY), json!({"connection_status": "firewalled"})).await;
    Mock::given(method("GET"))
        .and(path("/api/v2/sync/maindata"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"server_state": {"free_space_on_disk": 512}})))
        .mount(&server)
        .await;
    // qBittorrent does not use API keys; the mock above must not match.
    let checks = adapters::health(&client(), &s).await;
    assert!(checks.is_err(), "x-api-key header must not be sent to qBittorrent");
    server.reset().await;
    Mock::given(method("GET"))
        .and(path("/api/v2/transfer/info"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"connection_status": "firewalled"})))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/api/v2/sync/maindata"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"server_state": {"free_space_on_disk": 512}})))
        .mount(&server)
        .await;
    let checks = adapters::health(&client(), &s).await.expect("health");
    let levels: Vec<_> = checks.iter().map(|c| c.level).collect();
    assert_eq!(levels, vec![shared_types::HealthLevel::Warning, shared_types::HealthLevel::Error]);
}

#[tokio::test]
async fn sonarr_newsletter_end_to_end() {
    let server = MockServer::start().await;
    let h = ("x-api-key", KEY);
    let fixture: Value =
        serde_json::from_str(include_str!("fixtures/newsletter_sonarr_history.json")).expect("fixture");
    Mock::given(method("GET"))
        .and(path("/api/v3/history/since"))
        .and(query_param("eventType", "downloadFolderImported"))
        .and(query_param("date", "2025-03-01T00:00:00Z"))
        .and(header(h.0, h.1))
        .respond_with(ResponseTemplate::new(200).set_body_json(fixture))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/api/v3/calendar"))
        .respond_with(ResponseTemplate::new(500))
        .mount(&server)
        .await;
    let job = shared_types::NewsletterJob {
        job_id: "n1".into(),
        source_id: "src1".into(),
        sections: vec![shared_types::NewsletterSection::NewEpisodes, shared_types::NewsletterSection::ComingSoon],
        details: shared_types::NewsletterDetail::ALL.to_vec(),
        since: "2025-03-01T00:00:00Z".parse().expect("date"),
        until: "2025-03-08T00:00:00Z".parse().expect("date"),
        lookahead_days: 7,
        max_items: 10,
        categories: vec![],
    };
    let sections = adapters::newsletter(&client(), &spec(&server, AppKind::Sonarr), &job).await.expect("newsletter");
    assert_eq!(sections.len(), 2);
    assert_eq!(sections[0].total, 2);
    assert!(sections[1].items.is_empty(), "failed section is reported empty");
    let text = serde_json::to_string(&sections).expect("json");
    assert!(!text.contains(&server.uri()) && !text.contains("MediaCover"));
    assert_key_only_in_headers(&server).await;

    let err = adapters::newsletter(&client(), &spec(&server, AppKind::Bazarr), &job).await.err();
    assert!(matches!(err, Some(AdapterError::Unsupported(_))));
}

#[test]
fn new_app_capabilities() {
    let custom = adapters::capabilities(AppKind::Custom);
    assert!(!custom.poll && !custom.webhook && custom.apprise_ingest && custom.ntfy_ingest);
    assert_eq!(custom.events, vec![EventKind::Generic]);
    let qbit = adapters::capabilities(AppKind::Qbittorrent);
    assert!(qbit.poll && qbit.ntfy_ingest && !qbit.apprise_ingest);
    assert!(qbit.events.contains(&EventKind::QueueStalled));
    assert!(adapters::capabilities(AppKind::Questarr).events.contains(&EventKind::Imported));
}
