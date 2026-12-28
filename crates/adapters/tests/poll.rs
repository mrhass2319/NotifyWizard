//! Read-only polling tests against a mock upstream (wiremock).

use adapters::{poll, AdapterError, SourceSpec};
use secrecy::SecretString;
use serde_json::{json, Value};
use shared_types::{AppKind, EventKind, PollState};
use wiremock::matchers::{header, method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

const KEY: &str = "0123456789abcdef0123456789abcdef";

fn spec(server: &MockServer, app: AppKind) -> SourceSpec {
    SourceSpec {
        id: "src1".into(),
        app,
        base_url: url::Url::parse(&server.uri()).expect("url"),
        api_key: Some(SecretString::from(KEY.to_owned())),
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
