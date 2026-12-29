//! Health extras and cached metadata against a mock upstream (wiremock),
//! including 404 fallbacks for older app versions.

use adapters::{health, metadata, SourceSpec};
use secrecy::SecretString;
use serde_json::{json, Value};
use shared_types::{AppKind, HealthLevel};
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

const KEY: &str = "0123456789abcdef0123456789abcdef";
const GIB: i64 = 1 << 30;

fn spec(server: &MockServer, app: AppKind) -> SourceSpec {
    SourceSpec {
        id: "src1".into(),
        app,
        base_url: url::Url::parse(&server.uri()).expect("url"),
        api_key: Some(SecretString::from(KEY.to_owned())),
        username: None,
        password: None,
        webhook_enabled: false,
    }
}

fn client() -> reqwest::Client {
    reqwest::Client::builder().redirect(reqwest::redirect::Policy::none()).build().expect("client")
}

async fn get(server: &MockServer, p: &str, body: Value) {
    Mock::given(method("GET"))
        .and(path(p))
        .respond_with(ResponseTemplate::new(200).set_body_json(body))
        .mount(server)
        .await;
}

async fn assert_read_only(server: &MockServer) {
    for r in server.received_requests().await.expect("recording enabled") {
        assert_eq!(r.method.as_str(), "GET", "{} must be read-only", r.url);
        assert!(!r.url.as_str().contains(KEY));
    }
}

#[tokio::test]
async fn servarr_disk_update_and_tasks() {
    let server = MockServer::start().await;
    get(&server, "/api/v3/system/status", json!({"appName": "Sonarr", "version": "4.0.0"})).await;
    get(&server, "/api/v3/health", json!([])).await;
    get(
        &server,
        "/api/v3/diskspace",
        json!([
            {"path": "/data/media", "label": "media", "freeSpace": GIB / 2, "totalSpace": 4000 * GIB},
            {"path": "/boot", "freeSpace": 1, "totalSpace": GIB},
            {"path": "/srv/ok", "freeSpace": 900 * GIB, "totalSpace": 1000 * GIB}
        ]),
    )
    .await;
    get(
        &server,
        "/api/v3/update",
        json!([{"version": "4.1.0", "latest": true, "installed": false}, {"version": "4.0.0", "installed": true}]),
    )
    .await;
    get(
        &server,
        "/api/v3/system/task",
        json!([
            {"name": "RSS Sync", "interval": 15, "nextExecution": "2020-01-01T00:00:00Z"},
            {"name": "Backup", "interval": 0, "nextExecution": "2020-01-01T00:00:00Z"},
            {"name": "Housekeeping", "interval": 1440, "nextExecution": "2999-01-01T00:00:00Z"}
        ]),
    )
    .await;
    let checks = health(&client(), &spec(&server, AppKind::Sonarr)).await.expect("health");
    let disk = checks.iter().find(|c| c.source == "nw.disk_space").expect("disk");
    assert_eq!(disk.level, HealthLevel::Error);
    assert!(disk.message.contains("on media:") && !disk.message.contains("/data"), "{}", disk.message);
    let upd = checks.iter().find(|c| c.source == "nw.update").expect("update");
    assert_eq!((upd.level, upd.message.as_str()), (HealthLevel::Notice, "Update available: 4.1.0"));
    let tasks = checks.iter().find(|c| c.source == "nw.tasks").expect("tasks");
    assert!(tasks.message.contains("RSS Sync") && !tasks.message.contains("Backup"));
    assert_read_only(&server).await;
}

#[tokio::test]
async fn servarr_extras_fall_back_on_404() {
    let server = MockServer::start().await;
    get(&server, "/api/v1/system/status", json!({"appName": "Prowlarr", "version": "1.0"})).await;
    get(&server, "/api/v1/health", json!([{"source": "X", "type": "warning", "message": "m"}])).await;
    // diskspace/update/system/task are unmatched → wiremock answers 404.
    let checks = health(&client(), &spec(&server, AppKind::Prowlarr)).await.expect("health");
    assert_eq!(checks.len(), 1);
    assert_eq!(checks[0].source, "X");
}

#[tokio::test]
async fn bazarr_badges_and_404() {
    let server = MockServer::start().await;
    get(&server, "/api/system/health", json!({"data": []})).await;
    let none = health(&client(), &spec(&server, AppKind::Bazarr)).await.expect("health");
    assert!(none.is_empty(), "missing /api/badges is skipped");
    get(&server, "/api/badges", json!({"providers": 2, "episodes": 5})).await;
    let checks = health(&client(), &spec(&server, AppKind::Bazarr)).await.expect("health");
    assert_eq!(checks.len(), 1);
    assert_eq!(checks[0].source, "nw.providers");
    assert!(checks[0].message.contains("2 subtitle provider"));
}

#[tokio::test]
async fn audiobookshelf_libraries_check() {
    let server = MockServer::start().await;
    get(&server, "/ping", json!({"success": true})).await;
    get(&server, "/api/libraries", json!({"libraries": []})).await;
    let checks = health(&client(), &spec(&server, AppKind::Audiobookshelf)).await.expect("health");
    assert_eq!(checks.len(), 1);
    assert_eq!(checks[0].source, "nw.libraries");
}

#[tokio::test]
async fn jdownloader_state_and_memory() {
    let server = MockServer::start().await;
    get(&server, "/jd/version", json!(48000)).await;
    get(&server, "/downloadcontroller/getCurrentState", json!({"data": "PAUSE"})).await;
    get(&server, "/system/getSystemInfos", json!({"data": {"heapUsed": 950, "heapMax": 1000}})).await;
    let mut s = spec(&server, AppKind::Jdownloader);
    s.api_key = None;
    let checks = health(&client(), &s).await.expect("health");
    assert!(checks.iter().any(|c| c.source == "nw.download_state" && c.level == HealthLevel::Notice));
    assert!(checks.iter().any(|c| c.source == "nw.memory" && c.level == HealthLevel::Warning));

    // Older builds without these endpoints still report healthy.
    let old = MockServer::start().await;
    get(&old, "/jd/version", json!(47000)).await;
    let checks = health(&client(), &spec(&old, AppKind::Jdownloader)).await.expect("health");
    assert!(checks.is_empty());
}

#[tokio::test]
async fn servarr_metadata_resolves_lists() {
    let server = MockServer::start().await;
    get(&server, "/api/v3/system/status", json!({"appName": "Radarr", "version": "5.2", "instanceName": "Radarr 4K"}))
        .await;
    get(&server, "/api/v3/tag", json!([{"id": 1, "label": "4k"}, {"id": 2, "label": "kids"}])).await;
    get(&server, "/api/v3/qualityprofile", json!([{"id": 7, "name": "HD-1080p"}])).await;
    get(&server, "/api/v3/indexer", json!([{"name": "NZBgeek", "fields": [{"name": "apiKey", "value": "SECRET"}]}]))
        .await;
    // /downloadclient missing (404) → empty list, not an error.
    let m = metadata(&client(), &spec(&server, AppKind::Radarr)).await.expect("metadata");
    assert_eq!(m.app_name.as_deref(), Some("Radarr"));
    assert_eq!(m.instance_name.as_deref(), Some("Radarr 4K"));
    assert_eq!(m.tags, vec!["4k", "kids"]);
    assert_eq!(m.tag_ids.get("2").map(String::as_str), Some("kids"));
    assert_eq!(m.quality_profiles, vec!["HD-1080p"]);
    assert_eq!(m.indexers, vec!["NZBgeek"]);
    assert!(m.download_clients.is_empty());
    assert!(!serde_json::to_string(&m).expect("json").contains("SECRET"));
    assert_read_only(&server).await;
}

#[tokio::test]
async fn prowlarr_metadata_lists_applications() {
    let server = MockServer::start().await;
    get(&server, "/api/v1/system/status", json!({"appName": "Prowlarr", "version": "1.2"})).await;
    get(&server, "/api/v1/indexer", json!([{"name": "A"}, {"name": "B"}])).await;
    get(&server, "/api/v1/applications", json!([{"name": "Sonarr"}])).await;
    let m = metadata(&client(), &spec(&server, AppKind::Prowlarr)).await.expect("metadata");
    assert_eq!(m.indexers, vec!["A", "B"]);
    assert_eq!(m.applications, vec!["Sonarr"]);
    assert!(m.tags.is_empty());
}

#[tokio::test]
async fn qbittorrent_metadata_categories_and_tags() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/api/v2/app/version"))
        .respond_with(ResponseTemplate::new(200).set_body_string("v5.0.1"))
        .mount(&server)
        .await;
    get(
        &server,
        "/api/v2/torrents/categories",
        json!({"tv": {"name": "tv", "savePath": "/secret/path"}, "movies": {}}),
    )
    .await;
    get(&server, "/api/v2/torrents/tags", json!(["seed", "private"])).await;
    let m = metadata(&client(), &spec(&server, AppKind::Qbittorrent)).await.expect("metadata");
    assert_eq!(m.version.as_deref(), Some("v5.0.1"));
    assert_eq!(m.categories, vec!["movies", "tv"]);
    assert_eq!(m.tags, vec!["private", "seed"]);
    assert!(!serde_json::to_string(&m).expect("json").contains("/secret"));
}

#[tokio::test]
async fn audiobookshelf_and_seerr_metadata() {
    let server = MockServer::start().await;
    get(&server, "/status", json!({"serverVersion": "2.9.0"})).await;
    get(
        &server,
        "/api/libraries",
        json!({"libraries": [{"id": "lib1", "name": "Audiobooks"}, {"id": "lib2", "name": "Podcasts"}]}),
    )
    .await;
    get(&server, "/api/libraries/lib1/filterdata", json!({"genres": ["Fantasy"], "tags": ["favourites"]})).await;
    // lib2 filterdata missing → skipped.
    let m = metadata(&client(), &spec(&server, AppKind::Audiobookshelf)).await.expect("metadata");
    assert_eq!(m.version.as_deref(), Some("2.9.0"));
    assert_eq!(m.libraries, vec!["Audiobooks", "Podcasts"]);
    assert_eq!((m.genres.clone(), m.tags.clone()), (vec!["Fantasy".to_owned()], vec!["favourites".to_owned()]));

    let seerr = MockServer::start().await;
    get(&seerr, "/api/v1/status", json!({"version": "2.1.0"})).await;
    get(&seerr, "/api/v1/genres/movie", json!([{"id": 28, "name": "Action"}])).await;
    get(&seerr, "/api/v1/genres/tv", json!([{"id": 1, "name": "Drama"}, {"id": 2, "name": "action"}])).await;
    let m = metadata(&client(), &spec(&seerr, AppKind::Seerr)).await.expect("metadata");
    assert_eq!(m.genres, vec!["Action", "Drama"]);
}
