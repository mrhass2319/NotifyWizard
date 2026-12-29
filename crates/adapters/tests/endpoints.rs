//! Endpoint coverage: every upstream HTTP call of every adapter, against a
//! wiremock upstream.
//!
//! Each [`Case`] lists the endpoints one operation (poll, health, metadata or
//! a newsletter section) calls. For every case:
//!
//! * the happy run checks method, path, exact query, the auth header style and
//!   the parsed result, and fails on any request to an unlisted endpoint;
//! * the fault matrix replays the case once per endpoint and fault (401, 403
//!   with a reason, 404, 500, oversized body, malformed body) and checks the
//!   error mapping or fallback the endpoint's [`Class`] promises.
//!
//! `every_source_endpoint_has_a_case` scans `src/` for path literals so a new
//! upstream call cannot be added without a case here.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicUsize, Ordering};

use adapters::http::{MAX_LIBRARY_BYTES, MAX_RESPONSE_BYTES};
use adapters::{AdapterError, PollResult, SourceSpec};
use secrecy::SecretString;
use serde_json::{json, Value};
use shared_types::{
    AppKind, EventKind, HealthCheck, NewsletterDetail, NewsletterJob, NewsletterSection, NewsletterSectionReport,
    PollState, SourceMetadata,
};
use wiremock::matchers::{body_string_contains, header, method, path, query_param};
use wiremock::{Mock, MockServer, ResponseTemplate};

const KEY: &str = "0123456789abcdef0123456789abcdef";
const SMALL: usize = 64 * 1024;
const TINY: usize = 4096;
const REASON: &str = "Missing permission: test_perm";
const QBIT_COOKIE: &str = "SID=abc123";

// ---- case model ---------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq)]
enum Op {
    Poll,
    Health,
    Metadata,
    News(&'static [NewsletterSection]),
}

/// How the adapter treats a failing endpoint.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Class {
    /// Every failure propagates.
    Required,
    /// Plain-text endpoint: like `Required`, but any body is accepted.
    Text,
    /// `soft()`: only 401 propagates; 403/404/5xx/bad bodies are skipped.
    Soft,
    /// Errors are ignored entirely (`.ok()`).
    Lenient,
    /// `optional()`: 403 becomes a permission warning, other failures propagate.
    Optional,
    /// Health probe of an optional endpoint (after the auth probe passed): 403
    /// becomes a warning, every other failure is ignored.
    Probe,
    /// 404 falls back to another endpoint (mounted as `fixed`).
    Fallback404,
    /// 404/5xx/bad bodies fall back to another endpoint; 401/403 propagate.
    FallbackBad,
    /// 403 yields an empty result instead of an error.
    ForbiddenEmpty,
    /// qBittorrent login: a `Fails.` body is a rejected login.
    Login,
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum Auth {
    Header(&'static str),
    Bearer,
    Basic,
    Cookie,
}

impl Auth {
    fn for_app(app: AppKind) -> Self {
        match app {
            AppKind::Ombi => Auth::Header("apikey"),
            AppKind::Audiobookshelf | AppKind::Qbittorrent => Auth::Bearer,
            AppKind::Jdownloader => Auth::Basic,
            _ => Auth::Header("x-api-key"),
        }
    }

    fn expected(self) -> (&'static str, String) {
        match self {
            Auth::Header(h) => (h, KEY.to_owned()),
            Auth::Bearer => ("authorization", format!("Bearer {KEY}")),
            // base64("jd:pw")
            Auth::Basic => ("authorization", "Basic amQ6cHc=".to_owned()),
            Auth::Cookie => ("cookie", QBIT_COOKIE.to_owned()),
        }
    }
}

#[derive(Clone)]
enum Body {
    Json(Value),
    Text(&'static str),
}

#[derive(Clone)]
struct Ep {
    method: &'static str,
    path: String,
    /// Exact query; a value of `*` only requires the key.
    query: Vec<(&'static str, String)>,
    body: Body,
    status: u16,
    class: Class,
    max: usize,
    /// Mounted for every run but neither required nor faulted (fallback targets).
    fixed: bool,
    no_auth: bool,
    body_has: Option<&'static str>,
    set_cookie: Option<&'static str>,
}

fn ep(path: impl Into<String>, body: Value) -> Ep {
    Ep {
        method: "GET",
        path: path.into(),
        query: Vec::new(),
        body: Body::Json(body),
        status: 200,
        class: Class::Required,
        max: MAX_RESPONSE_BYTES,
        fixed: false,
        no_auth: false,
        body_has: None,
        set_cookie: None,
    }
}

fn text_ep(path: &str, body: &'static str) -> Ep {
    Ep { body: Body::Text(body), class: Class::Text, max: TINY, ..ep(path, Value::Null) }
}

impl Ep {
    fn q(mut self, pairs: &[(&'static str, &str)]) -> Self {
        self.query = pairs.iter().map(|(k, v)| (*k, (*v).to_owned())).collect();
        self
    }
    fn class(mut self, c: Class) -> Self {
        self.class = c;
        self
    }
    fn max(mut self, n: usize) -> Self {
        self.max = n;
        self
    }
    fn large(self) -> Self {
        self.max(MAX_LIBRARY_BYTES)
    }
    fn fixed(mut self) -> Self {
        self.fixed = true;
        self
    }
    fn status(mut self, s: u16) -> Self {
        self.status = s;
        self
    }
    fn post(mut self, body_has: &'static str) -> Self {
        self.method = "POST";
        self.body_has = Some(body_has);
        self
    }
}

enum Outcome {
    Poll(Box<PollResult>),
    Health(Vec<HealthCheck>),
    Meta(Box<SourceMetadata>),
    News(Vec<NewsletterSectionReport>),
}

impl Outcome {
    fn poll(&self) -> &PollResult {
        match self {
            Outcome::Poll(r) => r,
            _ => panic!("not a poll outcome"),
        }
    }
    fn health(&self) -> &[HealthCheck] {
        match self {
            Outcome::Health(c) => c,
            _ => panic!("not a health outcome"),
        }
    }
    fn meta(&self) -> &SourceMetadata {
        match self {
            Outcome::Meta(m) => m,
            _ => panic!("not a metadata outcome"),
        }
    }
    fn news(&self) -> &[NewsletterSectionReport] {
        match self {
            Outcome::News(n) => n,
            _ => panic!("not a newsletter outcome"),
        }
    }
    fn warnings(&self) -> Vec<HealthCheck> {
        match self {
            Outcome::Poll(r) => r.status.health.clone(),
            Outcome::Health(c) => c.clone(),
            _ => Vec::new(),
        }
    }
    fn kinds(&self) -> Vec<EventKind> {
        self.poll().events.iter().map(|e| e.kind).collect()
    }
    fn titles(&self, section: usize) -> Vec<String> {
        self.news()[section].items.iter().map(|i| i.title.clone()).collect()
    }
    fn sources(&self) -> Vec<String> {
        self.health().iter().map(|c| c.source.clone()).collect()
    }
}

type Check = Box<dyn Fn(&Outcome)>;

struct Case {
    name: String,
    app: AppKind,
    op: Op,
    auth: Auth,
    eps: Vec<Ep>,
    state: PollState,
    check: Check,
}

fn case(name: &str, app: AppKind, op: Op, eps: Vec<Ep>, check: impl Fn(&Outcome) + 'static) -> Case {
    Case { name: name.to_owned(), app, op, auth: Auth::for_app(app), eps, state: primed(&[]), check: Box::new(check) }
}

impl Case {
    fn state(mut self, s: PollState) -> Self {
        self.state = s;
        self
    }
    fn auth(mut self, a: Auth) -> Self {
        self.auth = a;
        self
    }
}

/// A primed poll state with the given snapshot entries.
fn primed(snapshot: &[(&str, Value)]) -> PollState {
    PollState {
        primed: true,
        watermark: Some("2030-01-01T00:00:00Z".into()),
        snapshot: snapshot.iter().map(|(k, v)| ((*k).to_owned(), v.clone())).collect(),
        ..PollState::default()
    }
}

// ---- runner -------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq)]
enum Fault {
    Unauthorized,
    Forbidden,
    NotFound,
    ServerError,
    Oversized,
    Malformed,
}

const FAULTS: [Fault; 6] =
    [Fault::Unauthorized, Fault::Forbidden, Fault::NotFound, Fault::ServerError, Fault::Oversized, Fault::Malformed];

#[derive(Debug, PartialEq)]
enum Exp {
    Ok,
    Warn,
    Unauthorized,
    Forbidden,
    Status(u16),
    Malformed,
}

fn expected(class: Class, f: Fault) -> Exp {
    let required = match f {
        Fault::Unauthorized => Exp::Unauthorized,
        Fault::Forbidden => Exp::Forbidden,
        Fault::NotFound => Exp::Status(404),
        Fault::ServerError => Exp::Status(500),
        Fault::Oversized | Fault::Malformed => Exp::Malformed,
    };
    match (class, f) {
        (Class::Required, _) => required,
        (Class::Text, Fault::Malformed) => Exp::Ok,
        (Class::Text, _) => required,
        (Class::Lenient, _) => Exp::Ok,
        (Class::Soft, Fault::Unauthorized) => Exp::Unauthorized,
        (Class::Soft, _) => Exp::Ok,
        (Class::Optional | Class::Probe, Fault::Forbidden) => Exp::Warn,
        (Class::Optional, _) => required,
        (Class::Probe, _) => Exp::Ok,
        (Class::Fallback404, Fault::NotFound) => Exp::Ok,
        (Class::Fallback404, _) => required,
        (Class::FallbackBad, Fault::Unauthorized | Fault::Forbidden) => required,
        (Class::FallbackBad, _) => Exp::Ok,
        (Class::ForbiddenEmpty, Fault::Forbidden) => Exp::Ok,
        (Class::ForbiddenEmpty, _) => required,
        // A `Fails.` body is a rejected login.
        (Class::Login, Fault::Malformed) => Exp::Unauthorized,
        (Class::Login, _) => required,
    }
}

fn client() -> reqwest::Client {
    reqwest::Client::builder().redirect(reqwest::redirect::Policy::none()).build().expect("client")
}

static RUN: AtomicUsize = AtomicUsize::new(0);

fn spec(server: &MockServer, c: &Case) -> SourceSpec {
    // A fresh id per run keeps qBittorrent's in-process login cache and backoff apart.
    let id = format!("{}-{}", c.name, RUN.fetch_add(1, Ordering::Relaxed));
    let (api_key, username, password) = match c.auth {
        Auth::Header(_) | Auth::Bearer => (Some(SecretString::from(KEY.to_owned())), None, None),
        Auth::Basic => (None, Some("jd".to_owned()), Some(SecretString::from("pw".to_owned()))),
        Auth::Cookie => (None, Some("admin".to_owned()), Some(SecretString::from("secret".to_owned()))),
    };
    SourceSpec {
        id,
        app: c.app,
        base_url: url::Url::parse(&server.uri()).expect("url"),
        api_key,
        username,
        password,
        webhook_enabled: false,
    }
}

fn job(sections: &[NewsletterSection]) -> NewsletterJob {
    NewsletterJob {
        job_id: "n1".into(),
        source_id: "src1".into(),
        sections: sections.to_vec(),
        details: NewsletterDetail::ALL.to_vec(),
        since: "2025-03-01T00:00:00Z".parse().expect("date"),
        until: "2025-03-08T00:00:00Z".parse().expect("date"),
        lookahead_days: 7,
        max_items: 20,
        categories: Vec::new(),
    }
}

fn happy_response(e: &Ep) -> ResponseTemplate {
    let mut r = ResponseTemplate::new(e.status);
    r = match &e.body {
        Body::Json(v) => r.set_body_json(v),
        Body::Text(t) => r.set_body_raw(t.as_bytes().to_vec(), "text/plain"),
    };
    if let Some(c) = e.set_cookie {
        r = r.insert_header("set-cookie", c);
    }
    r
}

fn fault_response(e: &Ep, f: Fault) -> ResponseTemplate {
    match f {
        Fault::Unauthorized => ResponseTemplate::new(401),
        Fault::Forbidden => ResponseTemplate::new(403).set_body_json(json!({"message": REASON, "statusCode": 403})),
        Fault::NotFound => ResponseTemplate::new(404),
        Fault::ServerError => ResponseTemplate::new(500).set_body_string("boom"),
        Fault::Oversized => ResponseTemplate::new(200).set_body_raw(vec![b' '; e.max + 1], "application/json"),
        Fault::Malformed if e.class == Class::Login => ResponseTemplate::new(200).set_body_string("Fails."),
        Fault::Malformed => ResponseTemplate::new(200).set_body_raw(b"{\"truncated\": ".to_vec(), "application/json"),
    }
}

async fn mount(server: &MockServer, c: &Case, fault: Option<(usize, Fault)>) {
    server.reset().await;
    let (auth_name, auth_value) = c.auth.expected();
    for (i, e) in c.eps.iter().enumerate() {
        if let Some((j, f)) = fault.filter(|(j, _)| *j == i) {
            Mock::given(method(e.method))
                .and(path(e.path.as_str()))
                .respond_with(fault_response(e, f))
                .named(format!("{} fault {j}", e.path))
                .mount(server)
                .await;
            continue;
        }
        let mut m = Mock::given(method(e.method)).and(path(e.path.as_str()));
        for (k, v) in e.query.iter().filter(|(_, v)| v != "*") {
            m = m.and(query_param(*k, v.as_str()));
        }
        if !e.no_auth {
            m = m.and(header(auth_name, auth_value.as_str()));
        }
        if let Some(b) = e.body_has {
            m = m.and(body_string_contains(b));
        }
        let mut m = m.respond_with(happy_response(e)).named(format!("{} {}", e.method, e.path));
        if fault.is_none() && !e.fixed {
            m = m.expect(1..);
        }
        m.mount(server).await;
    }
}

async fn call(server: &MockServer, c: &Case) -> Result<Outcome, AdapterError> {
    let spec = spec(server, c);
    let client = client();
    match c.op {
        Op::Poll => {
            let mut st = c.state.clone();
            adapters::poll(&client, &spec, &mut st).await.map(|r| Outcome::Poll(Box::new(r)))
        }
        Op::Health => adapters::health(&client, &spec).await.map(Outcome::Health),
        Op::Metadata => adapters::metadata(&client, &spec).await.map(|m| Outcome::Meta(Box::new(m))),
        Op::News(sections) => adapters::newsletter(&client, &spec, &job(sections)).await.map(Outcome::News),
    }
}

/// Every request must hit a listed endpoint with the exact query, the right
/// method and the app's auth style; the key never travels in the URL.
async fn verify_requests(server: &MockServer, c: &Case) {
    let (auth_name, auth_value) = c.auth.expected();
    let reqs = server.received_requests().await.expect("recording enabled");
    for r in &reqs {
        let url = r.url.as_str();
        let e = c
            .eps
            .iter()
            .find(|e| e.method == r.method.as_str() && e.path == r.url.path())
            .unwrap_or_else(|| panic!("{}: unexpected request {} {url}", c.name, r.method));
        let got: BTreeMap<String, String> = r.url.query_pairs().into_owned().collect();
        let keys: Vec<&str> = got.keys().map(String::as_str).collect();
        let mut want: Vec<&str> = e.query.iter().map(|(k, _)| *k).collect();
        want.sort_unstable();
        assert_eq!(keys, want, "{}: query keys of {url}", c.name);
        for (k, v) in &e.query {
            assert!(v == "*" || got.get(*k) == Some(v), "{}: {k}={v} expected in {url}", c.name);
        }
        assert!(!url.contains(KEY), "{}: key leaked into {url}", c.name);
        let header_of = |n: &str| r.headers.get(n).and_then(|v| v.to_str().ok()).map(str::to_owned);
        if !e.no_auth {
            assert_eq!(header_of(auth_name).as_deref(), Some(auth_value.as_str()), "{}: auth on {url}", c.name);
        }
        let other = if auth_name == "authorization" { "x-api-key" } else { "authorization" };
        assert!(header_of(other).is_none() || c.auth == Auth::Cookie, "{}: stray {other} on {url}", c.name);
        if e.method == "POST" {
            assert!(e.body_has.is_some(), "{}: POST must be a documented read-safe call", c.name);
        }
    }
}

async fn run_case(server: &MockServer, c: &Case) {
    mount(server, c, None).await;
    let out = call(server, c).await.unwrap_or_else(|e| panic!("{}: happy run failed: {e}", c.name));
    (c.check)(&out);
    verify_requests(server, c).await;
    server.verify().await;

    for (i, e) in c.eps.iter().enumerate().filter(|(_, e)| !e.fixed) {
        for f in FAULTS {
            mount(server, c, Some((i, f))).await;
            let got = call(server, c).await;
            let want = expected(e.class, f);
            let ctx = format!("{}: {} {} with {f:?} ({:?})", c.name, e.method, e.path, e.class);
            match (&want, &got) {
                (Exp::Ok, Ok(_)) => {}
                (Exp::Warn, Ok(o)) => {
                    let w = o.warnings();
                    assert!(w.iter().any(|h| h.message.contains("test_perm")), "{ctx}: no permission warning in {w:?}");
                }
                (Exp::Unauthorized, Err(AdapterError::Unauthorized)) => {}
                (Exp::Forbidden, Err(AdapterError::Forbidden(r))) => {
                    assert_eq!(r.as_deref(), Some(REASON), "{ctx}: forbidden reason");
                }
                (Exp::Status(s), Err(AdapterError::Status(g))) if s == g => {}
                (Exp::Malformed, Err(AdapterError::Malformed(_))) => {}
                _ => panic!("{ctx}: expected {want:?}, got {:?}", got.as_ref().map(|_| "Ok")),
            }
        }
    }
}

async fn run_app(app: AppKind) {
    let cases: Vec<Case> = cases().into_iter().filter(|c| c.app == app).collect();
    assert!(!cases.is_empty(), "no cases for {app:?}");
    let server = MockServer::start().await;
    for c in &cases {
        run_case(&server, c).await;
    }
}

// ---- cases --------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq)]
enum Flavor {
    Episode,
    Movie,
    Music,
    Indexer,
}

fn include(f: Flavor) -> &'static [(&'static str, &'static str)] {
    match f {
        Flavor::Episode => &[("includeSeries", "true"), ("includeEpisode", "true")],
        Flavor::Movie => &[("includeMovie", "true")],
        Flavor::Music => &[("includeArtist", "true"), ("includeAlbum", "true")],
        Flavor::Indexer => &[],
    }
}

/// One record carrying the media of every flavor (each flavor reads its own keys).
fn servarr_record(event: &str, extra: Value) -> Value {
    let mut v = json!({
        "id": 1, "eventType": event, "date": "2030-01-02T00:00:00Z", "downloadId": "DL1",
        "sourceTitle": "Release.Name", "quality": {"quality": {"name": "WEBDL-1080p"}}, "data": {"indexer": "NZBgeek"},
        "seriesId": 7, "episodeId": 70, "series": {"id": 7, "title": "Show"},
        "episode": {"seasonNumber": 1, "episodeNumber": 2, "title": "Ep"},
        "movieId": 42, "movie": {"id": 42, "title": "Film", "year": 2024},
        "albumId": 5, "artist": {"artistName": "Band"}, "album": {"id": 5, "title": "Record"}
    });
    if let (Some(o), Some(x)) = (v.as_object_mut(), extra.as_object()) {
        o.extend(x.clone());
    }
    v
}

fn servarr_cases(app: AppKind, api: &str, f: Flavor) -> Vec<Case> {
    let p = |rest: &str| format!("{api}{rest}");
    let name = app.slug();
    let mut poll = vec![
        ep(p("/system/status"), json!({"appName": app.display_name(), "version": "9.9.9"})),
        ep(
            p("/health"),
            json!([{"source": "IndexerStatusCheck", "type": "warning", "message": "Indexers unavailable",
                    "wikiUrl": "https://wiki.servarr.com/x"}]),
        ),
    ];
    if f == Flavor::Indexer {
        poll.push(ep(p("/indexerstatus"), json!([{"indexerId": 3, "disabledTill": "2999-01-01T00:00:00Z"}])));
        poll.push(ep(p("/indexer"), json!([{"id": 3, "name": "LinuxTracker"}])));
    } else {
        let mut q = vec![("date", "2030-01-01T00:00:00Z")];
        q.extend_from_slice(include(f));
        poll.push(ep(p("/history/since"), json!([servarr_record("grabbed", json!({}))])).q(&q));
        let mut q = vec![("page", "1"), ("pageSize", "200")];
        q.extend_from_slice(include(f));
        let queued = servarr_record(
            "queue",
            json!({"downloadId": "Q1", "status": "downloading", "trackedDownloadStatus": "warning",
                   "trackedDownloadState": "importPending"}),
        );
        poll.push(ep(p("/queue"), json!({"page": 1, "records": [queued]})).q(&q));
    }
    let poll = case(&format!("{name}_poll"), app, Op::Poll, poll, move |o| {
        let r = o.poll();
        assert_eq!(r.status.app_version.as_deref(), Some("9.9.9"));
        let kinds = o.kinds();
        assert!(kinds.contains(&EventKind::HealthIssue), "{kinds:?}");
        if f == Flavor::Indexer {
            let down = r.events.iter().find(|e| e.kind == EventKind::IndexerDown).expect("indexer down");
            assert_eq!(down.title, "LinuxTracker is unavailable");
        } else {
            let grab = r.events.iter().find(|e| e.kind == EventKind::Grab).expect("grab");
            assert!(grab.dedup_key.ends_with(":grab:DL1"), "{}", grab.dedup_key);
            assert_eq!(grab.fields.get("quality"), Some(&json!("WEBDL-1080p")));
            assert!(kinds.contains(&EventKind::QueueStalled), "{kinds:?}");
        }
    })
    .state(primed(&[("queue_warn", json!({"Q1": 1}))]));

    let health = case(
        &format!("{name}_health"),
        app,
        Op::Health,
        vec![
            ep(p("/system/status"), json!({"version": "9.9.9"})),
            ep(p("/health"), json!([{"source": "IndexerStatusCheck", "type": "warning", "message": "Indexers down"}])),
            ep(p("/diskspace"), json!([{"path": "/data/media", "freeSpace": 1, "totalSpace": 4_i64 << 40}]))
                .class(Class::Soft),
            ep(p("/update"), json!([{"version": "10.0", "latest": true, "installed": false}])).class(Class::Soft),
            ep(
                p("/system/task"),
                json!([{"name": "RSS Sync", "interval": 15, "nextExecution": "2020-01-01T00:00:00Z"}]),
            )
            .class(Class::Soft),
        ],
        |o| {
            assert_eq!(o.sources(), vec!["IndexerStatusCheck", "nw.disk_space", "nw.update", "nw.tasks"]);
            assert_eq!(o.health()[2].message, "Update available: 10.0");
        },
    );

    let mut meta = vec![
        ep(p("/system/status"), json!({"appName": app.display_name(), "version": "9.9.9", "instanceName": "Main"})),
        ep(p("/tag"), json!([{"id": 1, "label": "4k"}])).class(Class::Soft),
        ep(p("/indexer"), json!([{"id": 3, "name": "NZBgeek", "fields": [{"name": "apiKey", "value": "SECRET"}]}]))
            .class(Class::Soft),
    ];
    if f == Flavor::Indexer {
        meta.push(ep(p("/applications"), json!([{"name": "Sonarr"}])).class(Class::Soft));
    } else {
        meta.push(ep(p("/qualityprofile"), json!([{"id": 7, "name": "HD-1080p"}])).class(Class::Soft));
        meta.push(ep(p("/downloadclient"), json!([{"name": "SABnzbd"}])).class(Class::Soft));
    }
    let meta = case(&format!("{name}_metadata"), app, Op::Metadata, meta, move |o| {
        let m = o.meta();
        assert_eq!((m.version.as_deref(), m.instance_name.as_deref()), (Some("9.9.9"), Some("Main")));
        assert_eq!(m.tags, vec!["4k"]);
        assert_eq!(m.tag_ids.get("1").map(String::as_str), Some("4k"));
        assert_eq!(m.indexers, vec!["NZBgeek"]);
        assert!(!serde_json::to_string(m).expect("json").contains("SECRET"));
        if f == Flavor::Indexer {
            assert_eq!(m.applications, vec!["Sonarr"]);
        } else {
            assert_eq!(m.quality_profiles, vec!["HD-1080p"]);
            assert_eq!(m.download_clients, vec!["SABnzbd"]);
        }
    });
    vec![poll, health, meta]
}

fn fixture(name: &str) -> Value {
    let path = format!("{}/tests/fixtures/{name}", env!("CARGO_MANIFEST_DIR"));
    serde_json::from_str(&std::fs::read_to_string(&path).expect("fixture")).expect("json")
}

const SINCE: &str = "2025-03-01T00:00:00Z";
const START: &str = "2025-03-08T00:00:00Z";
const END: &str = "2025-03-15T00:00:00Z";

fn newsletter_servarr_cases() -> Vec<Case> {
    use NewsletterSection::*;
    vec![
        case(
            "sonarr_news_episodes",
            AppKind::Sonarr,
            Op::News(&[NewEpisodes]),
            vec![ep("/api/v3/history/since", fixture("newsletter_sonarr_history.json")).large().q(&[
                ("date", SINCE),
                ("eventType", "downloadFolderImported"),
                ("includeSeries", "true"),
                ("includeEpisode", "true"),
            ])],
            |o| assert_eq!(o.titles(0), vec!["Local Show", "Severance"]),
        ),
        case(
            "sonarr_news_series",
            AppKind::Sonarr,
            Op::News(&[NewSeries]),
            vec![ep(
                "/api/v3/series",
                json!([{"title": "New", "added": "2025-03-02T00:00:00Z", "statistics": {"seasonCount": 2}},
                       {"title": "Old", "added": "2024-01-01T00:00:00Z"}]),
            )
            .large()],
            |o| {
                assert_eq!(o.titles(0), vec!["New"]);
                assert_eq!(o.news()[0].items[0].subtitle.as_deref(), Some("2 seasons"));
            },
        ),
        case(
            "sonarr_news_calendar",
            AppKind::Sonarr,
            Op::News(&[ComingSoon]),
            vec![ep(
                "/api/v3/calendar",
                json!([{"seasonNumber": 1, "episodeNumber": 2, "title": "Later", "airDateUtc": "2025-03-12T01:00:00Z",
                        "series": {"title": "B"}}]),
            )
            .large()
            .q(&[("start", START), ("end", END), ("includeSeries", "true")])],
            |o| assert_eq!(o.news()[0].items[0].subtitle.as_deref(), Some("S01E02 · Later")),
        ),
        case(
            "radarr_news_movies",
            AppKind::Radarr,
            Op::News(&[NewMovies]),
            vec![
                ep("/api/v3/history/since", fixture("newsletter_radarr_history.json")).large().q(&[
                    ("date", SINCE),
                    ("eventType", "downloadFolderImported"),
                    ("includeMovie", "true"),
                ]),
                // Older Radarr ignores `includeMovie`: the missing movie is fetched by id.
                ep("/api/v3/movie/43", json!({"title": "Fetched", "tmdbId": 99})).class(Class::Lenient),
            ],
            |o| {
                assert_eq!(o.news()[0].total, 2);
                assert!(o.titles(0).contains(&"Fetched".to_owned()), "{:?}", o.titles(0));
            },
        ),
        case(
            "radarr_news_calendar",
            AppKind::Radarr,
            Op::News(&[ComingSoon]),
            vec![ep(
                "/api/v3/calendar",
                json!([{"title": "Soon", "inCinemas": "2025-01-01T00:00:00Z", "digitalRelease": "2025-03-10T00:00:00Z"}]),
            )
            .large()
            .q(&[("start", START), ("end", END)])],
            |o| assert_eq!(o.news()[0].items[0].subtitle.as_deref(), Some("Digital release")),
        ),
        case(
            "lidarr_news_albums",
            AppKind::Lidarr,
            Op::News(&[NewAlbums]),
            vec![ep("/api/v1/history/since", fixture("newsletter_lidarr_history.json")).large().q(&[
                ("date", SINCE),
                ("eventType", "downloadImported"),
                ("includeAlbum", "true"),
                ("includeArtist", "true"),
            ])],
            |o| assert_eq!(o.news()[0].items[0].subtitle.as_deref(), Some("Billie Eilish · Album · 10 tracks")),
        ),
        case(
            "lidarr_news_artists",
            AppKind::Lidarr,
            Op::News(&[NewArtists]),
            vec![ep(
                "/api/v1/artist",
                json!([{"artistName": "New", "foreignArtistId": "abc-123", "added": "2025-03-03T00:00:00Z"}]),
            )
            .large()],
            |o| assert_eq!(o.news()[0].items[0].link.as_deref(), Some("https://musicbrainz.org/artist/abc-123")),
        ),
        case(
            "lidarr_news_calendar",
            AppKind::Lidarr,
            Op::News(&[ComingSoon]),
            vec![ep(
                "/api/v1/calendar",
                json!([{"title": "Upcoming", "releaseDate": "2025-03-10T00:00:00Z", "artist": {"artistName": "Band"}}]),
            )
            .large()
            .q(&[("start", START), ("end", END), ("includeArtist", "true")])],
            |o| assert_eq!(o.titles(0), vec!["Upcoming"]),
        ),
    ]
}

fn book_requests() -> Value {
    json!([
        {"id": 1, "status": "available", "title": "Dune", "author": "Frank Herbert", "completedAt": "2025-03-02T00:00:00Z"},
        {"id": 2, "status": "pending", "title": "Pending", "updatedAt": "2025-03-02T00:00:00Z"}
    ])
}

fn request_cases(app: AppKind, name: &str, probe: Ep, requests: &str) -> Vec<Case> {
    use NewsletterSection::*;
    let probe_version = |o: &Outcome| assert_eq!(o.poll().status.app_version.as_deref(), Some("1.2.3"));
    let mut out = vec![
        case(
            &format!("{name}_poll"),
            app,
            Op::Poll,
            vec![probe.clone(), ep(requests, book_requests()).class(Class::Optional)],
            move |o| {
                probe_version(o);
                assert_eq!(o.kinds(), vec![EventKind::RequestAvailable, EventKind::RequestCreated]);
                let ev = &o.poll().events[0];
                assert_eq!((ev.title.as_str(), ev.fields.get("author")), ("Dune", Some(&json!("Frank Herbert"))));
            },
        )
        .state(primed(&[("requests", json!({}))])),
        case(
            &format!("{name}_health"),
            app,
            Op::Health,
            vec![probe.clone(), ep(requests, book_requests()).class(Class::Probe)],
            |o| assert!(o.health().is_empty()),
        ),
        case(
            &format!("{name}_news_fulfilled"),
            app,
            Op::News(&[RequestsFulfilled]),
            vec![ep(requests, book_requests())],
            |o| {
                assert_eq!(o.titles(0), vec!["Dune"]);
                assert_eq!(o.news()[0].items[0].subtitle.as_deref(), Some("by Frank Herbert"));
            },
        ),
    ];
    if app == AppKind::BookOrbit {
        out.push(case(
            "bookorbit_news_books",
            app,
            Op::News(&[NewBooks]),
            vec![
                ep("/api/v1/books", json!([{"title": "Book A", "addedAt": "2025-03-02T00:00:00Z"}]))
                    .large()
                    .class(Class::FallbackBad),
                ep(requests, book_requests()).fixed(),
            ],
            |o| assert_eq!(o.titles(0), vec!["Book A"]),
        ));
        out.push(case(
            "bookorbit_news_books_fallback",
            app,
            Op::News(&[NewBooks]),
            vec![ep("/api/v1/books", json!({})).status(404).fixed(), ep(requests, book_requests())],
            |o| assert_eq!(o.titles(0), vec!["Dune"], "older BookOrbit falls back to fulfilled requests"),
        ));
    } else {
        out.push(case(
            "shelfmark_news_books",
            app,
            Op::News(&[NewBooks]),
            vec![ep("/api/status", json!({"done": {"a": {"title": "Fresh", "completed_at": 1741000000}}}))],
            |o| assert_eq!(o.titles(0), vec!["Fresh"]),
        ));
        out.push(case(
            "shelfmark_news_books_fallback",
            app,
            Op::News(&[NewBooks]),
            vec![ep("/api/status", json!({"done": {}})), ep(requests, book_requests())],
            |o| assert_eq!(o.titles(0), vec!["Dune"], "empty status falls back to fulfilled requests"),
        ));
    }
    out
}

fn abs_cases() -> Vec<Case> {
    use NewsletterSection::*;
    let app = AppKind::Audiobookshelf;
    let libs = json!({"libraries": [
        {"id": "lib1", "name": "Audiobooks", "mediaType": "book"},
        {"id": "pod1", "name": "Podcasts", "mediaType": "podcast"}
    ]});
    let news_items = || {
        ep("/api/libraries/lib1/items", fixture("newsletter_abs_items.json")).q(&[
            ("sort", "addedAt"),
            ("desc", "1"),
            ("limit", "100"),
            ("page", "0"),
        ])
    };
    vec![
        case(
            "abs_poll",
            app,
            Op::Poll,
            vec![
                ep("/status", json!({"serverVersion": "2.9.0"})).class(Class::Lenient),
                ep("/api/libraries", libs.clone()),
                ep(
                    "/api/libraries/lib1/items",
                    json!({"results": [{"id": "li_1", "addedAt": 1741000000000_i64,
                                        "media": {"metadata": {"title": "Dune", "authorName": "Frank Herbert"}}}]}),
                )
                .q(&[("sort", "addedAt"), ("desc", "1"), ("limit", "25")]),
            ],
            |o| {
                assert_eq!(o.poll().status.app_version.as_deref(), Some("2.9.0"));
                assert_eq!(o.kinds(), vec![EventKind::BookAdded]);
                assert_eq!(o.poll().events[0].summary, "Added to Audiobooks — by Frank Herbert");
            },
        )
        .state(primed(&[("abs_added", json!({"lib1": 0}))])),
        case(
            "abs_health",
            app,
            Op::Health,
            vec![ep("/ping", json!({"success": true})), ep("/api/libraries", json!({"libraries": []})).class(Class::Soft)],
            |o| assert_eq!(o.sources(), vec!["nw.libraries"]),
        ),
        case(
            "abs_metadata",
            app,
            Op::Metadata,
            vec![
                ep("/status", json!({"serverVersion": "2.9.0"})).class(Class::Soft),
                ep("/api/libraries", libs.clone()),
                ep("/api/libraries/lib1/filterdata", json!({"genres": ["Fantasy"], "tags": ["fav"]})).class(Class::Soft),
                ep("/api/libraries/pod1/filterdata", json!({"genres": [{"name": "Comedy"}]})).class(Class::Soft),
            ],
            |o| {
                let m = o.meta();
                assert_eq!(m.version.as_deref(), Some("2.9.0"));
                assert_eq!(m.libraries, vec!["Audiobooks", "Podcasts"]);
                assert_eq!((m.genres.clone(), m.tags.clone()), (vec!["Comedy".into(), "Fantasy".into()], vec!["fav".into()]));
            },
        ),
        case("abs_news_books", app, Op::News(&[NewBooks]), vec![ep("/api/libraries", libs.clone()), news_items()], |o| {
            assert_eq!(o.titles(0), vec!["The Hobbit"])
        }),
        case(
            "abs_news_audiobooks",
            app,
            Op::News(&[NewAudiobooks]),
            vec![ep("/api/libraries", libs.clone()), news_items()],
            |o| assert_eq!(o.news()[0].items[0].subtitle.as_deref(), Some("by Andy Weir · narrated by Ray Porter")),
        ),
        case(
            "abs_news_podcasts",
            app,
            Op::News(&[NewPodcastEpisodes]),
            vec![
                ep("/api/libraries", libs),
                ep(
                    "/api/libraries/pod1/recent-episodes",
                    json!({"episodes": [
                        {"libraryItemId": "p1", "title": "Ep 1", "publishedAt": 1741000000000_i64, "podcast": {"metadata": {"title": "Pod"}}},
                        {"libraryItemId": "p1", "title": "Ep 2", "publishedAt": 1741100000000_i64, "podcast": {"metadata": {"title": "Pod"}}}
                    ]}),
                )
                .q(&[("limit", "100"), ("page", "0")]),
            ],
            |o| {
                assert_eq!(o.titles(0), vec!["Pod"]);
                assert_eq!(o.news()[0].items[0].subtitle.as_deref(), Some("2 new episodes"));
            },
        ),
    ]
}

fn qbit_cases() -> Vec<Case> {
    let app = AppKind::Qbittorrent;
    let torrents = || {
        ep(
            "/api/v2/torrents/info",
            json!([{"hash": "ABCDEF", "name": "Ubuntu", "state": "uploading", "progress": 1.0, "size": 1000}]),
        )
        .q(&[("sort", "added_on"), ("reverse", "true"), ("limit", "500")])
    };
    let check_poll = |o: &Outcome| {
        assert_eq!(o.poll().status.app_version.as_deref(), Some("v5.1.0"));
        assert_eq!(o.kinds(), vec![EventKind::DownloadAdded, EventKind::DownloadCompleted]);
        assert!(o.poll().events[0].dedup_key.ends_with(":download_added:abcdef"));
    };
    let login = Ep {
        body: Body::Text("Ok."),
        class: Class::Login,
        max: TINY,
        no_auth: true,
        set_cookie: Some("SID=abc123; HttpOnly; path=/"),
        ..ep("/api/v2/auth/login", Value::Null).post("username=admin&password=secret")
    };
    vec![
        case("qbit_poll", app, Op::Poll, vec![text_ep("/api/v2/app/version", "v5.1.0"), torrents()], check_poll),
        case(
            "qbit_poll_login",
            app,
            Op::Poll,
            vec![login, text_ep("/api/v2/app/version", "v5.1.0"), torrents()],
            check_poll,
        )
        .auth(Auth::Cookie),
        case(
            "qbit_health",
            app,
            Op::Health,
            vec![
                ep("/api/v2/transfer/info", json!({"connection_status": "connected"})),
                ep("/api/v2/sync/maindata", json!({"server_state": {"free_space_on_disk": 100_i64 << 30}}))
                    .q(&[("rid", "0")])
                    .large()
                    .class(Class::Lenient),
            ],
            |o| {
                assert_eq!(o.sources(), vec!["connection", "disk_space"]);
                assert_eq!(o.health()[1].message, "100.0 GiB free in the download folder");
            },
        ),
        case(
            "qbit_metadata",
            app,
            Op::Metadata,
            vec![
                text_ep("/api/v2/app/version", "v5.1.0"),
                ep("/api/v2/torrents/categories", json!({"movies": {"name": "movies", "savePath": "/x"}}))
                    .class(Class::Soft),
                ep("/api/v2/torrents/tags", json!(["seed"])).class(Class::Soft),
            ],
            |o| {
                let m = o.meta();
                assert_eq!(
                    (m.version.as_deref(), m.categories.clone(), m.tags.clone()),
                    (Some("v5.1.0"), vec!["movies".into()], vec!["seed".into()])
                );
            },
        ),
    ]
}

fn jd_cases() -> Vec<Case> {
    let app = AppKind::Jdownloader;
    let version = || ep("/jd/version", json!({"data": 48632})).max(SMALL).class(Class::Fallback404);
    let core = || ep("/jd/getCoreRevision", json!({"data": 48000})).max(SMALL);
    let packages = || {
        ep(
            "/downloadsV2/queryPackages",
            json!({"data": [{"uuid": 1, "name": "Pkg", "finished": true, "bytesTotal": 10, "bytesLoaded": 10, "status": "Finished", "childCount": 2}]}),
        )
        .post("\"maxResults\":500")
    };
    vec![
        case("jd_poll", app, Op::Poll, vec![version(), core().fixed(), packages()], |o| {
            assert_eq!(o.poll().status.app_version.as_deref(), Some("48632"));
            assert_eq!(o.kinds(), vec![EventKind::DownloadAdded, EventKind::DownloadCompleted]);
            assert_eq!(o.poll().events[0].fields.get("files"), Some(&json!(2)));
        }),
        case(
            "jd_poll_core_revision",
            app,
            Op::Poll,
            vec![ep("/jd/version", json!({})).status(404).fixed(), core(), packages().fixed()],
            |o| assert_eq!(o.poll().status.app_version.as_deref(), Some("48000"), "older JD: core revision"),
        ),
        case(
            "jd_health",
            app,
            Op::Health,
            vec![
                version(),
                core().fixed(),
                ep("/downloadcontroller/getCurrentState", json!({"data": "PAUSE"})).max(SMALL).class(Class::Soft),
                ep("/system/getSystemInfos", json!({"data": {"heapUsed": 95, "heapMax": 100}}))
                    .max(SMALL)
                    .class(Class::Soft),
            ],
            |o| assert_eq!(o.sources(), vec!["nw.download_state", "nw.memory"]),
        ),
    ]
}

fn cases() -> Vec<Case> {
    let mut out = Vec::new();
    for (app, api, f) in [
        (AppKind::Sonarr, "/api/v3", Flavor::Episode),
        (AppKind::WhisparrV2, "/api/v3", Flavor::Episode),
        (AppKind::Radarr, "/api/v3", Flavor::Movie),
        (AppKind::WhisparrEros, "/api/v3", Flavor::Movie),
        (AppKind::Lidarr, "/api/v1", Flavor::Music),
        (AppKind::Prowlarr, "/api/v1", Flavor::Indexer),
    ] {
        out.extend(servarr_cases(app, api, f));
    }
    out.extend(newsletter_servarr_cases());
    out.extend(request_cases(
        AppKind::BookOrbit,
        "bookorbit",
        ep("/api/v1/auth/me", json!({"id": 1, "version": "1.2.3"})),
        "/api/v1/book-requests",
    ));
    out.extend(request_cases(
        AppKind::Shelfmark,
        "shelfmark",
        ep("/api/status", json!({"version": "1.2.3"})),
        "/api/requests",
    ));
    out.extend(abs_cases());
    out.extend(qbit_cases());
    out.extend(jd_cases());

    let seerr_status =
        || ep("/api/v1/status", json!({"version": "2.1.0", "updateAvailable": true, "commitsBehind": 3}));
    let ombi_movie = json!([{"id": 1, "title": "Heat", "approved": true, "requestedUser": {"userName": "dan"}}]);
    let ombi_tv = json!([{"title": "Show", "childRequests": [{"id": 2, "available": true}]}]);
    let bazarr_health = || ep("/api/system/health", json!({"data": [{"object": "Sonarr", "issue": "Cannot connect"}]}));
    let unpackerr = || {
        ep(
            "/api/history",
            json!({"version": "0.14.5", "items": [{"name": "Release.Name", "path": "/downloads/Release.Name",
                                                  "status": "extracted", "app": "sonarr"}]}),
        )
    };
    let recyclarr =
        || ep("/api/v1/sync/jobs", json!({"jobs": [{"id": "j1", "status": "completed", "instance": "sonarr-main"}]}));
    let slskd_app = || {
        ep("/api/v0/application", json!({"version": {"full": "0.21.4", "isUpdateAvailable": true, "latest": "0.22.0"}}))
    };
    let ping = |extra: Value| {
        let mut v = json!({"service": "questarr", "version": "1.4.0"});
        if let (Some(o), Some(x)) = (v.as_object_mut(), extra.as_object()) {
            o.extend(x.clone());
        }
        ep("/api/integration/ping", v).max(SMALL)
    };
    let games = json!({"games": [
        {"id": "1", "title": "Hades II", "status": "wanted", "addedAt": "2025-03-02T10:00:00Z",
         "releaseDate": "2025-03-12", "genres": ["Action"]},
        {"id": "2", "title": "Released", "status": "wanted", "addedAt": "2024-01-01T00:00:00Z",
         "releaseDate": "2025-03-04", "releaseStatus": "released", "genres": ["RPG"]}
    ], "count": 2});

    out.extend([
        case(
            "seerr_poll",
            AppKind::Seerr,
            Op::Poll,
            vec![
                seerr_status(),
                ep(
                    "/api/v1/request",
                    json!({"results": [{"id": 31, "status": 2, "type": "movie",
                                        "media": {"title": "Dune", "status": 3}, "requestedBy": {"username": "alice"}}]}),
                )
                .q(&[("take", "50"), ("sort", "modified")]),
            ],
            |o| {
                assert_eq!(o.poll().status.app_version.as_deref(), Some("2.1.0"));
                assert_eq!(o.kinds(), vec![EventKind::RequestApproved]);
                let ev = &o.poll().events[0];
                assert_eq!((ev.title.as_str(), ev.fields.get("request_user")), ("Dune", Some(&json!("alice"))));
            },
        ),
        case("seerr_health", AppKind::Seerr, Op::Health, vec![seerr_status()], |o| {
            assert_eq!(o.health()[0].message, "Update available (3 commits behind)")
        }),
        case(
            "seerr_metadata",
            AppKind::Seerr,
            Op::Metadata,
            vec![
                seerr_status(),
                ep("/api/v1/genres/movie", json!([{"id": 28, "name": "Action"}])).class(Class::Soft),
                ep("/api/v1/genres/tv", json!([{"id": 18, "name": "Drama"}])).class(Class::Soft),
            ],
            |o| {
                assert_eq!(o.meta().version.as_deref(), Some("2.1.0"));
                assert_eq!(o.meta().genres, vec!["Action", "Drama"]);
            },
        ),
        case(
            "ombi_poll",
            AppKind::Ombi,
            Op::Poll,
            vec![ep("/api/v1/Request/movie", ombi_movie), ep("/api/v1/Request/tv", ombi_tv)],
            |o| {
                assert_eq!(o.kinds(), vec![EventKind::RequestApproved, EventKind::RequestAvailable]);
                let keys: Vec<_> = o.poll().events.iter().map(|e| e.dedup_key.rsplit_once(":ombi:").map(|k| k.1.to_owned())).collect();
                assert_eq!(
                    keys,
                    vec![Some("request:movie:1:request_approved".into()), Some("request:tv:2:request_available".into())]
                );
            },
        ),
        case("ombi_health", AppKind::Ombi, Op::Health, vec![ep("/api/v1/Status", json!({"version": "4.0"}))], |o| {
            assert!(o.health().is_empty())
        }),
        case(
            "bazarr_poll",
            AppKind::Bazarr,
            Op::Poll,
            vec![
                ep("/api/system/status", json!({"data": {"bazarr_version": "1.4.0"}})),
                bazarr_health(),
                ep(
                    "/api/episodes/history",
                    json!({"data": [{"id": 1, "action": 1, "sonarrEpisodeId": 5, "seriesTitle": "Show",
                                     "episode_number": "1x02", "language": {"code2": "en", "name": "English"}}]}),
                )
                .q(&[("start", "0"), ("length", "50")]),
                ep(
                    "/api/movies/history",
                    json!({"data": [{"id": 2, "action": 3, "radarrId": 9, "title": "Film",
                                     "language": {"code2": "de", "name": "German"}}]}),
                )
                .q(&[("start", "0"), ("length", "50")]),
            ],
            |o| {
                assert_eq!(o.poll().status.app_version.as_deref(), Some("1.4.0"));
                assert_eq!(
                    o.kinds(),
                    vec![EventKind::HealthIssue, EventKind::SubtitleDownloaded, EventKind::SubtitleDownloaded]
                );
                let titles: Vec<_> = o.poll().events.iter().map(|e| e.title.as_str()).collect();
                assert_eq!(titles[1..], ["Show 1x02", "Film"]);
                assert_eq!(o.poll().events[2].summary, "German subtitles downloaded");
            },
        ),
        case(
            "bazarr_health",
            AppKind::Bazarr,
            Op::Health,
            vec![bazarr_health(), ep("/api/badges", json!({"providers": 2})).class(Class::Soft)],
            |o| assert_eq!(o.sources(), vec!["Sonarr", "nw.providers"]),
        ),
        case(
            "bazarr_metadata",
            AppKind::Bazarr,
            Op::Metadata,
            vec![ep("/api/system/status", json!({"data": {"bazarr_version": "1.4.0"}}))],
            |o| assert_eq!(o.meta().version.as_deref(), Some("1.4.0")),
        ),
        case("unpackerr_poll", AppKind::Unpackerr, Op::Poll, vec![unpackerr()], |o| {
            assert_eq!(o.poll().status.app_version.as_deref(), Some("0.14.5"));
            assert_eq!(o.kinds(), vec![EventKind::ExtractionComplete]);
            let ev = serde_json::to_string(&o.poll().events[0]).expect("json");
            assert!(ev.contains("Release.Name") && !ev.contains("/downloads"), "{ev}");
        }),
        case("unpackerr_health", AppKind::Unpackerr, Op::Health, vec![unpackerr()], |o| assert!(o.health().is_empty())),
        case("recyclarr_poll", AppKind::Recyclarr, Op::Poll, vec![recyclarr()], |o| {
            assert_eq!(o.kinds(), vec![EventKind::SyncCompleted]);
            assert_eq!(o.poll().events[0].title, "Recyclarr sync: sonarr-main");
        }),
        case("recyclarr_health", AppKind::Recyclarr, Op::Health, vec![recyclarr()], |o| assert!(o.health().is_empty())),
        case(
            "slskd_poll",
            AppKind::Slskd,
            Op::Poll,
            vec![
                slskd_app(),
                ep(
                    "/api/v0/transfers/downloads",
                    json!([{"username": "u", "directories": [{"directory": "@@x\\Music\\Album",
                            "files": [{"filename": "a.flac", "state": "Completed, Succeeded", "size": 100}]}]}]),
                ),
            ],
            |o| {
                assert_eq!(o.poll().status.app_version.as_deref(), Some("0.21.4"));
                assert_eq!(o.kinds(), vec![EventKind::DownloadAdded, EventKind::DownloadCompleted]);
                assert_eq!(o.poll().events[0].title, "Album");
            },
        ),
        case(
            "slskd_health",
            AppKind::Slskd,
            Op::Health,
            vec![ep("/api/v0/server", json!({"isConnected": true, "isLoggedIn": true})), slskd_app().class(Class::Lenient)],
            |o| {
                let msgs: Vec<_> = o.health().iter().map(|c| c.message.as_str()).collect();
                assert_eq!(msgs, ["Connected to the Soulseek server", "Update available (0.22.0)"]);
            },
        ),
        case("slskd_metadata", AppKind::Slskd, Op::Metadata, vec![slskd_app()], |o| {
            assert_eq!(o.meta().version.as_deref(), Some("0.21.4"))
        }),
        case(
            "questarr_poll",
            AppKind::Questarr,
            Op::Poll,
            vec![
                ping(json!({})),
                ep("/api/integration/library", games.clone()).large().class(Class::ForbiddenEmpty),
            ],
            |o| {
                assert_eq!(o.poll().status.app_version.as_deref(), Some("1.4.0"));
                assert_eq!(o.kinds(), vec![EventKind::MediaAdded, EventKind::MediaAdded]);
                assert_eq!(o.poll().status.health[0].message, "Library: 2 games (2 wanted)");
            },
        ),
        case(
            "questarr_health",
            AppKind::Questarr,
            Op::Health,
            vec![
                ping(json!({"scope": "requests"})),
                ep("/api/ready", json!({"status": "ok", "checks": {"database": "ok", "igdb": {"status": "error"}}}))
                    .max(SMALL),
            ],
            |o| assert_eq!(o.sources(), vec!["api_key", "igdb"]),
        ),
        case(
            "questarr_metadata",
            AppKind::Questarr,
            Op::Metadata,
            vec![ep("/api/integration/library", games.clone()).class(Class::Soft)],
            |o| assert_eq!(o.meta().genres, vec!["Action", "RPG"]),
        ),
        case(
            "questarr_news",
            AppKind::Questarr,
            Op::News(&[NewsletterSection::NewGames, NewsletterSection::GamesReleased, NewsletterSection::ComingSoon]),
            vec![ep("/api/integration/library", games).large()],
            |o| {
                assert_eq!(o.titles(0), vec!["Hades II"]);
                assert_eq!(o.titles(1), vec!["Released"]);
                assert_eq!(o.titles(2), vec!["Hades II"]);
            },
        ),
    ]);
    out
}

// ---- per-app tests --------------------------------------------------------------

macro_rules! app_tests {
    ($($name:ident => $app:expr),* $(,)?) => {$(
        #[tokio::test]
        async fn $name() {
            run_app($app).await;
        }
    )*};
}

app_tests! {
    sonarr => AppKind::Sonarr,
    radarr => AppKind::Radarr,
    lidarr => AppKind::Lidarr,
    prowlarr => AppKind::Prowlarr,
    whisparr_v2 => AppKind::WhisparrV2,
    whisparr_eros => AppKind::WhisparrEros,
    seerr => AppKind::Seerr,
    ombi => AppKind::Ombi,
    bazarr => AppKind::Bazarr,
    unpackerr => AppKind::Unpackerr,
    recyclarr => AppKind::Recyclarr,
    bookorbit => AppKind::BookOrbit,
    shelfmark => AppKind::Shelfmark,
    audiobookshelf => AppKind::Audiobookshelf,
    qbittorrent => AppKind::Qbittorrent,
    slskd => AppKind::Slskd,
    jdownloader => AppKind::Jdownloader,
    questarr => AppKind::Questarr,
}

#[tokio::test]
async fn questarr_expired_key_maps_to_dedicated_error() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/api/integration/ping"))
        .respond_with(ResponseTemplate::new(401).set_body_json(json!({"code": "API_KEY_EXPIRED"})))
        .mount(&server)
        .await;
    let c = case("questarr_expired", AppKind::Questarr, Op::Poll, Vec::new(), |_| {});
    assert!(matches!(call(&server, &c).await, Err(AdapterError::ApiKeyExpired)));
}

// ---- coverage guard -------------------------------------------------------------

/// String literals in non-test source that look like upstream paths.
fn source_paths() -> Vec<(String, String)> {
    let root = format!("{}/src", env!("CARGO_MANIFEST_DIR"));
    let mut files = vec![std::path::PathBuf::from(&root)];
    let mut out = Vec::new();
    while let Some(p) = files.pop() {
        if p.is_dir() {
            files.extend(std::fs::read_dir(&p).expect("dir").map(|e| e.expect("entry").path()));
            continue;
        }
        if p.extension().and_then(|e| e.to_str()) != Some("rs") || p.ends_with("http.rs") {
            continue;
        }
        let src = std::fs::read_to_string(&p).expect("source");
        let code = src.split("#[cfg(test)]").next().unwrap_or_default();
        let file = p.file_name().and_then(|f| f.to_str()).unwrap_or_default().to_owned();
        // Per line, so an odd quote (char literal, raw string) cannot desync the rest of the file.
        for line in code.lines().map(|l| l.replace("'\"'", "")) {
            let mut lits = Vec::new();
            let mut cur: Option<String> = None;
            let mut chars = line.chars();
            while let Some(c) = chars.next() {
                match (&mut cur, c) {
                    (None, '"') => cur = Some(String::new()),
                    (Some(_), '"') => lits.extend(cur.take()),
                    (Some(l), '\\') => {
                        l.push('\\');
                        l.extend(chars.next());
                    }
                    (Some(l), c) => l.push(c),
                    (None, _) => {}
                }
            }
            for lit in lits {
                let pathish = (lit.starts_with('/') || lit.starts_with('{') && lit.contains("}/"))
                    && lit.len() > 2
                    && !lit.contains("//")
                    && lit.chars().all(|c| c.is_ascii_alphanumeric() || "/{}_-.".contains(c));
                if pathish {
                    out.push((file.clone(), lit));
                }
            }
        }
    }
    out
}

/// `*` (from `{...}` placeholders) matches one or more characters.
fn glob(pattern: &str, s: &str) -> bool {
    match pattern.split_once('*') {
        None => pattern == s,
        Some((head, tail)) => s.starts_with(head) && (head.len() + 1..=s.len()).any(|i| glob(tail, &s[i..])),
    }
}

fn placeholder_glob(lit: &str) -> String {
    let mut out = String::new();
    let mut depth = 0;
    for c in lit.chars() {
        match c {
            '{' => {
                if depth == 0 {
                    out.push('*');
                }
                depth += 1;
            }
            '}' => depth -= 1,
            _ if depth == 0 => out.push(c),
            _ => {}
        }
    }
    out
}

#[test]
fn every_source_endpoint_has_a_case() {
    let all = cases();
    let paths: Vec<&str> = all.iter().flat_map(|c| c.eps.iter().map(|e| e.path.as_str())).collect();
    let lits = source_paths();
    assert!(lits.len() > 90, "path scan found too little: {lits:?}");
    // Not requests: Servarr API prefixes and the newsletter's local-poster URL filter.
    let not_calls = ["/api/v1", "/api/v3", "/mediacover"];
    let mut missing = Vec::new();
    for (file, lit) in lits.iter().filter(|(_, l)| !not_calls.contains(&l.as_str())) {
        let g = placeholder_glob(lit);
        // Servarr metadata joins `{api}` and a relative path at runtime.
        let covered = paths
            .iter()
            .any(|p| glob(&g, p) || (file == "metadata.rs" && !g.starts_with('*') && glob(&format!("/api/v*{g}"), p)));
        if !covered {
            missing.push(format!("{file}: {lit}"));
        }
    }
    assert!(missing.is_empty(), "upstream endpoints without a wiremock case:\n{}", missing.join("\n"));
}

#[test]
fn every_app_and_operation_has_cases() {
    let all = cases();
    let has = |app: AppKind, op: &dyn Fn(Op) -> bool| all.iter().any(|c| c.app == app && op(c.op));
    for app in AppKind::ALL {
        let caps = adapters::capabilities(app);
        if caps.poll {
            assert!(has(app, &|o| o == Op::Poll), "{app:?}: poll");
            assert!(has(app, &|o| o == Op::Health), "{app:?}: health");
        }
        for s in NewsletterSection::for_app(app) {
            assert!(has(app, &|o| matches!(o, Op::News(ss) if ss.contains(s))), "{app:?}: newsletter {s:?}");
        }
    }
    // Apps whose metadata makes upstream calls.
    for app in [
        AppKind::Sonarr,
        AppKind::Radarr,
        AppKind::Lidarr,
        AppKind::Prowlarr,
        AppKind::WhisparrV2,
        AppKind::WhisparrEros,
        AppKind::Qbittorrent,
        AppKind::Audiobookshelf,
        AppKind::Seerr,
        AppKind::Bazarr,
        AppKind::Slskd,
        AppKind::Questarr,
    ] {
        assert!(has(app, &|o| o == Op::Metadata), "{app:?}: metadata");
    }
    let mut names: Vec<&str> = all.iter().map(|c| c.name.as_str()).collect();
    names.sort_unstable();
    names.dedup();
    assert_eq!(names.len(), all.len(), "case names must be unique");
}

#[tokio::test]
async fn metadata_without_upstream_calls() {
    // Apps whose metadata is static must not touch the upstream at all.
    let server = MockServer::start().await;
    for app in [
        AppKind::Ombi,
        AppKind::Unpackerr,
        AppKind::Recyclarr,
        AppKind::BookOrbit,
        AppKind::Shelfmark,
        AppKind::Jdownloader,
    ] {
        let c = case("static_meta", app, Op::Metadata, Vec::new(), |_| {});
        let m = call(&server, &c).await.unwrap_or_else(|e| panic!("{app:?}: {e}"));
        assert_eq!(m.meta().app_name.as_deref(), Some(app.display_name()));
    }
    assert!(server.received_requests().await.expect("recording").is_empty());
}
