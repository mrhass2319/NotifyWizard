//! Router-level integration tests (in-memory store backend).

use axum::body::{to_bytes, Body};
use axum::http::{header, Request, StatusCode};
use axum::Router;
use shared_types::protocol::{EnrollRequest, EventBatch, EventBatchResponse, ENROLL_PATH, EVENTS_PATH};
use shared_types::{AppKind, EventKind, NormalizedEvent, Origin, Severity};
use tower::ServiceExt;

use crate::auth::{self, PasswordCfg};
use crate::config::Config;
use crate::models::*;
use crate::repo::{self, Repo, WorkspaceId};
use crate::state::AppState;
use crate::util;

pub(crate) const ORIGIN: &str = "https://hub.test";

pub(crate) struct Fx {
    pub(crate) state: AppState,
    pub(crate) app: Router,
}

pub(crate) struct UserFx {
    pub(crate) ws: WorkspaceId,
    pub(crate) cookie: String,
    pub(crate) csrf: String,
}

pub(crate) fn fx() -> Fx {
    fx_with(Repo::in_memory())
}

pub(crate) fn fx_with(repo: Repo) -> Fx {
    let state = AppState::new(Config::for_tests(), repo, PasswordCfg::TESTING, None).expect("state");
    let app = super::router(state.clone());
    Fx { state, app }
}

impl Fx {
    pub(crate) async fn workspace(&self, name: &str) -> WorkspaceId {
        let id = util::new_id();
        let w = Workspace { id: id.clone(), name: name.into(), created_at: util::now() };
        self.state.repo.put(repo::WORKSPACES, &id, &w).await.expect("ws");
        self.state.repo.put_settings(&WorkspaceId::authorized(&id), &Settings::default()).await.expect("settings");
        WorkspaceId::authorized(id)
    }

    pub(crate) async fn user_in(&self, ws: &WorkspaceId, role: Role) -> UserFx {
        let uid = util::new_id();
        let user = User {
            id: uid.clone(),
            email: format!("{uid}@example.test"),
            display_name: "Tester".into(),
            password_hash: None,
            totp_secret: None,
            oidc_subject: None,
            disabled: false,
            created_at: util::now(),
        };
        self.state.repo.create_user(&user).await.expect("user");
        self.state
            .repo
            .put_membership(&Membership { user_id: uid.clone(), workspace_id: ws.as_str().into(), role })
            .await
            .expect("membership");
        let token = util::random_token();
        let s = auth::new_session(&uid, ws.as_str(), util::now());
        self.state.repo.put_session(&token, &s).await.expect("session");
        UserFx {
            ws: ws.clone(),
            cookie: format!("{}={token}", self.state.cookies.name(auth::SESSION_COOKIE)),
            csrf: s.csrf_token,
        }
    }

    pub(crate) async fn admin(&self) -> UserFx {
        let ws = self.workspace("Home").await;
        self.user_in(&ws, Role::Admin).await
    }

    pub(crate) async fn send(&self, req: Request<Body>) -> (StatusCode, axum::http::HeaderMap, String) {
        let res = self.app.clone().oneshot(req).await.expect("response");
        let status = res.status();
        let headers = res.headers().clone();
        let body = to_bytes(res.into_body(), 4 << 20).await.expect("body");
        (status, headers, String::from_utf8_lossy(&body).into_owned())
    }

    pub(crate) async fn get(&self, u: Option<&UserFx>, path: &str) -> (StatusCode, axum::http::HeaderMap, String) {
        let mut b = Request::get(path);
        if let Some(u) = u {
            b = b.header(header::COOKIE, &u.cookie);
        }
        self.send(b.body(Body::empty()).expect("req")).await
    }

    pub(crate) async fn post_form(&self, u: &UserFx, path: &str, body: &str, origin: Option<&str>) -> StatusCode {
        let mut b = Request::post(path)
            .header(header::COOKIE, &u.cookie)
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded");
        if let Some(o) = origin {
            b = b.header(header::ORIGIN, o);
        }
        self.send(b.body(Body::from(body.to_owned())).expect("req")).await.0
    }

    pub(crate) async fn post_json(&self, path: &str, bearer: Option<&str>, body: String) -> (StatusCode, String) {
        let mut b = Request::post(path).header(header::CONTENT_TYPE, "application/json");
        if let Some(t) = bearer {
            b = b.header(header::AUTHORIZATION, format!("Bearer {t}"));
        }
        let (s, _, body) = self.send(b.body(Body::from(body)).expect("req")).await;
        (s, body)
    }

    pub(crate) async fn connector(&self, ws: &WorkspaceId) -> (String, String) {
        let cid = util::new_id();
        let token = util::random_token();
        let c = Connector {
            id: cid.clone(),
            name: "edge".into(),
            public_key_b64: String::new(),
            hostname: None,
            version: "1.0.0".into(),
            created_at: util::now(),
            last_seen: None,
            revoked: false,
            token_hash: util::sha256_hex(&token),
            unknown_key_rejections: 0,
        };
        self.state.repo.ws_put(ws, &cid, &c).await.expect("connector");
        self.state
            .repo
            .put(
                repo::CONNECTOR_TOKENS,
                &util::sha256_hex(&token),
                &ConnectorToken { workspace_id: ws.as_str().into(), connector_id: cid.clone() },
            )
            .await
            .expect("token");
        (cid, token)
    }

    pub(crate) async fn source(&self, ws: &WorkspaceId, connector_id: &str) -> String {
        let id = util::new_id();
        let s = Source {
            id: id.clone(),
            connector_id: connector_id.into(),
            name: "Sonarr".into(),
            app: AppKind::Sonarr,
            base_url: "http://sonarr:8989".into(),
            enabled: true,
            webhook_enabled: true,
            poll_enabled: false,
            apprise_ingest_enabled: false,
            ntfy_ingest_enabled: false,
            poll_interval_secs: 60,
            tls_insecure: false,
            sealed_secrets: None,
            secret_flags: SecretFlags::default(),
            revision: 1,
            status: None,
            status_at: None,
        };
        self.state.repo.ws_put(ws, &id, &s).await.expect("source");
        id
    }

    pub(crate) async fn destination(&self, ws: &WorkspaceId) -> String {
        let id = util::new_id();
        let d = Destination {
            id: id.clone(),
            name: "Mail".into(),
            kind: DestinationKind::Resend {
                from: "hub@example.test".into(),
                to: vec!["me@example.test".into()],
                reply_to: None,
                recipients: Default::default(),
            },
            allow_sensitive: false,
            allow_remote_images: false,
            enabled: true,
            created_at: util::now(),
        };
        self.state.repo.ws_put(ws, &id, &d).await.expect("dest");
        id
    }

    pub(crate) async fn rule(&self, ws: &WorkspaceId, dests: Vec<String>) {
        let id = util::new_id();
        let r = Rule {
            id: id.clone(),
            name: "All".into(),
            enabled: true,
            source_ids: vec![],
            apps: vec![],
            kinds: vec![],
            min_severity: Severity::Info,
            destination_ids: dests,
            template: TemplateRef::Builtin,
            ext: Default::default(),
        };
        self.state.repo.ws_put(ws, &id, &r).await.expect("rule");
    }
}

pub(crate) fn event(source_id: &str, dedup: &str) -> NormalizedEvent {
    NormalizedEvent {
        dedup_key: dedup.into(),
        source_id: source_id.into(),
        app: AppKind::Sonarr,
        kind: EventKind::Imported,
        severity: Severity::Success,
        origin: Origin::Webhook,
        occurred_at: util::now(),
        title: "Severance S02E03".into(),
        summary: "Imported WEBDL-1080p".into(),
        fields: Default::default(),
        sensitive: false,
    }
}

fn batch(events: Vec<NormalizedEvent>) -> String {
    serde_json::to_string(&EventBatch { events }).expect("json")
}

fn parse_resp(body: &str) -> EventBatchResponse {
    serde_json::from_str(body).expect("batch response")
}

#[tokio::test]
async fn security_headers_present() {
    let f = fx();
    f.admin().await;
    let (s, h, _) = f.get(None, "/login").await;
    assert_eq!(s, StatusCode::OK);
    let csp = h.get("content-security-policy").and_then(|v| v.to_str().ok()).unwrap_or_default();
    assert!(csp.contains("default-src 'none'") && csp.contains("frame-ancestors 'none'"), "{csp}");
    assert!(!csp.contains("script-src 'self'"));
    assert_eq!(h.get("x-content-type-options").map(|v| v.as_bytes()), Some(&b"nosniff"[..]));
    assert_eq!(h.get("referrer-policy").map(|v| v.as_bytes()), Some(&b"same-origin"[..]));
    assert!(h.get("strict-transport-security").is_some());
    assert!(h.get("cross-origin-opener-policy").is_some());
    assert_eq!(h.get("cache-control").map(|v| v.as_bytes()), Some(&b"no-store"[..]));
}

#[tokio::test]
async fn csrf_missing_token_or_wrong_origin_rejected() {
    let f = fx();
    let u = f.admin().await;
    let body = "brand=Changed&send_quota_per_hour=10";
    assert_eq!(f.post_form(&u, "/settings", body, Some(ORIGIN)).await, StatusCode::FORBIDDEN);
    let with = format!("_csrf={}&{body}", u.csrf);
    assert_eq!(f.post_form(&u, "/settings", &with, Some("https://evil.test")).await, StatusCode::FORBIDDEN);
    assert_eq!(f.post_form(&u, "/settings", &with, None).await, StatusCode::FORBIDDEN);
    let wrong = format!("_csrf=x{}&{body}", u.csrf);
    assert_eq!(f.post_form(&u, "/settings", &wrong, Some(ORIGIN)).await, StatusCode::FORBIDDEN);
    assert_eq!(f.state.repo.settings(&u.ws).await.expect("s").brand, "NotifyWizard");
    // The correct token and origin succeed (redirect after POST).
    assert_eq!(f.post_form(&u, "/settings", &with, Some(ORIGIN)).await, StatusCode::SEE_OTHER);
    assert_eq!(f.state.repo.settings(&u.ws).await.expect("s").brand, "Changed");
}

#[tokio::test]
async fn login_rate_limit_triggers() {
    let f = fx();
    let pre = "pre-token-value";
    let cookie = format!("{}={pre}", f.state.cookies.name(auth::PRE_COOKIE));
    let mut last = StatusCode::OK;
    for i in 0..11 {
        let req = Request::post("/login")
            .header(header::COOKIE, &cookie)
            .header(header::ORIGIN, ORIGIN)
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(Body::from(format!("_csrf={pre}&email=nobody{i}%40example.test&password=wrong-password-123")))
            .expect("req");
        last = f.send(req).await.0;
        if i < 10 {
            assert_eq!(last, StatusCode::UNAUTHORIZED, "attempt {i}");
        }
    }
    assert_eq!(last, StatusCode::TOO_MANY_REQUESTS);
}

#[tokio::test]
async fn expired_session_redirects_to_login() {
    let f = fx();
    let u = f.admin().await;
    let (s, h, _) = f.get(Some(&u), "/").await;
    assert_eq!(s, StatusCode::OK);
    assert!(h.get(header::LOCATION).is_none());
    let token = u.cookie.split_once('=').map(|(_, t)| t.to_owned()).unwrap_or_default();
    let (_, mut sess) = f.state.repo.session(&token).await.expect("get").expect("session");
    sess.expires_at = util::now() - chrono::Duration::minutes(1);
    f.state.repo.put_session(&token, &sess).await.expect("put");
    let (s, h, _) = f.get(Some(&u), "/").await;
    assert!(s.is_redirection(), "{s}");
    assert_eq!(h.get(header::LOCATION).and_then(|v| v.to_str().ok()), Some("/login"));
}

#[tokio::test]
async fn viewer_cannot_create_destination() {
    let f = fx();
    let ws = f.workspace("Home").await;
    let v = f.user_in(&ws, Role::Viewer).await;
    let body = format!("_csrf={}&kind=resend&name=x&from=a%40b.test&to=c%40d.test&enabled=1", v.csrf);
    assert_eq!(f.post_form(&v, "/destinations", &body, Some(ORIGIN)).await, StatusCode::FORBIDDEN);
    assert!(f.state.repo.ws_list::<Destination>(&ws).await.expect("list").is_empty());
    let (s, _, _) = f.get(Some(&v), "/destinations").await;
    assert_eq!(s, StatusCode::OK);
    let (s, _, _) = f.get(Some(&v), "/settings").await;
    assert_eq!(s, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn user_cannot_read_other_workspace_source() {
    let f = fx();
    let a = f.admin().await;
    let ws_b = f.workspace("Other").await;
    let (cid, _) = f.connector(&ws_b).await;
    let sid = f.source(&ws_b, &cid).await;
    let (s, _, _) = f.get(Some(&a), &format!("/connections/sources/{sid}")).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    let b = f.user_in(&ws_b, Role::Admin).await;
    let (s, _, _) = f.get(Some(&b), &format!("/connections/sources/{sid}")).await;
    assert_eq!(s, StatusCode::OK);
}

#[tokio::test]
async fn connector_cannot_post_for_other_workspace_source() {
    let f = fx();
    let ws_a = f.workspace("A").await;
    let ws_b = f.workspace("B").await;
    let (_, token_a) = f.connector(&ws_a).await;
    let (cid_b, _) = f.connector(&ws_b).await;
    let sid_b = f.source(&ws_b, &cid_b).await;
    let (s, body) = f.post_json(EVENTS_PATH, Some(&token_a), batch(vec![event(&sid_b, "k1")])).await;
    assert_eq!(s, StatusCode::OK, "{body}");
    let r = parse_resp(&body);
    assert_eq!((r.accepted, r.rejected), (0, 1));
    assert!(f.state.repo.events_for_day(&ws_b, &util::day_of(util::now())).await.expect("ev").is_empty());
    let (s, _) = f.post_json(EVENTS_PATH, None, batch(vec![])).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn revoked_connector_unauthorized() {
    let f = fx();
    let ws = f.workspace("A").await;
    let (cid, token) = f.connector(&ws).await;
    f.state
        .repo
        .ws_update::<Connector, _>(&ws, &cid, |c| {
            c.map(|mut c| {
                c.revoked = true;
                c
            })
        })
        .await
        .expect("update");
    let (s, _) = f.post_json(EVENTS_PATH, Some(&token), batch(vec![])).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn enrollment_token_single_use() {
    let f = fx();
    let ws = f.workspace("A").await;
    let token = util::random_token();
    let e = Enrollment {
        workspace_id: ws.as_str().into(),
        connector_name: "edge".into(),
        expires_at: util::now() + chrono::Duration::hours(1),
        used: false,
    };
    f.state.repo.put(repo::ENROLLMENTS, &util::sha256_hex(&token), &e).await.expect("enroll");
    let key = crypto_box::SecretKey::generate(&mut rand::rngs::OsRng);
    use base64::Engine;
    let req = EnrollRequest {
        enrollment_token: token,
        public_key: base64::engine::general_purpose::STANDARD.encode(key.public_key().as_bytes()),
        hostname: Some("edge".into()),
        version: "1.0.0".into(),
    };
    let body = serde_json::to_string(&req).expect("json");
    let (s, b) = f.post_json(ENROLL_PATH, None, body.clone()).await;
    assert_eq!(s, StatusCode::OK, "{b}");
    assert_eq!(f.state.repo.ws_list::<Connector>(&ws).await.expect("list").len(), 1);
    let (s, _) = f.post_json(ENROLL_PATH, None, body).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    assert_eq!(f.state.repo.ws_list::<Connector>(&ws).await.expect("list").len(), 1);
}

#[tokio::test]
async fn events_dedupe_and_route_once_per_destination() {
    dedupe_and_route(fx()).await;
}

#[tokio::test]
async fn events_dedupe_and_route_on_encrypted_store() {
    // Kept under the build directory rather than the system temp dir.
    let base = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target/hub");
    std::fs::create_dir_all(&base).expect("dir");
    let dir = tempfile::Builder::new().prefix("hub-test-").tempdir_in(&base).expect("tempdir");
    use base64::Engine;
    let keys = objstore::Keyring::parse(&format!("k1:{}", base64::engine::general_purpose::STANDARD.encode([9u8; 32])))
        .expect("keys");
    let store = objstore::Store::open(dir.path(), keys).await.expect("store");
    dedupe_and_route(fx_with(Repo::new(store))).await;
}

async fn dedupe_and_route(f: Fx) {
    let ws = f.workspace("A").await;
    let (cid, token) = f.connector(&ws).await;
    let sid = f.source(&ws, &cid).await;
    let d1 = f.destination(&ws).await;
    let d2 = f.destination(&ws).await;
    // Two overlapping rules: still one delivery per destination.
    f.rule(&ws, vec![d1.clone(), d2.clone()]).await;
    f.rule(&ws, vec![d1.clone()]).await;

    let (s, body) = f.post_json(EVENTS_PATH, Some(&token), batch(vec![event(&sid, "dup"), event(&sid, "dup")])).await;
    assert_eq!(s, StatusCode::OK, "{body}");
    let r = parse_resp(&body);
    assert_eq!((r.accepted, r.duplicates, r.rejected), (1, 1, 0));
    let (_, body) = f.post_json(EVENTS_PATH, Some(&token), batch(vec![event(&sid, "dup")])).await;
    assert_eq!(parse_resp(&body).duplicates, 1);

    let day = util::day_of(util::now());
    assert_eq!(f.state.repo.events_for_day(&ws, &day).await.expect("ev").len(), 1);
    let ds = f.state.repo.deliveries_for_day(&ws, &day).await.expect("deliveries");
    assert_eq!(ds.len(), 2);
    let mut dest_ids: Vec<_> = ds.iter().map(|d| d.destination_id.clone()).collect();
    dest_ids.sort();
    let mut want = vec![d1, d2];
    want.sort();
    assert_eq!(dest_ids, want);
    assert_eq!(f.state.repo.outbox().await.expect("outbox").len(), 2);

    // Delivery detail renders; replay only applies to failed/dead/unknown.
    let op = f.user_in(&ws, Role::Operator).await;
    let d = &ds[0];
    let (s, _, body) = f.get(Some(&op), &format!("/deliveries/{day}/{}", d.id)).await;
    assert_eq!(s, StatusCode::OK, "{body}");
    assert!(body.contains("Severance S02E03"));
    f.state
        .repo
        .update_delivery(&ws, &day, &d.id, |d| {
            d.map(|mut d| {
                d.status = DeliveryStatus::Dead;
                d
            })
        })
        .await
        .expect("update");
    let (_, _, body) = f.get(Some(&op), &format!("/deliveries/{day}/{}", d.id)).await;
    assert!(body.contains("Replay delivery"));
    let st = f
        .post_form(&op, &format!("/deliveries/{day}/{}/replay", d.id), &format!("_csrf={}", op.csrf), Some(ORIGIN))
        .await;
    assert_eq!(st, StatusCode::SEE_OTHER);
    let (_, after) = f.state.repo.delivery(&ws, &day, &d.id).await.expect("get").expect("delivery");
    assert_eq!(after.status, DeliveryStatus::Pending);
    let audit = f.state.repo.audit_for_day(&ws, &day).await.expect("audit");
    assert!(audit.iter().any(|a| a.action == "delivery.replayed"));
}

#[tokio::test]
async fn admin_invite_shows_link_once_and_page_renders() {
    let f = fx();
    let u = f.admin().await;
    let req = Request::post("/members/invite")
        .header(header::COOKIE, &u.cookie)
        .header(header::ORIGIN, ORIGIN)
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(Body::from(format!("_csrf={}&email=new%40example.test&role=operator", u.csrf)))
        .expect("req");
    let (s, _, body) = f.send(req).await;
    assert_eq!(s, StatusCode::OK, "{body}");
    let body = body.replace("&#x2f;", "/");
    let start = body.find("https://hub.test/invite/").unwrap_or_else(|| panic!("{body}"));
    let token: String = body[start + "https://hub.test/invite/".len()..]
        .chars()
        .take_while(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
        .collect();
    let (s, _, body) = f.get(None, &format!("/invite/{token}")).await;
    assert_eq!(s, StatusCode::OK, "{body}");
    assert!(body.contains("new@example.test"));
    let (s, _, _) = f.get(None, "/invite/not-a-real-token").await;
    assert_eq!(s, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn oversized_event_rejected() {
    let f = fx();
    let ws = f.workspace("A").await;
    let (cid, token) = f.connector(&ws).await;
    let sid = f.source(&ws, &cid).await;
    let mut e = event(&sid, "big");
    e.title = "x".repeat(301);
    let (_, body) = f.post_json(EVENTS_PATH, Some(&token), batch(vec![e])).await;
    assert_eq!(parse_resp(&body).rejected, 1);
}

#[tokio::test]
async fn resend_webhook_bad_signature_rejected() {
    let f = fx();
    let ws = f.workspace("A").await;
    use base64::Engine;
    let secret = format!("whsec_{}", base64::engine::general_purpose::STANDARD.encode([7u8; 24]));
    let settings = Settings { resend_webhook_secret: Some(secret), ..Settings::default() };
    f.state.repo.put_settings(&ws, &settings).await.expect("settings");
    let req = Request::post(format!("/webhooks/resend/{ws}"))
        .header(header::CONTENT_TYPE, "application/json")
        .header("svix-id", "msg_1")
        .header("svix-timestamp", util::now().timestamp().to_string())
        .header("svix-signature", "v1,AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=")
        .body(Body::from(r#"{"type":"email.delivered","data":{"email_id":"x"}}"#))
        .expect("req");
    assert_eq!(f.send(req).await.0, StatusCode::UNAUTHORIZED);
    let req = Request::post("/webhooks/resend/nonexistent").body(Body::from("{}")).expect("req");
    assert_eq!(f.send(req).await.0, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn preview_route_has_sandbox_csp() {
    let f = fx();
    let u = f.admin().await;
    let key = templates::builtin_catalog().first().map(|t| t.key.clone()).expect("builtin");
    let (s, h, _) = f.get(Some(&u), &format!("/templates/builtin/{key}/preview.html?app=sonarr&kind=test")).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(h.get("content-security-policy").and_then(|v| v.to_str().ok()), Some(crate::security::PREVIEW_CSP));
    assert_eq!(h.get("x-frame-options").and_then(|v| v.to_str().ok()), Some("SAMEORIGIN"));
}

#[tokio::test]
async fn all_pages_render_for_admin() {
    let f = fx();
    let u = f.admin().await;
    let (cid, _) = f.connector(&u.ws).await;
    let sid = f.source(&u.ws, &cid).await;
    let did = f.destination(&u.ws).await;
    f.rule(&u.ws, vec![did.clone()]).await;
    for path in [
        "/",
        "/connections",
        "/connections/sources/new",
        &format!("/connections/sources/{sid}"),
        "/destinations",
        "/destinations/new",
        &format!("/destinations/{did}"),
        "/rules",
        "/rules/new",
        "/templates",
        "/deliveries",
        "/audit",
        "/members",
        "/settings",
        "/static/app.css",
        "/healthz",
    ] {
        let (s, _, body) = f.get(Some(&u), path).await;
        assert_eq!(s, StatusCode::OK, "{path}: {body}");
    }
    let (s, _, _) = f.get(None, "/").await;
    assert!(s.is_redirection());
    // Setup is closed once a user exists.
    let (s, h, _) = f.get(None, "/setup").await;
    assert!(s.is_redirection());
    assert_eq!(h.get(header::LOCATION).and_then(|v| v.to_str().ok()), Some("/login"));
}

/// Real browsers send `Origin: null` when a referrer policy hides the origin;
/// first-run setup must still work using Fetch Metadata.
#[tokio::test]
async fn setup_works_with_browser_null_origin_and_explains_wrong_host() {
    let f = fx();
    let (s, h, body) = f.get(None, "/setup").await;
    assert_eq!(s, StatusCode::OK);
    let set = h.get(header::SET_COOKIE).and_then(|v| v.to_str().ok()).expect("pre cookie");
    let cookie = set.split(';').next().expect("cookie pair").to_owned();
    let pre = cookie.split_once('=').map(|(_, v)| v.to_owned()).expect("value");
    assert!(body.contains(&pre));
    let form = format!(
        "_csrf={pre}&setup_token=setup-token-for-tests-123&display_name=Admin&email=admin%40example.test\
         &password=correct-horse-battery&password_confirm=correct-horse-battery&workspace=Home"
    );
    let post = |origin: &'static str, site: &'static str| {
        Request::post("/setup")
            .header(header::COOKIE, &cookie)
            .header(header::ORIGIN, origin)
            .header("sec-fetch-site", site)
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(Body::from(form.clone()))
            .expect("req")
    };
    let (s, _, body) = f.send(post("https://10.0.0.5:8443", "same-origin")).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    assert!(body.contains("NOTIFYWIZARD_PUBLIC_URL") && body.contains("https://10.0.0.5:8443"), "{body}");
    let (s, _, body) = f.send(post("null", "cross-site")).await;
    assert_eq!(s, StatusCode::FORBIDDEN, "{body}");
    let (s, h, body) = f.send(post("null", "same-origin")).await;
    assert!(s.is_redirection(), "{s}: {body}");
    assert!(h.get(header::LOCATION).is_some());
}
