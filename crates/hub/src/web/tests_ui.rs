//! UI tests (design system, rules builder, template editor, static assets).

use axum::body::Body;
use axum::http::{header, Request, StatusCode};

use super::tests::{fx, Fx, UserFx, ORIGIN};
use crate::models::*;

fn hdr<'a>(h: &'a axum::http::HeaderMap, k: &str) -> &'a str {
    h.get(k).and_then(|v| v.to_str().ok()).unwrap_or_default()
}

fn enc(s: &str) -> String {
    url::form_urlencoded::byte_serialize(s.as_bytes()).collect()
}

#[tokio::test]
async fn app_icons_served_with_strict_headers() {
    let f = fx();
    for slug in templates::ICON_SLUGS {
        let (s, h, body) = f.get(None, &format!("/static/icons/{slug}.svg")).await;
        assert_eq!(s, StatusCode::OK, "{slug}");
        assert_eq!(hdr(&h, "content-type"), "image/svg+xml");
        assert_eq!(hdr(&h, "x-content-type-options"), "nosniff");
        assert_eq!(hdr(&h, "content-security-policy"), super::assets::SVG_CSP);
        assert!(hdr(&h, "cache-control").contains("max-age"));
        assert!(body.contains("<svg"), "{slug}");
    }
    for bad in ["nope.svg", "sonarr.png", "sonarr", "..%2Fapp.css", "SONARR.svg"] {
        let (s, _, _) = f.get(None, &format!("/static/icons/{bad}")).await;
        assert_eq!(s, StatusCode::NOT_FOUND, "{bad}");
    }
}

#[tokio::test]
async fn app_css_has_brand_tiles() {
    let f = fx();
    let (s, h, css) = f.get(None, "/static/app.css").await;
    assert_eq!(s, StatusCode::OK);
    assert!(hdr(&h, "content-type").starts_with("text/css"));
    assert!(css.contains(".tile-sonarr { --tile: #"));
    assert!(css.contains(".tile-qbittorrent { --tile: #"));
}

#[tokio::test]
async fn dashboard_shows_onboarding_then_tiles() {
    let f = fx();
    let u = f.admin().await;
    let (s, _, body) = f.get(Some(&u), "/").await;
    assert_eq!(s, StatusCode::OK, "{body}");
    assert!(body.contains("Get started") && body.contains("Enroll a connector"));
    assert!(!body.contains("<script"));
    assert!(!body.contains("style=\""));

    let (cid, _) = f.connector(&u.ws).await;
    let sid = f.source(&u.ws, &cid).await;
    let did = f.destination(&u.ws).await;
    f.rule(&u.ws, vec![did]).await;
    let (s, _, body) = f.get(Some(&u), "/").await;
    assert_eq!(s, StatusCode::OK);
    assert!(body.contains(&format!("/connections/sources/{sid}")));
    assert!(body.contains("tile-sonarr") && body.contains("/static/icons/sonarr.svg"));
    assert!(body.contains("no report yet"));
}

#[tokio::test]
async fn rule_builder_saves_new_conditions_and_tests_rule() {
    let f = fx();
    let u = f.admin().await;
    let did = f.destination(&u.ws).await;
    let body = format!(
        "_csrf={}&name=Movies&enabled=on&apps=radarr&kinds=imported&kinds=upgraded&min_severity=info\
         &destination_ids={did}&template=builtin&contains={}&exclude=cam&origins=webhook\
         &quiet_enabled=on&quiet_start=23:00&quiet_end=06:30&quiet_offset=60&throttle_max=5&throttle_window_min=10&order=3",
        u.csrf,
        enc("dune\nalien"),
    );
    assert_eq!(f.post_form(&u, "/rules", &body, Some(ORIGIN)).await, StatusCode::SEE_OTHER);
    let rules: Vec<Rule> = f.state.repo.ws_list(&u.ws).await.expect("rules");
    let r = rules.first().expect("rule");
    assert_eq!(r.ext.contains, ["dune", "alien"]);
    assert_eq!(r.ext.exclude, ["cam"]);
    assert_eq!(r.ext.order, 3);
    let q = r.ext.quiet_hours.as_ref().expect("quiet");
    assert_eq!((q.start_min, q.end_min, q.utc_offset_min), (23 * 60, 6 * 60 + 30, 60));
    let t = r.ext.throttle.as_ref().expect("throttle");
    assert_eq!((t.max, t.window_secs), (5, 600));

    let (s, _, list) = f.get(Some(&u), "/rules").await;
    assert_eq!(s, StatusCode::OK);
    assert!(list.contains("Radarr"), "{list}");

    let path = format!("/rules/{}?test=1&app=radarr&kind=imported&severity=success&origin=webhook&title=Dune", r.id);
    let (s, _, page) = f.get(Some(&u), &path).await;
    assert_eq!(s, StatusCode::OK);
    // Quiet hours may be active at test time; either way the checks are listed.
    assert!(page.contains("Match — this event would be delivered.") || page.contains("Quiet hours"), "{page}");
    let path = format!("/rules/{}?test=1&app=sonarr&kind=imported&severity=success&origin=webhook&title=Dune", r.id);
    let (_, _, page) = f.get(Some(&u), &path).await;
    assert!(page.contains("No match"), "{page}");

    let bad = format!(
        "_csrf={}&name=Bad&min_severity=info&destination_ids={did}&quiet_enabled=on&quiet_start=25:00&quiet_end=06:00",
        u.csrf
    );
    assert_eq!(f.post_form(&u, "/rules", &bad, Some(ORIGIN)).await, StatusCode::UNPROCESSABLE_ENTITY);
}

async fn custom_template(f: &Fx, u: &UserFx, key: &str) -> CustomTemplate {
    let body = format!("_csrf={}&key={}", u.csrf, enc(key));
    assert_eq!(f.post_form(u, "/templates/customize", &body, Some(ORIGIN)).await, StatusCode::SEE_OTHER);
    let list: Vec<CustomTemplate> = f.state.repo.ws_list(&u.ws).await.expect("templates");
    list.into_iter().find(|t| t.based_on_key == key).expect("custom template")
}

fn preview_req(u: &UserFx, body: String) -> Request<Body> {
    Request::post("/templates/preview")
        .header(header::COOKIE, &u.cookie)
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .header(header::ORIGIN, ORIGIN)
        .body(Body::from(body))
        .expect("req")
}

#[tokio::test]
async fn template_editor_preview_validation_history_and_diff() {
    let f = fx();
    let u = f.admin().await;
    let key = templates::builtin_catalog().first().map(|b| b.key.clone()).expect("builtin");
    let t = custom_template(&f, &u, &key).await;

    let (s, _, page) = f.get(Some(&u), &format!("/templates/{}", t.id)).await;
    assert_eq!(s, StatusCode::OK, "{page}");
    assert!(page.contains("formaction=\"/templates/preview\"") && page.contains("name=\"preview\""));
    assert!(page.contains("event.title") && !page.contains("<script"));

    // Unsaved preview: CSRF-protected, sandbox CSP, renders the draft.
    let draft =
        format!("subject={}&text={}&app=sonarr&kind=imported&view=text", enc("Hi {{ event.app_name }}"), enc("Body"));
    let (s, _, _) = f.send(preview_req(&u, draft.clone())).await;
    assert!(s.is_client_error(), "missing csrf: {s}");
    let (s, h, doc) = f.send(preview_req(&u, format!("_csrf={}&{draft}", u.csrf))).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(hdr(&h, "content-security-policy"), crate::security::PREVIEW_CSP);
    assert!(doc.contains("Hi Sonarr"), "{doc}");
    let broken = format!("_csrf={}&subject=x&text={}&view=html", u.csrf, enc("a\n{% if %}"));
    let (_, _, doc) = f.send(preview_req(&u, broken)).await;
    assert!(doc.contains("Error in text"), "{doc}");

    // Validation errors are reported (422) and nothing is saved.
    let bad = format!("_csrf={}&name=X&subject=ok&text={}", u.csrf, enc("line\n{% for %}"));
    let path = format!("/templates/{}", t.id);
    assert_eq!(f.post_form(&u, &path, &bad, Some(ORIGIN)).await, StatusCode::UNPROCESSABLE_ENTITY);

    let ok = format!("_csrf={}&name=Mine&subject=New+subject&text={}", u.csrf, enc("first\nsecond"));
    assert_eq!(f.post_form(&u, &path, &ok, Some(ORIGIN)).await, StatusCode::SEE_OTHER);
    let (s, _, page) = f.get(Some(&u), &format!("/templates/{}?diff=0", t.id)).await;
    assert_eq!(s, StatusCode::OK);
    assert!(page.contains("class=\"diff\"") && page.contains("class=\"add\""), "{page}");
    assert!(page.contains("Restore"));
}

#[tokio::test]
async fn template_preview_requires_operator() {
    let f = fx();
    let ws = f.workspace("W").await;
    let v = f.user_in(&ws, Role::Viewer).await;
    let body = format!("_csrf={}&subject=x&text=y", v.csrf);
    assert_eq!(f.post_form(&v, "/templates/preview", &body, Some(ORIGIN)).await, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn template_list_search_and_sections() {
    let f = fx();
    let u = f.admin().await;
    let (s, _, page) = f.get(Some(&u), "/templates").await;
    assert_eq!(s, StatusCode::OK);
    assert!(page.contains("Built-in templates by app"));
    let (s, _, page) = f.get(Some(&u), "/templates?q=radarr").await;
    assert_eq!(s, StatusCode::OK, "{page}");
    assert!(page.contains("tile-radarr"), "{page}");
    assert!(!page.contains("tile-lidarr"), "search should filter groups");
    if let Some(n) = templates::newsletter_builtins().first() {
        let (_, _, page) = f.get(Some(&u), "/templates").await;
        assert!(page.contains("Newsletter templates"));
        let (s, _, page) = f.get(Some(&u), &format!("/templates/builtin/{}", n.key)).await;
        assert_eq!(s, StatusCode::OK, "{page}");
        let (s, _, _) = f.get(Some(&u), &format!("/templates/builtin/{}/preview.html?theme=dark", n.key)).await;
        assert_eq!(s, StatusCode::OK);
    }
}

async fn sealing_connector(f: &Fx, u: &UserFx, hostname: &str) -> String {
    let (cid, _) = f.connector(&u.ws).await;
    let sk = crypto_box::SecretKey::generate(&mut rand::rngs::OsRng);
    let pk = base64::Engine::encode(&base64::engine::general_purpose::STANDARD, sk.public_key().as_bytes());
    let host = hostname.to_owned();
    f.state
        .repo
        .ws_update::<Connector, _>(&u.ws, &cid, |c| {
            c.map(|mut c| {
                c.public_key_b64 = pk.clone();
                c.hostname = Some(host.clone());
                c.unknown_key_rejections = 3;
                c
            })
        })
        .await
        .expect("connector");
    cid
}

fn post_source(u: &UserFx, body: String) -> Request<Body> {
    Request::post("/connections/sources")
        .header(header::COOKIE, &u.cookie)
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .header(header::ORIGIN, ORIGIN)
        .body(Body::from(body))
        .expect("req")
}

#[tokio::test]
async fn source_form_shows_only_supported_options() {
    let f = fx();
    let u = f.admin().await;
    let cid = sealing_connector(&f, &u, "nas.lan").await;
    let (s, _, page) = f.get(Some(&u), &format!("/connections/sources/new?app=qbittorrent&connector={cid}")).await;
    let page = page.replace("&#x2f;", "/");
    assert_eq!(s, StatusCode::OK, "{page}");
    assert!(!page.contains("name=\"webhook_enabled\"") && !page.contains("name=\"apprise_ingest_enabled\""));
    assert!(!page.contains("name=\"generate_hmac\""));
    for f in ["ntfy_ingest_enabled", "poll_enabled", "login_username", "api_key", "generate_ingest"] {
        assert!(page.contains(&format!("name=\"{f}\"")), "{f}");
    }
    assert!(page.contains("API key (qBittorrent 5.2+) or WebUI login"));
    assert!(page.contains("http://nas.lan:8090/ntfy") && page.contains("ntfy://&lt;ingest key&gt;@nas.lan:8090/"));
    assert!(page.contains("class=\"copy\"") && !page.contains("<script") && !page.contains("style=\""));

    let (_, _, page) = f.get(Some(&u), &format!("/connections/sources/new?app=sonarr&connector={cid}")).await;
    let page = page.replace("&#x2f;", "/");
    assert!(page.contains("name=\"webhook_enabled\"") && page.contains("name=\"generate_hmac\""));
    assert!(page.contains("X-NotifyWizard-Signature: sha256=HMAC(body)"));
    assert!(!page.contains("name=\"login_username\"") && !page.contains("name=\"ntfy_ingest_enabled\""));
    assert!(page.contains("http://nas.lan:8090/hooks/"));
    assert!(!page.contains("is in beta"), "Sonarr is not beta");

    let (_, _, page) = f.get(Some(&u), &format!("/connections/sources/new?app=bazarr&connector={cid}")).await;
    let page = page.replace("&#x2f;", "/");
    assert!(page.contains("apprise://nas.lan:8090/&lt;ingest key&gt;"));
    assert!(page.contains("json://nas.lan:8090/notify/&lt;ingest key&gt;"));

    let (_, _, page) = f.get(Some(&u), &format!("/connections/sources/new?app=questarr&connector={cid}")).await;
    let page = page.replace("&#x2f;", "/");
    assert!(page.contains("name=\"webhook_enabled\"") && page.contains("name=\"generate_hmac\""));
    assert!(!page.contains("name=\"webhook_username\"") && !page.contains("name=\"generate_webhook\""));
    assert!(page.contains("Outbound Webhooks") && page.contains("http://nas.lan:8090/hooks/"));
    assert!(!page.contains("Authentication: Basic"));

    let (_, _, page) = f.get(Some(&u), &format!("/connections/sources/new?app=slskd&connector={cid}")).await;
    let page = page.replace("&#x2f;", "/");
    assert!(page.contains("badge-beta") && page.contains("is in beta"));
    assert!(page.contains("title=\"Beta: API mapping not yet verified on all versions\""));
}

#[tokio::test]
async fn qbittorrent_polls_with_api_key_or_login_and_hmac_is_shown_once() {
    let f = fx();
    let u = f.admin().await;
    let cid = sealing_connector(&f, &u, "nas.lan").await;
    let base = |extra: &str| {
        format!(
            "_csrf={}&app=qbittorrent&name=QB&connector_id={cid}&base_url=http%3A%2F%2Fqb%3A8080&enabled=1&poll_enabled=1&poll_interval_secs=300{extra}",
            u.csrf
        )
    };
    let (s, _, body) = f.send(post_source(&u, base(""))).await;
    assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY);
    assert!(body.contains("API key (qBittorrent 5.2+) or the WebUI username and password"), "{body}");
    let (s, _, body) = f.send(post_source(&u, base("&api_key=qbkey"))).await;
    assert_eq!(s, StatusCode::SEE_OTHER, "{body}");
    let sources: Vec<Source> = f.state.repo.ws_list(&u.ws).await.expect("sources");
    let qb = sources.iter().find(|s| s.app == shared_types::AppKind::Qbittorrent).expect("qb");
    assert!(qb.secret_flags.api_key && !qb.secret_flags.login);

    // HMAC secret: generated once, validated when entered, flagged.
    let sonarr = |extra: &str| {
        format!(
            "_csrf={}&app=sonarr&name=S&connector_id={cid}&base_url=http%3A%2F%2Fs%3A8989&enabled=1&webhook_enabled=1&generate_webhook=1&poll_interval_secs=300{extra}",
            u.csrf
        )
    };
    let (s, _, body) = f.send(post_source(&u, sonarr("&webhook_hmac_secret=short"))).await;
    assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY);
    assert!(body.contains("HMAC secret must be 24"), "{body}");
    let (s, _, body) = f.send(post_source(&u, sonarr("&generate_hmac=1"))).await;
    assert_eq!(s, StatusCode::OK, "{body}");
    assert!(body.contains("Webhook HMAC secret") && body.contains("X-NotifyWizard-Signature"), "{body}");
    let sources: Vec<Source> = f.state.repo.ws_list(&u.ws).await.expect("sources");
    let s = sources.iter().find(|s| s.app == shared_types::AppKind::Sonarr).expect("sonarr");
    assert!(s.secret_flags.hmac && s.secret_flags.webhook);
    // qBittorrent has no webhook: an HMAC secret is refused.
    let (st, _, _) = f.send(post_source(&u, base("&api_key=k&generate_hmac=1"))).await;
    assert_eq!(st, StatusCode::UNPROCESSABLE_ENTITY);
}

#[tokio::test]
async fn questarr_webhooks_need_the_signing_secret_not_basic_credentials() {
    let f = fx();
    let u = f.admin().await;
    let cid = sealing_connector(&f, &u, "nas.lan").await;
    let body = |extra: &str| {
        format!(
            "_csrf={}&app=questarr&name=Q&connector_id={cid}&base_url=http%3A%2F%2Fq%3A5000&enabled=1&webhook_enabled=1&poll_interval_secs=300{extra}",
            u.csrf
        )
    };
    let (s, _, page) = f.send(post_source(&u, body("&generate_webhook=1"))).await;
    assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY);
    assert!(page.contains("verified only by their signature"), "{page}");
    let (s, _, page) = f.send(post_source(&u, body("&generate_hmac=1"))).await;
    assert_eq!(s, StatusCode::OK, "{page}");
    let page = page.replace("&#x2f;", "/");
    assert!(page.contains("Webhook HMAC secret") && page.contains("Outbound Webhooks"), "{page}");
    assert!(!page.contains("Authentication: Basic"), "{page}");
    let sources: Vec<Source> = f.state.repo.ws_list(&u.ws).await.expect("sources");
    let q = sources.iter().find(|s| s.app == shared_types::AppKind::Questarr).expect("questarr");
    assert!(q.secret_flags.hmac && !q.secret_flags.webhook && q.webhook_enabled);
    // A secret copied from Questarr (`whsec_…`) is accepted as is.
    let (s, _, page) =
        f.send(post_source(&u, body(&format!("&webhook_hmac_secret=whsec_{}", "ab12".repeat(12))))).await;
    assert_eq!(s, StatusCode::SEE_OTHER, "{page}");
}

#[tokio::test]
async fn diagnostics_and_access_denied_are_shown() {
    let f = fx();
    let u = f.admin().await;
    let cid = sealing_connector(&f, &u, "nas.lan").await;
    let sid = f.source(&u.ws, &cid).await;
    f.state
        .repo
        .ws_update::<Source, _>(&u.ws, &sid, |s| {
            s.map(|mut s| {
                s.status = Some(shared_types::SourceStatus {
                    source_id: s.id.clone(),
                    reachable: true,
                    last_error: Some("poll failed: access denied (401)".into()),
                    ingest_accepted: 7,
                    ingest_rejected: 2,
                    last_rejected_at: Some(crate::util::now()),
                    last_rejected_reason: Some("bad signature".into()),
                    ..Default::default()
                });
                s
            })
        })
        .await
        .expect("status");
    let (s, _, page) = f.get(Some(&u), "/connections").await;
    assert_eq!(s, StatusCode::OK, "{page}");
    assert!(page.contains("7 ok") && page.contains("2 rejected") && page.contains("bad signature"), "{page}");
    assert!(page.contains("3 requests used an unknown ingest key — check the key in the sending app."));
    assert!(page.contains("access denied"));
    let (_, _, page) = f.get(Some(&u), &format!("/connections/sources/{sid}")).await;
    assert!(page.contains("Ingest diagnostics") && page.contains("bad signature"), "{page}");
    assert!(page.contains("3 requests used an unknown ingest key"));
    let (_, _, page) = f.get(Some(&u), "/").await;
    assert!(page.contains("reported “access denied”"), "{page}");
}

#[tokio::test]
async fn template_palette_is_grouped_without_reload_and_dark_preview_is_real() {
    let f = fx();
    let u = f.admin().await;
    let key = templates::builtin_catalog().first().map(|b| b.key.clone()).expect("builtin");
    let t = custom_template(&f, &u, &key).await;
    let (s, _, page) = f.get(Some(&u), &format!("/templates/{}", t.id)).await;
    assert_eq!(s, StatusCode::OK);
    assert!(!page.contains("name=\"vq\""), "no reload filter");
    assert!(page.contains("<summary><code>event</code>") && page.contains("<summary><code>event.fields</code>"));
    let (s, _, dark) = f.get(Some(&u), &format!("/templates/{}/preview.html?theme=dark", t.id)).await;
    assert_eq!(s, StatusCode::OK);
    assert!(dark.contains(":root{color-scheme:dark}") && !dark.contains("invert(1)"), "{dark}");
    let (_, _, light) = f.get(Some(&u), &format!("/templates/{}/preview.html", t.id)).await;
    assert!(light.contains(":root{color-scheme:light}"));
}
