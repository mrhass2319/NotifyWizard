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
