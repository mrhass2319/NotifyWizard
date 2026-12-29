//! Health transitions, metadata-backed pickers and source discovery.

use axum::http::StatusCode;
use shared_types::protocol::{StatusReport, STATUS_PATH};
use shared_types::{EventKind, SourceMetadata, SourceStatus};

use super::tests::{fx, Fx, UserFx, ORIGIN};
use crate::health;
use crate::models::*;
use crate::repo::WorkspaceId;
use crate::util;

fn enc(s: &str) -> String {
    url::form_urlencoded::byte_serialize(s.as_bytes()).collect()
}

async fn deliveries(f: &Fx, ws: &WorkspaceId) -> Vec<Delivery> {
    f.state.repo.deliveries_for_day(ws, &util::day_of(util::now())).await.expect("deliveries")
}

async fn event_kinds(f: &Fx, ws: &WorkspaceId, dest: &str) -> Vec<(EventKind, String)> {
    let mut out = Vec::new();
    for d in deliveries(f, ws).await.into_iter().filter(|d| d.destination_id == dest) {
        let ev = f.state.repo.event(ws, &d.event_ref).await.expect("event").expect("stored");
        let status = ev.event.fields.get("status").and_then(|v| v.as_str()).unwrap_or_default().to_owned();
        out.push((ev.event.kind, status));
    }
    out.sort_by_key(|(k, _)| k.slug());
    out
}

async fn set_metadata(f: &Fx, ws: &WorkspaceId, sid: &str, meta: SourceMetadata) {
    f.state
        .repo
        .ws_update::<Source, _>(ws, sid, |s| {
            let mut s = s?;
            s.status = Some(SourceStatus { source_id: sid.into(), metadata: Some(meta.clone()), ..Default::default() });
            Some(s)
        })
        .await
        .expect("status");
}

async fn enable_health(f: &Fx, u: &UserFx, dest: &str, categories: &[&str]) {
    let cats: String = categories.iter().map(|c| format!("&health_category={c}")).collect();
    let body = format!("_csrf={}&health_enabled=1{cats}&health_destination={dest}", u.csrf);
    assert_eq!(f.post_form(u, "/settings/health", &body, Some(ORIGIN)).await, StatusCode::SEE_OTHER);
}

#[tokio::test]
async fn settings_toggle_manages_health_rule() {
    let f = fx();
    let u = f.admin().await;
    let (_, _, page) = f.get(Some(&u), "/settings").await;
    assert!(page.contains("Send health notifications") && page.contains("connector_offline"), "{page}");
    // Enabled without a destination is refused.
    let body = format!("_csrf={}&health_enabled=1&health_category=connector_offline", u.csrf);
    assert_eq!(f.post_form(&u, "/settings/health", &body, Some(ORIGIN)).await, StatusCode::UNPROCESSABLE_ENTITY);
    // CSRF is enforced.
    assert_ne!(f.post_form(&u, "/settings/health", "health_enabled=1", Some(ORIGIN)).await, StatusCode::SEE_OTHER);

    let did = f.destination(&u.ws).await;
    enable_health(&f, &u, &did, &["connector_offline", "source_unreachable"]).await;
    let r: Rule = f.state.repo.ws_get(&u.ws, health::MANAGED_RULE_ID).await.expect("get").expect("rule");
    assert!(r.enabled);
    assert_eq!(r.destination_ids, std::slice::from_ref(&did));
    assert!(r.kinds.contains(&EventKind::HealthIssue) && r.kinds.contains(&EventKind::HealthRestored));
    assert_eq!(r.ext.field_filters[0].field, "health_category");
    assert_eq!(r.ext.field_filters[0].values, ["connector_offline", "source_unreachable"]);
    assert!(f.state.repo.settings(&u.ws).await.expect("settings").health_notify.enabled);

    let body = format!("_csrf={}&health_category=connector_offline", u.csrf);
    assert_eq!(f.post_form(&u, "/settings/health", &body, Some(ORIGIN)).await, StatusCode::SEE_OTHER);
    let r: Rule = f.state.repo.ws_get(&u.ws, health::MANAGED_RULE_ID).await.expect("get").expect("rule");
    assert!(!r.enabled);
}

#[tokio::test]
async fn connector_offline_and_online_emit_one_event_each() {
    let f = fx();
    let u = f.admin().await;
    let did = f.destination(&u.ws).await;
    let catch_all = f.destination(&u.ws).await;
    f.rule(&u.ws, vec![catch_all.clone()]).await;
    enable_health(&f, &u, &did, &["connector_offline"]).await;
    let (cid, token) = f.connector(&u.ws).await;
    let now = util::now();

    // Seen recently: nothing to report.
    f.state
        .repo
        .ws_update::<Connector, _>(&u.ws, &cid, |c| {
            let mut c = c?;
            c.last_seen = Some(now - chrono::Duration::seconds(health::OFFLINE_SECS - 30));
            Some(c)
        })
        .await
        .expect("touch");
    assert_eq!(health::check_connectors(&f.state.repo, &u.ws, now).await.expect("check"), 0);

    f.state
        .repo
        .ws_update::<Connector, _>(&u.ws, &cid, |c| {
            let mut c = c?;
            c.last_seen = Some(now - chrono::Duration::minutes(10));
            Some(c)
        })
        .await
        .expect("age");
    assert_eq!(health::check_connectors(&f.state.repo, &u.ws, now).await.expect("check"), 1);
    // Repeated checks do not repeat the alert.
    assert_eq!(health::check_connectors(&f.state.repo, &u.ws, now).await.expect("check"), 0);
    assert_eq!(event_kinds(&f, &u.ws, &did).await, [(EventKind::HealthIssue, "offline".to_owned())]);

    let report = StatusReport { connector_version: "1.0.0".into(), sources: vec![], unknown_key_rejections: 0 };
    let (s, _) = f.post_json(STATUS_PATH, Some(&token), serde_json::to_string(&report).expect("json")).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(
        event_kinds(&f, &u.ws, &did).await,
        [(EventKind::HealthIssue, "offline".to_owned()), (EventKind::HealthRestored, "online".to_owned())]
    );
    // Opt-in: a catch-all rule ("any event type") does not receive status transitions.
    assert!(event_kinds(&f, &u.ws, &catch_all).await.is_empty());
    // A second report while online emits nothing more.
    let (s, _) = f.post_json(STATUS_PATH, Some(&token), serde_json::to_string(&report).expect("json")).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(event_kinds(&f, &u.ws, &did).await.len(), 2);
}

#[tokio::test]
async fn destination_failures_alert_after_threshold_and_recover() {
    let f = fx();
    let u = f.admin().await;
    let alerts = f.destination(&u.ws).await;
    let failing_id = f.destination(&u.ws).await;
    enable_health(&f, &u, &alerts, &["destination_failing"]).await;
    let failing: Destination = f.state.repo.ws_get(&u.ws, &failing_id).await.expect("get").expect("dest");
    let repo = &f.state.repo;
    let reason = Some("rejected: 401 from https://user:pw@ntfy.example/topic");
    for i in 1..health::DEST_FAIL_THRESHOLD {
        assert!(!health::record_delivery(repo, &u.ws, &failing, false, reason).await.expect("rec"), "attempt {i}");
    }
    assert!(health::record_delivery(repo, &u.ws, &failing, false, reason).await.expect("rec"));
    assert!(!health::record_delivery(repo, &u.ws, &failing, false, reason).await.expect("rec"));
    let h = health::destination_health(repo, &u.ws).await.expect("health");
    let fh = h.iter().find(|d| d.destination_id == failing_id).expect("tracked");
    assert!(fh.failing);
    assert_eq!(fh.consecutive_failures, health::DEST_FAIL_THRESHOLD + 1);
    let r = fh.reason.as_deref().expect("reason");
    assert!(!r.contains("pw@") && !r.contains("https://"), "{r}");

    assert!(health::record_delivery(repo, &u.ws, &failing, true, None).await.expect("rec"));
    assert!(!health::record_delivery(repo, &u.ws, &failing, true, None).await.expect("rec"));
    assert!(health::destination_health(repo, &u.ws).await.expect("health").is_empty());
    assert_eq!(
        event_kinds(&f, &u.ws, &alerts).await,
        [(EventKind::HealthIssue, "failing".to_owned()), (EventKind::HealthRestored, "ok".to_owned())]
    );
}

#[tokio::test]
async fn connector_status_metadata_is_bounded_and_stored() {
    let f = fx();
    let u = f.admin().await;
    let (cid, token) = f.connector(&u.ws).await;
    let sid = f.source(&u.ws, &cid).await;
    let meta = SourceMetadata {
        app_name: Some("Sonarr".into()),
        tags: (0..500).map(|i| format!("tag{i:03}")).collect(),
        genres: vec!["x".repeat(500), "Drama".into(), "drama".into()],
        tag_ids: [("1".to_owned(), "secret-ish".to_owned())].into_iter().collect(),
        ..Default::default()
    };
    let report = StatusReport {
        connector_version: "1.0.0".into(),
        sources: vec![SourceStatus { source_id: sid.clone(), metadata: Some(meta), ..Default::default() }],
        unknown_key_rejections: 0,
    };
    let (s, _) = f.post_json(STATUS_PATH, Some(&token), serde_json::to_string(&report).expect("json")).await;
    assert_eq!(s, StatusCode::OK);
    let src: Source = f.state.repo.ws_get(&u.ws, &sid).await.expect("get").expect("source");
    let m = src.status.and_then(|s| s.metadata).expect("metadata");
    assert_eq!(m.tags.len(), SourceMetadata::MAX_VALUES);
    assert!(m.genres.iter().all(|g| g.chars().count() <= SourceMetadata::MAX_VALUE_LEN));
    assert_eq!(m.genres.iter().filter(|g| g.eq_ignore_ascii_case("drama")).count(), 1);
    assert!(m.tag_ids.is_empty());
}

#[tokio::test]
async fn rule_builder_offers_metadata_selects_and_saves_field_filters() {
    let f = fx();
    let u = f.admin().await;
    let (cid, _) = f.connector(&u.ws).await;
    let sid = f.source(&u.ws, &cid).await;
    let did = f.destination(&u.ws).await;
    let meta = SourceMetadata {
        tags: vec!["4k".into(), "anime".into()],
        quality_profiles: vec!["HD-1080p".into()],
        ..Default::default()
    };
    set_metadata(&f, &u.ws, &sid, meta).await;

    let (s, _, page) = f.get(Some(&u), "/rules/new").await;
    assert_eq!(s, StatusCode::OK);
    assert!(page.contains(r#"<select id="ff-tags" name="ff_tags" multiple"#), "{page}");
    assert!(page.contains(r#"<option value="anime">anime</option>"#), "{page}");
    assert!(page.contains(r#"<option value="HD-1080p">HD-1080p</option>"#), "{page}");
    assert!(page.contains(r#"name="ff_tags_other""#));
    // No metadata for genres: free text only.
    assert!(!page.contains(r#"name="ff_genres" multiple"#) && page.contains(r#"name="ff_genres_other""#));
    assert!(page.contains(r#"<option value="connector_offline">"#));

    let body = format!(
        "_csrf={}&name=Anime&enabled=on&min_severity=info&destination_ids={did}&template=builtin\
         &ff_tags=anime&ff_tags_other={}&ff_genres_other=",
        u.csrf,
        enc("Kids, kids, Custom"),
    );
    assert_eq!(f.post_form(&u, "/rules", &body, Some(ORIGIN)).await, StatusCode::SEE_OTHER);
    let rules: Vec<Rule> = f.state.repo.ws_list(&u.ws).await.expect("rules");
    let r = rules.iter().find(|r| r.name == "Anime").expect("rule");
    assert_eq!(r.ext.field_filters.len(), 1);
    assert_eq!(r.ext.field_filters[0].field, "tags");
    assert_eq!(r.ext.field_filters[0].values, ["anime", "Kids", "Custom"]);

    let (_, _, page) = f.get(Some(&u), &format!("/rules/{}", r.id)).await;
    assert!(page.contains(r#"<option value="anime" selected>anime</option>"#), "{page}");
    assert!(page.contains(r#"value="Kids, Custom""#), "{page}");
    let (_, _, list) = f.get(Some(&u), "/rules").await;
    assert!(list.contains("where tags is anime, Kids or Custom"), "{list}");
}

#[tokio::test]
async fn newsletter_form_offers_discovered_categories() {
    let f = fx();
    let u = f.admin().await;
    let (cid, _) = f.connector(&u.ws).await;
    let sid = f.source(&u.ws, &cid).await;
    let meta = SourceMetadata {
        genres: vec!["Drama".into(), "Anime".into()],
        tags: vec!["kids".into()],
        ..Default::default()
    };
    set_metadata(&f, &u.ws, &sid, meta).await;
    let (s, _, page) = f.get(Some(&u), "/newsletters/new").await;
    assert_eq!(s, StatusCode::OK);
    let pick = format!(r#"name="src_{sid}_category_pick" value="Anime""#);
    assert!(page.contains(&pick), "{page}");
    assert!(page.contains(&format!(r#"name="src_{sid}_category_pick" value="kids""#)));
}

#[tokio::test]
async fn source_form_shows_discovery_and_defaults_name() {
    let f = fx();
    let u = f.admin().await;
    let (cid, _) = f.connector(&u.ws).await;
    let sid = f.source(&u.ws, &cid).await;
    let meta = SourceMetadata {
        app_name: Some("Radarr".into()),
        version: Some("5.2.0".into()),
        instance_name: Some("Radarr 4K".into()),
        quality_profiles: vec!["UHD".into()],
        ..Default::default()
    };
    set_metadata(&f, &u.ws, &sid, meta).await;
    let (s, _, page) = f.get(Some(&u), &format!("/connections/sources/{sid}")).await;
    assert_eq!(s, StatusCode::OK);
    assert!(page.contains("This URL answers as <strong>Radarr</strong>"), "{page}");
    assert!(page.contains(&format!("/connections/sources/new?app=radarr&amp;connector={cid}")), "{page}");
    assert!(page.contains("Use the name reported by the app: “Radarr 4K”"), "{page}");

    let body = format!(
        "_csrf={}&name=&app=sonarr&connector_id={cid}&base_url={}&enabled=on&poll_interval_secs=300",
        u.csrf,
        enc("http://sonarr:8989"),
    );
    assert_eq!(
        f.post_form(&u, &format!("/connections/sources/{sid}"), &body, Some(ORIGIN)).await,
        StatusCode::SEE_OTHER
    );
    let src: Source = f.state.repo.ws_get(&u.ws, &sid).await.expect("get").expect("source");
    assert_eq!(src.name, "Radarr 4K");
}

#[tokio::test]
async fn resend_account_issues_alert_after_two_checks_reannounce_on_change_and_restore() {
    use shared_types::{HealthCheck, HealthLevel};
    let f = fx();
    let u = f.admin().await;
    let alerts = f.destination(&u.ws).await;
    enable_health(&f, &u, &alerts, &["resend_account"]).await;
    let repo = &f.state.repo;
    let check = |level, msg: &str| HealthCheck { source: "resend".into(), level, message: msg.into(), wiki_url: None };
    let now = util::now();
    let notice = [check(HealthLevel::Notice, "2 suppressed addresses")];
    assert!(!health::record_resend(repo, &u.ws, &notice, now).await.expect("rec"), "notices never alert");
    let domain = [check(HealthLevel::Warning, "Domain example.com is not verified (see https://x@y.z)")];
    assert!(!health::record_resend(repo, &u.ws, &domain, now).await.expect("rec"), "first failing check waits");
    assert!(health::record_resend(repo, &u.ws, &domain, now).await.expect("rec"));
    assert!(!health::record_resend(repo, &u.ws, &domain, now).await.expect("rec"), "no repeat while unchanged");
    let worse = [domain[0].clone(), check(HealthLevel::Error, "Resend rejected the API key")];
    assert!(health::record_resend(repo, &u.ws, &worse, now + chrono::Duration::minutes(10)).await.expect("rec"));
    assert!(health::record_resend(repo, &u.ws, &notice, now).await.expect("rec"));
    assert!(!health::record_resend(repo, &u.ws, &[], now).await.expect("rec"));
    let kinds = event_kinds(&f, &u.ws, &alerts).await;
    assert_eq!(
        kinds,
        [
            (EventKind::HealthIssue, "warning".to_owned()),
            (EventKind::HealthIssue, "error".to_owned()),
            (EventKind::HealthRestored, "ok".to_owned())
        ]
    );
}
