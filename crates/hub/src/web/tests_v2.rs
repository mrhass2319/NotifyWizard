//! v0.2.0 hub tests: newsletters, URL builder, health and ntfy ingest.

use axum::body::Body;
use axum::http::{header, Request, StatusCode};
use chrono::{Duration, TimeZone, Utc};
use serde_json::json;
use shared_types::protocol::{StatusReport, CONFIG_PATH, NEWSLETTER_PATH, STATUS_PATH};
use shared_types::{AppKind, ConnectorConfig, HealthCheck, HealthLevel, NewsletterSection, SourceStatus};

use super::tests::{fx, Fx, UserFx, ORIGIN};
use super::url_builder as ub;
use crate::models::*;
use crate::newsletter::{self as nl, Frequency, Newsletter, NewsletterSource, RunStatus, Schedule};
use crate::repo::WorkspaceId;
use crate::util;

fn sched(frequency: Frequency, weekday: u8, dom: u8, hour: u8, minute: u8, tz: &str) -> Schedule {
    Schedule { frequency, weekday, day_of_month: dom, hour, minute, timezone: tz.into() }
}

fn newsletter(schedule: Schedule) -> Newsletter {
    let created = Utc.with_ymd_and_hms(2025, 1, 1, 0, 0, 0).unwrap();
    Newsletter {
        id: "nl1".into(),
        name: "Weekly".into(),
        enabled: true,
        title: "What's new".into(),
        intro: String::new(),
        footer: String::new(),
        schedule,
        sources: Vec::new(),
        details: Vec::new(),
        lookahead_days: 7,
        template: nl::NewsletterTemplate::default(),
        destination_ids: Vec::new(),
        resend_audience: None,
        skip_if_empty: true,
        last_period_key: None,
        created_at: created,
        updated_at: created,
    }
}

async fn post_form_body(f: &Fx, u: &UserFx, path: &str, body: &str) -> (StatusCode, axum::http::HeaderMap, String) {
    let req = Request::post(path)
        .header(header::COOKIE, &u.cookie)
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .header(header::ORIGIN, ORIGIN)
        .body(Body::from(body.to_owned()))
        .unwrap();
    f.send(req).await
}

async fn get_bearer(f: &Fx, path: &str, token: &str) -> (StatusCode, String) {
    let req = Request::get(path).header(header::AUTHORIZATION, format!("Bearer {token}")).body(Body::empty()).unwrap();
    let (s, _, b) = f.send(req).await;
    (s, b)
}

fn enc(s: &str) -> String {
    url::form_urlencoded::byte_serialize(s.as_bytes()).collect()
}

// ---- schedule ----------------------------------------------------------------------

#[test]
fn weekly_due_period_uses_time_zone_and_iso_week() {
    // Friday 18:00 Europe/Berlin (CET = UTC+1) is 17:00 UTC on 2025-03-07.
    let n = newsletter(sched(Frequency::Weekly, 4, 1, 18, 0, "Europe/Berlin"));
    let just_before = Utc.with_ymd_and_hms(2025, 3, 7, 16, 59, 0).unwrap();
    assert!(nl::due_period(&n, just_before).is_none(), "previous slot is outside the catch-up window");
    let after = Utc.with_ymd_and_hms(2025, 3, 7, 17, 1, 0).unwrap();
    let p = nl::due_period(&n, after).unwrap();
    assert_eq!(p.period_key, "2025-W10");
    assert_eq!(p.until, Utc.with_ymd_and_hms(2025, 3, 7, 17, 0, 0).unwrap());
    assert_eq!(p.since, Utc.with_ymd_and_hms(2025, 2, 28, 17, 0, 0).unwrap());
    assert_eq!(nl::next_run(&n, after), Some(Utc.with_ymd_and_hms(2025, 3, 14, 17, 0, 0).unwrap()));
    // Already sent for this period.
    let mut sent = n.clone();
    sent.last_period_key = Some("2025-W10".into());
    assert!(nl::due_period(&sent, after).is_none());
    // Created after the slot: wait for the next one.
    let mut fresh = n.clone();
    fresh.created_at = Utc.with_ymd_and_hms(2025, 3, 7, 17, 0, 30).unwrap();
    assert!(nl::due_period(&fresh, after).is_none());
    // Disabled.
    let mut off = n;
    off.enabled = false;
    assert!(nl::due_period(&off, after).is_none());
}

#[test]
fn daily_and_monthly_period_keys() {
    let daily = newsletter(sched(Frequency::Daily, 0, 1, 8, 30, "America/New_York"));
    // 08:30 EST = 13:30 UTC.
    let now = Utc.with_ymd_and_hms(2025, 1, 15, 13, 45, 0).unwrap();
    let p = nl::due_period(&daily, now).unwrap();
    assert_eq!(p.period_key, "2025-01-15");
    assert_eq!(p.until - p.since, Duration::days(1));

    let monthly = newsletter(sched(Frequency::Monthly, 0, 1, 9, 0, "UTC"));
    let now = Utc.with_ymd_and_hms(2025, 3, 1, 9, 5, 0).unwrap();
    let p = nl::due_period(&monthly, now).unwrap();
    assert_eq!(p.period_key, "2025-03");
    assert_eq!(p.since, Utc.with_ymd_and_hms(2025, 2, 1, 9, 0, 0).unwrap());
    assert!(nl::parse_tz("Mars/Olympus").is_none());
}

#[test]
fn dst_gap_moves_slot_forward() {
    // 2025-03-30 02:30 does not exist in Europe/Berlin; use 03:30 CEST = 01:30 UTC.
    let s = sched(Frequency::Daily, 0, 1, 2, 30, "Europe/Berlin");
    let at = Utc.with_ymd_and_hms(2025, 3, 30, 0, 0, 0).unwrap();
    assert_eq!(nl::next_slot(&s, at), Some(Utc.with_ymd_and_hms(2025, 3, 30, 1, 30, 0).unwrap()));
}

// ---- fixtures ----------------------------------------------------------------------

async fn newsletter_source(f: &Fx, ws: &WorkspaceId) -> (String, String, String) {
    let (cid, token) = f.connector(ws).await;
    let sid = f.source(ws, &cid).await; // Sonarr
    (cid, token, sid)
}

async fn stored_newsletter(f: &Fx, ws: &WorkspaceId, sid: &str, dest: &str) -> Newsletter {
    let mut n = newsletter(sched(Frequency::Weekly, 4, 1, 18, 0, "UTC"));
    n.id = util::new_id();
    n.sources = vec![NewsletterSource {
        source_id: sid.into(),
        enabled: true,
        sections: vec![NewsletterSection::NewEpisodes],
        categories: vec![],
        max_items: 5,
    }];
    n.destination_ids = vec![dest.into()];
    f.state.repo.ws_put(ws, &n.id, &n).await.unwrap();
    n
}

fn period() -> nl::DuePeriod {
    let until = Utc.with_ymd_and_hms(2025, 3, 7, 18, 0, 0).unwrap();
    nl::DuePeriod { period_key: "2025-W10".into(), since: until - Duration::days(7), until }
}

// ---- newsletter CRUD ---------------------------------------------------------------

#[tokio::test]
async fn newsletter_crud_via_forms() {
    let f = fx();
    let admin = f.admin().await;
    let (_, _, sid) = newsletter_source(&f, &admin.ws).await;
    let dest = f.destination(&admin.ws).await;
    let (s, _, body) = f.get(Some(&admin), "/newsletters/new").await;
    assert_eq!(s, StatusCode::OK);
    assert!(body.contains(&format!("src_{sid}_section")), "newsletter-capable source listed: {body}");
    assert!(body.contains("new_episodes"));
    assert!(!body.contains("new_movies"), "only the app's own sections");

    let template = nl::NewsletterTemplate::default().form_value();
    let form = format!(
        "_csrf={}&name=Weekly&title=New+stuff&enabled=1&skip_if_empty=1&frequency=weekly&weekday=4&day_of_month=1&hour=18&minute=0&timezone=Europe%2FBerlin&lookahead_days=7&template={}&destination={dest}&detail=poster&src_{sid}_enabled=1&src_{sid}_section=new_episodes&src_{sid}_categories=Anime%2C+Drama&src_{sid}_max_items=7",
        admin.csrf,
        enc(&template)
    );
    let (s, h, _) = post_form_body(&f, &admin, "/newsletters", &form).await;
    assert_eq!(s, StatusCode::SEE_OTHER, "{h:?}");
    let all: Vec<Newsletter> = f.state.repo.ws_list(&admin.ws).await.unwrap();
    assert_eq!(all.len(), 1);
    let n = &all[0];
    assert_eq!(n.schedule.timezone, "Europe/Berlin");
    assert_eq!(n.sources[0].categories, vec!["Anime", "Drama"]);
    assert_eq!(n.sources[0].max_items, 7);
    assert_eq!(n.destination_ids, vec![dest.clone()]);

    let (s, _, body) = f.get(Some(&admin), "/newsletters").await;
    assert_eq!(s, StatusCode::OK);
    assert!(body.contains("Weekly") && body.contains("Every Friday at 18:00"));
    let (s, _, _) = f.get(Some(&admin), &format!("/newsletters/{}", n.id)).await;
    assert_eq!(s, StatusCode::OK);

    // Invalid section for Sonarr, bad timezone and too many items are rejected.
    for bad in [
        form.replace("new_episodes", "new_movies"),
        form.replace("Europe%2FBerlin", "Mars%2FBase"),
        form.replace(&format!("src_{sid}_max_items=7"), &format!("src_{sid}_max_items=99")),
    ] {
        let (s, _, _) = post_form_body(&f, &admin, &format!("/newsletters/{}", n.id), &bad).await;
        assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY);
    }

    // Viewers cannot change newsletters.
    let viewer = f.user_in(&admin.ws, Role::Viewer).await;
    let vform = form.replace(&admin.csrf, &viewer.csrf);
    let (s, _, _) = post_form_body(&f, &viewer, "/newsletters", &vform).await;
    assert_eq!(s, StatusCode::FORBIDDEN);

    let s = f
        .post_form(&admin, &format!("/newsletters/{}/delete", n.id), &format!("_csrf={}", admin.csrf), Some(ORIGIN))
        .await;
    assert_eq!(s, StatusCode::SEE_OTHER);
    let all: Vec<Newsletter> = f.state.repo.ws_list(&admin.ws).await.unwrap();
    assert!(all.is_empty());
    let audit = f.state.repo.audit_for_day(&admin.ws, &util::day_of(util::now())).await.unwrap();
    assert!(audit.iter().any(|a| a.action == "newsletter.created"));
    assert!(audit.iter().any(|a| a.action == "newsletter.deleted"));
}

#[tokio::test]
async fn preview_is_sandboxed() {
    let f = fx();
    let admin = f.admin().await;
    let (_, _, sid) = newsletter_source(&f, &admin.ws).await;
    let dest = f.destination(&admin.ws).await;
    let n = stored_newsletter(&f, &admin.ws, &sid, &dest).await;
    let (s, h, _) = f.get(Some(&admin), &format!("/newsletters/{}/preview", n.id)).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(h[header::CONTENT_SECURITY_POLICY], crate::security::PREVIEW_CSP);
}

// ---- runs, jobs and reports --------------------------------------------------------

#[tokio::test]
async fn run_is_idempotent_per_period_and_jobs_reach_the_connector() {
    let f = fx();
    let ws = f.workspace("Home").await;
    let (_, token, sid) = newsletter_source(&f, &ws).await;
    let (_, other_token, _) = newsletter_source(&f, &ws).await;
    let dest = f.destination(&ws).await;
    let n = stored_newsletter(&f, &ws, &sid, &dest).await;
    let ctx = &f.state.delivery;
    let first = nl::start_run(ctx, &ws, &n, period(), false).await.unwrap();
    assert!(first.is_some());
    assert!(nl::start_run(ctx, &ws, &n, period(), false).await.unwrap().is_none(), "one run per period");
    assert_eq!(nl::list_runs(&f.state.repo, &ws, &n.id).await.unwrap().len(), 1);
    let stored: Newsletter = f.state.repo.ws_get(&ws, &n.id).await.unwrap().unwrap();
    assert_eq!(stored.last_period_key.as_deref(), Some("2025-W10"));

    let (s, body) = get_bearer(&f, CONFIG_PATH, &token).await;
    assert_eq!(s, StatusCode::OK);
    let cfg: ConnectorConfig = serde_json::from_str(&body).unwrap();
    assert_eq!(cfg.newsletter_jobs.len(), 1);
    let job = &cfg.newsletter_jobs[0];
    assert_eq!(job.source_id, sid);
    assert_eq!(job.sections, vec![NewsletterSection::NewEpisodes]);
    assert_eq!(job.max_items, 5);
    let (_, body) = get_bearer(&f, CONFIG_PATH, &other_token).await;
    let cfg: ConnectorConfig = serde_json::from_str(&body).unwrap();
    assert!(cfg.newsletter_jobs.is_empty(), "jobs only go to the owning connector");
}

#[tokio::test]
async fn scheduler_tick_starts_once() {
    let f = fx();
    let ws = f.workspace("Home").await;
    let (_, _, sid) = newsletter_source(&f, &ws).await;
    let dest = f.destination(&ws).await;
    let n = stored_newsletter(&f, &ws, &sid, &dest).await;
    let now = Utc.with_ymd_and_hms(2025, 3, 7, 18, 5, 0).unwrap();
    nl::tick(&f.state.delivery, now).await.unwrap();
    nl::tick(&f.state.delivery, now).await.unwrap();
    let runs = nl::list_runs(&f.state.repo, &ws, &n.id).await.unwrap();
    assert_eq!(runs.len(), 1);
    assert_eq!(runs[0].status, RunStatus::Collecting);
}

fn report_json(job_id: &str, source_id: &str, with_items: bool) -> String {
    let items = if with_items {
        json!([
            {"title": "Severance", "subtitle": "S02E03", "poster_url": "https://image.tmdb.org/p.jpg", "link": "http://sonarr.lan/series/1", "genres": ["Drama"]},
            {"title": "Andor", "poster_url": "https://sonarr.local/MediaCover/1/poster.jpg"}
        ])
    } else {
        json!([])
    };
    json!({
        "job_id": job_id, "source_id": source_id, "app": "sonarr", "error": null,
        "sections": [
            {"section": "new_episodes", "total": 12, "items": items},
            {"section": "new_movies", "total": 1, "items": [{"title": "smuggled"}]}
        ]
    })
    .to_string()
}

#[tokio::test]
async fn reports_are_authorized_sanitized_and_finalize_the_run() {
    let f = fx();
    let ws = f.workspace("Home").await;
    let (_, token, sid) = newsletter_source(&f, &ws).await;
    let (_, other_token, other_sid) = newsletter_source(&f, &ws).await;
    let dest = f.destination(&ws).await;
    let n = stored_newsletter(&f, &ws, &sid, &dest).await;
    nl::start_run(&f.state.delivery, &ws, &n, period(), false).await.unwrap();
    let job_id = nl::job_id(&n.id, "2025-W10", &sid);

    // Unknown job.
    let (s, _) = f.post_json(NEWSLETTER_PATH, Some(&token), report_json("nope", &sid, true)).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    // Another connector cannot answer this job, neither for our source nor its own.
    let (s, _) = f.post_json(NEWSLETTER_PATH, Some(&other_token), report_json(&job_id, &sid, true)).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    let (s, _) = f.post_json(NEWSLETTER_PATH, Some(&other_token), report_json(&job_id, &other_sid, true)).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    // No auth.
    let (s, _) = f.post_json(NEWSLETTER_PATH, None, report_json(&job_id, &sid, true)).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);

    let (s, body) = f.post_json(NEWSLETTER_PATH, Some(&token), report_json(&job_id, &sid, true)).await;
    assert_eq!(s, StatusCode::OK, "{body}");
    // Second report for the same job: the job is consumed.
    let (s, _) = f.post_json(NEWSLETTER_PATH, Some(&token), report_json(&job_id, &sid, true)).await;
    assert_eq!(s, StatusCode::NOT_FOUND);

    let run = nl::get_run(&f.state.repo, &ws, &n.id, "2025-W10").await.unwrap().unwrap();
    let report = &run.reports[0];
    assert_eq!(report.sections.len(), 1, "sections not requested by the job are dropped");
    let items = &report.sections[0].items;
    assert_eq!(items[0].poster_url.as_deref(), Some("https://image.tmdb.org/p.jpg"));
    assert_eq!(items[0].link, None, "non-https / LAN links dropped");
    assert_eq!(items[1].poster_url, None, "mediacover / LAN artwork dropped");
    assert_eq!(run.total_items, 2);
    // All reports in → rendered and handed to the outbox.
    assert_eq!(run.status, RunStatus::Sent, "{:?}", run.error);
    assert_eq!(run.deliveries.len(), 1);
    assert_eq!(run.deliveries[0].delivery_id, nl::delivery_id(&run.id, &dest));
    let r = run.rendered.as_ref().unwrap();
    assert!(r.text.contains("Severance"));
    let cfg: ConnectorConfig = serde_json::from_str(&get_bearer(&f, CONFIG_PATH, &token).await.1).unwrap();
    assert!(cfg.newsletter_jobs.is_empty(), "answered jobs are removed");
}

#[tokio::test]
async fn empty_report_is_skipped() {
    let f = fx();
    let ws = f.workspace("Home").await;
    let (_, token, sid) = newsletter_source(&f, &ws).await;
    let dest = f.destination(&ws).await;
    let n = stored_newsletter(&f, &ws, &sid, &dest).await;
    nl::start_run(&f.state.delivery, &ws, &n, period(), false).await.unwrap();
    let job_id = nl::job_id(&n.id, "2025-W10", &sid);
    let (s, _) = f.post_json(NEWSLETTER_PATH, Some(&token), report_json(&job_id, &sid, false)).await;
    assert_eq!(s, StatusCode::OK);
    let run = nl::get_run(&f.state.repo, &ws, &n.id, "2025-W10").await.unwrap().unwrap();
    assert_eq!(run.status, RunStatus::Skipped);
    assert!(run.deliveries.is_empty());
}

#[tokio::test]
async fn collecting_run_times_out() {
    let f = fx();
    let ws = f.workspace("Home").await;
    let (_, _, sid) = newsletter_source(&f, &ws).await;
    let dest = f.destination(&ws).await;
    let n = stored_newsletter(&f, &ws, &sid, &dest).await;
    nl::start_run(&f.state.delivery, &ws, &n, period(), false).await.unwrap();
    nl::tick(&f.state.delivery, util::now() + Duration::minutes(nl::COLLECT_TIMEOUT_MINS + 1)).await.unwrap();
    let run = nl::get_run(&f.state.repo, &ws, &n.id, "2025-W10").await.unwrap().unwrap();
    assert_eq!(run.sources[0].state, nl::JobState::TimedOut);
    assert_eq!(run.status, RunStatus::Skipped, "no data → skipped (skip_if_empty)");
}

#[tokio::test]
async fn send_now_creates_manual_run() {
    let f = fx();
    let admin = f.admin().await;
    let (_, _, sid) = newsletter_source(&f, &admin.ws).await;
    let dest = f.destination(&admin.ws).await;
    let n = stored_newsletter(&f, &admin.ws, &sid, &dest).await;
    let s = f
        .post_form(&admin, &format!("/newsletters/{}/send", n.id), &format!("_csrf={}", admin.csrf), Some(ORIGIN))
        .await;
    assert_eq!(s, StatusCode::SEE_OTHER);
    let runs = nl::list_runs(&f.state.repo, &admin.ws, &n.id).await.unwrap();
    assert_eq!(runs.len(), 1);
    assert!(runs[0].manual && runs[0].period_key.starts_with("manual-"));
    let (s, _, body) = f.get(Some(&admin), &format!("/newsletters/{}/runs/{}", n.id, runs[0].period_key)).await;
    assert_eq!(s, StatusCode::OK);
    assert!(body.contains("Sonarr"));
    let stored: Newsletter = f.state.repo.ws_get(&admin.ws, &n.id).await.unwrap().unwrap();
    assert_eq!(stored.last_period_key, None, "manual runs do not consume the scheduled period");
}

#[tokio::test]
async fn connectors_cannot_forge_newsletter_events() {
    let f = fx();
    let ws = f.workspace("Home").await;
    let (_, token, sid) = newsletter_source(&f, &ws).await;
    let mut ev = super::tests::event(&sid, "x");
    ev.origin = shared_types::Origin::Newsletter;
    let body = serde_json::to_string(&shared_types::protocol::EventBatch { events: vec![ev] }).unwrap();
    let (s, resp) = f.post_json(shared_types::protocol::EVENTS_PATH, Some(&token), body).await;
    assert!(s != StatusCode::OK || resp.contains("\"rejected\":1"), "{s} {resp}");
}

// ---- health & ntfy ---------------------------------------------------------------

#[tokio::test]
async fn health_is_sanitized_and_shown() {
    let f = fx();
    let admin = f.admin().await;
    let (_, token, sid) = newsletter_source(&f, &admin.ws).await;
    let mut health: Vec<HealthCheck> = (0..60)
        .map(|i| HealthCheck {
            source: format!("Check{i}"),
            level: HealthLevel::Warning,
            message: "x".repeat(1000),
            wiki_url: Some("http://wiki.servarr.com/sonarr".into()),
        })
        .collect();
    health[0].level = HealthLevel::Error;
    health[1].wiki_url = Some("https://wiki.servarr.com/sonarr/system#indexers".into());
    let report = StatusReport {
        connector_version: "0.2.0".into(),
        sources: vec![SourceStatus { source_id: sid.clone(), reachable: true, health, ..Default::default() }],
        unknown_key_rejections: 0,
    };
    let (s, _) = f.post_json(STATUS_PATH, Some(&token), serde_json::to_string(&report).unwrap()).await;
    assert_eq!(s, StatusCode::OK);
    let src: Source = f.state.repo.ws_get(&admin.ws, &sid).await.unwrap().unwrap();
    let h = &src.status.as_ref().unwrap().health;
    assert_eq!(h.len(), 50);
    assert!(h[0].message.chars().count() <= 300);
    assert_eq!(h[0].wiki_url, None);
    assert!(h[1].wiki_url.as_deref().unwrap().starts_with("https://"));
    let summary = source_health_summary(&src);
    assert_eq!(summary.level, "error");
    let (_, _, body) = f.get(Some(&admin), "/connections").await;
    assert!(body.contains("/static/icons/sonarr.svg"));
    let (_, _, body) = f.get(Some(&admin), &format!("/connections/sources/{sid}")).await;
    assert!(body.contains("Check1"));
}

#[tokio::test]
async fn ntfy_flag_reaches_connector_config() {
    let f = fx();
    let admin = f.admin().await;
    let (cid, token) = f.connector(&admin.ws).await;
    // A valid public key is needed to seal the generated ingest key.
    let sk = crypto_box::SecretKey::generate(&mut rand::rngs::OsRng);
    let pk = base64::Engine::encode(&base64::engine::general_purpose::STANDARD, sk.public_key().as_bytes());
    f.state
        .repo
        .ws_update::<Connector, _>(&admin.ws, &cid, |c| {
            c.map(|mut c| {
                c.public_key_b64 = pk.clone();
                c
            })
        })
        .await
        .unwrap();
    let form = format!(
        "_csrf={}&app=custom&name=Scripts&connector_id={cid}&base_url=http%3A%2F%2Flocalhost&enabled=1&ntfy_ingest_enabled=1&generate_ingest=1&poll_interval_secs=300",
        admin.csrf
    );
    let (s, _, body) = post_form_body(&f, &admin, "/connections/sources", &form).await;
    assert_eq!(s, StatusCode::OK, "{body}");
    let (_, body) = get_bearer(&f, CONFIG_PATH, &token).await;
    let cfg: ConnectorConfig = serde_json::from_str(&body).unwrap();
    assert_eq!(cfg.sources.len(), 1);
    assert!(cfg.sources[0].ntfy_ingest_enabled);

    // Login credentials for qBittorrent are sealed and flagged, never echoed back.
    let form = format!(
        "_csrf={}&app=qbittorrent&name=QB&connector_id={cid}&base_url=http%3A%2F%2Fqb%3A8080&enabled=1&poll_enabled=1&login_username=admin&login_password=hunter2hunter2&poll_interval_secs=300",
        admin.csrf
    );
    let (s, _, _) = post_form_body(&f, &admin, "/connections/sources", &form).await;
    assert_eq!(s, StatusCode::SEE_OTHER);
    let sources: Vec<Source> = f.state.repo.ws_list(&admin.ws).await.unwrap();
    let qb = sources.iter().find(|s| s.app == AppKind::Qbittorrent).unwrap();
    assert!(qb.secret_flags.login);
    let (_, _, page) = f.get(Some(&admin), &format!("/connections/sources/{}", qb.id)).await;
    assert!(!page.contains("hunter2hunter2"));
}

// ---- URL builder -------------------------------------------------------------------

fn svc(id: &str) -> &'static apprise_rs::ServiceInfo {
    apprise_rs::services().into_iter().find(|s| s.id == id).unwrap_or_else(|| panic!("service {id}"))
}

#[test]
fn template_parsing_and_secret_detection() {
    let (schema, parts) = ub::parse_template("discord://{webhook_id}/{webhook_token}");
    assert_eq!(schema, "discord");
    assert_eq!(
        parts,
        vec![ub::Part::Field("webhook_id".into()), ub::Part::Lit("/".into()), ub::Part::Field("webhook_token".into())]
    );
    assert!(ub::is_secret("webhook_token"));
    assert!(ub::is_secret("apikey") && ub::is_secret("password") && ub::is_secret("TokenA"));
    assert!(ub::is_secret("private_key_der_b64url"));
    assert!(!ub::is_secret("public_key") && !ub::is_secret("host") && !ub::is_secret("phone"));
    assert!(ub::is_host("host") && ub::is_host("device_host") && !ub::is_host("hostname_of_x"));
    for s in apprise_rs::services() {
        let (_, parts) = ub::parse_template(s.example);
        assert!(!ub::field_names(&parts).is_empty() || !s.example.contains('{'), "{}", s.id);
    }
}

fn input(pairs: &[(&str, &str)]) -> ub::BuildInput {
    ub::BuildInput { values: pairs.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect(), ..Default::default() }
}

#[test]
fn build_encodes_and_round_trips() {
    let discord = svc("discord");
    let mut i = input(&[("webhook_id", "123456"), ("webhook_token", "ab/c d+e")]);
    i.format = "markdown".into();
    i.extra = "avatar=no\n-x=1".into();
    let url = ub::build(discord, &i).unwrap();
    assert_eq!(url, "discord://123456/ab%2Fc%20d%2Be?format=markdown&avatar=no&-x=1");
    let back = ub::parse_existing(discord, &url).unwrap();
    assert_eq!(back.values, i.values);
    assert_eq!(back.format, "markdown");
    assert_eq!(back.extra, "avatar=no\n-x=1");

    // Missing fields and bad extras are reported per field.
    let errs = ub::build(discord, &input(&[("webhook_id", "1")])).unwrap_err();
    assert!(errs.iter().any(|(k, _)| k == "webhook_token"));
    let mut bad = input(&[("webhook_id", "1"), ("webhook_token", "t")]);
    bad.extra = "a b=c".into();
    assert!(ub::build(discord, &bad).unwrap_err().iter().any(|(k, _)| k == "extra"));
    let long = "x".repeat(ub::MAX_FIELD + 1);
    let errs = ub::build(discord, &input(&[("webhook_id", &long), ("webhook_token", "t")])).unwrap_err();
    assert!(errs.iter().any(|(k, _)| k == "webhook_id"));

    // Hosts keep their port.
    let ntfy = svc("ntfy");
    let mut i = input(&[("host", "ntfy.example.com:8443"), ("topic", "alerts")]);
    i.schema = "ntfys".into();
    let url = ub::build(ntfy, &i).unwrap();
    assert_eq!(url, "ntfys://ntfy.example.com:8443/alerts");
    assert!(apprise_rs::parse(&url).is_ok());
    let errs = ub::build(ntfy, &input(&[("host", "evil/host"), ("topic", "a")])).unwrap_err();
    assert!(errs.iter().any(|(k, _)| k == "host"));
    // Another service's URL does not parse against this template.
    assert!(ub::parse_existing(ntfy, "discord://1/2").is_err());
}

#[test]
fn round_trip_for_templates_with_query_and_trailing_parts() {
    let mailto = svc("email");
    let i = input(&[("user", "me"), ("password", "p@ss:w/rd"), ("domain", "example.com"), ("email", "to@example.com")]);
    let url = ub::build(mailto, &i).unwrap();
    assert!(url.contains("?to=to%40example.com"), "{url}");
    let back = ub::parse_existing(mailto, &url).unwrap();
    assert_eq!(back.values, i.values);
}

#[tokio::test]
async fn url_builder_pages() {
    let f = fx();
    let admin = f.admin().await;
    let (s, _, body) = f.get(Some(&admin), "/url-builder").await;
    assert_eq!(s, StatusCode::OK);
    assert!(body.contains("/url-builder/discord"));
    let (_, _, body) = f.get(Some(&admin), "/url-builder?q=telegr").await;
    assert!(body.contains("/url-builder/tgram") || body.contains("Telegram"));
    let (s, _, body) = f.get(Some(&admin), "/url-builder/discord").await;
    assert_eq!(s, StatusCode::OK);
    assert!(body.contains("type=\"password\""));
    let (s, _, _) = f.get(Some(&admin), "/url-builder/nope").await;
    assert_eq!(s, StatusCode::NOT_FOUND);

    let form = format!("_csrf={}&action=build&schema=discord&f0=123456&f1=SuperSecretToken1&format=", admin.csrf);
    let (s, h, body) = post_form_body(&f, &admin, "/url-builder/discord", &form).await;
    assert_eq!(s, StatusCode::OK, "{body}");
    assert_eq!(h[header::CACHE_CONTROL], "no-store");
    let body = body.replace("&#x2f;", "/");
    assert!(body.contains("discord://123456/SuperSecretToken1"), "full URL in the reveal");
    assert!(body.contains("action=\"/destinations\"") && body.contains("name=\"kind\" value=\"apprise\""));
    assert_eq!(body.matches("SuperSecretToken1").count(), 2, "secret only in the reveal + hidden create field");

    let form = format!("_csrf={}&action=parse&paste={}", admin.csrf, enc("discord://42/tok%2Fen?format=html"));
    let (s, _, body) = post_form_body(&f, &admin, "/url-builder/discord", &form).await;
    assert_eq!(s, StatusCode::OK);
    let body = body.replace("&#x2f;", "/");
    assert!(body.contains("value=\"42\"") && body.contains("value=\"tok/en\""));
    let form = format!("_csrf={}&action=parse&paste={}", admin.csrf, enc("tgram://1/2"));
    let (s, _, _) = post_form_body(&f, &admin, "/url-builder/discord", &form).await;
    assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY);
}
