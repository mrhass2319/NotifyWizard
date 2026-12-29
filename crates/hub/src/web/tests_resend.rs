//! Resend API integration: pickers, recipient lists, segment delivery,
//! webhook registration (Resend mocked with wiremock).

use axum::http::StatusCode;
use serde_json::{json, Value};
use shared_types::Severity;
use templates::Rendered;
use wiremock::matchers::{header_regex, method, path};
use wiremock::{Mock, MockServer, Request, Respond, ResponseTemplate};

use super::tests::{Fx, UserFx, ORIGIN};
use crate::auth::PasswordCfg;
use crate::config::Config;
use crate::models::*;
use crate::repo::{Repo, WorkspaceId};
use crate::state::AppState;
use crate::util;

const SEG: &str = "78261eea-8f8b-4381-83c6-79fa7120f1cf";
const SEG_OTHER: &str = "0a0a0a0a-8f8b-4381-83c6-79fa7120f1cf";
const TOPIC: &str = "b6d24b8e-af0b-4c3c-be0c-359bbd97381e";
const SECRET: &str = "whsec_c2VjcmV0c2VjcmV0c2VjcmV0";

fn mock_fx(server: &MockServer) -> Fx {
    let state =
        AppState::new(Config::for_tests(), Repo::in_memory(), PasswordCfg::TESTING, Some(server.uri())).expect("state");
    let app = super::router(state.clone());
    Fx { state, app }
}

async fn with_key(f: &Fx, ws: &WorkspaceId) {
    let mut s = f.state.repo.settings(ws).await.unwrap();
    s.resend_api_key = Some("re_test_key".into());
    f.state.repo.put_settings(ws, &s).await.unwrap();
}

fn list(data: Value) -> ResponseTemplate {
    ResponseTemplate::new(200).set_body_json(json!({"object": "list", "has_more": false, "data": data}))
}

async fn mount_get(server: &MockServer, p: &str, resp: ResponseTemplate) {
    Mock::given(method("GET")).and(path(p)).respond_with(resp).mount(server).await;
}

/// A full-access account: one verified + one pending domain, an inbox, a
/// segment, a topic, no webhooks.
async fn mount_account(server: &MockServer) {
    mount_get(
        server,
        "/domains",
        list(json!([
            {"id": "d1d1d1d1-0000-0000-0000-000000000001", "name": "example.com", "status": "verified"},
            {"id": "d1d1d1d1-0000-0000-0000-000000000002", "name": "pending.example", "status": "pending"}
        ])),
    )
    .await;
    mount_get(
        server,
        "/inboxes",
        list(json!([{"id": "i1i1i1i1-0000-0000-0000-000000000001", "email_address": "alerts@example.com", "from_name": "Alerts"}])),
    )
    .await;
    mount_get(server, "/segments", list(json!([{"id": SEG, "name": "Household"}]))).await;
    mount_get(server, "/segments/metrics", ResponseTemplate::new(404)).await;
    mount_get(server, "/topics", list(json!([{"id": TOPIC, "name": "Downloads"}]))).await;
    mount_get(server, "/webhooks", list(json!([]))).await;
    mount_get(server, "/emails/metrics", ResponseTemplate::new(404)).await;
}

async fn mount_restricted(server: &MockServer) {
    Mock::given(method("GET"))
        .respond_with(ResponseTemplate::new(401).set_body_json(json!({
            "statusCode": 401, "name": "restricted_api_key",
            "message": "This API key is restricted to only send emails"
        })))
        .mount(server)
        .await;
}

fn enc(s: &str) -> String {
    url::form_urlencoded::byte_serialize(s.as_bytes()).collect()
}

fn resend_form(u: &UserFx, extra: &str) -> String {
    format!("_csrf={}&kind=resend&name=Mail&enabled=1&{extra}", u.csrf)
}

async fn only_dest(f: &Fx, ws: &WorkspaceId) -> Destination {
    let mut d: Vec<Destination> = f.state.repo.ws_list(ws).await.unwrap();
    assert_eq!(d.len(), 1);
    d.remove(0)
}

#[tokio::test]
async fn destination_form_offers_api_pickers() {
    let server = MockServer::start().await;
    mount_account(&server).await;
    let f = mock_fx(&server);
    let u = f.admin().await;
    with_key(&f, &u.ws).await;
    let (s, _, body) = f.get(Some(&u), "/destinations/new?kind=resend").await;
    assert_eq!(s, StatusCode::OK);
    assert!(body.contains("Alerts &lt;alerts@example.com&gt;"), "inbox sender offered");
    assert!(body.contains(r#"<option value="example.com""#), "verified domain offered");
    assert!(!body.contains(r#"<option value="pending.example""#), "unverified domain hidden");
    assert!(body.contains(SEG) && body.contains("Household"));
    assert!(body.contains(TOPIC) && body.contains("Downloads"));
    assert!(!body.contains("re_test_key"));
}

#[tokio::test]
async fn saving_pickers_validates_against_the_account() {
    let server = MockServer::start().await;
    mount_account(&server).await;
    let f = mock_fx(&server);
    let u = f.admin().await;
    with_key(&f, &u.ws).await;

    let inbox = format!("sender_mode=inbox&from_inbox={}", enc("Alerts <alerts@example.com>"));
    // Unknown segment, unknown inbox, unverified domain: rejected.
    for bad in [
        format!("{inbox}&recipients_mode=segment&segment_id={SEG_OTHER}"),
        format!("sender_mode=inbox&from_inbox={}&recipients_mode=manual&to=a%40b.test", enc("x <x@evil.test>")),
        "sender_mode=domain&from_local=alerts&from_domain=pending.example&recipients_mode=manual&to=a%40b.test".into(),
        format!("{inbox}&recipients_mode=segment&segment_manual={}", enc("../emails")),
        format!("{inbox}&recipients_mode=manual&to=a%40b.test&reply_to_inbox={}", enc("other@example.com")),
    ] {
        let s = f.post_form(&u, "/destinations", &resend_form(&u, &bad), Some(ORIGIN)).await;
        assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY, "{bad}");
    }
    assert!(f.state.repo.ws_list::<Destination>(&u.ws).await.unwrap().is_empty());

    let ok = format!(
        "{inbox}&recipients_mode=segment&segment_id={SEG}&topic_id={TOPIC}&reply_to_inbox=alerts%40example.com"
    );
    let s = f.post_form(&u, "/destinations", &resend_form(&u, &ok), Some(ORIGIN)).await;
    assert_eq!(s, StatusCode::SEE_OTHER);
    let d = only_dest(&f, &u.ws).await;
    let DestinationKind::Resend { from, to, reply_to, recipients } = d.kind else { panic!("kind") };
    assert_eq!(from, "Alerts <alerts@example.com>");
    assert!(to.is_empty());
    assert_eq!(reply_to.as_deref(), Some("alerts@example.com"));
    assert_eq!(recipients, ResendRecipients::Segment { segment_id: SEG.into(), topic_id: Some(TOPIC.into()) });

    // The edit form re-selects the stored choices.
    let (_, _, body) = f.get(Some(&u), &format!("/destinations/{}", d.id)).await;
    assert!(body.contains(&format!(r#"<option value="{SEG}" selected"#)));

    // Domain sender builds the address.
    let dom = "sender_mode=domain&from_name=Hub&from_local=alerts&from_domain=example.com&recipients_mode=manual&to=a%40b.test";
    let s = f.post_form(&u, &format!("/destinations/{}", d.id), &resend_form(&u, dom), Some(ORIGIN)).await;
    assert_eq!(s, StatusCode::SEE_OTHER);
    let d = only_dest(&f, &u.ws).await;
    let DestinationKind::Resend { from, recipients, .. } = d.kind else { panic!("kind") };
    assert_eq!(from, "Hub <alerts@example.com>");
    assert_eq!(recipients, ResendRecipients::Manual);
}

#[tokio::test]
async fn restricted_key_falls_back_to_manual_entry() {
    let server = MockServer::start().await;
    mount_restricted(&server).await;
    let f = mock_fx(&server);
    let u = f.admin().await;
    with_key(&f, &u.ws).await;

    let (s, _, body) = f.get(Some(&u), "/destinations/new?kind=resend").await;
    assert_eq!(s, StatusCode::OK);
    assert!(body.contains("sending-only"), "hint shown");
    assert!(body.contains(r#"name="from""#) && !body.contains(r#"name="from_inbox""#));

    let seg = format!("sender_mode=manual&from={}&recipients_mode=segment&segment_manual={SEG}", enc("a@example.com"));
    let s = f.post_form(&u, "/destinations", &resend_form(&u, &seg), Some(ORIGIN)).await;
    assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY);

    let manual = format!("from={}&to=me%40example.test", enc("Hub <a@example.com>"));
    let s = f.post_form(&u, "/destinations", &resend_form(&u, &manual), Some(ORIGIN)).await;
    assert_eq!(s, StatusCode::SEE_OTHER);

    let (s, _, body) = f.get(Some(&u), "/resend").await;
    assert_eq!(s, StatusCode::OK);
    assert!(body.contains("sending-only"));
    let (s, _, _) = f.get(Some(&u), "/destinations").await;
    assert_eq!(s, StatusCode::OK);
}

#[tokio::test]
async fn recipient_list_crud_validation_and_csrf() {
    let f = super::tests::fx();
    let u = f.admin().await;
    let viewer = f.user_in(&u.ws, Role::Viewer).await;

    let body = |name: &str, emails: &str| format!("_csrf={}&name={}&emails={}", u.csrf, enc(name), enc(emails));
    assert_eq!(
        f.post_form(&u, "/recipient-lists", &body("Bad", "ok@example.com\nnot-an-email"), Some(ORIGIN)).await,
        StatusCode::UNPROCESSABLE_ENTITY
    );
    assert_eq!(
        f.post_form(&u, "/recipient-lists", &body("", "ok@example.com"), Some(ORIGIN)).await,
        StatusCode::UNPROCESSABLE_ENTITY
    );
    let too_many: Vec<String> = (0..=MAX_RECIPIENT_LIST_SIZE).map(|i| format!("u{i}@example.com")).collect();
    assert_eq!(
        f.post_form(&u, "/recipient-lists", &body("Big", &too_many.join("\n")), Some(ORIGIN)).await,
        StatusCode::UNPROCESSABLE_ENTITY
    );
    // CSRF / role.
    let no_csrf = format!("name=X&emails={}", enc("a@example.com"));
    assert_eq!(f.post_form(&u, "/recipient-lists", &no_csrf, Some(ORIGIN)).await, StatusCode::FORBIDDEN);
    let vbody = format!("_csrf={}&name=X&emails={}", viewer.csrf, enc("a@example.com"));
    assert_eq!(f.post_form(&viewer, "/recipient-lists", &vbody, Some(ORIGIN)).await, StatusCode::FORBIDDEN);
    assert!(f.state.repo.ws_list::<RecipientList>(&u.ws).await.unwrap().is_empty());

    let s = f
        .post_form(&u, "/recipient-lists", &body("Family", "B@Example.com, a@example.com; b@example.com"), Some(ORIGIN))
        .await;
    assert_eq!(s, StatusCode::SEE_OTHER);
    let lists: Vec<RecipientList> = f.state.repo.ws_list(&u.ws).await.unwrap();
    let l = &lists[0];
    assert_eq!(l.emails, vec!["a@example.com".to_owned(), "b@example.com".to_owned()]);

    let (s, _, page) = f.get(Some(&u), "/recipient-lists").await;
    assert_eq!(s, StatusCode::OK);
    assert!(page.contains("Family"));
    let (s, _, page) = f.get(Some(&u), &format!("/recipient-lists/{}", l.id)).await;
    assert_eq!(s, StatusCode::OK);
    assert!(page.contains("b@example.com"));

    let s =
        f.post_form(&u, &format!("/recipient-lists/{}", l.id), &body("Family", "c@example.com"), Some(ORIGIN)).await;
    assert_eq!(s, StatusCode::SEE_OTHER);
    let got: RecipientList = f.state.repo.ws_get(&u.ws, &l.id).await.unwrap().unwrap();
    assert_eq!(got.emails, vec!["c@example.com".to_owned()]);

    // A destination using the list blocks deletion.
    let dest = format!("from={}&recipients_mode=list&list_id={}", enc("a@example.com"), l.id);
    assert_eq!(f.post_form(&u, "/destinations", &resend_form(&u, &dest), Some(ORIGIN)).await, StatusCode::SEE_OTHER);
    let del = format!("_csrf={}", u.csrf);
    assert_eq!(
        f.post_form(&u, &format!("/recipient-lists/{}/delete", l.id), "", Some(ORIGIN)).await,
        StatusCode::FORBIDDEN
    );
    f.post_form(&u, &format!("/recipient-lists/{}/delete", l.id), &del, Some(ORIGIN)).await;
    assert!(f.state.repo.ws_get::<RecipientList>(&u.ws, &l.id).await.unwrap().is_some(), "in use");

    let d = only_dest(&f, &u.ws).await;
    f.state.repo.ws_delete::<Destination>(&u.ws, &d.id).await.unwrap();
    assert_eq!(
        f.post_form(&u, &format!("/recipient-lists/{}/delete", l.id), &del, Some(ORIGIN)).await,
        StatusCode::SEE_OTHER
    );
    assert!(f.state.repo.ws_get::<RecipientList>(&u.ws, &l.id).await.unwrap().is_none());
}

/// Answers `/emails/batch` with one id per submitted email.
struct BatchEcho;

impl Respond for BatchEcho {
    fn respond(&self, req: &Request) -> ResponseTemplate {
        let emails: Vec<Value> = serde_json::from_slice(&req.body).unwrap();
        let data: Vec<Value> = (0..emails.len()).map(|_| json!({"id": util::new_id()})).collect();
        ResponseTemplate::new(200).set_body_json(json!({ "data": data }))
    }
}

fn rendered() -> Rendered {
    Rendered { subject: "Imported".into(), text: "t".into(), markdown: None, html: Some("<p>h</p>".into()) }
}

#[tokio::test]
async fn segment_delivery_expands_filters_and_batches() {
    let server = MockServer::start().await;
    let mut contacts: Vec<Value> = (0..150)
        .map(|i| json!({"id": format!("c{i:07}-0000-0000-0000-000000000000"), "email": format!("user{i:03}@example.com")}))
        .collect();
    contacts
        .push(json!({"id": "cu000001-0000-0000-0000-000000000000", "email": "gone@example.com", "unsubscribed": true}));
    contacts.push(json!({"id": "cd000001-0000-0000-0000-000000000000", "email": "USER000@example.com"}));
    mount_get(&server, &format!("/segments/{SEG}/contacts"), list(Value::Array(contacts))).await;
    Mock::given(method("GET"))
        .and(path("/suppressions"))
        .respond_with(list(json!([{"id": "s0000001-0000-0000-0000-000000000000", "email": "user149@example.com"}])))
        .expect(1)
        .mount(&server)
        .await;
    for n in 0..2 {
        Mock::given(method("POST"))
            .and(path("/emails/batch"))
            .and(header_regex("idempotency-key", &format!("^idem-b{n}-[0-9a-f]{{16}}$")))
            .respond_with(BatchEcho)
            .expect(2)
            .mount(&server)
            .await;
    }

    let f = mock_fx(&server);
    let ws = f.workspace("Home").await;
    with_key(&f, &ws).await;
    let settings = f.state.repo.settings(&ws).await.unwrap();
    let dest = Destination {
        id: util::new_id(),
        name: "Segment".into(),
        kind: DestinationKind::Resend {
            from: "Alerts <alerts@example.com>".into(),
            to: vec![],
            reply_to: None,
            recipients: ResendRecipients::Segment { segment_id: SEG.into(), topic_id: Some(TOPIC.into()) },
        },
        allow_sensitive: false,
        allow_remote_images: false,
        enabled: true,
        created_at: util::now(),
    };
    for _ in 0..2 {
        let (res, ids) = crate::delivery::send_rendered_with_ids(
            &f.state.delivery,
            &ws,
            &settings,
            &dest,
            &rendered(),
            Severity::Info,
            "idem",
        )
        .await;
        assert!(matches!(res, crate::delivery::SendResult::Accepted { .. }), "{res:?}");
        assert_eq!(ids.len(), 149, "150 subscribed, duplicate merged, one suppressed");
    }

    let batches: Vec<Vec<Value>> = server
        .received_requests()
        .await
        .unwrap()
        .iter()
        .filter(|r| r.url.path() == "/emails/batch")
        .map(|r| serde_json::from_slice(&r.body).unwrap())
        .collect();
    assert_eq!(batches.len(), 4, "two chunks, twice (contacts served from cache the second time)");
    assert_eq!(batches[0].len(), 100);
    assert_eq!(batches[1].len(), 49);
    let all: Vec<&Value> = batches[..2].iter().flatten().collect();
    for e in &all {
        assert_eq!(e["to"].as_array().unwrap().len(), 1, "one private email per recipient");
        assert_eq!(e["topic_id"], TOPIC);
    }
    let to: Vec<&str> = all.iter().map(|e| e["to"][0].as_str().unwrap()).collect();
    assert!(!to.contains(&"gone@example.com") && !to.contains(&"user149@example.com"));
    let contact_calls =
        server.received_requests().await.unwrap().iter().filter(|r| r.url.path().contains("/contacts")).count();
    assert_eq!(contact_calls, 1);
}

#[tokio::test]
async fn list_delivery_and_recipient_cap() {
    let server = MockServer::start().await;
    Mock::given(method("POST")).and(path("/emails/batch")).respond_with(BatchEcho).expect(1).mount(&server).await;
    let f = mock_fx(&server);
    let ws = f.workspace("Home").await;
    with_key(&f, &ws).await;
    let settings = f.state.repo.settings(&ws).await.unwrap();
    let mk = |id: &str, emails: Vec<String>| RecipientList {
        id: id.into(),
        name: id.into(),
        emails,
        created_at: util::now(),
        updated_at: util::now(),
    };
    let small = mk("small", vec!["a@example.com".into(), "b@example.com".into()]);
    let big = mk("big", (0..=MAX_RECIPIENT_LIST_SIZE).map(|i| format!("u{i}@example.com")).collect());
    f.state.repo.ws_put(&ws, &small.id, &small).await.unwrap();
    f.state.repo.ws_put(&ws, &big.id, &big).await.unwrap();
    let dest = |list_id: &str| Destination {
        id: util::new_id(),
        name: "List".into(),
        kind: DestinationKind::Resend {
            from: "a@example.com".into(),
            to: vec![],
            reply_to: None,
            recipients: ResendRecipients::List { list_id: list_id.into() },
        },
        allow_sensitive: false,
        allow_remote_images: false,
        enabled: true,
        created_at: util::now(),
    };
    let send = |d: Destination| {
        let (f, ws, settings) = (&f, &ws, &settings);
        async move {
            crate::delivery::send_rendered_with_ids(
                &f.state.delivery,
                ws,
                settings,
                &d,
                &rendered(),
                Severity::Info,
                "k",
            )
            .await
        }
    };
    let (res, ids) = send(dest("small")).await;
    assert!(matches!(res, crate::delivery::SendResult::Accepted { .. }), "{res:?}");
    assert_eq!(ids.len(), 2);
    let (res, _) = send(dest("big")).await;
    assert!(matches!(res, crate::delivery::SendResult::Rejected(_)), "{res:?}");
    let (res, _) = send(dest("missing")).await;
    assert!(matches!(res, crate::delivery::SendResult::Rejected(_)), "{res:?}");
}

#[tokio::test]
async fn register_webhook_creates_and_stores_secret() {
    let server = MockServer::start().await;
    mount_get(&server, "/webhooks", list(json!([]))).await;
    Mock::given(method("POST"))
        .and(path("/webhooks"))
        .respond_with(ResponseTemplate::new(201).set_body_json(
            json!({"object": "webhook", "id": "4dd369bc-aa82-4ff3-97de-514ae3000ee0", "signing_secret": SECRET}),
        ))
        .expect(1)
        .mount(&server)
        .await;
    let f = mock_fx(&server);
    let u = f.admin().await;
    with_key(&f, &u.ws).await;

    assert_eq!(f.post_form(&u, "/resend/webhook", "", Some(ORIGIN)).await, StatusCode::FORBIDDEN);
    let op = f.user_in(&u.ws, Role::Operator).await;
    assert_eq!(
        f.post_form(&op, "/resend/webhook", &format!("_csrf={}", op.csrf), Some(ORIGIN)).await,
        StatusCode::FORBIDDEN
    );
    assert!(f.state.repo.settings(&u.ws).await.unwrap().resend_webhook_secret.is_none());

    let s = f.post_form(&u, "/resend/webhook", &format!("_csrf={}", u.csrf), Some(ORIGIN)).await;
    assert_eq!(s, StatusCode::SEE_OTHER);
    assert_eq!(f.state.repo.settings(&u.ws).await.unwrap().resend_webhook_secret.as_deref(), Some(SECRET));
    let posted = server.received_requests().await.unwrap().into_iter().find(|r| r.method.as_str() == "POST").unwrap();
    let body: Value = serde_json::from_slice(&posted.body).unwrap();
    assert_eq!(body["endpoint"], format!("{ORIGIN}/webhooks/resend/{}", u.ws.as_str()));
}

#[tokio::test]
async fn register_webhook_adopts_existing_hub_webhook() {
    let server = MockServer::start().await;
    let f = mock_fx(&server);
    let u = f.admin().await;
    with_key(&f, &u.ws).await;
    let hook = "4dd369bc-aa82-4ff3-97de-514ae3000ee0";
    let endpoint = format!("{ORIGIN}/webhooks/resend/{}", u.ws.as_str());
    mount_get(
        &server,
        "/webhooks",
        list(json!([{"id": hook, "endpoint": endpoint, "status": "enabled", "events": ["email.delivered"]}])),
    )
    .await;
    mount_get(
        &server,
        &format!("/webhooks/{hook}"),
        ResponseTemplate::new(200).set_body_json(json!({"id": hook, "endpoint": endpoint, "signing_secret": SECRET})),
    )
    .await;
    Mock::given(method("POST"))
        .and(path("/webhooks"))
        .respond_with(ResponseTemplate::new(500))
        .expect(0)
        .mount(&server)
        .await;

    let s = f.post_form(&u, "/resend/webhook", &format!("_csrf={}", u.csrf), Some(ORIGIN)).await;
    assert_eq!(s, StatusCode::SEE_OTHER);
    assert_eq!(f.state.repo.settings(&u.ws).await.unwrap().resend_webhook_secret.as_deref(), Some(SECRET));
}

#[tokio::test]
async fn overview_shows_account_and_health() {
    let server = MockServer::start().await;
    mount_account(&server).await;
    mount_get(&server, "/emails", list(json!([]))).await;
    mount_get(&server, "/broadcasts", list(json!([]))).await;
    mount_get(&server, "/suppressions", list(json!([]))).await;
    let f = mock_fx(&server);
    let u = f.admin().await;

    let (s, _, body) = f.get(Some(&u), "/resend").await;
    assert_eq!(s, StatusCode::OK);
    assert!(body.contains("Settings"), "no-key notice");

    with_key(&f, &u.ws).await;
    let (s, _, body) = f.get(Some(&u), "/resend").await;
    assert_eq!(s, StatusCode::OK);
    for needle in ["example.com", "pending.example", "alerts@example.com", "Household", "Downloads", "Register webhook"]
    {
        assert!(body.contains(needle), "{needle}");
    }
    assert!(!body.contains("re_test_key"));
    // One API round per minute: a second view is served from the cache.
    let before = server.received_requests().await.unwrap().len();
    f.get(Some(&u), "/resend").await;
    assert_eq!(server.received_requests().await.unwrap().len(), before);

    let health = crate::resend_api::resend_health(&f.state.delivery, &u.ws, ORIGIN).await;
    assert!(health.iter().any(|h| h.message.contains("pending.example")), "{health:?}");
    assert!(health.iter().any(|h| h.message.to_lowercase().contains("webhook")), "{health:?}");
}

#[test]
fn newsletter_audience_id_is_read_as_segment() {
    let a: crate::newsletter::ResendAudience =
        serde_json::from_value(json!({"destination_id": "d", "audience_id": SEG})).unwrap();
    assert_eq!(a.segment_id, SEG);
    assert_eq!(a.topic_id, None);
}

#[tokio::test]
async fn batch_idempotency_conflict_is_retried_not_assumed_sent() {
    let server = MockServer::start().await;
    let f = mock_fx(&server);
    let ws = f.workspace("Home").await;
    with_key(&f, &ws).await;
    let list_id = {
        let l = RecipientList {
            id: util::new_id(),
            name: "Family".into(),
            emails: vec!["a@example.com".into(), "b@example.com".into()],
            created_at: util::now(),
            updated_at: util::now(),
        };
        f.state.repo.ws_put(&ws, &l.id, &l).await.unwrap();
        l.id
    };
    Mock::given(method("POST"))
        .and(path("/emails/batch"))
        .respond_with(ResponseTemplate::new(409).set_body_json(
            json!({"statusCode": 409, "name": "concurrent_idempotent_requests", "message": "in progress"}),
        ))
        .mount(&server)
        .await;
    let settings = f.state.repo.settings(&ws).await.unwrap();
    let dest = Destination {
        id: util::new_id(),
        name: "List".into(),
        kind: DestinationKind::Resend {
            from: "Alerts <alerts@example.com>".into(),
            to: vec![],
            reply_to: None,
            recipients: ResendRecipients::List { list_id },
        },
        allow_sensitive: false,
        allow_remote_images: false,
        enabled: true,
        created_at: util::now(),
    };
    let (res, ids) = crate::delivery::send_rendered_with_ids(
        &f.state.delivery,
        &ws,
        &settings,
        &dest,
        &rendered(),
        Severity::Info,
        "idem",
    )
    .await;
    assert!(matches!(res, crate::delivery::SendResult::Transient { .. }), "{res:?}");
    assert!(ids.is_empty());
}
