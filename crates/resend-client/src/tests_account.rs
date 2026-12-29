#![allow(clippy::unwrap_used)]

use super::*;
use secrecy::ExposeSecret;
use wiremock::matchers::{body_json, header, method, path, query_param, query_param_is_missing};
use wiremock::{Mock, MockServer, ResponseTemplate};

const KEY: &str = "re_test_supersecretkey";
const SEG: &str = "78261eea-8f8b-4381-83c6-79fa7120f1cf";
const TOPIC: &str = "b6d24b8e-af0b-4c3c-be0c-359bbd97381e";

fn client(server: &MockServer) -> ResendClient {
    ResendClient::new(SecretString::from(KEY), Some(&server.uri())).unwrap()
}

fn ok(body: serde_json::Value) -> ResponseTemplate {
    ResponseTemplate::new(200).set_body_json(body)
}

fn list(data: serde_json::Value) -> ResponseTemplate {
    ok(serde_json::json!({"object": "list", "has_more": false, "data": data}))
}

fn mail(to: &str) -> SendEmail {
    SendEmail {
        from: "Alerts <alerts@example.com>".into(),
        to: vec![to.into()],
        subject: "Imported".into(),
        text: Some("hi".into()),
        topic_id: Some(TOPIC.into()),
        ..Default::default()
    }
}

/// For every endpoint: 401 `restricted_api_key`, 429 with `retry-after`, and a
/// malformed 200 body map to the documented error kinds without leaking the key.
macro_rules! error_cases {
    ($name:ident, $m:expr, $p:expr, |$c:ident| $call:expr) => {
        #[tokio::test]
        async fn $name() {
            for case in 0..3 {
                let server = MockServer::start().await;
                let resp = match case {
                    0 => ResponseTemplate::new(401).set_body_json(serde_json::json!({
                        "statusCode": 401, "name": "restricted_api_key",
                        "message": "This API key is restricted to only send emails"
                    })),
                    1 => ResponseTemplate::new(429)
                        .insert_header("retry-after", "3")
                        .set_body_json(serde_json::json!({"name": "rate_limit_exceeded", "message": "Too many requests"})),
                    _ => ResponseTemplate::new(200).set_body_string("{\"data\": [ not json"),
                };
                Mock::given(method($m)).and(path($p)).respond_with(resp).mount(&server).await;
                let $c = client(&server);
                let e = $call.await.unwrap_err();
                assert!(!format!("{e:?}").contains(KEY));
                match case {
                    0 => {
                        assert!(e.is_restricted_key(), "{e:?}");
                        assert_eq!(e.kind, ErrorKind::Rejected);
                    }
                    1 => {
                        assert_eq!((e.kind.clone(), e.status, e.retry_after_secs), (ErrorKind::Transient, Some(429), Some(3)));
                        assert!(!e.is_restricted_key());
                    }
                    _ => assert_eq!(e.kind, ErrorKind::Unknown, "{e:?}"),
                }
            }
        }
    };
}

error_cases!(domains_errors, "GET", "/domains", |c| c.list_domains());
error_cases!(inboxes_errors, "GET", "/inboxes", |c| c.list_inboxes());
error_cases!(segments_errors, "GET", "/segments", |c| c.list_segments());
error_cases!(audiences_errors, "GET", "/segments", |c| c.list_audiences());
error_cases!(segment_metrics_errors, "GET", "/segments/metrics", |c| c.segment_metrics());
error_cases!(segment_contacts_errors, "GET", format!("/segments/{SEG}/contacts"), |c| c
    .list_segment_contacts(SEG, 500));
error_cases!(topics_errors, "GET", "/topics", |c| c.list_topics());
error_cases!(broadcasts_errors, "GET", "/broadcasts", |c| c.list_broadcasts(10));
error_cases!(get_broadcast_errors, "GET", "/broadcasts/b-1", |c| c.get_broadcast("b-1"));
error_cases!(emails_errors, "GET", "/emails", |c| c.list_emails(10));
error_cases!(get_email_errors, "GET", "/emails/e-1", |c| c.get_email("e-1"));
error_cases!(metrics_errors, "GET", "/emails/metrics", |c| c.email_metrics());
error_cases!(webhooks_errors, "GET", "/webhooks", |c| c.list_webhooks());
error_cases!(get_webhook_errors, "GET", "/webhooks/w-1", |c| c.get_webhook_secret("w-1"));
error_cases!(create_webhook_errors, "POST", "/webhooks", |c| c
    .create_webhook("https://hub.example.com/webhooks/resend/ws1", &["email.delivered"]));
error_cases!(suppressions_errors, "GET", "/suppressions", |c| c.list_suppressions(100));
error_cases!(batch_errors, "POST", "/emails/batch", |c| c.send_batch(&[mail("a@example.org")], "k-1"));

#[tokio::test]
async fn domains_status_and_capabilities() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/domains"))
        .and(header("authorization", format!("Bearer {KEY}").as_str()))
        .and(query_param("limit", "100"))
        .respond_with(list(serde_json::json!([
            {"id": "d91cd9bd-1176-453e-8fc1-35364d380206", "name": "example.com", "status": "verified",
             "region": "us-east-1", "capabilities": {"sending": "enabled", "receiving": "disabled"}},
            {"id": "d2", "name": "pending.example", "status": "pending"},
            {"id": "d3", "name": "nosend.example", "status": "verified", "capabilities": {"sending": "disabled"}},
            {"id": "d4", "name": "bad domain", "status": "verified"},
            {"id": "../x", "name": "evil.example", "status": "verified"}
        ])))
        .expect(1)
        .mount(&server)
        .await;
    let d = client(&server).list_domains().await.unwrap();
    assert_eq!(
        d.iter().map(|d| d.name.as_str()).collect::<Vec<_>>(),
        ["example.com", "pending.example", "nosend.example"]
    );
    assert!(d[0].is_verified() && d[0].can_send());
    assert!(!d[1].is_verified() && !d[1].can_send());
    assert!(d[2].is_verified() && !d[2].can_send());
    assert_eq!(d[0].capabilities.as_ref().and_then(|c| c.receiving.as_deref()), Some("disabled"));
}

#[tokio::test]
async fn inboxes_build_senders() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/inboxes"))
        .respond_with(list(serde_json::json!([
            {"id": "i1", "name": "Support", "email_address": "support@example.com", "from_name": "Ada from Support"},
            {"id": "i2", "name": "billing", "email_address": "billing@example.com", "from_name": null},
            {"id": "i3", "email_address": "x@example.com", "from_name": "Evil <a@b.c>"},
            {"id": "i4", "email_address": "not-an-address", "from_name": "X"}
        ])))
        .mount(&server)
        .await;
    let i = client(&server).list_inboxes().await.unwrap();
    assert_eq!(i.len(), 3);
    assert_eq!(i[0].sender(), "Ada from Support <support@example.com>");
    assert_eq!(i[1].sender(), "billing@example.com");
    assert_eq!(i[2].sender(), "x@example.com");
}

#[tokio::test]
async fn segments_metrics_and_audience_mapping() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/segments"))
        .respond_with(list(serde_json::json!([
            {"id": SEG, "name": "Registered Users", "created_at": "x"},
            {"id": "a/b", "name": "Bad"}
        ])))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/segments/metrics"))
        .and(query_param("dimensions", "segment"))
        .respond_with(ok(serde_json::json!({
            "object": "metrics", "totals": {"all_contacts": 12},
            "data": [{"id": SEG, "name": "Registered Users", "all_contacts": 12, "subscribers": 10}]
        })))
        .mount(&server)
        .await;
    let c = client(&server);
    let s = c.list_segments().await.unwrap();
    assert_eq!(s, vec![Segment { id: SEG.into(), name: "Registered Users".into(), created_at: Some("x".into()) }]);
    let m = c.segment_metrics().await.unwrap();
    assert_eq!((m[0].all_contacts, m[0].subscribers), (Some(12), Some(10)));
    assert_eq!(c.list_audiences().await.unwrap(), vec![Audience { id: SEG.into(), name: "Registered Users".into() }]);
}

#[tokio::test]
async fn audiences_fall_back_to_legacy_endpoint() {
    let server = MockServer::start().await;
    Mock::given(method("GET")).and(path("/segments")).respond_with(ResponseTemplate::new(404)).mount(&server).await;
    Mock::given(method("GET"))
        .and(path("/audiences"))
        .respond_with(list(serde_json::json!([{"id": SEG, "name": "Legacy"}])))
        .expect(1)
        .mount(&server)
        .await;
    assert_eq!(client(&server).list_audiences().await.unwrap()[0].name, "Legacy");
}

#[tokio::test]
async fn segment_contacts_paginate_and_honour_unsubscribed() {
    let server = MockServer::start().await;
    let p = format!("/segments/{SEG}/contacts");
    Mock::given(method("GET"))
        .and(path(p.as_str()))
        .and(query_param("limit", "100"))
        .and(query_param_is_missing("after"))
        .respond_with(ok(serde_json::json!({"object": "list", "has_more": true, "data": [
            {"id": "c1", "email": "a@example.org", "unsubscribed": false},
            {"id": "c2", "email": "b@example.org", "unsubscribed": true}
        ]})))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path(p.as_str()))
        .and(query_param("after", "c2"))
        .respond_with(ok(serde_json::json!({"object": "list", "has_more": false, "data": [
            {"id": "c3", "email": "c@example.org"},
            {"id": "c4", "email": "bad address"}
        ]})))
        .expect(1)
        .mount(&server)
        .await;
    let c = client(&server);
    let all = c.list_segment_contacts(SEG, 1000).await.unwrap();
    assert_eq!(all.len(), 3);
    assert!(all[1].unsubscribed);
    server.reset().await;
    Mock::given(method("GET"))
        .and(path(p.as_str()))
        .respond_with(list(serde_json::json!([
            {"id": "c1", "email": "a@example.org", "unsubscribed": false},
            {"id": "c2", "email": "b@example.org", "unsubscribed": true},
            {"id": "c3", "email": "c@example.org"}
        ])))
        .mount(&server)
        .await;
    let subscribed = c.subscribed_segment_emails(SEG, 1000).await.unwrap();
    assert_eq!(subscribed, vec!["a@example.org", "c@example.org"]);
    for bad in ["../x", "a/b", "", "a?b"] {
        assert_eq!(c.list_segment_contacts(bad, 10).await.unwrap_err().kind, ErrorKind::Rejected);
    }
}

#[tokio::test]
async fn listing_stops_at_cap() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/suppressions"))
        .and(query_param("limit", "2"))
        .respond_with(ok(serde_json::json!({"object": "list", "has_more": true, "data": [
            {"id": "s1", "email": "a@example.org", "origin": "bounce"},
            {"id": "s2", "email": "b@example.org", "origin": "manual"}
        ]})))
        .expect(1)
        .mount(&server)
        .await;
    let s = client(&server).list_suppressions(2).await.unwrap();
    assert_eq!(s.len(), 2);
    assert_eq!(s[0].origin.as_deref(), Some("bounce"));
}

#[tokio::test]
async fn topics_broadcasts_and_emails() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/topics"))
        .respond_with(list(serde_json::json!([
            {"id": TOPIC, "name": "Weekly", "default_subscription": "opt_in", "visibility": "public"}
        ])))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/broadcasts"))
        .respond_with(list(serde_json::json!([
            {"id": "b-1", "name": "Week 1", "audience_id": SEG, "segment_id": SEG, "status": "sent", "sent_at": "t"}
        ])))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/broadcasts/b-1"))
        .respond_with(ok(serde_json::json!({
            "object": "broadcast", "id": "b-1", "audience_id": SEG, "topic_id": TOPIC, "status": "draft"
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/emails"))
        .and(query_param("limit", "5"))
        .respond_with(list(serde_json::json!([
            {"id": "4ef9a417-02e9-4d39-ad75-9611e0fcc33c", "to": ["a@example.org"], "subject": "Hi", "last_event": "delivered"}
        ])))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/emails/4ef9a417-02e9-4d39-ad75-9611e0fcc33c"))
        .respond_with(ok(serde_json::json!({
            "object": "email", "id": "4ef9a417-02e9-4d39-ad75-9611e0fcc33c", "last_event": "bounced"
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/emails/metrics"))
        .respond_with(ok(serde_json::json!({
            "object": "metrics", "totals": {"sent": 10, "delivered": 9, "bounce_rate": 2.5}
        })))
        .mount(&server)
        .await;
    let c = client(&server);
    let t = c.list_topics().await.unwrap();
    assert_eq!((t[0].name.as_str(), t[0].default_subscription.as_deref()), ("Weekly", Some("opt_in")));
    let b = c.list_broadcasts(10).await.unwrap();
    assert_eq!((b[0].segment(), b[0].status.as_deref()), (Some(SEG), Some("sent")));
    let one = c.get_broadcast("b-1").await.unwrap();
    assert_eq!((one.segment(), one.topic_id.as_deref()), (Some(SEG), Some(TOPIC)));
    assert_eq!(c.get_broadcast("../b").await.unwrap_err().kind, ErrorKind::Rejected);
    let e = c.list_emails(5).await.unwrap();
    assert_eq!(e[0].last_event.as_deref(), Some("delivered"));
    let st = c.get_email(&e[0].id).await.unwrap();
    assert_eq!(st.last_event.as_deref(), Some("bounced"));
    let m = c.email_metrics().await.unwrap();
    assert_eq!(m.totals.get("bounce_rate"), Some(&2.5));
}

#[tokio::test]
async fn webhooks_list_get_and_create() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/webhooks"))
        .respond_with(list(serde_json::json!([{
            "id": "w-1", "endpoint": "https://hub.example.com/webhooks/resend/ws1",
            "status": "enabled", "events": ["email.delivered"]
        }])))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/webhooks/w-1"))
        .respond_with(ok(serde_json::json!({"object": "webhook", "id": "w-1", "signing_secret": "whsec_abc123"})))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/webhooks"))
        .and(body_json(serde_json::json!({
            "endpoint": "https://hub.example.com/webhooks/resend/ws1",
            "events": ["email.delivered", "email.bounced"]
        })))
        .respond_with(ok(serde_json::json!({"object": "webhook", "id": "w-2", "signing_secret": "whsec_new999"})))
        .expect(1)
        .mount(&server)
        .await;
    let c = client(&server);
    let w = c.list_webhooks().await.unwrap();
    assert_eq!((w[0].status.as_deref(), w[0].events.len()), (Some("enabled"), 1));
    let s = c.get_webhook_secret("w-1").await.unwrap();
    assert_eq!(s.signing_secret.expose_secret(), "whsec_abc123");
    assert!(!format!("{s:?}").contains("whsec_abc123"));
    let created = c
        .create_webhook("https://hub.example.com/webhooks/resend/ws1", &["email.delivered", "email.bounced"])
        .await
        .unwrap();
    assert_eq!((created.id.as_str(), created.signing_secret.expose_secret()), ("w-2", "whsec_new999"));
    for bad in ["http://hub.example.com/x", "https://u:p@hub.example.com/x", "not a url", "javascript:alert(1)"] {
        assert_eq!(c.create_webhook(bad, &["email.sent"]).await.unwrap_err().kind, ErrorKind::Rejected, "{bad}");
    }
    assert!(c.create_webhook("https://hub.example.com/x", &[]).await.is_err());
    assert!(c.create_webhook("https://hub.example.com/x", &["Email Sent"]).await.is_err());
}

#[tokio::test]
async fn batch_send_success() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/emails/batch"))
        .and(header("idempotency-key", "d-1-b0"))
        .and(body_json(serde_json::json!([
            {"from": "Alerts <alerts@example.com>", "to": ["a@example.org"], "subject": "Imported", "text": "hi", "topic_id": TOPIC},
            {"from": "Alerts <alerts@example.com>", "to": ["b@example.org"], "subject": "Imported", "text": "hi", "topic_id": TOPIC}
        ])))
        .respond_with(ok(serde_json::json!({"data": [{"id": "e-1"}, {"id": "e-2"}]})))
        .expect(1)
        .mount(&server)
        .await;
    let ids = client(&server).send_batch(&[mail("a@example.org"), mail("b@example.org")], "d-1-b0").await.unwrap();
    assert_eq!(ids, vec!["e-1", "e-2"]);
}

#[tokio::test]
async fn batch_send_validation() {
    let server = MockServer::start().await;
    Mock::given(method("POST")).respond_with(ResponseTemplate::new(200)).expect(0).mount(&server).await;
    let c = client(&server);
    assert!(c.send_batch(&[], "k").await.is_err());
    let too_many: Vec<_> = (0..101).map(|i| mail(&format!("u{i}@example.org"))).collect();
    assert!(c.send_batch(&too_many, "k").await.is_err());
    let mut bad_topic = mail("a@example.org");
    bad_topic.topic_id = Some("../t".into());
    assert!(c.send_batch(&[bad_topic], "k").await.is_err());
    assert!(c.send_batch(&[mail("nope")], "k").await.is_err());
    assert!(c.send_batch(&[mail("a@example.org")], "").await.is_err());
}

#[tokio::test]
async fn batch_response_mismatch_is_unknown() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/emails/batch"))
        .respond_with(ok(serde_json::json!({"data": [{"id": "e-1"}]})))
        .mount(&server)
        .await;
    let e = client(&server).send_batch(&[mail("a@example.org"), mail("b@example.org")], "k").await.unwrap_err();
    assert_eq!(e.kind, ErrorKind::Unknown);
}

#[tokio::test]
async fn broadcast_with_topic_uses_segment_id() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/broadcasts"))
        .and(body_json(serde_json::json!({
            "segment_id": SEG, "topic_id": TOPIC, "from": "N <n@example.com>", "subject": "S", "text": "t"
        })))
        .respond_with(ok(serde_json::json!({"id": "b-9"})))
        .expect(1)
        .mount(&server)
        .await;
    let b = CreateBroadcast {
        segment_id: SEG.into(),
        topic_id: Some(TOPIC.into()),
        from: "N <n@example.com>".into(),
        subject: "S".into(),
        text: Some("t".into()),
        ..Default::default()
    };
    assert_eq!(client(&server).create_broadcast(&b).await.unwrap(), "b-9");
    let legacy: CreateBroadcast =
        serde_json::from_value(serde_json::json!({"audience_id": SEG, "from": "a@b.co", "subject": "s"})).unwrap();
    assert_eq!(legacy.segment_id, SEG);
}

#[test]
fn restricted_key_detection() {
    let e = ResendError {
        kind: ErrorKind::Rejected,
        status: Some(403),
        message: "restricted_api_key: This API key is restricted to only send emails".into(),
        retry_after_secs: None,
    };
    assert!(e.is_restricted_key());
    let other = ResendError { message: "validation_error: API key is invalid".into(), ..e.clone() };
    assert!(other.is_auth_error() && !other.is_restricted_key());
}
