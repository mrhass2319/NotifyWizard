#![allow(clippy::unwrap_used)]

use super::*;
use wiremock::matchers::{body_json, header, header_exists, method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

type Mutation = Box<dyn Fn(&mut SendEmail)>;

const KEY: &str = "re_test_supersecretkey";

fn client(server: &MockServer) -> ResendClient {
    ResendClient::new(SecretString::from(KEY), Some(&server.uri())).unwrap()
}

fn email() -> SendEmail {
    SendEmail {
        from: "NotifyWizard <alerts@example.com>".into(),
        to: vec!["user@example.org".into()],
        subject: "Imported: Severance S02E03".into(),
        html: Some("<p>hi</p>".into()),
        text: Some("hi".into()),
        reply_to: None,
        topic_id: None,
    }
}

#[tokio::test]
async fn send_success_with_headers() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/emails"))
        .and(header("authorization", format!("Bearer {KEY}").as_str()))
        .and(header("idempotency-key", "delivery-123"))
        .and(header("user-agent", "notifywizard"))
        .and(header_exists("content-type"))
        .and(body_json(serde_json::json!({
            "from": "NotifyWizard <alerts@example.com>",
            "to": ["user@example.org"],
            "subject": "Imported: Severance S02E03",
            "html": "<p>hi</p>",
            "text": "hi"
        })))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(serde_json::json!({"id": "4ef9a417-02e9-4d39-ad75-9611e0fcc33c"})),
        )
        .expect(1)
        .mount(&server)
        .await;
    let res = client(&server).send(&email(), "delivery-123").await.unwrap();
    assert_eq!(res.id, "4ef9a417-02e9-4d39-ad75-9611e0fcc33c");
}

#[tokio::test]
async fn send_429_is_transient_with_retry_after() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/emails"))
        .respond_with(
            ResponseTemplate::new(429)
                .insert_header("retry-after", "7")
                .set_body_json(serde_json::json!({"name": "rate_limit_exceeded", "message": "Too many requests"})),
        )
        .mount(&server)
        .await;
    let e = client(&server).send(&email(), "k1").await.unwrap_err();
    assert_eq!(e.kind, ErrorKind::Transient);
    assert_eq!(e.status, Some(429));
    assert_eq!(e.retry_after_secs, Some(7));
    assert!(e.message.contains("Too many requests"));
    assert!(!format!("{e:?}").contains(KEY));
}

#[tokio::test]
async fn send_5xx_transient_422_rejected() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(header("idempotency-key", "fivehundred"))
        .respond_with(ResponseTemplate::new(503))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(header("idempotency-key", "invalid"))
        .respond_with(
            ResponseTemplate::new(422)
                .set_body_json(serde_json::json!({"name": "validation_error", "message": "Invalid `to` field"})),
        )
        .mount(&server)
        .await;
    let c = client(&server);
    assert_eq!(c.send(&email(), "fivehundred").await.unwrap_err().kind, ErrorKind::Transient);
    let e = c.send(&email(), "invalid").await.unwrap_err();
    assert_eq!((e.kind, e.status), (ErrorKind::Rejected, Some(422)));
    assert!(e.message.contains("validation_error"));
}

#[tokio::test]
async fn connect_error_is_transient() {
    // Bind then drop a listener to get a closed local port.
    let port = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
    let c = ResendClient::new(SecretString::from(KEY), Some(&format!("http://127.0.0.1:{port}"))).unwrap();
    let e = c.send(&email(), "k").await.unwrap_err();
    assert_eq!(e.kind, ErrorKind::Transient);
    assert!(!e.message.contains(KEY));
}

#[tokio::test]
async fn get_email_status() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/emails/abc-123"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(serde_json::json!({"object": "email", "id": "abc-123", "last_event": "delivered"})),
        )
        .mount(&server)
        .await;
    let c = client(&server);
    let s = c.get_email("abc-123").await.unwrap();
    assert_eq!(s.last_event.as_deref(), Some("delivered"));
    assert_eq!(c.get_email("../admin").await.unwrap_err().kind, ErrorKind::Rejected);
    assert_eq!(c.get_email("").await.unwrap_err().kind, ErrorKind::Rejected);
}

#[test]
fn new_rejects_insecure_base_url() {
    assert!(ResendClient::new(SecretString::from(KEY), Some("http://api.example.com")).is_err());
    assert!(ResendClient::new(SecretString::from(KEY), Some("https://u:p@api.example.com")).is_err());
    assert!(ResendClient::new(SecretString::from(KEY), None).is_ok());
    assert!(ResendClient::new(SecretString::from("bad key\n"), None).is_err());
}

#[test]
fn validation_rejects_bad_input() {
    let ok = email();
    assert!(validate_email(&ok).is_ok());

    let cases: Vec<Mutation> = vec![
        Box::new(|e| e.to = vec!["victim@example.com\r\nBcc: evil@example.com".into()]),
        Box::new(|e| e.from = "Evil\r\nBcc: x@example.com <a@example.com>".into()),
        Box::new(|e| e.subject = "Hello\r\nBcc: evil@example.com".into()),
        Box::new(|e| e.subject = "Hello\nworld".into()),
        Box::new(|e| e.subject = "   ".into()),
        Box::new(|e| e.subject = "x".repeat(999)),
        Box::new(|e| e.to = vec![]),
        Box::new(|e| e.to = (0..51).map(|i| format!("u{i}@example.com")).collect()),
        Box::new(|e| e.to = vec!["not-an-email".into()]),
        Box::new(|e| e.to = vec!["a@b".into()]),
        Box::new(|e| e.reply_to = Some("x <y>".into())),
        Box::new(|e| {
            e.html = None;
            e.text = Some(String::new());
        }),
    ];
    for (i, mutate) in cases.iter().enumerate() {
        let mut e = email();
        mutate(&mut e);
        assert!(validate_email(&e).is_err(), "case {i} should be rejected");
    }

    let mut many = email();
    many.to = (0..50).map(|i| format!("u{i}@example.com")).collect();
    many.subject = "x".repeat(998);
    assert!(validate_email(&many).is_ok());

    assert!(validate_idempotency_key("").is_err());
    assert!(validate_idempotency_key("a b").is_err());
    assert!(validate_idempotency_key("a\r\nX: y").is_err());
    assert!(validate_idempotency_key(&"k".repeat(257)).is_err());
    assert!(validate_idempotency_key(&"k".repeat(256)).is_ok());
}

#[tokio::test]
async fn invalid_email_not_sent() {
    let server = MockServer::start().await;
    Mock::given(method("POST")).respond_with(ResponseTemplate::new(200)).expect(0).mount(&server).await;
    let mut e = email();
    e.subject = "a\r\nb".into();
    assert_eq!(client(&server).send(&e, "k").await.unwrap_err().kind, ErrorKind::Rejected);
}

// ---- audiences & broadcasts ------------------------------------------------------

fn broadcast() -> CreateBroadcast {
    CreateBroadcast {
        segment_id: "78261eea-8f8b-4381-83c6-79fa7120f1cf".into(),
        from: "NotifyWizard <news@example.com>".into(),
        subject: "Weekly newsletter".into(),
        html: Some("<p>hi</p>".into()),
        text: None,
        reply_to: None,
        name: Some("Week 10".into()),
        topic_id: None,
    }
}

#[tokio::test]
async fn list_audiences_parses_and_filters_ids() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/audiences"))
        .and(header("authorization", format!("Bearer {KEY}").as_str()))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "object": "list",
            "data": [
                {"id": "78261eea-8f8b-4381-83c6-79fa7120f1cf", "name": "Registered Users", "created_at": "2023-10-06T22:59:55.977Z"},
                {"id": "../evil", "name": "Bad"}
            ]
        })))
        .expect(1)
        .mount(&server)
        .await;
    let list = client(&server).list_audiences().await.unwrap();
    assert_eq!(
        list,
        vec![Audience { id: "78261eea-8f8b-4381-83c6-79fa7120f1cf".into(), name: "Registered Users".into() }]
    );
}

#[tokio::test]
async fn list_audiences_401_rejected() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/audiences"))
        .respond_with(
            ResponseTemplate::new(401)
                .set_body_json(serde_json::json!({"name": "missing_api_key", "message": "Missing API key"})),
        )
        .mount(&server)
        .await;
    let e = client(&server).list_audiences().await.unwrap_err();
    assert!(!format!("{e:?}").contains(KEY));
    assert_eq!((e.kind, e.status), (ErrorKind::Rejected, Some(401)));
}

#[tokio::test]
async fn create_and_send_broadcast() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/broadcasts"))
        .and(header("authorization", format!("Bearer {KEY}").as_str()))
        .and(body_json(serde_json::json!({
            "segment_id": "78261eea-8f8b-4381-83c6-79fa7120f1cf",
            "from": "NotifyWizard <news@example.com>",
            "subject": "Weekly newsletter",
            "html": "<p>hi</p>",
            "name": "Week 10"
        })))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(serde_json::json!({"id": "49a3999c-0ce1-4ea6-ab68-afcd6dc2e794"})),
        )
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/broadcasts/49a3999c-0ce1-4ea6-ab68-afcd6dc2e794/send"))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(serde_json::json!({"id": "49a3999c-0ce1-4ea6-ab68-afcd6dc2e794"})),
        )
        .expect(1)
        .mount(&server)
        .await;
    let c = client(&server);
    let id = c.create_broadcast(&broadcast()).await.unwrap();
    assert_eq!(id, "49a3999c-0ce1-4ea6-ab68-afcd6dc2e794");
    c.send_broadcast(&id).await.unwrap();
}

#[tokio::test]
async fn send_broadcast_errors() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/broadcasts/b-503/send"))
        .respond_with(ResponseTemplate::new(503))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/broadcasts/b-404/send"))
        .respond_with(
            ResponseTemplate::new(404)
                .set_body_json(serde_json::json!({"name": "not_found", "message": "Broadcast not found"})),
        )
        .mount(&server)
        .await;
    let c = client(&server);
    assert_eq!(c.send_broadcast("b-503").await.unwrap_err().kind, ErrorKind::Transient);
    let e = c.send_broadcast("b-404").await.unwrap_err();
    assert_eq!((e.kind, e.status), (ErrorKind::Rejected, Some(404)));
    for bad in ["", "../x", "a/b", "a_b", &"a".repeat(65)] {
        assert_eq!(c.send_broadcast(bad).await.unwrap_err().kind, ErrorKind::Rejected, "{bad}");
    }
}

#[tokio::test]
async fn invalid_broadcast_not_sent() {
    let server = MockServer::start().await;
    Mock::given(method("POST")).respond_with(ResponseTemplate::new(200)).expect(0).mount(&server).await;
    let c = client(&server);
    type Mutation = Box<dyn Fn(&mut CreateBroadcast)>;
    let cases: Vec<Mutation> = vec![
        Box::new(|b| b.segment_id = "../audiences".into()),
        Box::new(|b| b.segment_id = String::new()),
        Box::new(|b| b.segment_id = "a".repeat(65)),
        Box::new(|b| b.from = "nope".into()),
        Box::new(|b| b.reply_to = Some("x\r\n<y@example.com>".into())),
        Box::new(|b| b.subject = " ".into()),
        Box::new(|b| b.subject = "a\nb".into()),
        Box::new(|b| b.subject = "x".repeat(999)),
        Box::new(|b| b.html = None),
        Box::new(|b| b.html = Some("x".repeat(4 * 1024 * 1024 + 1))),
        Box::new(|b| b.name = Some("a\nb".into())),
    ];
    for (i, mutate) in cases.iter().enumerate() {
        let mut b = broadcast();
        mutate(&mut b);
        assert_eq!(c.create_broadcast(&b).await.unwrap_err().kind, ErrorKind::Rejected, "case {i}");
    }
    let mut text_only = broadcast();
    text_only.html = None;
    text_only.text = Some("hi".into());
    assert!(validate_broadcast(&text_only).is_ok());
}

// ---- webhooks -----------------------------------------------------------------

const SECRET: &str = "whsec_MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw";
const BODY: &[u8] = br#"{"type":"email.delivered","created_at":"2024-02-22T23:41:12.126Z","data":{"email_id":"56761188-7520-42d8-8898-ff6fc54ce618"}}"#;
const MSG_ID: &str = "msg_p5jXN8AQM9LWM0D4loKWxJek";
const TS: i64 = 1_614_265_330;

fn sign(secret: &str, id: &str, ts: i64, body: &[u8]) -> String {
    let key = base64::engine::general_purpose::STANDARD.decode(secret.trim_start_matches("whsec_")).unwrap();
    let mut mac = <Hmac<Sha256> as hmac::KeyInit>::new_from_slice(&key).unwrap();
    mac.update(format!("{id}.{ts}.").as_bytes());
    mac.update(body);
    format!("v1,{}", base64::engine::general_purpose::STANDARD.encode(mac.finalize().into_bytes()))
}

#[test]
fn svix_published_test_vector() {
    // Test vector from the Svix webhook verification documentation.
    let body = br#"{"test": 2432232314}"#;
    let sig = "v1,g0hM9SsE+OTPJTGt/tmIKtSyZlE3uFJELVlNIOLJ1OE=";
    assert_eq!(sign(SECRET, MSG_ID, TS, body), sig);
    // Body lacks `type`, so it verifies but is malformed for Resend.
    assert_eq!(
        verify_webhook(SECRET, Some(MSG_ID), Some(&TS.to_string()), Some(sig), body, TS, 300),
        Err(VerifyError::Malformed)
    );
}

#[test]
fn webhook_valid() {
    let sig = sign(SECRET, MSG_ID, TS, BODY);
    let ev = verify_webhook(SECRET, Some(MSG_ID), Some(&TS.to_string()), Some(&sig), BODY, TS + 10, 300).unwrap();
    assert_eq!(ev.message_id, MSG_ID);
    assert_eq!(ev.event_type, "email.delivered");
    assert_eq!(ev.email_id.as_deref(), Some("56761188-7520-42d8-8898-ff6fc54ce618"));
    assert_eq!(ev.created_at.as_deref(), Some("2024-02-22T23:41:12.126Z"));
}

#[test]
fn webhook_multiple_signatures() {
    let good = sign(SECRET, MSG_ID, TS, BODY);
    let other = sign("whsec_c2VjcmV0LXRoYXQtaXMtbm90LW91cnM=", MSG_ID, TS, BODY);
    let header = format!("v1,AAAA {other} v2,zzz {good}");
    assert!(verify_webhook(SECRET, Some(MSG_ID), Some(&TS.to_string()), Some(&header), BODY, TS, 300).is_ok());
    let header = format!("v1,AAAA {other}");
    assert_eq!(
        verify_webhook(SECRET, Some(MSG_ID), Some(&TS.to_string()), Some(&header), BODY, TS, 300),
        Err(VerifyError::BadSignature)
    );
}

#[test]
fn webhook_bad_signature_and_tampering() {
    let sig = sign(SECRET, MSG_ID, TS, BODY);
    let ts = TS.to_string();
    let mut tampered = BODY.to_vec();
    tampered[10] ^= 1;
    assert_eq!(
        verify_webhook(SECRET, Some(MSG_ID), Some(&ts), Some(&sig), &tampered, TS, 300),
        Err(VerifyError::BadSignature)
    );
    assert_eq!(
        verify_webhook(SECRET, Some("msg_other"), Some(&ts), Some(&sig), BODY, TS, 300),
        Err(VerifyError::BadSignature)
    );
    assert_eq!(
        verify_webhook(SECRET, Some(MSG_ID), Some(&ts), Some("garbage"), BODY, TS, 300),
        Err(VerifyError::BadSignature)
    );
    assert_eq!(
        verify_webhook("nope", Some(MSG_ID), Some(&ts), Some(&sig), BODY, TS, 300),
        Err(VerifyError::InvalidSecret)
    );
    assert_eq!(
        verify_webhook("whsec_!!!", Some(MSG_ID), Some(&ts), Some(&sig), BODY, TS, 300),
        Err(VerifyError::InvalidSecret)
    );
}

#[test]
fn webhook_stale_both_directions() {
    let sig = sign(SECRET, MSG_ID, TS, BODY);
    let ts = TS.to_string();
    assert_eq!(
        verify_webhook(SECRET, Some(MSG_ID), Some(&ts), Some(&sig), BODY, TS + 301, 300),
        Err(VerifyError::Stale)
    );
    assert_eq!(
        verify_webhook(SECRET, Some(MSG_ID), Some(&ts), Some(&sig), BODY, TS - 301, 300),
        Err(VerifyError::Stale)
    );
    assert!(verify_webhook(SECRET, Some(MSG_ID), Some(&ts), Some(&sig), BODY, TS - 300, 300).is_ok());
    assert_eq!(
        verify_webhook(SECRET, Some(MSG_ID), Some("soon"), Some(&sig), BODY, TS, 300),
        Err(VerifyError::Malformed)
    );
}

#[test]
fn webhook_missing_headers() {
    let sig = sign(SECRET, MSG_ID, TS, BODY);
    let ts = TS.to_string();
    assert_eq!(
        verify_webhook(SECRET, None, Some(&ts), Some(&sig), BODY, TS, 300),
        Err(VerifyError::MissingHeader("svix-id"))
    );
    assert_eq!(
        verify_webhook(SECRET, Some(MSG_ID), None, Some(&sig), BODY, TS, 300),
        Err(VerifyError::MissingHeader("svix-timestamp"))
    );
    assert_eq!(
        verify_webhook(SECRET, Some(MSG_ID), Some(&ts), None, BODY, TS, 300),
        Err(VerifyError::MissingHeader("svix-signature"))
    );
}
