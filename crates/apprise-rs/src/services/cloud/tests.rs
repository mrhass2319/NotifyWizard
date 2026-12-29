//! Cloud batch tests: parsing, redaction and wiremock contracts.

use ::url::Url;
use serde_json::json;
use wiremock::matchers::{any, body_partial_json, body_string_contains, header, header_exists, method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

use super::*;
use crate::{parse, BodyFormat, Message, Notifier, NotifyType, Outcome, Transport};

fn msg() -> Message {
    Message {
        title: "Download complete".into(),
        body: "Movie **imported**".into(),
        format: BodyFormat::Markdown,
        notify_type: NotifyType::Failure,
        ..Default::default()
    }
}

fn base(server: &MockServer, suffix: &str) -> Url {
    Url::parse(&format!("{}{suffix}", server.uri())).expect("mock url")
}

const AKID: &str = "AKIAIOSFODNN7EXAMPLE";
const AWS_SECRET: &str = "wJalrXUtnFEMIK7MDENGbPxRfiCYEXAMPLEKEY";
const P256DH: &str = "BCVxsr7N_eNgVRqvHtD0zTZsEc6-VV-JvLexhqUzORcxaOzi6-AYWXvTBHm4bjyPjs7Vd8pZGH6SRpkNtoIAiw4";
const AUTH: &str = "BTBZMqHH6r4Tts7J_aSIgg";
const VKEY: &str = "yfWPiYE-n46HLnH0KqZOF1fJJU3MYrct3AELtAQ-oRw";

fn vapid_url(endpoint: &str) -> String {
    format!("vapid://ops@example.com/{P256DH}/{AUTH}/{endpoint}/{VKEY}")
}

/// (valid URL, expected id, secrets hidden by `redacted_url`, invalid URL)
fn cases() -> Vec<(String, &'static str, Vec<&'static str>, String)> {
    let s = |x: &str| x.to_string();
    vec![
        (
            s("brevo://BRVsecret:noreply@example.com/to@example.com"),
            "brevo",
            vec!["BRVsecret"],
            s("brevo://BRVsecret:noreply@example.com/not-an-email"),
        ),
        (
            s("mailersend://MSsecret:noreply@example.com/to@example.com"),
            "mailersend",
            vec!["MSsecret"],
            s("mailersend://bad%20key:noreply@example.com"),
        ),
        (
            s("mailgun://noreply@example.com/MGsecret/to@example.com?region=eu"),
            "mailgun",
            vec!["MGsecret"],
            s("mailgun://noreply@example.com"),
        ),
        (
            s("postmark://PMsecret:noreply@example.com/to@example.com?format=text"),
            "postmark",
            vec!["PMsecret"],
            s("postmark://PMsecret:noreply@example.com?format=pdf"),
        ),
        (
            s("resend://RSsecret:noreply@example.com/to@example.com"),
            "resend",
            vec!["RSsecret"],
            s("resend://RSsecret@"),
        ),
        (
            s("sendgrid://SGsecret:noreply@example.com/to@example.com?template=d-abc&+name=Bob"),
            "sendgrid",
            vec!["SGsecret"],
            s("sendgrid://SGsecret:noreply@example.com/x@"),
        ),
        (
            s("sendpulse://noreply@example.com/SPid/SPsecret/to@example.com"),
            "sendpulse",
            vec!["SPsecret"],
            s("sendpulse://noreply@example.com/SPid"),
        ),
        (
            s("sparkpost://noreply@example.com/SPKsecret/to@example.com"),
            "sparkpost",
            vec!["SPKsecret"],
            s("sparkpost://noreply@example.com/SPKsecret?region=mars"),
        ),
        (
            s("smtp2go://noreply@example.com/S2Gsecret/to@example.com"),
            "smtp2go",
            vec!["S2Gsecret"],
            s("smtp2go://example.com/S2Gsecret"),
        ),
        (
            s("groundmail://GMsecret:noreply@example.com/to@example.com"),
            "groundmail",
            vec!["GMsecret"],
            s("groundmail://GMsecret:noreply@example.com/@@"),
        ),
        (
            format!("ses://noreply@example.com/{AKID}/{AWS_SECRET}/us-east-1/to@example.com"),
            "ses",
            vec![AWS_SECRET],
            format!("ses://noreply@example.com/{AKID}/{AWS_SECRET}"),
        ),
        (
            format!("sns://{AKID}/{AWS_SECRET}/us-east-1/+15551234567/%23alerts"),
            "sns",
            vec![AWS_SECRET],
            format!("sns://{AKID}/{AWS_SECRET}/us-east-1"),
        ),
        (
            format!("awswhatsapp://{AKID}/{AWS_SECRET}/us-east-1/phone-number-id-abc/+15551234567"),
            "awswhatsapp",
            vec![AWS_SECRET],
            format!("awswhatsapp://{AKID}/{AWS_SECRET}/us-east-1"),
        ),
        (
            s("o365://noreply@example.com/tenant-1/client-1/O365secret/to@example.com"),
            "office365",
            vec!["O365secret"],
            s("o365://noreply@example.com/tenant-1/client-1/O365secret?mode=bogus"),
        ),
        (
            s("fcm://FCMlegacyKey/device1/%23news"),
            "fcm",
            vec!["FCMlegacyKey"],
            s("fcm://project/device?mode=oauth2&keyfile=/etc/passwd"),
        ),
        (
            vapid_url("push.example.net/wpush/abc"),
            "vapid",
            vec![VKEY, AUTH],
            vapid_url("push.example.net/wpush/abc").replace(VKEY, "short"),
        ),
    ]
}

#[test]
fn parses_and_redacts() {
    for (url, id, secrets, bad) in cases() {
        let n = parse(&url).unwrap_or_else(|e| panic!("{url}: {e}"));
        assert_eq!(n.service().id, id, "{url}");
        let r = n.redacted_url();
        for s in secrets {
            assert!(!r.contains(s), "{id} leaked {s}: {r}");
        }
        assert!(parse(&bad).is_err(), "{bad} should be rejected");
    }
}

#[test]
fn registry_covers_batch() {
    assert_eq!(REGISTRY.len(), 16);
    for (info, _) in REGISTRY {
        assert!(cases().iter().any(|(_, id, _, _)| *id == info.id), "no case for {}", info.id);
    }
    assert!(parse("azure://noreply@example.com/tenant-1/client-1/secret").is_ok());
}

#[test]
fn vapid_inline_and_query_forms() {
    let sub = common::b64url(
        json!({"endpoint": "https://push.example.net/wpush/abc", "keys": {"p256dh": P256DH, "auth": AUTH}})
            .to_string()
            .as_bytes(),
    );
    assert!(parse(&format!("vapid://ops@example.com?sub={sub}&key={VKEY}")).is_ok());
    assert!(parse(&format!("vapid://ops@example.com/mylabel/{P256DH}/{AUTH}/https:/push.example.net/w/{VKEY}")).is_ok());
    assert!(parse(&format!("{}?ttl=61", vapid_url("push.example.net/w"))).is_err());
    assert!(parse(&format!("vapid://ops@example.com/{P256DH}/{AUTH}/{VKEY}")).is_err(), "endpoint required");
}

/// Assert 429 → Transient and 400 → Rejected for a notifier built against a
/// fresh mock server.
async fn assert_error_mapping<F>(make: F)
where
    F: Fn(&MockServer) -> Box<dyn Notifier>,
{
    let t = Transport::for_tests();
    let server = MockServer::start().await;
    Mock::given(any()).respond_with(ResponseTemplate::new(429)).mount(&server).await;
    let o = make(&server).send(&t, &msg()).await;
    assert!(matches!(o, Outcome::Transient { .. }), "expected transient, got {o:?}");
    let server = MockServer::start().await;
    Mock::given(any()).respond_with(ResponseTemplate::new(400).set_body_string("bad request")).mount(&server).await;
    let o = make(&server).send(&t, &msg()).await;
    assert!(matches!(o, Outcome::Rejected { .. }), "expected rejected, got {o:?}");
}

async fn accepted(n: Box<dyn Notifier>) -> Outcome {
    let o = n.send(&Transport::for_tests(), &msg()).await;
    assert!(matches!(o, Outcome::Accepted { .. }), "expected accepted, got {o:?}");
    o
}

/// Contract for the simple "POST JSON with a key header" email APIs.
macro_rules! json_email_contract {
    ($name:ident, $module:ident, $url:expr, $auth_name:expr, $auth_val:expr, $needle:expr) => {
        #[tokio::test]
        async fn $name() {
            let make = |s: &MockServer| -> Box<dyn Notifier> {
                let mut n = $module::from_url($url).expect("parse");
                n.base = base(s, "/send");
                Box::new(n)
            };
            let server = MockServer::start().await;
            Mock::given(method("POST"))
                .and(path("/send"))
                .and(header($auth_name, $auth_val))
                .and(body_string_contains("to@example.com"))
                .and(body_string_contains($needle))
                .respond_with(ResponseTemplate::new(200).set_body_json(json!({"id": "1"})))
                .expect(1)
                .mount(&server)
                .await;
            accepted(make(&server)).await;
            assert_error_mapping(make).await;
        }
    };
}

json_email_contract!(
    brevo_contract,
    brevo,
    "brevo://BRVsecret:noreply@example.com/to@example.com",
    "api-key",
    "BRVsecret",
    "Download complete"
);
json_email_contract!(
    mailersend_contract,
    mailersend,
    "mailersend://MSsecret:noreply@example.com/to@example.com",
    "authorization",
    "Bearer MSsecret",
    "Download complete"
);
json_email_contract!(
    postmark_contract,
    postmark,
    "postmark://PMsecret:noreply@example.com/to@example.com",
    "X-Postmark-Server-Token",
    "PMsecret",
    "Download complete"
);
json_email_contract!(
    resend_contract,
    resend,
    "resend://RSsecret:noreply@example.com/to@example.com",
    "authorization",
    "Bearer RSsecret",
    "Download complete"
);
json_email_contract!(
    sendgrid_contract,
    sendgrid,
    "sendgrid://SGsecret:noreply@example.com/to@example.com",
    "authorization",
    "Bearer SGsecret",
    "personalizations"
);
json_email_contract!(
    groundmail_contract,
    groundmail,
    "groundmail://GMsecret:noreply@example.com/to@example.com",
    "authorization",
    "Bearer GMsecret",
    "Download complete"
);
json_email_contract!(
    smtp2go_contract,
    smtp2go,
    "smtp2go://noreply@example.com/S2Gsecret/to@example.com",
    "accept",
    "application/json",
    "S2Gsecret"
);
json_email_contract!(
    sparkpost_contract,
    sparkpost,
    "sparkpost://noreply@example.com/SPKsecret/to@example.com",
    "authorization",
    "SPKsecret",
    "recipients"
);

#[tokio::test]
async fn mailgun_contract() {
    let make = |s: &MockServer| -> Box<dyn Notifier> {
        let mut n = mailgun::from_url("mailgun://noreply@example.com/MGsecret/to@example.com").expect("parse");
        n.base = base(s, "/v3");
        Box::new(n)
    };
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/v3/example.com/messages"))
        .and(header("authorization", "Basic YXBpOk1Hc2VjcmV0"))
        .and(body_string_contains("to%40example.com"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"id": "<mg-1>"})))
        .expect(1)
        .mount(&server)
        .await;
    assert_eq!(accepted(make(&server)).await, Outcome::Accepted { provider_id: Some("<mg-1>".into()) });
    assert_error_mapping(make).await;
}

#[tokio::test]
async fn sendpulse_contract() {
    let make = |s: &MockServer| -> Box<dyn Notifier> {
        let mut n = sendpulse::from_url("sendpulse://noreply@example.com/SPid/SPsecret/to@example.com").expect("parse");
        n.base = base(s, "/");
        Box::new(n)
    };
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/oauth/access_token"))
        .and(body_partial_json(json!({"grant_type": "client_credentials", "client_id": "SPid"})))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"access_token": "TOK", "expires_in": 3600})))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/smtp/emails"))
        .and(header("authorization", "Bearer TOK"))
        .and(body_string_contains("to@example.com"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"result": true, "id": "sp-1"})))
        .expect(1)
        .mount(&server)
        .await;
    accepted(make(&server)).await;
    assert_error_mapping(make).await;
}

#[tokio::test]
async fn office365_contract() {
    let make = |s: &MockServer| -> Box<dyn Notifier> {
        let mut n = office365::from_url("o365://noreply@example.com/tenant-1/client-1/O365secret/to@example.com")
            .expect("parse");
        n.base = base(s, "/graph/");
        n.auth_base = base(s, "/login/");
        Box::new(n)
    };
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/login/tenant-1/oauth2/v2.0/token"))
        .and(body_string_contains("grant_type=client_credentials"))
        .and(body_string_contains("client_secret=O365secret"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"access_token": "GTOK", "expires_in": 3600})))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/graph/v1.0/users/noreply@example.com/sendMail"))
        .and(header("authorization", "Bearer GTOK"))
        .and(body_string_contains("to@example.com"))
        .respond_with(ResponseTemplate::new(202))
        .expect(2)
        .mount(&server)
        .await;
    let n = make(&server);
    accepted_with(&*n).await;
    // Second send reuses the cached token (token mock expects exactly one call).
    accepted_with(&*n).await;
    assert_error_mapping(make).await;
}

async fn accepted_with(n: &dyn Notifier) {
    let o = n.send(&Transport::for_tests(), &msg()).await;
    assert!(matches!(o, Outcome::Accepted { .. }), "expected accepted, got {o:?}");
}

#[tokio::test]
async fn fcm_legacy_contract() {
    let make = |s: &MockServer| -> Box<dyn Notifier> {
        let mut n = fcm::from_url("fcm://FCMlegacyKey/device1").expect("parse");
        n.base = base(s, "/fcm/send");
        Box::new(n)
    };
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/fcm/send"))
        .and(header("authorization", "key=FCMlegacyKey"))
        .and(body_partial_json(json!({"to": "device1"})))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"success": 1})))
        .expect(1)
        .mount(&server)
        .await;
    accepted(make(&server)).await;
    assert_error_mapping(make).await;
}

/// AWS services: signed form/JSON POSTs to the overridden endpoint.
#[tokio::test]
async fn ses_contract() {
    let make = |s: &MockServer| -> Box<dyn Notifier> {
        let url = format!("ses://noreply@example.com/{AKID}/{AWS_SECRET}/us-east-1/to@example.com");
        let mut n = ses::from_url(&url).expect("parse");
        n.base = base(s, "/");
        Box::new(n)
    };
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/"))
        .and(header_exists("x-amz-date"))
        .and(body_string_contains("Action=SendRawEmail"))
        .respond_with(ResponseTemplate::new(200).set_body_string(
            "<SendRawEmailResponse><SendRawEmailResult><MessageId>ses-1</MessageId></SendRawEmailResult></SendRawEmailResponse>",
        ))
        .expect(1)
        .mount(&server)
        .await;
    assert_eq!(accepted(make(&server)).await, Outcome::Accepted { provider_id: Some("ses-1".into()) });
    let req = &server.received_requests().await.expect("requests")[0];
    let auth = req.headers.get("authorization").expect("auth").to_str().expect("ascii");
    assert!(auth.starts_with(&format!("AWS4-HMAC-SHA256 Credential={AKID}/")), "{auth}");
    assert!(auth.contains("/us-east-1/ses/aws4_request"), "{auth}");
    assert_error_mapping(make).await;
}

#[tokio::test]
async fn sns_contract() {
    let make = |s: &MockServer| -> Box<dyn Notifier> {
        let mut n =
            sns::from_url(&format!("sns://{AKID}/{AWS_SECRET}/us-east-1/+15551234567/%23alerts")).expect("parse");
        n.base = base(s, "/");
        Box::new(n)
    };
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(body_string_contains("Action=CreateTopic"))
        .respond_with(ResponseTemplate::new(200).set_body_string(
            "<CreateTopicResponse><CreateTopicResult><TopicArn>arn:aws:sns:us-east-1:1:alerts</TopicArn></CreateTopicResult></CreateTopicResponse>",
        ))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(body_string_contains("Action=Publish"))
        .respond_with(
            ResponseTemplate::new(200).set_body_string("<PublishResponse><MessageId>m-1</MessageId></PublishResponse>"),
        )
        .expect(2)
        .mount(&server)
        .await;
    accepted(make(&server)).await;
    let reqs = server.received_requests().await.expect("requests");
    let bodies: Vec<String> = reqs.iter().map(|r| String::from_utf8_lossy(&r.body).into_owned()).collect();
    assert!(bodies.iter().any(|b| b.contains("PhoneNumber=%2B15551234567")), "{bodies:?}");
    assert!(bodies.iter().any(|b| b.contains("TopicArn=arn%3Aaws%3Asns")), "{bodies:?}");
    assert_error_mapping(make).await;
}

#[tokio::test]
async fn awswhatsapp_contract() {
    let make = |s: &MockServer| -> Box<dyn Notifier> {
        let url = format!("awswhatsapp://{AKID}/{AWS_SECRET}/us-east-1/phone-number-id-abc/+15551234567");
        let mut n = awswhatsapp::from_url(&url).expect("parse");
        n.base = base(s, "/v1/whatsapp/send");
        Box::new(n)
    };
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/v1/whatsapp/send"))
        .and(header_exists("x-amz-date"))
        .and(body_partial_json(json!({"originationPhoneNumberId": "phone-number-id-abc"})))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"messageId": "wa-1"})))
        .expect(1)
        .mount(&server)
        .await;
    assert_eq!(accepted(make(&server)).await, Outcome::Accepted { provider_id: Some("wa-1".into()) });
    assert_error_mapping(make).await;
}

#[tokio::test]
async fn vapid_contract() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/wpush/abc"))
        .and(header("content-encoding", "aes128gcm"))
        .and(header("ttl", "0"))
        .and(header("content-type", "application/octet-stream"))
        .and(header_exists("authorization"))
        .respond_with(ResponseTemplate::new(201))
        .expect(1)
        .mount(&server)
        .await;
    let n = parse(&vapid_url(&format!("{}/wpush/abc", server.uri()))).expect("parse");
    accepted(n).await;
    let req = &server.received_requests().await.expect("requests")[0];
    let auth = req.headers.get("authorization").expect("auth").to_str().expect("ascii");
    assert!(auth.starts_with("vapid t=") && auth.contains(", k=B"), "{auth}");
    assert_eq!(&req.body[16..20], &4096u32.to_be_bytes());
    assert_eq!(req.body[20], 65);

    let gone = MockServer::start().await;
    Mock::given(any()).respond_with(ResponseTemplate::new(410)).mount(&gone).await;
    let n = parse(&vapid_url(&format!("{}/wpush/abc", gone.uri()))).expect("parse");
    assert!(matches!(n.send(&Transport::for_tests(), &msg()).await, Outcome::Rejected { .. }));
    assert_error_mapping(|s| parse(&vapid_url(&format!("{}/wpush/abc", s.uri()))).expect("parse")).await;
}
