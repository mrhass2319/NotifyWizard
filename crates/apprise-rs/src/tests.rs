//! Crate-level tests: URL parsing per service, wiremock contract tests,
//! egress enforcement and a parse fuzz test.

use std::time::Duration;

use ::url::Url;
use proptest::prelude::*;
use serde_json::json;
use wiremock::matchers::{any, body_partial_json, body_string_contains, header, method, path, path_regex, query_param};
use wiremock::{Mock, MockServer, ResponseTemplate};

use crate::services::{discord, pagerduty, pushover, slack, telegram};
use crate::{parse, services, BodyFormat, EgressPolicy, Message, Notifier, NotifyType, Outcome, ParseError, Transport};

fn msg() -> Message {
    Message {
        title: "Download complete".into(),
        body: "Movie **imported**".into(),
        format: BodyFormat::Markdown,
        notify_type: NotifyType::Failure,
        ..Default::default()
    }
}

const PO_USER: &str = "uQiRzpo4DXghDmr9QzzfQu27cmVRsG";
const PO_TOKEN: &str = "azGDORePK8gMaC0QOYAMyEEuzJnyUi";
const ZULIP_TOKEN: &str = "abcdefghijklmnopqrstuvwxyzABCDEF";

/// (valid URL, secrets that must not appear in `redacted_url`, invalid URL)
fn cases() -> Vec<(String, Vec<&'static str>, &'static str)> {
    vec![
        (
            "mailtos://joe:Secr3tPass@gmail.com?to=a@b.com".into(),
            vec!["Secr3tPass"],
            "mailto://joe:pw@example.com?mode=insecure",
        ),
        ("discord://123456789/AbCdEfSECRETtok_qr-st".into(), vec!["AbCdEfSECRETtok_qr-st"], "discord://notdigits/tok"),
        (
            "slack://T1JJ3T3L2/A1BRTD4JD/TIiajkdnSECRETvi7FQ/#general".into(),
            vec!["TIiajkdnSECRETvi7FQ"],
            "slack://T1JJ3T3L2/A1BRTD4JD",
        ),
        (
            "workflows://prod-01.westus.logic.azure.com/abc123/SIGSECRET123".into(),
            vec!["SIGSECRET123"],
            "workflows://prod-01.westus.logic.azure.com/abc123",
        ),
        (
            "msteams://prod-01.westus.logic.azure.com/abc123/SIGSECRET123".into(),
            vec!["SIGSECRET123"],
            "msteams://prod-01.westus.logic.azure.com",
        ),
        (
            "tgram://123456789:AABBccSECRET_dd/-100123456/@mychannel".into(),
            vec!["AABBccSECRET_dd"],
            "tgram://123456789:AABBccSECRET_dd",
        ),
        (
            "matrixs://syt_tokenSECRET123@matrix.example.org/#alerts".into(),
            vec!["syt_tokenSECRET123"],
            "matrixs://matrix.example.org/#alerts",
        ),
        (
            "matrix://bob:MxPassSECRET@matrix.example.org/!room:example.org".into(),
            vec!["MxPassSECRET"],
            "matrixs://tok@matrix.example.org/@user:example.org",
        ),
        (
            "ntfys://alice:Pa55wordSECRET@ntfy.example.com/alerts".into(),
            vec!["Pa55wordSECRET"],
            "ntfys://ntfy.example.com/b%21d",
        ),
        ("ntfys://alerts?token=tk_SECRETtoken".into(), vec!["tk_SECRETtoken"], "ntfy://"),
        (
            "gotifys://gotify.example.com/sub/AbCdEf123SECRET".into(),
            vec!["AbCdEf123SECRET"],
            "gotifys://gotify.example.com",
        ),
        (format!("pover://{PO_USER}@{PO_TOKEN}/phone"), vec![PO_USER, PO_TOKEN], "pover://short@token"),
        ("pbul://o.SECRETaccesstoken123/%23channel/me@example.com".into(), vec!["o.SECRETaccesstoken123"], "pbul://"),
        (
            "signals://user:SigPassSECRET@signal.example.com:8080/+15551234567/+15557654321".into(),
            vec!["SigPassSECRET"],
            "signal://signal.example.com/123",
        ),
        (
            "mmosts://chat.example.com/SECRETwebhook123?channel=town-square".into(),
            vec!["SECRETwebhook123"],
            "mmosts://chat.example.com",
        ),
        (
            "rockets://AbcHookId/SECRETtoken123@chat.example.com/#general".into(),
            vec!["SECRETtoken123"],
            "rockets://chat.example.com/#general",
        ),
        (
            "gchat://AAAAworkspace/SECRETkey123/SECRETtok456".into(),
            vec!["SECRETkey123", "SECRETtok456"],
            "gchat://ws/keyonly",
        ),
        (
            "hassios://ha.example.com/eyJhbGciOiJIUzI1NiJ9.SECRETpayload.sig".into(),
            vec!["SECRETpayload"],
            "hassios://ha.example.com",
        ),
        (
            "jsons://user:WebPassSECRET@hooks.example.com/path?+X-Api-Key=HdrSECRET9".into(),
            vec!["WebPassSECRET", "HdrSECRET9"],
            "jsons://hooks.example.com/?+Host=evil",
        ),
        ("forms://hooks.example.com/in?method=PUT".into(), vec![], "forms://hooks.example.com/?method=TRACE"),
        ("xmls://hooks.example.com/in?:message=Body".into(), vec![], "xmls://hooks.example.com/?:message=1bad"),
        (
            format!("zulip://apprise-bot@myorg/{ZULIP_TOKEN}/alerts"),
            vec![ZULIP_TOKEN],
            "zulip://apprise@myorg/shorttoken",
        ),
        ("barks://api.day.app/SECRETdevicekey".into(), vec!["SECRETdevicekey"], "barks://api.day.app"),
        (
            "pagerduty://IntegSECRET123@ApiSECRET456/sonarr".into(),
            vec!["IntegSECRET123", "ApiSECRET456"],
            "pagerduty://ApiOnly",
        ),
    ]
}

#[test]
fn per_service_parse_and_redaction() {
    for (good, secrets, bad) in cases() {
        let n = parse(&good).unwrap_or_else(|e| panic!("{good}: {e}"));
        let red = n.redacted_url();
        for s in secrets {
            assert!(!red.contains(s), "{good}: redacted `{red}` leaks secret");
        }
        assert!(!n.target_hosts().is_empty(), "{good}: no target hosts");
        assert!(parse(bad).is_err(), "{bad} should be rejected");
    }
}

#[test]
fn native_urls_and_dispatch() {
    let ok = [
        ("https://discord.com/api/webhooks/123456/TokenABC", "discord"),
        ("https://hooks.slack.com/services/T1JJ3T3L2/A1BRTD4JD/TIiajkdnlazkcOX", "slack"),
        ("https://chat.googleapis.com/v1/spaces/AAAA/messages?key=k1&token=t1", "gchat"),
        (
            "https://prod-1.westus.logic.azure.com:443/workflows/abc/triggers/manual/paths/invoke?api-version=2016-06-01&sp=%2Ftriggers%2Fmanual%2Frun&sv=1.0&sig=SIG",
            "workflows",
        ),
        ("DISCORD://123/abc", "discord"),
    ];
    for (u, id) in ok {
        let n = parse(u).unwrap_or_else(|e| panic!("{u}: {e}"));
        assert_eq!(n.service().id, id);
    }
    assert_eq!(parse("https://example.com/x").err(), Some(ParseError::UnsupportedSchema("https".into())));
    assert_eq!(parse("bogus://x").err(), Some(ParseError::UnsupportedSchema("bogus".into())));
    let long = format!("json://h.example.com/{}", "a".repeat(2100));
    assert!(matches!(parse(&long), Err(ParseError::InvalidUrl(_))));
    let catalog = services();
    assert!(catalog.len() >= 200, "catalog has {} services", catalog.len());
    let mut schemas: Vec<_> = catalog.iter().flat_map(|s| s.schemas.iter()).collect();
    let n = schemas.len();
    schemas.sort();
    schemas.dedup();
    assert_eq!(n, schemas.len(), "duplicate schema in catalog");
}

proptest! {
    #[test]
    fn parse_never_panics(s in "\\PC{0,300}") {
        let _ = parse(&s);
    }

    #[test]
    fn parse_service_urls_never_panic(
        idx in 0usize..64,
        rest in "[a-zA-Z0-9:@/#?&=+%._~!-]{0,120}",
    ) {
        let schemas: Vec<&str> = services().iter().flat_map(|s| s.schemas.iter().copied()).collect();
        let schema = schemas[idx % schemas.len()];
        let _ = parse(&format!("{schema}://{rest}"));
    }
}

// ---------------------------------------------------------------- contracts

fn base(server: &MockServer, suffix: &str) -> Url {
    Url::parse(&format!("{}{suffix}", server.uri())).expect("mock url")
}

fn host_of(server: &MockServer) -> String {
    server.uri().trim_start_matches("http://").to_string()
}

/// Assert 429 → Transient(retry_after) and 400 → Rejected for a notifier
/// built against a fresh mock server.
async fn assert_error_mapping<F>(make: F)
where
    F: Fn(&MockServer) -> Box<dyn Notifier>,
{
    let t = Transport::for_tests();
    let server = MockServer::start().await;
    Mock::given(any()).respond_with(ResponseTemplate::new(429).insert_header("Retry-After", "7")).mount(&server).await;
    match make(&server).send(&t, &msg()).await {
        Outcome::Transient { retry_after, .. } => {
            assert_eq!(retry_after, Some(Duration::from_secs(7)));
        }
        o => panic!("expected transient, got {o:?}"),
    }
    let server = MockServer::start().await;
    Mock::given(any()).respond_with(ResponseTemplate::new(400).set_body_string("bad request")).mount(&server).await;
    let o = make(&server).send(&t, &msg()).await;
    assert!(matches!(o, Outcome::Rejected { .. }), "expected rejected, got {o:?}");
}

#[tokio::test]
async fn discord_contract() {
    let make = |s: &MockServer| -> Box<dyn Notifier> {
        let mut d = discord::Discord::from_url("discord://Bot@123456/TokenABC").expect("parse");
        d.base = base(s, "/api/webhooks");
        Box::new(d)
    };
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/api/webhooks/123456/TokenABC"))
        .and(query_param("wait", "true"))
        .and(body_partial_json(json!({
            "username": "Bot",
            "embeds": [{ "title": "Download complete", "description": "Movie **imported**" }],
        })))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "id": "987" })))
        .expect(1)
        .mount(&server)
        .await;
    let o = make(&server).send(&Transport::for_tests(), &msg()).await;
    assert_eq!(o, Outcome::Accepted { provider_id: Some("987".into()) });
    assert_error_mapping(make).await;
}

#[tokio::test]
async fn slack_contract() {
    let make = |s: &MockServer| -> Box<dyn Notifier> {
        let mut n = slack::Slack::from_url("slack://T1JJ3T3L2/A1BRTD4JD/TIiajkdn/#ops").expect("parse");
        n.base = base(s, "/services");
        Box::new(n)
    };
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/services/T1JJ3T3L2/A1BRTD4JD/TIiajkdn"))
        .and(body_partial_json(json!({
            "channel": "#ops",
            "attachments": [{ "title": "Download complete" }],
        })))
        .respond_with(ResponseTemplate::new(200).set_body_string("ok"))
        .expect(1)
        .mount(&server)
        .await;
    let o = make(&server).send(&Transport::for_tests(), &msg()).await;
    assert!(matches!(o, Outcome::Accepted { .. }), "{o:?}");
    assert_error_mapping(make).await;
}

#[tokio::test]
async fn telegram_contract() {
    let make = |s: &MockServer| -> Box<dyn Notifier> {
        let mut n = telegram::Telegram::from_url("tgram://123:ABC_def/-1001?silent=yes").expect("parse");
        n.base = base(s, "");
        Box::new(n)
    };
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/bot123:ABC_def/sendMessage"))
        .and(body_partial_json(json!({
            "chat_id": "-1001",
            "parse_mode": "HTML",
            "disable_notification": true,
        })))
        .and(body_string_contains("<b>Download complete</b>\\r\\nMovie <strong>imported</strong>"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "ok": true, "result": { "message_id": 42 } })))
        .expect(1)
        .mount(&server)
        .await;
    let o = make(&server).send(&Transport::for_tests(), &msg()).await;
    assert_eq!(o, Outcome::Accepted { provider_id: Some("42".into()) });
    assert_error_mapping(make).await;

    // Telegram reports flood control in the JSON body.
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(
            ResponseTemplate::new(429).set_body_json(json!({ "ok": false, "parameters": { "retry_after": 3 } })),
        )
        .mount(&server)
        .await;
    let o = make(&server).send(&Transport::for_tests(), &msg()).await;
    assert!(matches!(o, Outcome::Transient { retry_after: Some(d), .. } if d == Duration::from_secs(3)), "{o:?}");
}

#[tokio::test]
async fn ntfy_contract() {
    let make = |s: &MockServer| -> Box<dyn Notifier> {
        parse(&format!("ntfy://{}/alerts?priority=high&token=tk_abc", host_of(s))).expect("parse")
    };
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/"))
        .and(header("authorization", "Bearer tk_abc"))
        .and(body_partial_json(json!({
            "topic": "alerts", "title": "Download complete", "message": "Movie **imported**",
            "priority": 4, "markdown": true,
        })))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "id": "n1" })))
        .expect(1)
        .mount(&server)
        .await;
    let o = make(&server).send(&Transport::for_tests(), &msg()).await;
    assert_eq!(o, Outcome::Accepted { provider_id: Some("n1".into()) });
    assert_error_mapping(make).await;
}

#[tokio::test]
async fn gotify_contract() {
    let make = |s: &MockServer| -> Box<dyn Notifier> {
        parse(&format!("gotify://{}/gw/AppTok123?priority=high", host_of(s))).expect("parse")
    };
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/gw/message"))
        .and(header("x-gotify-key", "AppTok123"))
        .and(body_partial_json(json!({
            "title": "Download complete",
            "extras": { "client::display": { "contentType": "text/markdown" } },
        })))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "id": 5 })))
        .expect(1)
        .mount(&server)
        .await;
    let o = make(&server).send(&Transport::for_tests(), &msg()).await;
    assert!(matches!(o, Outcome::Accepted { .. }), "{o:?}");
    assert_error_mapping(make).await;
}

#[tokio::test]
async fn pushover_contract() {
    let make = |s: &MockServer| -> Box<dyn Notifier> {
        let mut n =
            pushover::Pushover::from_url(&format!("pover://{PO_USER}@{PO_TOKEN}/phone?priority=high")).expect("parse");
        n.base = base(s, "/1/messages.json");
        Box::new(n)
    };
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/1/messages.json"))
        .and(body_string_contains(format!("token={PO_TOKEN}")))
        .and(body_string_contains(format!("user={PO_USER}")))
        .and(body_string_contains("priority=1"))
        .and(body_string_contains("html=1"))
        .and(body_string_contains("device=phone"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "status": 1, "request": "req-1" })))
        .expect(1)
        .mount(&server)
        .await;
    let o = make(&server).send(&Transport::for_tests(), &msg()).await;
    assert!(matches!(o, Outcome::Accepted { .. }), "{o:?}");
    assert_error_mapping(make).await;
}

#[tokio::test]
async fn json_webhook_contract() {
    let make = |s: &MockServer| -> Box<dyn Notifier> {
        parse(&format!("json://u:p@{}/hook?+X-Token=abc&-src=arr&:message=msg", host_of(s))).expect("parse")
    };
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/hook"))
        .and(query_param("src", "arr"))
        .and(header("x-token", "abc"))
        .and(header("authorization", "Basic dTpw"))
        .and(body_partial_json(json!({
            "title": "Download complete", "msg": "Movie **imported**", "type": "failure",
        })))
        .respond_with(ResponseTemplate::new(204))
        .expect(1)
        .mount(&server)
        .await;
    let o = make(&server).send(&Transport::for_tests(), &msg()).await;
    assert_eq!(o, Outcome::Accepted { provider_id: None });
    assert_error_mapping(make).await;
}

#[tokio::test]
async fn matrix_contract() {
    let make = |s: &MockServer| -> Box<dyn Notifier> {
        parse(&format!("matrix://syt_tok@{}/!abc:example.org", host_of(s))).expect("parse")
    };
    let server = MockServer::start().await;
    Mock::given(method("PUT"))
        .and(path_regex(r"^/_matrix/client/v3/rooms/!abc:example\.org/send/m\.room\.message/.+$"))
        .and(header("authorization", "Bearer syt_tok"))
        .and(body_partial_json(json!({ "format": "org.matrix.custom.html" })))
        .and(body_string_contains("<strong>imported</strong>"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "event_id": "$ev" })))
        .expect(1)
        .mount(&server)
        .await;
    let o = make(&server).send(&Transport::for_tests(), &msg()).await;
    assert_eq!(o, Outcome::Accepted { provider_id: Some("$ev".into()) });
    assert_error_mapping(make).await;

    // Room aliases are resolved via join before sending.
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path_regex(r"^/_matrix/client/v3/join/"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "room_id": "!r1:example.org" })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("PUT"))
        .and(path_regex(r"^/_matrix/client/v3/rooms/!r1:example\.org/send/"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "event_id": "$e2" })))
        .expect(1)
        .mount(&server)
        .await;
    let n = parse(&format!("matrix://syt_tok@{}/%23ops:example.org", host_of(&server))).expect("parse");
    assert_eq!(n.send(&Transport::for_tests(), &msg()).await, Outcome::Accepted { provider_id: Some("$e2".into()) });
}

#[tokio::test]
async fn pagerduty_contract() {
    let make = |s: &MockServer| -> Box<dyn Notifier> {
        let mut n = pagerduty::PagerDuty::from_url("pagerduty://IntKey1@ApiKey1/sonarr").expect("parse");
        n.base = base(s, "/v2/enqueue");
        Box::new(n)
    };
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/v2/enqueue"))
        .and(header("authorization", "Token token=ApiKey1"))
        .and(body_partial_json(json!({
            "routing_key": "IntKey1",
            "event_action": "trigger",
            "payload": { "severity": "critical", "source": "sonarr" },
        })))
        .respond_with(ResponseTemplate::new(202).set_body_json(json!({ "status": "success", "dedup_key": "dk1" })))
        .expect(1)
        .mount(&server)
        .await;
    let o = make(&server).send(&Transport::for_tests(), &msg()).await;
    assert_eq!(o, Outcome::Accepted { provider_id: Some("dk1".into()) });
    assert_error_mapping(make).await;
}

#[tokio::test]
async fn production_transport_refuses_loopback_before_sending() {
    let server = MockServer::start().await;
    Mock::given(any()).respond_with(ResponseTemplate::new(200)).expect(0).mount(&server).await;
    let n = parse(&format!("ntfy://{}/alerts", host_of(&server))).expect("parse");
    let t = Transport::new(EgressPolicy::default()).expect("transport");
    let o = n.send(&t, &msg()).await;
    assert!(matches!(o, Outcome::Rejected { .. }), "{o:?}");
    // Private allowed, but the host is not on the approved list.
    let t = Transport::new(EgressPolicy {
        allow_private: true,
        allowed_hosts: Some(vec!["ntfy.lan".into()]),
        ..Default::default()
    })
    .expect("transport");
    let o = n.send(&t, &msg()).await;
    assert!(matches!(o, Outcome::Rejected { .. }), "{o:?}");
}

#[tokio::test]
async fn connection_failure_is_transient() {
    let port = std::net::TcpListener::bind("127.0.0.1:0").and_then(|l| l.local_addr()).expect("bind").port();
    let n = parse(&format!("ntfy://127.0.0.1:{port}/alerts")).expect("parse");
    let o = n.send(&Transport::for_tests(), &msg()).await;
    assert!(matches!(o, Outcome::Transient { .. }), "{o:?}");
}

#[test]
fn catalog_is_consistent() {
    let mut ids = std::collections::HashSet::new();
    let mut schemas = std::collections::HashMap::new();
    for info in services() {
        assert!(ids.insert(info.id), "duplicate service id {}", info.id);
        assert!(!info.schemas.is_empty(), "{} has no schemas", info.id);
        for s in info.schemas {
            assert!(s.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit()), "{}: bad schema {s}", info.id);
            if let Some(other) = schemas.insert(*s, info.id) {
                panic!("schema {s} registered by both {other} and {}", info.id);
            }
        }
        assert!(info.docs_url.starts_with("https://"), "{}: docs_url", info.id);
        let scheme = info.example.split("://").next().unwrap_or_default();
        assert!(
            info.schemas.contains(&scheme) || matches!(scheme, "https" | "http"),
            "{}: example {} uses a foreign scheme",
            info.id,
            info.example
        );
    }
}

proptest! {
    #[test]
    fn parse_never_panics_for_any_schema(idx in 0usize..1000, rest in "[ -~]{0,120}") {
        let all = services();
        let info = all[idx % all.len()];
        let schema = info.schemas[idx % info.schemas.len()];
        let _ = parse(&format!("{schema}://{rest}"));
    }
}
