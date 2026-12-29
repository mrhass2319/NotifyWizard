//! sms_a batch tests: parsing, redaction and wiremock contracts.

use std::time::Duration;

use ::url::Url;
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use serde_json::{json, Value};
use wiremock::matchers::{any, body_partial_json, body_string_contains, header, method, path, query_param};
use wiremock::{Mock, MockBuilder, MockServer, ResponseTemplate};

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

fn basic(user: &str, pass: &str) -> String {
    format!("Basic {}", B64.encode(format!("{user}:{pass}")))
}

const ACS_KEY: &str = "c2VjcmV0S2V5MTIzNA==";
const ABK: &str = "abk_0123456789abcdef0123456789abcdef0123456789abcdef";
const CM_TOKEN: &str = "0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0";
const MB_KEY: &str = "MBsecret0123456789abcdefg";

/// (valid URL, secrets hidden by `redacted_url`, invalid URL)
fn cases() -> Vec<(String, Vec<&'static str>, &'static str)> {
    vec![
        (
            format!("acs://alerts@example.com/{ACS_KEY}/res.communication.azure.com/ops@example.com"),
            vec![ACS_KEY],
            "acs://alerts@example.com/not*base64/res.communication.azure.com",
        ),
        (
            "atalk://myapp@ATsecretKEY123/+254711000111".into(),
            vec!["ATsecretKEY123"],
            "atalk://myapp@ATsecretKEY123/123",
        ),
        (format!("arabybot://{ABK}/15551234567"), vec![ABK], "arabybot://abk_short/15551234567"),
        (
            "bulksms://TOKENID:BULKsecret99@15551234567/@ops".into(),
            vec!["BULKsecret99"],
            "bulksms://TOKENID:BULKsecret99@15551234567?route=bogus",
        ),
        (
            "bulkvs://bvuser:BVSsecret@15551234567/15557654321".into(),
            vec!["BVSsecret"],
            "bulkvs://bvuser:BVSsecret@123",
        ),
        (
            "burstsms://BSkey:BURSTsecret9@MySender/15551234567".into(),
            vec!["BURSTsecret9"],
            "burstsms://BSkey:BURSTsecret9@MySender",
        ),
        (
            "kudosity://BSkey:BURSTsecret9@MySender/15551234567".into(),
            vec!["BURSTsecret9"],
            "kudosity://BSkey@MySender/1",
        ),
        ("clawdcall://CLAWDsecretKEY/15551234567".into(), vec!["CLAWDsecretKEY"], "clawdcall://CLAWDsecretKEY"),
        ("clickatell://CLKsecretKEY/15551234567".into(), vec!["CLKsecretKEY"], "clickatell://CLKsecretKEY/12"),
        ("clicksend://csuser:CSsecretKEY@15551234567".into(), vec!["CSsecretKEY"], "clicksend://csuser@15551234567"),
        (format!("cm://{CM_TOKEN}/15551234567"), vec![CM_TOKEN], "cm://not-a-uuid/15551234567"),
        ("d7sms://D7secretTOKEN@15551234567".into(), vec!["D7secretTOKEN"], "d7sms://15551234567"),
        (
            "easysendsms://ESsecretKEY/MyBrand/15551234567".into(),
            vec!["ESsecretKEY"],
            "easysendsms://ESsecretKEY/MyBrand",
        ),
        (
            "eight00com://E8secretTOKEN@15551234567/15557654321".into(),
            vec!["E8secretTOKEN"],
            "eight00com://E8secretTOKEN@abc",
        ),
        (
            "exotel://EXOsid:EXOsecretTOKEN@15551234567/919876543210".into(),
            vec!["EXOsecretTOKEN"],
            "exotel://EXOsid:EXOsecretTOKEN@15551234567?region=xx",
        ),
        (
            "farazsms://FZsecretKEY/3000505/09121234567".into(),
            vec!["FZsecretKEY"],
            "farazsms://FZsecretKEY/3000505/15551234567",
        ),
        (
            "46elks://elkuser:ELKSsecretPW@15551234567/15557654321".into(),
            vec!["ELKSsecretPW"],
            "46elks://elkuser@15551234567/15557654321",
        ),
        ("elks://elkuser:ELKSsecretPW@Alerts/15557654321".into(), vec!["ELKSsecretPW"], "elks://elkuser:pw@Alerts"),
        ("freemobile://fmuser@FMsecretPASS".into(), vec!["FMsecretPASS"], "freemobile://FMsecretPASS"),
        (
            "gupshup://myapp:GSsecretKEY@15551234567/15557654321?template=tpl1&:1=hello&:body=2".into(),
            vec!["GSsecretKEY"],
            "gupshup://myapp:GSsecretKEY@15551234567/15557654321?:bogus=x",
        ),
        ("httpsms://HSsecretKEY@15551234567/15557654321".into(), vec!["HSsecretKEY"], "httpsms://HSsecretKEY@12"),
        ("infobip://IBsecretKEY@abc123/15551234567".into(), vec!["IBsecretKEY"], "infobip://IBsecretKEY@abc123"),
        (
            "kaleyra://KLsid:KLsecretKEY@MySender/15551234567?region=eu&type=otp".into(),
            vec!["KLsecretKEY"],
            "kaleyra://KLsid:KLsecretKEY@MySender/15551234567?region=moon",
        ),
        (
            "klr://KLsid:KLsecretKEY@MySender/15551234567".into(),
            vec!["KLsecretKEY"],
            "klr://KLsid:KLsecretKEY@MySender/",
        ),
        ("kavenegar://KAVsecret123/09121234567".into(), vec!["KAVsecret123"], "kavenegar://KAV-secret/09121234567"),
        (format!("msgbird://{MB_KEY}/15551234567"), vec![MB_KEY], "msgbird://short/15551234567"),
        (
            "mobilemessage://mmuser:MMsecretPW@MyBrand/0412345678?max_parts=3".into(),
            vec!["MMsecretPW"],
            "mobilemessage://mmuser:MMsecretPW@MyBrand/15551234567",
        ),
        (
            "mobilemsg://mmuser:MMsecretPW@MyBrand/412345678".into(),
            vec!["MMsecretPW"],
            "mobilemsg://mmuser:pw@B/0412345678?max_parts=0",
        ),
        (
            "msg91://tmpl_1@MSGsecretKEY91/15551234567?:var=x".into(),
            vec!["MSGsecretKEY91"],
            "msg91://tmpl_1@MSG-bad/15551234567",
        ),
    ]
}

#[test]
fn parse_and_redaction() {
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
fn every_service_has_a_case() {
    let ids: Vec<&str> = cases().iter().map(|(u, _, _)| parse(u).expect("parse").service().id).collect();
    for (info, _) in REGISTRY {
        assert!(ids.contains(&info.id), "no parse case for {}", info.id);
    }
}

#[test]
fn phone_validation() {
    assert!(parse("clickatell://K/+1 (555) 123-4567").is_err(), "spaces are rejected by the URL parser");
    assert!(parse("clickatell://K/+1(555)123-4567").is_ok());
    assert!(parse("clickatell://K/555123456").is_err(), "fewer than 10 digits");
    assert!(parse("clickatell://K/1234567890123456").is_err(), "more than 15 digits");
    assert!(parse("clickatell://K/15551234567abc").is_err());
}

#[test]
fn fortysixelks_native_url() {
    let n = parse("https://elkuser:ELKSsecretPW@api.46elks.com/a1/sms?to=15557654321&from=Alerts").expect("native");
    assert_eq!(n.service().id, "fortysixelks");
    assert!(!n.redacted_url().contains("ELKSsecretPW"));
}

#[test]
fn mobilemessage_normalises_au_numbers() {
    let n = parse("mobilemessage://u:p@Brand/0412345678/412345679/61412345670").expect("parse");
    assert!(n.redacted_url().contains("/61412345678/61412345679/61412345670"));
}

/// Builds a notifier for `url` and points it at the mock server.
fn make(url: &str, server: &MockServer) -> Box<dyn Notifier> {
    let s = |suffix: &str| base(server, suffix);
    macro_rules! with_base {
        ($ty:ty, $suffix:expr) => {{
            let mut n = <$ty>::from_url(url).expect("parse");
            n.base = s($suffix);
            Box::new(n)
        }};
    }
    match url.split("://").next().expect("schema") {
        "acs" => with_base!(acs::Acs, ""),
        "atalk" => with_base!(africas_talking::AfricasTalking, "/version1/messaging"),
        "arabybot" => with_base!(arabybot::ArabyBot, "/api/v1/messages"),
        "bulksms" => with_base!(bulksms::BulkSms, "/v1/messages"),
        "bulkvs" => with_base!(bulkvs::BulkVs, "/api/v1.0/messageSend"),
        "burstsms" => with_base!(burstsms::BurstSms, "/send-sms.json"),
        "clawdcall" => with_base!(clawdcall::ClawdCall, "/external/v1/agent/outbound?conversionFlag=1"),
        "clickatell" => with_base!(clickatell::Clickatell, "/messages/http/send"),
        "clicksend" => with_base!(clicksend::ClickSend, "/v3/sms/send"),
        "cm" => with_base!(cm::Cm, "/v1.0/message"),
        "d7sms" => with_base!(d7networks::D7Networks, "/messages/v1/send"),
        "easysendsms" => with_base!(easysendsms::EasySendSms, "/v1/rest/sms/send"),
        "eight00com" => with_base!(eight00com::Eight00com, "/message"),
        "exotel" => with_base!(exotel::Exotel, "/v1/Accounts"),
        "farazsms" => with_base!(farazsms::FarazSms, "/ws/v1/sms/simple"),
        "46elks" => with_base!(fortysixelks::FortySixElks, "/a1/sms"),
        "freemobile" => with_base!(freemobile::FreeMobile, "/sendmsg"),
        "gupshup" => with_base!(gupshup::Gupshup, "/wa/api/v1"),
        "httpsms" => with_base!(httpsms::HttpSms, "/v1/messages/send"),
        "infobip" => with_base!(infobip::Infobip, ""),
        "kaleyra" => with_base!(kaleyra::Kaleyra, "/v1"),
        "kavenegar" => with_base!(kavenegar::Kavenegar, "/v1"),
        "msgbird" => with_base!(messagebird::MessageBird, "/messages"),
        "mobilemessage" => with_base!(mobilemessage::MobileMessage, "/v1/messages"),
        "msg91" => with_base!(msg91::Msg91, "/api/v5/flow/"),
        other => panic!("no maker for {other}"),
    }
}

async fn expect_accepted(url: &str, mock: MockBuilder, reply: Value) {
    let server = MockServer::start().await;
    mock.respond_with(ResponseTemplate::new(200).set_body_json(reply)).expect(1..).mount(&server).await;
    let o = make(url, &server).send(&Transport::for_tests(), &msg()).await;
    assert!(matches!(o, Outcome::Accepted { .. }), "{url}: expected accepted, got {o:?}");
}

#[tokio::test]
async fn error_mapping_for_every_service() {
    let t = Transport::for_tests();
    for (url, _, _) in cases() {
        let schema = url.split("://").next().expect("schema");
        if matches!(schema, "kudosity" | "elks" | "klr" | "mobilemsg") {
            continue;
        }
        let server = MockServer::start().await;
        Mock::given(any())
            .respond_with(ResponseTemplate::new(429).insert_header("Retry-After", "7"))
            .mount(&server)
            .await;
        match make(&url, &server).send(&t, &msg()).await {
            Outcome::Transient { retry_after, .. } => assert_eq!(retry_after, Some(Duration::from_secs(7)), "{url}"),
            o => panic!("{url}: expected transient, got {o:?}"),
        }
        let server = MockServer::start().await;
        Mock::given(any()).respond_with(ResponseTemplate::new(400).set_body_string("bad request")).mount(&server).await;
        let o = make(&url, &server).send(&t, &msg()).await;
        assert!(matches!(o, Outcome::Rejected { .. }), "{url}: expected rejected, got {o:?}");
    }
}

#[tokio::test]
async fn acs_contract_and_signature() {
    use hmac::{Hmac, KeyInit as _, Mac};
    use sha2::{Digest, Sha256};
    let url = format!("acs://alerts@example.com/{ACS_KEY}/res.communication.azure.com/ops@example.com");
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/emails:send"))
        .and(query_param("api-version", "2023-03-31"))
        .and(body_partial_json(json!({ "senderAddress": "alerts@example.com", "recipients": { "to": [{ "address": "ops@example.com" }] } })))
        .respond_with(ResponseTemplate::new(202).set_body_json(json!({ "id": "op1" })))
        .expect(1)
        .mount(&server)
        .await;
    let o = make(&url, &server).send(&Transport::for_tests(), &msg()).await;
    assert_eq!(o, Outcome::Accepted { provider_id: Some("op1".into()) });

    let req = &server.received_requests().await.expect("recorded")[0];
    let h = |k: &str| req.headers.get(k).and_then(|v| v.to_str().ok()).expect(k).to_string();
    let content_hash = B64.encode(Sha256::digest(&req.body));
    assert_eq!(h("x-ms-content-sha256"), content_hash);
    let to_sign = format!(
        "POST\n{}?{}\n{};{};{content_hash}",
        req.url.path(),
        req.url.query().unwrap_or_default(),
        h("x-ms-date"),
        h("host")
    );
    let mut mac = Hmac::<Sha256>::new_from_slice(&B64.decode(ACS_KEY).expect("b64")).expect("hmac");
    mac.update(to_sign.as_bytes());
    let sig = B64.encode(mac.finalize().into_bytes());
    assert_eq!(
        h("authorization"),
        format!("HMAC-SHA256 SignedHeaders=x-ms-date;host;x-ms-content-sha256&Signature={sig}")
    );
}

#[tokio::test]
async fn africas_talking_contract() {
    let url = "atalk://myapp@ATsecretKEY123/+254711000111";
    let m = Mock::given(method("POST"))
        .and(path("/version1/messaging"))
        .and(header("apiKey", "ATsecretKEY123"))
        .and(body_string_contains("username=myapp"))
        .and(body_string_contains("to=%2B254711000111"));
    let ok = json!({ "SMSMessageData": { "Recipients": [{ "statusCode": 101, "number": "+254711000111", "status": "Success" }] } });
    expect_accepted(url, m, ok).await;

    let server = MockServer::start().await;
    let bad = json!({ "SMSMessageData": { "Recipients": [{ "statusCode": 403, "number": "+254711000111", "status": "InvalidPhoneNumber" }] } });
    Mock::given(any()).respond_with(ResponseTemplate::new(201).set_body_json(bad)).mount(&server).await;
    let o = make(url, &server).send(&Transport::for_tests(), &msg()).await;
    assert!(matches!(o, Outcome::Rejected { .. }), "{o:?}");
}

#[tokio::test]
async fn arabybot_contract() {
    let m = Mock::given(method("POST"))
        .and(path("/api/v1/messages/text"))
        .and(header("authorization", format!("Bearer {ABK}").as_str()))
        .and(body_partial_json(json!({ "to": "+15551234567" })));
    expect_accepted(&format!("arabybot://{ABK}/15551234567"), m, json!({ "id": "a1" })).await;
    let m = Mock::given(method("POST")).and(path("/api/v1/messages/template")).and(body_partial_json(
        json!({ "template": "alert_1", "variables": { "name": "x", "msg": "Download complete Movie imported" } }),
    ));
    expect_accepted(&format!("arabybot://{ABK}/15551234567?template=alert_1&:name=x&:body=msg"), m, json!({})).await;
}

#[tokio::test]
async fn bulksms_contract() {
    let m = Mock::given(method("POST"))
        .and(path("/v1/messages"))
        .and(header("authorization", basic("TOKENID", "BULKsecret99").as_str()))
        .and(body_partial_json(json!({ "to": ["+15551234567"], "routingGroup": "STANDARD" })));
    expect_accepted("bulksms://TOKENID:BULKsecret99@15551234567?batch=yes", m, json!([])).await;
    let m = Mock::given(method("POST")).and(body_partial_json(json!({ "to": { "type": "GROUP", "name": "ops" } })));
    expect_accepted("bulksms://TOKENID:BULKsecret99@ops", m, json!([])).await;
}

#[tokio::test]
async fn bulkvs_contract() {
    let m = Mock::given(method("POST"))
        .and(path("/api/v1.0/messageSend"))
        .and(header("authorization", basic("bvuser", "BVSsecret").as_str()))
        .and(body_partial_json(json!({ "From": "15551234567", "To": "15557654321" })));
    expect_accepted("bulkvs://bvuser:BVSsecret@15551234567/15557654321", m, json!({})).await;
}

#[tokio::test]
async fn burstsms_contract() {
    let m = Mock::given(method("POST"))
        .and(path("/send-sms.json"))
        .and(header("authorization", basic("BSkey", "BURSTsecret9").as_str()))
        .and(body_string_contains("from=MySender"))
        .and(body_string_contains("to=15551234567"));
    expect_accepted("burstsms://BSkey:BURSTsecret9@MySender/15551234567", m, json!({ "message_id": 1 })).await;
}

#[tokio::test]
async fn clawdcall_contract() {
    let url = "clawdcall://CLAWDsecretKEY/15551234567";
    let m = Mock::given(method("POST"))
        .and(path("/external/v1/agent/outbound"))
        .and(query_param("conversionFlag", "1"))
        .and(header("authorization", "Bearer CLAWDsecretKEY"))
        .and(body_partial_json(json!({ "target": "+15551234567" })));
    expect_accepted(url, m, json!({ "status": true })).await;
    let server = MockServer::start().await;
    Mock::given(any())
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "status": false })))
        .mount(&server)
        .await;
    let o = make(url, &server).send(&Transport::for_tests(), &msg()).await;
    assert!(matches!(o, Outcome::Rejected { .. }), "{o:?}");
}

#[tokio::test]
async fn clickatell_contract() {
    let m = Mock::given(method("GET"))
        .and(path("/messages/http/send"))
        .and(query_param("apiKey", "CLKsecretKEY"))
        .and(query_param("to", "15551234567"));
    expect_accepted("clickatell://CLKsecretKEY/15551234567", m, json!({})).await;
}

#[tokio::test]
async fn clicksend_contract() {
    let m = Mock::given(method("POST"))
        .and(path("/v3/sms/send"))
        .and(header("authorization", basic("csuser", "CSsecretKEY").as_str()))
        .and(body_partial_json(json!({ "messages": [{ "to": "+15551234567", "source": "php" }] })));
    expect_accepted("clicksend://csuser:CSsecretKEY@15551234567", m, json!({})).await;
}

#[tokio::test]
async fn cm_contract() {
    let url = format!("cm://{CM_TOKEN}/15551234567");
    let m = Mock::given(method("POST"))
        .and(path("/v1.0/message"))
        .and(header("X-CM-PRODUCTTOKEN", CM_TOKEN))
        .and(body_string_contains("\"number\":\"0015551234567\""));
    expect_accepted(&url, m, json!({ "errorCode": 0 })).await;
    let server = MockServer::start().await;
    let bad = json!({ "errorCode": 201, "messages": [{ "messageErrorCode": 302, "messageDetails": "bad number" }] });
    Mock::given(any()).respond_with(ResponseTemplate::new(200).set_body_json(bad)).mount(&server).await;
    let o = make(&url, &server).send(&Transport::for_tests(), &msg()).await;
    assert!(matches!(o, Outcome::Rejected { .. }), "{o:?}");
}

#[tokio::test]
async fn d7networks_contract() {
    let m = Mock::given(method("POST"))
        .and(path("/messages/v1/send"))
        .and(header("authorization", "Bearer D7secretTOKEN"))
        .and(body_partial_json(
            json!({ "message_globals": { "channel": "sms" }, "messages": [{ "recipients": ["15551234567"] }] }),
        ));
    expect_accepted("d7sms://D7secretTOKEN@15551234567", m, json!({ "request_id": "r1" })).await;
}

#[tokio::test]
async fn easysendsms_contract() {
    let url = "easysendsms://ESsecretKEY/MyBrand/15551234567";
    let m = Mock::given(method("POST"))
        .and(path("/v1/rest/sms/send"))
        .and(header("apikey", "ESsecretKEY"))
        .and(body_partial_json(json!({ "from": "MyBrand", "to": "15551234567" })));
    expect_accepted(url, m, json!({ "status": "OK", "messageIds": ["OK: 1"] })).await;
    let server = MockServer::start().await;
    let bad = json!({ "status": "OK", "messageIds": ["ERR: 4012"] });
    Mock::given(any()).respond_with(ResponseTemplate::new(200).set_body_json(bad)).mount(&server).await;
    let o = make(url, &server).send(&Transport::for_tests(), &msg()).await;
    assert!(matches!(o, Outcome::Rejected { .. }), "{o:?}");
}

#[tokio::test]
async fn eight00com_contract() {
    let m = Mock::given(method("POST"))
        .and(path("/message"))
        .and(header("authorization", "Bearer E8secretTOKEN"))
        .and(body_partial_json(json!({ "sender": "+15551234567", "recipient": "+15557654321" })));
    expect_accepted("eight00com://E8secretTOKEN@15551234567/15557654321", m, json!({ "id": "e1" })).await;
}

#[tokio::test]
async fn exotel_contract() {
    let m = Mock::given(method("POST"))
        .and(path("/v1/Accounts/EXOsid/Sms/send"))
        .and(header("authorization", basic("EXOsid", "EXOsecretTOKEN").as_str()))
        .and(body_string_contains("From=15551234567"))
        .and(body_string_contains("To=919876543210"));
    expect_accepted("exotel://EXOsid:EXOsecretTOKEN@15551234567/919876543210", m, json!({})).await;
}

#[tokio::test]
async fn farazsms_contract() {
    let url = "farazsms://FZsecretKEY/3000505/+989121234567";
    let m = Mock::given(method("POST"))
        .and(path("/ws/v1/sms/simple"))
        .and(header("Api-Key", "FZsecretKEY"))
        .and(body_partial_json(json!({ "line_number": "3000505", "recipients": ["09121234567"] })));
    expect_accepted(url, m, json!({ "status": "success", "data": { "status": "sent" } })).await;
    let server = MockServer::start().await;
    let bad = json!({ "status": "error", "message": "insufficient balance" });
    Mock::given(any()).respond_with(ResponseTemplate::new(200).set_body_json(bad)).mount(&server).await;
    let o = make(url, &server).send(&Transport::for_tests(), &msg()).await;
    assert!(matches!(o, Outcome::Rejected { .. }), "{o:?}");
}

#[tokio::test]
async fn fortysixelks_contract() {
    let m = Mock::given(method("POST"))
        .and(path("/a1/sms"))
        .and(header("authorization", basic("elkuser", "ELKSsecretPW").as_str()))
        .and(body_string_contains("to=15557654321"))
        .and(body_string_contains("from=15551234567"));
    expect_accepted("46elks://elkuser:ELKSsecretPW@15551234567/15557654321", m, json!({ "id": "s1" })).await;
}

#[tokio::test]
async fn freemobile_contract() {
    let m = Mock::given(method("POST"))
        .and(path("/sendmsg"))
        .and(body_partial_json(json!({ "user": "fmuser", "pass": "FMsecretPASS" })));
    expect_accepted("freemobile://fmuser@FMsecretPASS", m, json!({})).await;
}

#[tokio::test]
async fn gupshup_contract() {
    let url = "gupshup://myapp:GSsecretKEY@15551234567/15557654321";
    let m = Mock::given(method("POST"))
        .and(path("/wa/api/v1/msg"))
        .and(header("apikey", "GSsecretKEY"))
        .and(body_string_contains("src.name=myapp"))
        .and(body_string_contains("destination=15557654321"));
    expect_accepted(url, m, json!({ "status": "submitted", "messageId": "g1" })).await;
    let m = Mock::given(method("POST")).and(path("/wa/api/v1/template/msg")).and(body_string_contains("tpl1"));
    expect_accepted(&format!("{url}?template=tpl1&:1=hello&:body=2"), m, json!({ "status": "submitted" })).await;
    let server = MockServer::start().await;
    let bad = json!({ "status": "error", "message": "Invalid app" });
    Mock::given(any()).respond_with(ResponseTemplate::new(200).set_body_json(bad)).mount(&server).await;
    let o = make(url, &server).send(&Transport::for_tests(), &msg()).await;
    assert!(matches!(o, Outcome::Rejected { .. }), "{o:?}");
}

#[tokio::test]
async fn httpsms_contract() {
    let m = Mock::given(method("POST"))
        .and(path("/v1/messages/send"))
        .and(header("x-api-key", "HSsecretKEY"))
        .and(body_partial_json(json!({ "from": "+15551234567", "to": "+15557654321" })));
    expect_accepted("httpsms://HSsecretKEY@15551234567/15557654321", m, json!({ "data": { "id": "h1" } })).await;
}

#[tokio::test]
async fn infobip_contract() {
    let url = "infobip://IBsecretKEY@abc123/15551234567?from=Alerts";
    let m = Mock::given(method("POST"))
        .and(path("/sms/3/messages"))
        .and(header("authorization", "App IBsecretKEY"))
        .and(body_partial_json(
            json!({ "messages": [{ "sender": "Alerts", "destinations": [{ "to": "15551234567" }] }] }),
        ));
    expect_accepted(url, m, json!({ "bulkId": "b1", "messages": [{ "status": { "groupName": "PENDING" } }] })).await;
    let server = MockServer::start().await;
    let bad = json!({ "messages": [{ "status": { "groupName": "REJECTED", "description": "no route" } }] });
    Mock::given(any()).respond_with(ResponseTemplate::new(200).set_body_json(bad)).mount(&server).await;
    let o = make(url, &server).send(&Transport::for_tests(), &msg()).await;
    assert!(matches!(o, Outcome::Rejected { .. }), "{o:?}");
}

#[tokio::test]
async fn kaleyra_contract() {
    let url = "kaleyra://KLsid:KLsecretKEY@MySender/15551234567/15557654321?type=otp&flash=yes&batch=yes";
    let m = Mock::given(method("POST")).and(path("/v1/KLsid/messages")).and(header("api-key", "KLsecretKEY")).and(
        body_partial_json(
            json!({ "to": "15551234567,15557654321", "sender": "MySender", "type": "OTP", "flash": "1" }),
        ),
    );
    expect_accepted(url, m, json!({ "id": "k1" })).await;
    let server = MockServer::start().await;
    let bad = json!({ "error": { "code": "E413" }, "message": "Invalid sender" });
    Mock::given(any()).respond_with(ResponseTemplate::new(200).set_body_json(bad)).mount(&server).await;
    let o = make(url, &server).send(&Transport::for_tests(), &msg()).await;
    assert!(matches!(o, Outcome::Rejected { .. }), "{o:?}");
}

#[tokio::test]
async fn kavenegar_contract() {
    let m = Mock::given(method("POST"))
        .and(path("/v1/KAVsecret123/sms/send.json"))
        .and(query_param("receptor", "09121234567"))
        .and(query_param("sender", "989121234567"))
        .and(query_param("message", "Download complete\r\nMovie imported"));
    expect_accepted("kavenegar://+989121234567@KAVsecret123/09121234567", m, json!({})).await;
}

#[tokio::test]
async fn messagebird_contract() {
    let m = Mock::given(method("POST"))
        .and(path("/messages"))
        .and(header("authorization", format!("AccessKey {MB_KEY}").as_str()))
        .and(body_string_contains("originator=%2B15551234567"))
        .and(body_string_contains("recipients=%2B15551234567"));
    expect_accepted(&format!("msgbird://{MB_KEY}/15551234567"), m, json!({ "id": "m1" })).await;
}

#[tokio::test]
async fn mobilemessage_contract() {
    let url = "mobilemessage://mmuser:MMsecretPW@MyBrand/0412345678?ref=job1";
    let m = Mock::given(method("POST"))
        .and(path("/v1/messages"))
        .and(header("authorization", basic("mmuser", "MMsecretPW").as_str()))
        .and(body_partial_json(json!({
            "messages": [{ "to": "61412345678", "sender": "MyBrand", "custom_ref": "job1" }],
            "enable_unicode": false,
            "max_parts": 10,
        })));
    expect_accepted(url, m, json!({ "status": "complete", "results": [{ "status": "success" }] })).await;
    let server = MockServer::start().await;
    let bad = json!({ "status": "complete", "results": [{ "status": "error" }] });
    Mock::given(any()).respond_with(ResponseTemplate::new(200).set_body_json(bad)).mount(&server).await;
    let o = make(url, &server).send(&Transport::for_tests(), &msg()).await;
    assert!(matches!(o, Outcome::Rejected { .. }), "{o:?}");
}

#[tokio::test]
async fn msg91_contract() {
    let m = Mock::given(method("POST"))
        .and(path("/api/v5/flow/"))
        .and(header("authkey", "MSGsecretKEY91"))
        .and(body_partial_json(json!({
            "template_id": "tmpl_1",
            "short_url": 0,
            "recipients": [{ "mobiles": "15551234567", "var": "x", "text": "Download complete\r\nMovie imported", "type": "failure" }],
        })));
    expect_accepted("msg91://tmpl_1@MSGsecretKEY91/15551234567?:var=x&:body=text", m, json!({})).await;
}
