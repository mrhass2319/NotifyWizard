//! sms_b batch tests: parsing, redaction and wiremock contracts.

use std::time::Duration;

use ::url::Url;
use serde_json::json;
use wiremock::matchers::{
    any, body_partial_json, body_string_contains, header, header_exists, method, path, query_param,
};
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

fn text() -> String {
    common::sms_body(&msg(), None)
}

fn base(server: &MockServer, suffix: &str) -> Url {
    Url::parse(&format!("{}{suffix}", server.uri())).expect("mock url")
}

const TWILIO_SID: &str = concat!("AC", "0123456789abcdef0123456789abcdef");
const PLIVO_ID: &str = "MAAAAAAAAAAAAAAAAAAA";
const PLIVO_TOKEN: &str = "PlivoTokenSecret0123456789abcdef";
const TD_CHANNEL: &str = "abcdefghijk1234567";
const TD_THREAD: &str = "ABCDEFGHJK12345678";

/// (valid URL, expected id, secrets hidden by `redacted_url`, invalid URL)
fn cases() -> Vec<(String, &'static str, Vec<&'static str>, String)> {
    let c = |g: &str, id, s: Vec<&'static str>, b: &str| (g.to_string(), id, s, b.to_string());
    vec![
        c(
            "notifyre://NotifyreKEY123/+15551234567?mode=fax",
            "notifyre",
            vec!["NotifyreKEY123"],
            "notifyre://NotifyreKEY123/123",
        ),
        c(
            "octopush://ops@example.com/OctoKEYsecret/+33612345678",
            "octopush",
            vec!["OctoKEYsecret"],
            "octopush://ops@example.com/OctoKEYsecret",
        ),
        (
            format!("plivo://{PLIVO_ID}@{PLIVO_TOKEN}/15551234567/15557654321"),
            "plivo",
            vec![PLIVO_TOKEN],
            format!("plivo://{PLIVO_ID}@short/15551234567"),
        ),
        c("seven://SevenKEYsecret/+4915112345678", "seven", vec!["SevenKEYsecret"], "seven://SevenKEYsecret/12"),
        c(
            "sfr://svcuser:SfrPassSECRET@spaceid1/0612345678",
            "sfr",
            vec!["SfrPassSECRET"],
            "sfr://svcuser@spaceid1/0612345678",
        ),
        c(
            "sinch://abcdef0123:fedcba9876abcdef@15551234567/15557654321?region=eu",
            "sinch",
            vec!["fedcba9876abcdef"],
            "sinch://abc:def@123/15557654321",
        ),
        c("smsc://user1:SmscPassSECRET@79161234567", "smsc", vec!["SmscPassSECRET"], "smsc://user1@79161234567"),
        c(
            "smseagles://EagleTokSECRET@sms.example.com/+48123456789/%23group1?to=@alice",
            "smseagle",
            vec!["EagleTokSECRET"],
            "smseagles://EagleTokSECRET@sms.example.com/",
        ),
        c("smsmgr://MgrKEYsecret@420777123456", "smsmanager", vec!["MgrKEYsecret"], "smsmgr://MgrKEYsecret@12"),
        c(
            "smstunnel://TunnelKEYsecret/+15551234567",
            "smstunnel",
            vec!["TunnelKEYsecret"],
            "smstunnel://TunnelKEYsecret/0551234567",
        ),
        c("sparetext://SpareKEYsecret/+15551234567", "sparetext", vec!["SpareKEYsecret"], "sparetext://SpareKEYsecret"),
        c(
            "telesign://CustID123:TeleKEYsecret@15551234567",
            "telesign",
            vec!["TeleKEYsecret"],
            "telesign://CustID123:TeleKEYsecret@15551234567?type=bogus",
        ),
        c(
            "telnyx://TelnyxKEYsecret@15551234567/15557654321",
            "telnyx",
            vec!["TelnyxKEYsecret"],
            "telnyx://TelnyxKEYsecret@123",
        ),
        c(
            "teltonikas://admin:TeltPassSECRET@router.local/+15551234567",
            "teltonika",
            vec!["TeltPassSECRET"],
            "teltonikas://admin:pw@router.local/+15551234567?modem=abc",
        ),
        c(
            "textbee://TextbeeKEYsecret/+15551234567",
            "textbee",
            vec!["TextbeeKEYsecret"],
            "textbee://TextbeeKEYsecret/+15551234567?sim=9",
        ),
        (
            format!("twilio://{TWILIO_SID}:TwilioTokSECRET@15551234567/15557654321"),
            "twilio",
            vec!["TwilioTokSECRET"],
            "twilio://XX0123:TwilioTokSECRET@15551234567/15557654321".into(),
        ),
        c(
            "umsg://UmsgTokSECRET/+15551234567/user@example.com",
            "unlimitedmessaging",
            vec!["UmsgTokSECRET"],
            "umsg://UmsgTokSECRET/notvalid",
        ),
        c(
            "voipms://VoipPassSECRET:me@example.com/15551234567/15557654321",
            "voipms",
            vec!["VoipPassSECRET"],
            "voipms://VoipPassSECRET:me@example.com/15551234567/442071234567",
        ),
        c(
            "nexmo://VonKey1:VonSecretSECRET@15551234567/15557654321",
            "vonage",
            vec!["VonSecretSECRET"],
            "vonage://VonKey1:VonSecretSECRET@15551234567?ttl=1",
        ),
        c(
            "serwersms://user1:SerwerPassSECRET@Sender1/+48123456789/%2312",
            "serwersms",
            vec!["SerwerPassSECRET"],
            "serwersms://user1:pw@WayTooLongSender/+48123456789",
        ),
        c(
            "supabird://SupabirdKEYsecret0123/myset?networks=x,linkedin",
            "supabird",
            vec!["SupabirdKEYsecret0123"],
            "supabird://short/myset",
        ),
        (
            format!("tdcomms://TdTokenSECRET/{TD_CHANNEL}/+{TD_THREAD}"),
            "tdcomms",
            vec!["TdTokenSECRET"],
            "tdcomms://TdTokenSECRET/short".into(),
        ),
        c(
            "sequenzy://SeqKEYsecret:noreply@example.com/user@example.org?cc=a@example.org",
            "sequenzy",
            vec!["SeqKEYsecret"],
            "sequenzy://SeqKEYsecret:noreply@example.com/notanemail",
        ),
    ]
}

#[test]
fn parse_and_redaction() {
    for (good, id, secrets, bad) in cases() {
        let n = parse(&good).unwrap_or_else(|e| panic!("{good}: {e}"));
        assert_eq!(n.service().id, id, "{good}");
        let red = n.redacted_url();
        for s in secrets {
            assert!(!red.contains(s), "{good}: redacted `{red}` leaks secret");
        }
        assert!(!n.target_hosts().is_empty(), "{good}: no target hosts");
        assert!(parse(&bad).is_err(), "{bad} should be rejected");
    }
}

#[test]
fn phone_validation_is_strict() {
    for bad in ["notifyre://Key123/+1555", "seven://Key123/+1234567890123456", "telnyx://Key@15551234567/abc"] {
        assert!(parse(bad).is_err(), "{bad} should be rejected");
    }
    assert!(parse("seven://Key123/+1%20(555)%20123-4567").is_ok());
}

fn placeholder(id: &str, name: &str) -> String {
    let v = match (id, name) {
        ("plivo", "auth_id") => PLIVO_ID,
        ("plivo", "token") => PLIVO_TOKEN,
        ("twilio", "account_sid") => TWILIO_SID,
        ("tdcomms", "channel_id") => TD_CHANNEL,
        (_, "phone" | "phone_or_email") => "+15557654321",
        (_, "from_phone") => "15551234567",
        (_, "host" | "login_domain" | "from_domain" | "email_domain") => "example.com",
        (_, "email") => "user@example.org",
        (_, "service_plan_id" | "api_token") => "abcdef0123",
        (_, "sender") => "Sender1",
        (_, "apikey") => "abcdefghij0123456789AB",
        _ => return format!("{}Value1", name.replace('_', "")),
    };
    v.into()
}

#[test]
fn examples_parse() {
    assert_eq!(REGISTRY.len(), 23);
    for (info, p) in REGISTRY {
        let mut ex = info.example.to_string();
        while let Some(start) = ex.find('{') {
            let end = ex[start..].find('}').expect("closing brace") + start;
            let value = placeholder(info.id, &ex[start + 1..end]);
            ex.replace_range(start..=end, &value);
        }
        p(&ex).unwrap_or_else(|e| panic!("{}: example `{ex}` rejected: {e}", info.id));
    }
}

async fn accepted(n: &dyn Notifier, server: &MockServer) {
    let o = n.send(&Transport::for_tests(), &msg()).await;
    assert!(matches!(o, Outcome::Accepted { .. }), "{o:?}");
    server.verify().await;
}

async fn ok_json(m: &str, p: &str, status: u16, body: serde_json::Value, server: &MockServer) {
    Mock::given(method(m))
        .and(path(p))
        .respond_with(ResponseTemplate::new(status).set_body_json(body))
        .mount(server)
        .await;
}

#[tokio::test]
async fn error_mapping() {
    let server = MockServer::start().await;
    Mock::given(any()).respond_with(ResponseTemplate::new(401).set_body_string("nope")).mount(&server).await;
    let mut n = seven::Seven::from_url("seven://SevenKEYsecret/+4915112345678").expect("parse");
    n.base = base(&server, "/api/sms");
    let o = n.send(&Transport::for_tests(), &msg()).await;
    assert!(matches!(o, Outcome::Rejected { .. }), "{o:?}");
    // A 2xx with a provider-level failure is rejected too.
    let server = MockServer::start().await;
    Mock::given(any())
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"success": "900"})))
        .mount(&server)
        .await;
    n.base = base(&server, "/api/sms");
    let o = n.send(&Transport::for_tests(), &msg()).await;
    assert!(matches!(o, Outcome::Rejected { .. }), "{o:?}");
}

#[tokio::test]
async fn notifyre_contract() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/20220711/sms/send"))
        .and(header("x-api-token", "NotifyreKEY123"))
        .and(body_partial_json(json!({
            "body": text(),
            "recipients": [{ "type": "mobile_number", "value": "+15551234567" }],
            "campaignName": "NotifyWizard",
        })))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"success": true})))
        .expect(1)
        .mount(&server)
        .await;
    let mut n = notifyre::Notifyre::from_url("notifyre://NotifyreKEY123/15551234567").expect("parse");
    n.base = base(&server, "/20220711/");
    accepted(&n, &server).await;
}

#[tokio::test]
async fn octopush_contract() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/send"))
        .and(header("api-key", "OctoKEYsecret"))
        .and(header("api-login", "ops@example.com"))
        .and(body_partial_json(json!({
            "recipients": [{ "phone_number": "+33612345678" }],
            "text": text(),
            "type": "sms_premium",
            "purpose": "alert",
        })))
        .respond_with(ResponseTemplate::new(201).set_body_json(json!({})))
        .expect(1)
        .mount(&server)
        .await;
    let mut n = octopush::Octopush::from_url("octopush://ops@example.com/OctoKEYsecret/+33612345678").expect("parse");
    n.base = base(&server, "/send");
    accepted(&n, &server).await;
}

#[tokio::test]
async fn plivo_contract() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path(format!("/v1/Account/{PLIVO_ID}/Message/")))
        .and(header_exists("authorization"))
        .and(body_partial_json(json!({ "src": "+15551234567", "dst": "+15557654321<+15550001111", "text": text() })))
        .respond_with(ResponseTemplate::new(202).set_body_json(json!({})))
        .expect(1)
        .mount(&server)
        .await;
    let mut n = plivo::Plivo::from_url(&format!(
        "plivo://{PLIVO_ID}@{PLIVO_TOKEN}/15551234567/15557654321/15550001111?batch=yes"
    ))
    .expect("parse");
    n.base = base(&server, "/v1/Account/");
    accepted(&n, &server).await;
}

#[tokio::test]
async fn seven_contract() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/api/sms"))
        .and(header("x-api-key", "SevenKEYsecret"))
        .and(body_partial_json(json!({ "to": "+4915112345678", "text": text(), "from": "Arr", "flash": true })))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!(100)))
        .expect(1)
        .mount(&server)
        .await;
    let mut n = seven::Seven::from_url("seven://SevenKEYsecret/+4915112345678?from=Arr&flash=yes").expect("parse");
    n.base = base(&server, "/api/sms");
    accepted(&n, &server).await;
}

#[tokio::test]
async fn sfr_contract() {
    let server = MockServer::start().await;
    let auth = json!({
        "serviceId": "svcuser",
        "servicePassword": "SfrPassSECRET",
        "spaceId": "spaceid1",
        "lang": "fr_FR",
    })
    .to_string();
    Mock::given(method("POST"))
        .and(path("/addSingleCall"))
        .and(query_param("authenticate", auth.as_str()))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"success": true})))
        .expect(1)
        .mount(&server)
        .await;
    let mut n = sfr::Sfr::from_url("sfr://svcuser:SfrPassSECRET@spaceid1/0612345678").expect("parse");
    n.base = base(&server, "/addSingleCall");
    accepted(&n, &server).await;
}

#[tokio::test]
async fn sinch_contract() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/xms/v1/abcdef0123/batches"))
        .and(header("authorization", "Bearer fedcba9876abcdef"))
        .and(body_partial_json(json!({ "from": "+15551234567", "to": ["+15557654321"], "body": text() })))
        .respond_with(ResponseTemplate::new(201).set_body_json(json!({})))
        .expect(1)
        .mount(&server)
        .await;
    let mut n = sinch::Sinch::from_url("sinch://abcdef0123:fedcba9876abcdef@15551234567/15557654321").expect("parse");
    n.base = base(&server, "/xms/v1/");
    accepted(&n, &server).await;
}

#[tokio::test]
async fn smsc_contract() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/sys/send.php"))
        .and(body_string_contains("login=user1"))
        .and(body_string_contains("psw=SmscPassSECRET"))
        .and(body_string_contains("phones=79161234567%2C79161234568"))
        .and(body_string_contains("fmt=3"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"id": 5, "cnt": 2})))
        .expect(1)
        .mount(&server)
        .await;
    let mut n = smsc::Smsc::from_url("smsc://user1:SmscPassSECRET@79161234567/79161234568").expect("parse");
    n.base = base(&server, "/sys/send.php");
    accepted(&n, &server).await;
}

#[tokio::test]
async fn smseagle_contract() {
    let server = MockServer::start().await;
    for (m, key, value) in [
        ("sms.send_sms", "to", "+48123456789"),
        ("sms.send_togroup", "groupname", "group1"),
        ("sms.send_tocontact", "contactname", "alice"),
    ] {
        Mock::given(method("POST"))
            .and(path("/jsonrpc/sms"))
            .and(body_partial_json(json!({
                "method": m,
                "params": { "access_token": "EagleTokSECRET", key: value, "highpriority": 1 },
            })))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({"result": [{"status": "ok"}]})))
            .expect(1)
            .mount(&server)
            .await;
    }
    let url = format!("smseagle://EagleTokSECRET@{}/+48123456789/%23group1?to=@alice&priority=high", server.address());
    let n = smseagle::SmsEagle::from_url(&url).expect("parse");
    accepted(&n, &server).await;
}

#[tokio::test]
async fn smsmanager_contract() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/Send"))
        .and(query_param("apikey", "MgrKEYsecret"))
        .and(query_param("gateway", "economy"))
        .and(query_param("number", "420777123456"))
        .and(query_param("message", text().as_str()))
        .respond_with(ResponseTemplate::new(200).set_body_string("OK|1|420777123456"))
        .expect(1)
        .mount(&server)
        .await;
    let mut n = smsmanager::SmsManager::from_url("smsmgr://MgrKEYsecret@420777123456?gateway=eco").expect("parse");
    n.base = base(&server, "/Send");
    accepted(&n, &server).await;
}

#[tokio::test]
async fn smstunnel_contract() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/api/v1/sms/send"))
        .and(header("x-api-key", "TunnelKEYsecret"))
        .and(body_partial_json(json!({ "to": "+445551234567", "message": text(), "deviceId": "dev1" })))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"success": true})))
        .expect(1)
        .mount(&server)
        .await;
    let mut n = smstunnel::SmsTunnel::from_url("smstunnel://TunnelKEYsecret/05551234567?country=44&device=dev1")
        .expect("parse");
    n.base = base(&server, "/api/v1/sms/send");
    accepted(&n, &server).await;
}

#[tokio::test]
async fn sparetext_contract() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/api/v1/messages"))
        .and(header("x-api-key", "SpareKEYsecret"))
        .and(header_exists("idempotency-key"))
        .and(body_partial_json(json!({ "to": ["+15551234567", "15557654321"], "text": text() })))
        .respond_with(ResponseTemplate::new(202).set_body_json(json!({})))
        .expect(1)
        .mount(&server)
        .await;
    let mut n = sparetext::Sparetext::from_url("sparetext://SpareKEYsecret/+15551234567/15557654321").expect("parse");
    n.base = base(&server, "/api/v1/");
    accepted(&n, &server).await;
}

#[tokio::test]
async fn sparetext_private_contract() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/api/v1/messages"))
        .and(header("x-api-key", "SpareKEYsecret"))
        .and(header_exists("authorization"))
        .respond_with(ResponseTemplate::new(201).set_body_json(json!({})))
        .expect(1)
        .mount(&server)
        .await;
    let url = format!("sparetext://me:pw@{}/SpareKEYsecret/+15551234567", server.address());
    let n = sparetext::Sparetext::from_url(&url).expect("parse");
    accepted(&n, &server).await;
}

#[tokio::test]
async fn telesign_contract() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/v1/messaging"))
        .and(header_exists("authorization"))
        .and(body_string_contains("phone_number=15551234567"))
        .and(body_string_contains("message_type=OTP"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({})))
        .expect(1)
        .mount(&server)
        .await;
    let mut n = telesign::Telesign::from_url("telesign://CustID123:TeleKEYsecret@15551234567?type=otp").expect("parse");
    n.base = base(&server, "/v1/messaging");
    accepted(&n, &server).await;
}

#[tokio::test]
async fn telnyx_contract() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/v2/messages"))
        .and(header("authorization", "Bearer TelnyxKEYsecret"))
        .and(body_partial_json(json!({ "from": "+15551234567", "to": "+15557654321", "text": text() })))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"data": {"id": "m1"}})))
        .expect(1)
        .mount(&server)
        .await;
    let mut n = telnyx::Telnyx::from_url("telnyx://TelnyxKEYsecret@15551234567/15557654321").expect("parse");
    n.base = base(&server, "/v2/messages");
    accepted(&n, &server).await;
}

#[tokio::test]
async fn teltonika_contract() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/api/login"))
        .and(body_partial_json(json!({ "username": "admin", "password": "TeltPassSECRET" })))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"success": true, "data": {"token": "sess1"}})))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/api/modems/status"))
        .and(header("authorization", "Bearer sess1"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(json!({"success": true, "data": [{"id": "1-1"}, {"id": "2-1", "primary": 1}]})),
        )
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/api/messages/actions/send"))
        .and(header("authorization", "Bearer sess1"))
        .and(body_partial_json(json!({"data": {"number": "+15551234567", "message": text(), "modem": "2-1"}})))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"success": true})))
        .expect(1)
        .mount(&server)
        .await;
    let url = format!("teltonika://admin:TeltPassSECRET@{}/+15551234567", server.address());
    let n = teltonika::Teltonika::from_url(&url).expect("parse");
    accepted(&n, &server).await;
}

#[tokio::test]
async fn textbee_contract() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/send-sms"))
        .and(header("x-api-key", "TextbeeKEYsecret"))
        .and(body_partial_json(json!({ "message": text(), "recipients": ["+15551234567"], "simSlotIndex": 1 })))
        .respond_with(ResponseTemplate::new(201).set_body_json(json!({"data": {"success": true, "smsBatchId": "b1"}})))
        .expect(1)
        .mount(&server)
        .await;
    let mut n = textbee::Textbee::from_url("textbee://TextbeeKEYsecret/+15551234567?sim=2").expect("parse");
    n.base = base(&server, "/send-sms");
    accepted(&n, &server).await;
}

#[tokio::test]
async fn twilio_contract() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path(format!("/2010-04-01/Accounts/{TWILIO_SID}/Messages.json")))
        .and(header_exists("authorization"))
        .and(body_string_contains("From=whatsapp%3A%2B15551234567"))
        .and(body_string_contains("To=whatsapp%3A%2B15557654321"))
        .and(body_string_contains("Body=Download"))
        .respond_with(ResponseTemplate::new(201).set_body_json(json!({"sid": "SM1"})))
        .expect(1)
        .mount(&server)
        .await;
    let url = format!("twilio://{TWILIO_SID}:TwilioTokSECRET@w:15551234567/15557654321");
    let mut n = twilio::Twilio::from_url(&url).expect("parse");
    n.base = base(&server, "/2010-04-01/Accounts/");
    accepted(&n, &server).await;
}

#[tokio::test]
async fn unlimitedmessaging_contract() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/message"))
        .and(header("authorization", "Bearer UmsgTokSECRET"))
        .and(body_partial_json(json!({ "recipient": "+15551234567", "text": text() })))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({})))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/message"))
        .and(body_partial_json(json!({ "recipient": "user@example.com", "subject": "Download complete" })))
        .and(body_string_contains("<strong>imported</strong>"))
        .respond_with(ResponseTemplate::new(202).set_body_json(json!({})))
        .expect(1)
        .mount(&server)
        .await;
    let mut n = unlimitedmessaging::UnlimitedMessaging::from_url("umsg://UmsgTokSECRET/+15551234567/user@example.com")
        .expect("parse");
    n.base = base(&server, "/message");
    accepted(&n, &server).await;
}

#[tokio::test]
async fn voipms_contract() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/rest.php"))
        .and(query_param("api_username", "me@example.com"))
        .and(query_param("api_password", "VoipPassSECRET"))
        .and(query_param("did", "5551234567"))
        .and(query_param("dst", "5557654321"))
        .and(query_param("method", "sendSMS"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"status": "success"})))
        .expect(1)
        .mount(&server)
        .await;
    let mut n =
        voipms::Voipms::from_url("voipms://VoipPassSECRET:me@example.com/+15551234567/15557654321").expect("parse");
    n.base = base(&server, "/rest.php");
    accepted(&n, &server).await;
}

#[tokio::test]
async fn vonage_contract() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/sms/json"))
        .and(body_string_contains("api_key=VonKey1"))
        .and(body_string_contains("api_secret=VonSecretSECRET"))
        .and(body_string_contains("to=15557654321"))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(json!({"messages": [{"status": "0", "message-id": "x"}]})),
        )
        .expect(1)
        .mount(&server)
        .await;
    let mut n = vonage::Vonage::from_url("vonage://VonKey1:VonSecretSECRET@15551234567/15557654321").expect("parse");
    n.base = base(&server, "/sms/json");
    accepted(&n, &server).await;
    // A per-message status other than 0 is a rejection.
    let server = MockServer::start().await;
    Mock::given(any())
        .respond_with(
            ResponseTemplate::new(200).set_body_json(json!({"messages": [{"status": "4", "error-text": "Bad"}]})),
        )
        .mount(&server)
        .await;
    n.base = base(&server, "/sms/json");
    let o = n.send(&Transport::for_tests(), &msg()).await;
    assert!(matches!(o, Outcome::Rejected { .. }), "{o:?}");
}

#[tokio::test]
async fn serwersms_contract() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/messages/send_sms"))
        .and(body_partial_json(json!({
            "username": "user1", "password": "SerwerPassSECRET", "sender": "Sender1", "phone": "+48123456789",
        })))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"success": true})))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/messages/send_sms"))
        .and(body_partial_json(json!({ "group_id": "12", "text": text() })))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"success": true})))
        .expect(1)
        .mount(&server)
        .await;
    let mut n =
        serwersms::SerwerSms::from_url("serwersms://user1:SerwerPassSECRET@Sender1/+48123456789/%2312").expect("parse");
    n.base = base(&server, "/messages/send_sms");
    accepted(&n, &server).await;
}

#[tokio::test]
async fn supabird_contract() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/v1/drafts"))
        .and(header("authorization", "Bearer SupabirdKEYsecret0123"))
        .and(body_partial_json(json!({ "text": text(), "social_set": "myset", "networks": ["x"] })))
        .respond_with(ResponseTemplate::new(202).set_body_json(json!({"job_id": "job-1"})))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/v1/jobs/job-1"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"status": "completed", "result": {"id": "p1"}})))
        .expect(1)
        .mount(&server)
        .await;
    let mut n = supabird::SupaBird::from_url("supabird://SupabirdKEYsecret0123/myset?networks=X").expect("parse");
    n.base = base(&server, "/v1/");
    n.poll_interval = Duration::ZERO;
    accepted(&n, &server).await;
    // A failed job is a rejection.
    let server = MockServer::start().await;
    ok_json("POST", "/v1/drafts", 202, json!({"job_id": "job-2"}), &server).await;
    ok_json("GET", "/v1/jobs/job-2", 200, json!({"status": "failed", "http_status": 422}), &server).await;
    n.base = base(&server, "/v1/");
    let o = n.send(&Transport::for_tests(), &msg()).await;
    assert!(matches!(o, Outcome::Rejected { .. }), "{o:?}");
}

#[tokio::test]
async fn tdcomms_contract() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/api/v1.0/threads/add"))
        .and(header("authorization", "Bearer TdTokenSECRET"))
        .and(body_partial_json(json!({ "channel_id": TD_CHANNEL, "title": "Download complete" })))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({})))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/api/v1.0/comments/add"))
        .and(body_partial_json(json!({ "thread_id": TD_THREAD })))
        .and(body_string_contains("# Download complete"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({})))
        .expect(1)
        .mount(&server)
        .await;
    let mut n = tdcomms::TodoistComms::from_url(&format!("tdcomms://TdTokenSECRET/%23{TD_CHANNEL}/+{TD_THREAD}"))
        .expect("parse");
    n.base = base(&server, "/api/v1.0/");
    accepted(&n, &server).await;
}

#[tokio::test]
async fn sequenzy_contract() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/send"))
        .and(header("authorization", "Bearer SeqKEYsecret"))
        .and(body_partial_json(json!({
            "from": "\"Arr\" <noreply@example.com>",
            "to": "user@example.org",
            "subject": "Download complete",
            "cc": ["a@example.org"],
            "bcc": ["b@example.org"],
        })))
        .and(body_string_contains("<strong>imported</strong>"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"success": true})))
        .expect(1)
        .mount(&server)
        .await;
    let mut n = sequenzy::Sequenzy::from_url(
        "sequenzy://SeqKEYsecret:noreply@example.com/user@example.org?name=Arr&cc=a@example.org,b@example.org&bcc=b@example.org",
    )
    .expect("parse");
    n.base = base(&server, "/send");
    accepted(&n, &server).await;
}
