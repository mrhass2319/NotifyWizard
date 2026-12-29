//! Push batch tests: parsing, redaction and wiremock contracts.

use ::url::Url;
use serde_json::json;
use wiremock::matchers::{
    any, body_partial_json, body_string_contains, header, header_exists, method, path, query_param,
};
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

const AP: &str = "abcdefghijklmnopqrstuvwxyz234567";
const HEX32: &str = "0123456789abcdef0123456789abcdef";
const K40: &str = "ABCDEFGHIJ0123456789abcdefghij0123456789";
const K22: &str = "OPUSHkey0123456789abcd";
const UUID4: &str = "8f14e45f-ceea-467a-9a6b-0a1b2c3d4e5f";
const K36: &str = "KUMserverKEY0123456789abcdefghijklmn";
const PP: &str = "PPtoken0123456789abcdef0123456789";
const WP: &str = "WPUSHabcdefghijklmnopqrstuvwxyz0";
const SEED: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

/// (valid URL, expected id, secrets hidden by `redacted_url`, invalid URL)
fn cases() -> Vec<(String, &'static str, Vec<&'static str>, &'static str)> {
    vec![
        (format!("anypush://{AP}?priority=high"), "anypush", vec![AP], "anypush://short1"),
        (
            "apprise://localhost/APIsecretTok".into(),
            "apprise_api",
            vec!["APIsecretTok"],
            "apprise://localhost/tok?method=xml",
        ),
        ("chanify://CHsecret.token".into(), "chanify", vec!["CHsecret.token"], "chanify://bad%20token"),
        (
            format!("echonotify://ECHOid01?secret={HEX32}{HEX32}"),
            "echonotify",
            vec!["ECHOid01", HEX32],
            "echonotify://id?secret=zz",
        ),
        (
            "gorushs://push.example.com/DEVsecretTOKEN?platform=ios".into(),
            "gorush",
            vec!["DEVsecretTOKEN"],
            "gorush://push.example.com/t?platform=web",
        ),
        (format!("hook2push://{HEX32}"), "hook2push", vec![HEX32], "hook2push://nothex"),
        (format!("join://{HEX32}/device1"), "join", vec![HEX32], "join://short/device"),
        (format!("kumulos://{UUID4}/{K36}"), "kumulos", vec![UUID4, K36], "kumulos://not-a-uuid/key"),
        ("notica://NTsecret123".into(), "notica", vec!["NTsecret123"], "notica://"),
        ("notifiarr://NFRsecretKey/123456".into(), "notifiarr", vec!["NFRsecretKey"], "notifiarr://NFRsecretKey"),
        ("notifico://1234/NTCOhookSECRET".into(), "notifico", vec!["NTCOhookSECRET"], "notifico://abc/hook"),
        ("notifly://NFLYsecret/wf/sub1".into(), "notifly", vec!["NFLYsecret"], "notifly://NFLYsecret/wf"),
        ("notifyapp://device1/NAPPsecret".into(), "notifyapp", vec!["NAPPsecret"], "notifyapp://device1"),
        (
            "onesignal://appid@OSsecretKey/player1".into(),
            "one_signal",
            vec!["OSsecretKey"],
            "onesignal://appid@OSsecretKey",
        ),
        (format!("opush://{K22}"), "opush", vec![K22], "opush://tooshort"),
        (
            "parseps://appid:PRSmaster@parse.example.com".into(),
            "parseplatform",
            vec!["PRSmaster"],
            "parseps://parse.example.com",
        ),
        (
            "pinglets://PLsecret@pl.example.com/ns/topic?priority=u".into(),
            "pinglet",
            vec!["PLsecret"],
            "pinglets://PLsecret@pl.example.com/topic",
        ),
        (
            "pingram://pingram_sk_SECRETabc/user@example.com/+15551234567".into(),
            "pingram",
            vec!["SECRETabc"],
            "pingram://badkey/user@example.com",
        ),
        (format!("prowl://{K40}"), "prowl", vec![K40], "prowl://short"),
        ("pushdeer://PDsecret123".into(), "pushdeer", vec!["PDsecret123"], "pushdeer://bad-key!"),
        ("pushed://PSHkey/PSHsecret/%23chan/@user".into(), "pushed", vec!["PSHkey", "PSHsecret"], "pushed://key"),
        ("pjets://pj.example.com/PJsecret".into(), "pushjet", vec!["PJsecret"], "pjets://pj.example.com"),
        ("pushme://PMEsecret".into(), "pushme", vec!["PMEsecret"], "pushme://"),
        (format!("pushplus://{PP}/%23topic1/@friend"), "pushplus", vec![PP], "pushplus://short"),
        (
            "psafers://PSFsecret01/device1?priority=high&sound=ok&vibration=2".into(),
            "pushsafer",
            vec!["PSFsecret01"],
            "psafers://PSFsecret01?vibration=9",
        ),
        (
            format!("pushward://hlk_PWsecret?key={HEX32}{HEX32}&ack=yes"),
            "pushward",
            vec!["hlk_PWsecret", HEX32],
            "pushward://notakey",
        ),
        ("pushy://PYsecret/@device1/%23topic".into(), "pushy", vec!["PYsecret"], "pushy://PYsecret"),
        ("schan://SCTsecret123".into(), "serverchan", vec!["SCTsecret123"], "schan://sctpabc"),
        (
            "spush://SPpass99@SPsecret01/topic1?priority=max&critical_volume=0.5".into(),
            "simplepush",
            vec!["SPsecret01", "SPpass99"],
            "spush://pw@spi_abc.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA/@m",
        ),
        (format!("spugpush://{HEX32}"), "spugpush", vec![HEX32], "spugpush://short"),
        (format!("strmlabs://{K40}/?call=donations&amount=5"), "streamlabs", vec![K40], "strmlabs://short"),
        (format!("push://{UUID4}"), "techuluspush", vec![UUID4], "push://not-a-uuid"),
        (
            "wirepusher://WPRid0001?password=WPpass&type=t".into(),
            "wirepusher",
            vec!["WPRid0001", "WPpass"],
            "wirepusher://x?password=p",
        ),
        (format!("wpush://{WP}?channel=sms,app"), "wpush", vec![WP], "wpush://NOTWPUSHkey?channel=x"),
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
        assert!(parse(bad).is_err(), "{bad} should be rejected");
    }
}

#[test]
fn registry_covers_batch() {
    assert_eq!(REGISTRY.len(), 34);
    for (info, _) in REGISTRY {
        assert!(cases().iter().any(|(_, id, _, _)| *id == info.id), "no case for {}", info.id);
    }
}

#[test]
fn native_urls() {
    for (url, id) in [
        (format!("https://www.pushplus.plus/send?token={PP}"), "pushplus"),
        (format!("https://www.pushplus.plus/send/{PP}"), "pushplus"),
        (format!("https://api.wpush.cn/api/v1/send?apikey={WP}"), "wpush"),
    ] {
        let n = parse(&url).unwrap_or_else(|e| panic!("{url}: {e}"));
        assert_eq!(n.service().id, id);
    }
}

#[test]
fn parse_rules() {
    assert!(parse("spush://SPsecret01?broadcast=yes").is_err(), "broadcast needs integration key");
    assert!(parse(&format!("spush://spi_abc.{SEED}")).is_err(), "integration key needs targets");
    assert!(parse(&format!("spush://spi_abc.{SEED}/@member")).is_ok());
    assert!(parse("spush://SP?priority=1&critical_volume=0.5").is_err());
    assert!(parse("pushward://hlk_abc?ack=yes&snooze=5").is_err());
    assert!(parse("pushward://hlk_abc?e2ee=yes").is_err());
    assert!(parse("pushward://hlk_abc?snooze=5,5").is_err());
    assert!(parse(&format!("pushplus://{PP}?channel=bogus")).is_err());
    assert!(parse("pushy://PY/bad-target!").is_err());
    assert!(parse("wirepusher://abc").is_err(), "ids are 4-32 chars");
    assert!(parse(&format!("strmlabs://{K40}?currency=EURO")).is_err());
    assert!(parse(&format!("prowl://{K40}/short")).is_err());
}

#[test]
fn wirepusher_encryption_matches_upstream() {
    // key = sha1("pw")[:16], AES-128-CBC/PKCS7, base64 with +/= -> -._
    let out = wirepusher::encrypt("hello", "pw", &[0u8; 16]);
    assert_eq!(out.len(), 24);
    assert!(out.ends_with("__"));
    assert!(!out.contains(['+', '/', '=']));
    assert_ne!(out, wirepusher::encrypt("hello", "pw2", &[0u8; 16]));
}

#[test]
fn aes_cbc_known_vector() {
    // NIST SP 800-38A F.2.1 first block (PKCS7 adds a second block).
    let key: [u8; 16] = hex::decode("2b7e151628aed2a6abf7158809cf4f3c").expect("test").try_into().expect("test");
    let iv: [u8; 16] = hex::decode("000102030405060708090a0b0c0d0e0f").expect("test").try_into().expect("test");
    let pt = hex::decode("6bc1bee22e409f96e93d7e117393172a").expect("test");
    let ct = common::aes128_cbc(&key, &iv, &pt);
    assert_eq!(hex::encode(&ct[..16]), "7649abac8119b246cee98e9b12e9197d");
    assert_eq!(ct.len(), 32);
}

#[test]
fn pushward_envelope_shape() {
    let mut fields = serde_json::Map::new();
    fields.insert("title".into(), json!("t"));
    fields.insert("body".into(), json!("b"));
    let env = pushward::encrypt(&format!("{HEX32}{HEX32}"), &fields, [7u8; 12]).expect("test");
    let parts: Vec<&str> = env.split('.').collect();
    assert_eq!(parts.len(), 3);
    assert_eq!(parts[0], "pw1");
    assert_eq!(parts[1].len(), 8);
    // nonce(12) + 64-byte padded plaintext + 16-byte tag, unpadded base64url.
    assert_eq!(parts[2].len(), ((12 + 64 + 16) * 4usize).div_ceil(3));
}

// ---------------------------------------------------------------- contracts

async fn contract(
    n: Box<dyn Notifier>,
    server: &MockServer,
    m: &str,
    p: &str,
    extra: impl FnOnce(MockBuilder) -> MockBuilder,
    resp: ResponseTemplate,
) -> Outcome {
    extra(Mock::given(method(m)).and(path(p))).respond_with(resp).expect(1..).mount(server).await;
    n.send(&Transport::for_tests(), &msg()).await
}

fn ok() -> ResponseTemplate {
    ResponseTemplate::new(200).set_body_json(json!({}))
}

macro_rules! mk {
    ($ty:path, $url:expr, $s:expr, $suffix:expr) => {{
        let url: String = $url;
        let mut n = <$ty>::from_url(&url).expect("parse");
        n.base = base($s, $suffix);
        Box::new(n) as Box<dyn Notifier>
    }};
}

fn accepted(o: &Outcome) -> bool {
    matches!(o, Outcome::Accepted { .. })
}

#[tokio::test]
async fn contracts_simple_post() {
    // (notifier, path, body fragment, response)
    let s = MockServer::start().await;
    let cases: Vec<(Box<dyn Notifier>, String, &str, ResponseTemplate)> = vec![
        (mk!(anypush::Anypush, format!("anypush://{AP}"), &s, "/h/"), format!("/h/{AP}"), "imported", ok()),
        (
            mk!(apprise_api::AppriseApi, "apprise://localhost/APIsecretTok".to_string(), &s, "/"),
            "/notify".into(),
            "imported",
            ok(),
        ),
        (
            mk!(chanify::Chanify, "chanify://CHtok".to_string(), &s, "/v1/sender/"),
            "/v1/sender/CHtok/".into(),
            "imported",
            ok(),
        ),
        (
            mk!(echonotify::EchoNotify, "echonotify://ECHOid01".to_string(), &s, "/push/"),
            "/push/ECHOid01".into(),
            "imported",
            ResponseTemplate::new(200).set_body_json(json!({ "code": 200, "result": { "message_id": "m1" } })),
        ),
        (
            mk!(gorush::Gorush, "gorush://localhost/DEVtok?platform=android".to_string(), &s, "/"),
            "/api/push".into(),
            "DEVtok",
            ok(),
        ),
        (mk!(hook2push::Hook2Push, format!("hook2push://{HEX32}"), &s, "/h/"), format!("/h/{HEX32}"), "imported", ok()),
        (
            mk!(kumulos::Kumulos, format!("kumulos://{UUID4}/{K36}"), &s, "/v2/notifications"),
            "/v2/notifications".into(),
            "imported",
            ok(),
        ),
        (mk!(notifiarr::Notifiarr, "notifiarr://NFRkey/123456".to_string(), &s, "/api"), "/api".into(), "123456", ok()),
        (
            mk!(notifly::Notifly, "notifly://NFLYkey/wf/sub1".to_string(), &s, "/trigger"),
            "/trigger".into(),
            "sub1",
            ResponseTemplate::new(200).set_body_json(
                json!({ "data": { "acknowledged": true, "status": "processed", "transactionId": "t1" } }),
            ),
        ),
        (
            mk!(notifyapp::NotifyApp, "notifyapp://device1/NAPPtok".to_string(), &s, "/notify-json/"),
            "/notify-json/device1".into(),
            "imported",
            ResponseTemplate::new(200).set_body_json(json!({ "successCount": 1 })),
        ),
        (
            mk!(one_signal::OneSignal, "onesignal://appid@OSkey/player1".to_string(), &s, "/notifications"),
            "/notifications".into(),
            "player1",
            ok(),
        ),
        (mk!(opush::Opush, format!("opush://{K22}"), &s, "/"), format!("/{K22}"), "imported", ok()),
        (
            mk!(parseplatform::ParsePlatform, "parsep://app:master@localhost".to_string(), &s, ""),
            "/parse/push/".into(),
            "imported",
            ok(),
        ),
        (
            mk!(pinglet::Pinglet, "pinglet://PLtok@localhost/ns/topic".to_string(), &s, "/"),
            "/ns/topic".into(),
            "\"level\":\"error\"",
            ok(),
        ),
        (
            mk!(pingram::Pingram, "pingram://pingram_sk_abc/user@example.com".to_string(), &s, "/"),
            "/email".into(),
            "user@example.com",
            ok(),
        ),
        (mk!(prowl::Prowl, format!("prowl://{K40}"), &s, "/add"), "/add".into(), "imported", ok()),
        (
            mk!(pushdeer::PushDeer, "pushdeer://PDkey123".to_string(), &s, "/"),
            "/message/push".into(),
            "imported",
            ResponseTemplate::new(200).set_body_json(json!({ "code": 0 })),
        ),
        (
            mk!(pushed::Pushed, "pushed://PSHkey/PSHsecret".to_string(), &s, "/push"),
            "/push".into(),
            "\"target_type\":\"app\"",
            ok(),
        ),
        (mk!(pushjet::Pushjet, "pjet://localhost/PJsecret".to_string(), &s, "/"), "/message/".into(), "imported", ok()),
        (
            mk!(pushplus::Pushplus, format!("pushplus://{PP}"), &s, "/"),
            "/send".into(),
            "\"channel\":\"wechat\"",
            ResponseTemplate::new(200).set_body_json(json!({ "code": 200, "data": "pp1" })),
        ),
        (
            mk!(pushsafer::Pushsafer, "psafers://PSFkey01".to_string(), &s, "/api"),
            "/api".into(),
            "d=a",
            ResponseTemplate::new(200).set_body_json(json!({ "status": 1 })),
        ),
        (
            mk!(pushward::PushWard, "pushward://hlk_PWkey".to_string(), &s, "/notifications"),
            "/notifications".into(),
            "time-sensitive",
            ok(),
        ),
        (
            mk!(pushy::Pushy, "pushy://PYkey/@device1".to_string(), &s, "/push"),
            "/push".into(),
            "device1",
            ResponseTemplate::new(200).set_body_json(json!({ "success": true, "id": "p1" })),
        ),
        (
            mk!(spugpush::SpugPush, format!("spugpush://{HEX32}"), &s, "/send/"),
            format!("/send/{HEX32}"),
            "imported",
            ok(),
        ),
        (
            mk!(streamlabs::Streamlabs, format!("strmlabs://{K40}"), &s, "/api/v1.0/"),
            "/api/v1.0/alerts".into(),
            "type=donation",
            ok(),
        ),
        (mk!(techuluspush::TechulusPush, format!("push://{UUID4}"), &s, "/notify"), "/notify".into(), "imported", ok()),
        (
            mk!(wirepusher::WirePusher, "wirepusher://WPRid0001".to_string(), &s, "/send"),
            "/send".into(),
            "id=WPRid0001",
            ResponseTemplate::new(200).set_body_json(json!({ "results": { "WPRid0001": "success" } })),
        ),
        (
            mk!(wpush::WPush, format!("wpush://{WP}"), &s, "/send"),
            "/send".into(),
            "\"channel\":\"wechat\"",
            ResponseTemplate::new(200).set_body_json(json!({ "code": 0 })),
        ),
    ];
    for (n, p, frag, resp) in cases {
        let id = n.service().id;
        s.reset().await;
        let o = contract(n, &s, "POST", &p, |b| b.and(body_string_contains(frag)), resp).await;
        assert!(accepted(&o), "{id}: {o:?}");
    }
}

#[tokio::test]
async fn query_and_get_contracts() {
    let s = MockServer::start().await;
    let o = contract(
        mk!(join::Join, format!("join://{HEX32}/device1"), &s, "/send"),
        &s,
        "POST",
        "/send",
        |b| b.and(query_param("deviceNames", "device1")).and(query_param("apikey", HEX32)),
        ok(),
    )
    .await;
    assert!(accepted(&o), "join: {o:?}");
    s.reset().await;
    let o = contract(
        mk!(notica::Notica, "notica://NTtok".to_string(), &s, "/"),
        &s,
        "POST",
        "/",
        |b| b.and(query_param("NTtok", "")).and(body_string_contains("d:")),
        ok(),
    )
    .await;
    assert!(accepted(&o), "notica: {o:?}");
    s.reset().await;
    let o = contract(
        mk!(notifico::Notifico, "notifico://1234/HOOK".to_string(), &s, "/"),
        &s,
        "GET",
        "/h/1234/HOOK",
        |b| b.and(wiremock::matchers::query_param_contains("payload", "imported")),
        ok(),
    )
    .await;
    assert!(accepted(&o), "notifico: {o:?}");
    s.reset().await;
    let o = contract(
        mk!(pushme::PushMe, "pushme://PMEtok".to_string(), &s, "/"),
        &s,
        "POST",
        "/",
        |b| b.and(query_param("push_key", "PMEtok")),
        ResponseTemplate::new(200).set_body_string("success"),
    )
    .await;
    assert!(accepted(&o), "pushme: {o:?}");
    s.reset().await;
    let mut sc = serverchan::ServerChan::from_url("schan://SCTtok123").expect("parse");
    sc.url = base(&s, "/SCTtok123.send");
    let o = contract(
        Box::new(sc),
        &s,
        "POST",
        "/SCTtok123.send",
        |b| b.and(body_string_contains("title=")),
        ResponseTemplate::new(200).set_body_json(json!({ "code": 0 })),
    )
    .await;
    assert!(accepted(&o), "serverchan: {o:?}");
}

#[tokio::test]
async fn auth_headers() {
    let s = MockServer::start().await;
    let o = contract(
        mk!(simplepush::SimplePush, "spush://SPtok01/topic1".to_string(), &s, "/v1/"),
        &s,
        "POST",
        "/v1/tasks/json",
        |b| {
            b.and(header("API-Token", "SPtok01")).and(body_partial_json(
                json!({ "topic": "topic1", "title": "Download complete", "contentFormat": "markdown" }),
            ))
        },
        ResponseTemplate::new(200).set_body_json(json!({ "id": "sp1" })),
    )
    .await;
    assert_eq!(o, Outcome::Accepted { provider_id: Some("sp1".into()) });
    s.reset().await;
    let o = contract(
        mk!(pushward::PushWard, format!("pushward://hlk_PWkey?key={HEX32}{HEX32}"), &s, "/notifications"),
        &s,
        "POST",
        "/notifications",
        |b| b.and(header("Authorization", "Bearer hlk_PWkey")).and(body_string_contains("\"encrypted\":\"pw1.")),
        ok(),
    )
    .await;
    assert!(accepted(&o), "pushward e2ee: {o:?}");
    s.reset().await;
    let o = contract(
        mk!(wpush::WPush, format!("wpush://{WP}"), &s, "/send"),
        &s,
        "POST",
        "/send",
        |b| b.and(header("X-API-Key", WP)).and(header_exists("X-Idempotency-Key")),
        ResponseTemplate::new(200).set_body_json(json!({ "code": 0 })),
    )
    .await;
    assert!(accepted(&o), "wpush: {o:?}");
}

#[tokio::test]
async fn simplepush_integration_checks_org_encryption() {
    let s = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/v1/org/integration/keys"))
        .and(header("Authorization", "Bearer spi_abc"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "scopes": ["send"], "enabled": true })))
        .mount(&s)
        .await;
    let n = mk!(simplepush::SimplePush, format!("spush://spi_abc.{SEED}/@member"), &s, "/v1/");
    let o = n.send(&Transport::for_tests(), &msg()).await;
    assert!(matches!(o, Outcome::Rejected { .. }), "{o:?}");
}

#[tokio::test]
async fn body_level_rejections() {
    let s = MockServer::start().await;
    for (n, p, body) in [
        (
            mk!(pushdeer::PushDeer, "pushdeer://PDkey123".to_string(), &s, "/"),
            "/message/push",
            json!({ "code": 80501 }),
        ),
        (mk!(wpush::WPush, format!("wpush://{WP}"), &s, "/send"), "/send", json!({ "code": 1, "message": "bad" })),
        (mk!(pushsafer::Pushsafer, "psafer://PSFkey01".to_string(), &s, "/api"), "/api", json!({ "status": 0 })),
        (mk!(pushy::Pushy, "pushy://PYkey/@d1".to_string(), &s, "/push"), "/push", json!({ "success": false })),
        (
            mk!(pingram::Pingram, "pingram://pingram_sk_abc/@u1".to_string(), &s, "/"),
            "/send",
            json!({ "error": "nope" }),
        ),
    ] {
        s.reset().await;
        let id = n.service().id;
        let o = contract(n, &s, "POST", p, |b| b, ResponseTemplate::new(200).set_body_json(body)).await;
        assert!(matches!(o, Outcome::Rejected { .. }), "{id}: {o:?}");
    }
}

#[tokio::test]
async fn error_mapping() {
    let t = Transport::for_tests();
    for (status, transient) in [(429u16, true), (400, false)] {
        let s = MockServer::start().await;
        let mut resp = ResponseTemplate::new(status).set_body_string("err");
        if status == 429 {
            resp = resp.insert_header("Retry-After", "7");
        }
        Mock::given(any()).respond_with(resp).mount(&s).await;
        let ns: Vec<Box<dyn Notifier>> = vec![
            mk!(pushed::Pushed, "pushed://k/s".to_string(), &s, "/push"),
            mk!(pushplus::Pushplus, format!("pushplus://{PP}"), &s, "/"),
            mk!(streamlabs::Streamlabs, format!("strmlabs://{K40}"), &s, "/api/v1.0/"),
            mk!(pinglet::Pinglet, "pinglet://t@localhost/ns/topic".to_string(), &s, "/"),
        ];
        for n in ns {
            let id = n.service().id;
            let o = n.send(&t, &msg()).await;
            if transient {
                assert!(matches!(o, Outcome::Transient { retry_after: Some(_), .. }), "{id}: {o:?}");
            } else {
                assert!(matches!(o, Outcome::Rejected { .. }), "{id}: {o:?}");
            }
        }
    }
}

fn simplepush_open(field: &serde_json::Value, key: &[u8; 32]) -> String {
    use base64::Engine;
    use chacha20poly1305::aead::{Aead, KeyInit};
    let raw = base64::engine::general_purpose::STANDARD.decode(field.as_str().expect("str")).expect("b64");
    let c = chacha20poly1305::XChaCha20Poly1305::new(key.into());
    let pt = c.decrypt(chacha20poly1305::XNonce::from_slice(&raw[..24]), &raw[24..]).expect("decrypt");
    String::from_utf8(pt).expect("utf8")
}

async fn simplepush_task(s: &MockServer) -> serde_json::Value {
    let reqs = s.received_requests().await.expect("recording");
    let r = reqs.iter().find(|r| r.url.path() == "/v1/tasks/json").expect("task posted");
    serde_json::from_slice(&r.body).expect("json")
}

#[tokio::test]
async fn simplepush_password_round_trip() {
    // Reference values from PyNaCl (crypto_pwhash Argon2id13 + HMAC expand), as upstream derives them.
    let (key, fp) = simplepush::derive_key("SPpass99", "acct-salt").expect("derive");
    assert_eq!(hex::encode(key), "3fd3f0623efe2e67f8c36f34d70ba84ff379986b0ae2d6fe56f78bb59c25f2d3");
    assert_eq!(fp, "PdtctRY+5Bs=");

    let s = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/v1/user"))
        .and(header("API-Token", "SPtok01"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "passwordSalt": "acct-salt" })))
        .expect(1)
        .mount(&s)
        .await;
    Mock::given(method("POST"))
        .and(path("/v1/tasks/json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "id": "t1" })))
        .mount(&s)
        .await;
    let n = mk!(simplepush::SimplePush, "spush://SPpass99@SPtok01?sptag=tg&links=https://a.example".into(), &s, "/v1/");
    assert!(n.redacted_url().starts_with("spush://****@****/"), "{}", n.redacted_url());
    let o = n.send(&Transport::for_tests(), &msg()).await;
    assert!(accepted(&o), "{o:?}");
    let task = simplepush_task(&s).await;
    assert_eq!(task["encryption"], json!({ "type": "personal", "keyFingerprint": fp }));
    assert_eq!(simplepush_open(&task["title"], &key), "Download complete");
    assert_eq!(simplepush_open(&task["content"], &key), "Movie **imported**");
    assert_eq!(simplepush_open(&task["tag"], &key), "tg");
    assert_eq!(simplepush_open(&task["links"][0], &key), "https://a.example");
    assert_eq!(task["contentFormat"], "markdown");
}

#[tokio::test]
async fn simplepush_org_round_trip() {
    use base64::Engine;
    // Seed of the integration token is 32 zero bytes; admin keypair seed is 32 x 0x01.
    // Blobs are PyNaCl crypto_box(org key v1 = [7;32] / v2 = [9;32]) wrapped for the token.
    assert_eq!(
        hex::encode(simplepush::seed_secret_key(&[0u8; 32]).public_key().as_bytes()),
        "5bf55c73b82ebe22be80f3430667af570fae2556a6415e6b30d4065300aa947d"
    );
    let s = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/v1/org/integration/keys"))
        .and(header("Authorization", "Bearer spi_abc"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "scopes": ["send"],
            "enabled": true,
            "adminPubkeyB64": "GxtY3VDqFLYNoXt5DNAnVNlwybq4ZOuzwPMBb+UdP1c=",
            "wrappedKeys": [
                { "version": 1, "blob": "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBltaHa7xnFW5eYMuulkjOL5dddrMzEmHYukrQFwjZ9uQ4MymReTLs1twnmTFSS14E" },
                { "version": 2, "blob": "AgICAgICAgICAgICAgICAgICAgICAgICRqJHw3uCbm0LgA4wLFMqS85DhN4MbECuXdo/80wyY15hS/3Q4j04AVELk9Unj7Ri" }
            ]
        })))
        .mount(&s)
        .await;
    Mock::given(method("POST"))
        .and(path("/v1/tasks/json"))
        .and(header("Authorization", "Bearer spi_abc"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "id": "t1" })))
        .mount(&s)
        .await;
    let n = mk!(simplepush::SimplePush, format!("spush://spi_abc.{SEED}/@member"), &s, "/v1/");
    let o = n.send(&Transport::for_tests(), &msg()).await;
    assert!(accepted(&o), "{o:?}");
    let task = simplepush_task(&s).await;
    assert_eq!(task["encryption"], json!({ "type": "org", "v": 2 }));
    assert_eq!(task["member"], "member");
    assert_eq!(simplepush_open(&task["content"], &[9u8; 32]), "Movie **imported**");
    let raw = base64::engine::general_purpose::STANDARD.decode(task["title"].as_str().expect("title")).expect("b64");
    assert_eq!(raw.len(), 24 + "Download complete".len() + 16);
}
