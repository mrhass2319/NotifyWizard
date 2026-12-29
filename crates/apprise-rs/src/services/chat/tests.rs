//! chat batch tests: parsing, redaction and wiremock contracts.

use ::url::Url;
use hmac::{Hmac, KeyInit as _, Mac};
use serde_json::{json, Value};
use sha2::Sha256;
use wiremock::matchers::{body_partial_json, body_string_contains, header, header_exists, method, path, query_param};
use wiremock::{Mock, MockBuilder, MockServer, ResponseTemplate};

use super::*;
use crate::{parse, BodyFormat, Message, Notifier, NotifyType, Outcome, Transport};

fn msg() -> Message {
    Message {
        title: "Download complete".into(),
        body: "Movie **imported**".into(),
        format: BodyFormat::Markdown,
        notify_type: NotifyType::Success,
        ..Default::default()
    }
}

fn base(server: &MockServer, suffix: &str) -> Url {
    Url::parse(&format!("{}{suffix}", server.uri())).expect("mock url")
}

const WEBEX_HOOK: &str = "WXhook0123456789WXhook0123456789WXhook0123456789WXhook0123456789WXhook0123456789AB";
const STACKFIELD: &str = "0123abcd-4567-89ab-cdef-0123456789ab";
const SOGS_PK: &str = "a03c383cf63c3c4efe67acc52112a6dd734b3a946b9545f488aaa93da7991238";
const SOGS_SEED: &str = "5eed5eed00112233445566778899aabbccddeeff0123456789abcdef5eed5eed";

/// (valid URL, secrets hidden by `redacted_url`, invalid URL)
fn cases() -> Vec<(String, Vec<&'static str>, &'static str)> {
    vec![
        ("bale://12345:BALEsecretTOKEN/-100123".into(), vec!["BALEsecretTOKEN"], "bale://12345:BALEsecretTOKEN"),
        ("beepo://BEEPOkey0123456789ab".into(), vec!["BEEPOkey0123456789ab"], "beepo://short"),
        ("cliq://1001.CLIQsecret99/alerts/@mybot".into(), vec!["CLIQsecret99"], "cliq://nodots/alerts"),
        ("deltachats://user:DCsecretPW@example.com?to=friend@example.com".into(), vec!["DCsecretPW"], "deltachat://"),
        (
            "dingtalk://SIGNsecret@DINGsecretTOKEN/".into(),
            vec!["SIGNsecret", "DINGsecretTOKEN"],
            "dingtalk://bad-token/",
        ),
        ("feishu://FEISHUsecretTOKEN".into(), vec!["FEISHUsecretTOKEN"], "feishu://"),
        ("flock://FLOCKsecret123".into(), vec!["FLOCKsecret123"], "flock://FLOCKsecret123/%21bad"),
        (
            "fluxer://1234567890123/FLUXERsecretTOKEN0123".into(),
            vec!["FLUXERsecretTOKEN0123"],
            "fluxer://123/FLUXERsecretTOKEN0123",
        ),
        ("groupme://GMbot123/GMsecretTOKEN".into(), vec!["GMsecretTOKEN"], "groupme://bot_id_bad"),
        ("guilded://abcdef01-2345/GUILDEDsecretTOKEN".into(), vec!["GUILDEDsecretTOKEN"], "guilded://xyz/tok"),
        (
            "humhubs://HUMsecretTOKEN@humhub.example.com/42".into(),
            vec!["HUMsecretTOKEN"],
            "humhubs://tok@humhub.example.com/0",
        ),
        ("kook://KOOKsecretTOKEN/1234567/@7654321".into(), vec!["KOOKsecretTOKEN"], "kook://KOOKsecretTOKEN/abc"),
        ("lark://LARKsecretTOKEN".into(), vec!["LARKsecretTOKEN"], "lark://bad_token"),
        ("line://LINEsecretTOKEN=/U1234567890".into(), vec!["LINEsecretTOKEN"], "line://LINEsecretTOKEN="),
        ("max://MAXsecretTOKEN/-1001234/@42".into(), vec!["MAXsecretTOKEN"], "max://MAXsecretTOKEN/abc"),
        (
            "nclouds://admin:NCsecretPW@cloud.example.com/alice?+X-Extra=HDRsecret".into(),
            vec!["NCsecretPW", "HDRsecret"],
            "nclouds://admin:NCsecretPW@cloud.example.com/",
        ),
        (
            "nctalks://admin:NCTsecretPW@cloud.example.com/roomtoken1".into(),
            vec!["NCTsecretPW"],
            "nctalks://cloud.example.com/roomtoken1",
        ),
        (
            "onebots://OBsecretTOKEN@bot.example.com/@10001".into(),
            vec!["OBsecretTOKEN"],
            "onebots://bot.example.com/abc",
        ),
        ("qq://QQsecretTOKEN0123456789abcd".into(), vec!["QQsecretTOKEN0123456789abcd"], "qq://short"),
        ("stoat://STOATsecretBOTtoken/01HCHANNELID".into(), vec!["STOATsecretBOTtoken"], "stoat://STOATsecretBOTtoken"),
        (
            "ringc://15551234567:RCsecretPW@RCclientID/RCclientSECRET/15557654321".into(),
            vec!["RCsecretPW", "RCclientSECRET"],
            "ringc://15551234567:RCsecretPW@RCclientID/RCclientSECRET/123",
        ),
        ("ryver://myorg/RYVERsecret1234".into(), vec!["RYVERsecret1234"], "ryver://myorg/short"),
        (
            format!("sessions://{SOGS_PK}:{SOGS_SEED}@open.example.org/general"),
            vec![SOGS_SEED],
            "sessions://a03c:5eed@open.example.org/general",
        ),
        (format!("stackfield://{STACKFIELD}"), vec![STACKFIELD], "stackfield://not-a-uuid"),
        ("twist://TWISTsecretPW:ops@example.com/alerts".into(), vec!["TWISTsecretPW"], "twist://ops@example.com"),
        (format!("wxteams://{WEBEX_HOOK}"), vec![WEBEX_HOOK], "wxteams://shorttoken"),
        (
            "wechat://corp1:WCsecretKEY@1000002/@alice".into(),
            vec!["WCsecretKEY"],
            "wechat://corp1:WCsecretKEY@abc/@alice",
        ),
        ("wecombot://WECOMsecretKEY".into(), vec!["WECOMsecretKEY"], "wecombot://"),
        (
            "zoom://ZOOMwebhookID/ZOOMsecretTOKEN".into(),
            vec!["ZOOMwebhookID", "ZOOMsecretTOKEN"],
            "zoom://ZOOMwebhookID/t?mode=bogus",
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
        assert_eq!(info.tier, 2, "{}", info.id);
    }
}

#[test]
fn alternate_schemas() {
    for (url, id) in [
        ("zcliq://1001.CLIQsecret99/alerts", "cliq"),
        ("zohocliq://1001.CLIQsecret99/alerts", "cliq"),
        ("revolts://STOATsecretBOTtoken/chan1", "revolt"),
        ("webex://BOTsecretTOKEN/room1", "webexteams"),
        ("ncloud://cloud.example.com/alice", "nextcloud"),
        ("nctalk://cloud.example.com/room1?secret=BOTsecret123", "nextcloudtalk"),
        ("humhub://tok@humhub.example.com/1", "humhub"),
        ("onebot://bot.example.com/%2320002", "onebot"),
        ("fluxers://chat.example.com/1234567890123/FLUXERsecretTOKEN0123", "fluxer"),
    ] {
        assert_eq!(parse(url).unwrap_or_else(|e| panic!("{url}: {e}")).service().id, id, "{url}");
    }
}

#[test]
fn native_urls() {
    for (url, id, secret) in [
        (
            "https://cliq.zoho.eu/company/acme/api/v2/channelsbyname/alerts/message?zapikey=1001.CLIQkey",
            "cliq",
            "CLIQkey",
        ),
        ("https://www.kookapp.cn/api/v3/incoming/KOOKhookKEY", "kook", "KOOKhookKEY"),
        ("https://api.fluxer.app/v1/webhooks/1234567890123/FLUXERsecretTOKEN0123", "fluxer", "FLUXERsecretTOKEN0123"),
        ("https://inbots.zoom.us/incoming/hook/ZOOMid?token=ZOOMsecret", "zoom", "ZOOMsecret"),
        ("https://media.guilded.gg/webhooks/abcdef01/GUILDEDsecretTOKEN", "guilded", "GUILDEDsecretTOKEN"),
    ] {
        let n = parse(url).unwrap_or_else(|e| panic!("{url}: {e}"));
        assert_eq!(n.service().id, id, "{url}");
        assert!(!n.redacted_url().contains(secret), "{url}");
    }
    let n = parse("https://cliq.zoho.eu/company/acme/api/v2/bots/mybot/message?zapikey=1001.K").expect("cliq");
    assert!(n.redacted_url().contains("region=eu") && n.redacted_url().contains("company=acme"));
    assert!(parse("https://cliq.zoho.example/api/v2/bots/b/message?zapikey=1.K").is_err());
}

#[test]
fn mode_detection_and_validation() {
    let private = parse("stoats://chat.example.com/STOATsecretBOTtoken/chan1").expect("private");
    assert!(private.redacted_url().starts_with("stoats://chat.example.com/"), "{}", private.redacted_url());
    let cloud = parse("stoats://chat.stoat.chat/STOATsecretBOTtoken/chan1").expect("official host");
    assert!(cloud.redacted_url().contains("mode=cloud"));
    let fluxer = parse("fluxers://chat.example.com:8443/1234567890123/FLUXERsecretTOKEN0123").expect("fluxer");
    assert!(fluxer.redacted_url().contains("mode=private"));
    assert!(parse("kook://TOKEN/?mode=webhook").is_ok(), "webhook mode needs no targets");
    assert!(parse("kook://TOKEN").is_err(), "bot mode needs targets");
    assert!(parse("max://T/1?version=3").is_err());
    assert!(parse("cliq://1.K/alerts?region=mars").is_err());
    assert!(parse("ringc://15551234567:pw@ID/SEC?env=moon").is_err());
    assert!(parse("ncloud://h/alice?+Host=evil").is_err(), "forbidden header");
    assert!(parse("ncloud://h/alice?url_prefix=../x").is_err());
    assert!(parse("wechat://corp:sec@1/%23abc").is_err(), "department must be numeric");
    let rc = parse(&format!("ringc://{}@ID/SEC/15551234567", "j".repeat(61))).expect("jwt");
    assert!(rc.redacted_url().contains("mode=jwt"));
}

#[test]
fn kook_headings_become_bold() {
    assert_eq!(kook::headings_to_bold("# Title\ntext\n```\n# code\n```"), "**Title**\ntext\n```\n# code\n```");
    assert_eq!(kook::headings_to_bold("#hashtag"), "#hashtag");
}

#[test]
fn fluxer_ping_parsing() {
    let p = fluxer::pings("hi <@123> <@&456> @everyone, @&789 @123");
    assert_eq!(p.users, vec!["123"]);
    assert_eq!(p.roles, vec!["456", "789"]);
    assert_eq!(p.parse, vec!["everyone"]);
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
        "bale" => with_base!(bale::Bale, "/"),
        "beepo" => with_base!(beepo::Beepo, "/h/apprise/"),
        "cliq" => with_base!(cliq::Cliq, "/"),
        "dingtalk" => with_base!(dingtalk::DingTalk, "/robot/send"),
        "flock" => {
            let mut n = flock::Flock::from_url(url).expect("parse");
            n.hook_base = s("/hooks/sendMessage");
            n.bot_base = s("/v1/chat.sendMessage");
            Box::new(n)
        }
        "fluxer" | "fluxers" => with_base!(fluxer::Fluxer, "/"),
        "groupme" => with_base!(groupme::GroupMe, "/v3/bots/post"),
        "guilded" => with_base!(guilded::Guilded, "/webhooks"),
        "humhubs" => with_base!(humhub::HumHub, "/"),
        "kook" => with_base!(kook::Kook, "/api/v3/"),
        "lark" => with_base!(lark::Lark, "/open-apis/bot/v2/hook/"),
        "line" => with_base!(line::Line, "/v2/bot/message/push"),
        "max" => with_base!(max::Max, "/"),
        "nclouds" => with_base!(nextcloud::Nextcloud, "/"),
        "nctalks" => with_base!(nextcloudtalk::NextcloudTalk, "/"),
        "onebots" => with_base!(onebot::OneBot, "/"),
        "qq" => with_base!(qq::Qq, "/send/"),
        "stoat" => with_base!(revolt::Revolt, "/"),
        "ringc" => with_base!(ringcentral::RingCentral, "/"),
        "ryver" => with_base!(ryver::Ryver, "/application/webhook"),
        "sessions" => with_base!(sogs::Sogs, "/"),
        "stackfield" => with_base!(stackfield::Stackfield, "/apiwh/"),
        "twist" => with_base!(twist::Twist, "/api/v3/"),
        "wxteams" | "webex" => {
            let mut n = webexteams::WebexTeams::from_url(url).expect("parse");
            n.webhook_base = s("/v1/webhooks/incoming/");
            n.bot_base = s("/v1/messages");
            Box::new(n)
        }
        "wechat" => with_base!(wechat::WeChat, "/cgi-bin/"),
        "wecombot" => with_base!(wecombot::WeComBot, "/cgi-bin/webhook/send"),
        "zoom" => with_base!(zoom::Zoom, "/incoming/hook/"),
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
async fn single_request_contracts() {
    let ok = json!({});
    let cases: Vec<(String, MockBuilder, Value)> = vec![
        (
            "bale://12345:BALEsecretTOKEN/-100123".into(),
            Mock::given(method("POST"))
                .and(path("/bot12345:BALEsecretTOKEN/sendMessage"))
                .and(body_string_contains("chat_id=-100123")),
            json!({ "ok": true }),
        ),
        (
            "beepo://BEEPOkey0123456789ab".into(),
            Mock::given(method("POST"))
                .and(path("/h/apprise/BEEPOkey0123456789ab"))
                .and(header("Title", "Download complete")),
            ok.clone(),
        ),
        (
            "cliq://bot@1001.CLIQsecret99/alerts".into(),
            Mock::given(method("POST"))
                .and(path("/api/v2/channelsbyname/alerts/message"))
                .and(query_param("zapikey", "1001.CLIQsecret99"))
                .and(body_partial_json(json!({ "card": { "title": "Download complete" }, "bot": { "name": "bot" } }))),
            ok.clone(),
        ),
        (
            "dingtalk://SIGNsecret@DINGsecretTOKEN/".into(),
            Mock::given(method("POST"))
                .and(path("/robot/send"))
                .and(query_param("access_token", "DINGsecretTOKEN"))
                .and(body_partial_json(json!({ "msgtype": "markdown" }))),
            json!({ "errcode": 0 }),
        ),
        (
            "flock://FLOCKsecret123".into(),
            Mock::given(method("POST")).and(path("/hooks/sendMessage/FLOCKsecret123")),
            ok.clone(),
        ),
        (
            "fluxer://1234567890123/FLUXERsecretTOKEN0123?botname=Arr".into(),
            Mock::given(method("POST"))
                .and(path("/webhooks/1234567890123/FLUXERsecretTOKEN0123"))
                .and(body_partial_json(json!({ "username": "Arr", "embeds": [{ "title": "Download complete" }] }))),
            json!({ "id": "1" }),
        ),
        (
            "groupme://GMbot123/GMsecretTOKEN".into(),
            Mock::given(method("POST"))
                .and(path("/v3/bots/post"))
                .and(body_partial_json(json!({ "bot_id": "GMbot123" }))),
            ok.clone(),
        ),
        (
            "guilded://abcdef01-2345/GUILDEDsecretTOKEN".into(),
            Mock::given(method("POST")).and(path("/webhooks/abcdef01-2345/GUILDEDsecretTOKEN")),
            ok.clone(),
        ),
        (
            "humhubs://HUMsecretTOKEN@humhub.example.com/42".into(),
            Mock::given(method("POST"))
                .and(path("/api/v1/post/container/42"))
                .and(header("Authorization", "Bearer HUMsecretTOKEN")),
            json!({ "id": 7 }),
        ),
        (
            "kook://KOOKsecretTOKEN/1234567".into(),
            Mock::given(method("POST"))
                .and(path("/api/v3/message/create"))
                .and(header("Authorization", "Bot KOOKsecretTOKEN"))
                .and(body_partial_json(json!({ "type": 9, "target_id": "1234567" }))),
            json!({ "code": 0, "data": { "msg_id": "m1" } }),
        ),
        (
            "lark://LARKsecretTOKEN".into(),
            Mock::given(method("POST")).and(path("/open-apis/bot/v2/hook/LARKsecretTOKEN")),
            json!({ "code": 0 }),
        ),
        (
            "line://LINEsecretTOKEN=/U1234567890".into(),
            Mock::given(method("POST"))
                .and(path("/v2/bot/message/push"))
                .and(header("Authorization", "Bearer LINEsecretTOKEN="))
                .and(body_partial_json(json!({ "to": "U1234567890" }))),
            ok.clone(),
        ),
        (
            "max://MAXsecretTOKEN/-1001234?preview=no".into(),
            Mock::given(method("POST"))
                .and(path("/messages"))
                .and(query_param("chat_id", "-1001234"))
                .and(query_param("disable_link_preview", "true"))
                .and(header("Authorization", "MAXsecretTOKEN"))
                .and(body_partial_json(json!({ "format": "markdown" }))),
            ok.clone(),
        ),
        (
            "nctalks://admin:NCTsecretPW@cloud.example.com/room1?silent=yes".into(),
            Mock::given(method("POST"))
                .and(path("/ocs/v2.php/apps/spreed/api/v1/chat/room1"))
                .and(header("OCS-APIRequest", "true"))
                .and(body_partial_json(json!({ "silent": true }))),
            ok.clone(),
        ),
        (
            "onebots://OBsecretTOKEN@bot.example.com/@10001".into(),
            Mock::given(method("POST"))
                .and(path("/send_private_msg"))
                .and(header("Authorization", "Bearer OBsecretTOKEN"))
                .and(body_partial_json(json!({ "user_id": 10001 }))),
            json!({ "status": "ok", "retcode": 0 }),
        ),
        (
            "qq://QQsecretTOKEN0123456789abcd".into(),
            Mock::given(method("POST")).and(path("/send/QQsecretTOKEN0123456789abcd")),
            ok.clone(),
        ),
        (
            "stoat://STOATsecretBOTtoken/01HCHANNELID".into(),
            Mock::given(method("POST"))
                .and(path("/channels/01HCHANNELID/messages"))
                .and(header("X-Bot-Token", "STOATsecretBOTtoken"))
                .and(body_partial_json(json!({ "embeds": [{ "title": "Download complete" }] }))),
            json!({ "_id": "x" }),
        ),
        (
            "ryver://myorg/RYVERsecret1234".into(),
            Mock::given(method("POST")).and(path("/application/webhook/RYVERsecret1234")),
            ok.clone(),
        ),
        (
            format!("stackfield://{STACKFIELD}"),
            Mock::given(method("POST")).and(path(format!("/apiwh/{STACKFIELD}"))),
            ok.clone(),
        ),
        (
            format!("wxteams://{WEBEX_HOOK}"),
            Mock::given(method("POST")).and(path(format!("/v1/webhooks/incoming/{WEBEX_HOOK}"))),
            ok.clone(),
        ),
        (
            "wecombot://WECOMsecretKEY".into(),
            Mock::given(method("POST")).and(path("/cgi-bin/webhook/send")).and(query_param("key", "WECOMsecretKEY")),
            json!({ "errcode": 0 }),
        ),
        (
            "zoom://ZOOMwebhookID/ZOOMsecretTOKEN".into(),
            Mock::given(method("POST"))
                .and(path("/incoming/hook/ZOOMwebhookID"))
                .and(query_param("format", "full"))
                .and(header("Authorization", "ZOOMsecretTOKEN")),
            ok.clone(),
        ),
    ];
    for (url, mock, reply) in cases {
        expect_accepted(&url, mock, reply).await;
    }
}

#[tokio::test]
async fn nextcloud_resolves_groups() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/ocs/v1.php/cloud/groups/staff"))
        .and(query_param("format", "json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "ocs": { "data": { "users": ["bob"] } } })))
        .expect(1)
        .mount(&server)
        .await;
    for user in ["alice", "bob"] {
        Mock::given(method("POST"))
            .and(path(format!("/ocs/v2.php/apps/notifications/api/v2/admin_notifications/{user}")))
            .and(header("OCS-APIREQUEST", "true"))
            .and(header("X-Extra", "1"))
            .and(body_string_contains("shortMessage=Download"))
            .respond_with(ResponseTemplate::new(200))
            .expect(1)
            .mount(&server)
            .await;
    }
    let n = make("nclouds://admin:NCsecretPW@cloud.example.com/alice?to=%23staff&+X-Extra=1", &server);
    let o = n.send(&Transport::for_tests(), &msg()).await;
    assert!(matches!(o, Outcome::Accepted { .. }), "{o:?}");
}

#[tokio::test]
async fn nextcloudtalk_bot_signature() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/ocs/v2.php/apps/spreed/api/v1/bot/room1/message"))
        .and(header_exists("X-Nextcloud-Talk-Bot-Random"))
        .respond_with(ResponseTemplate::new(201))
        .expect(1)
        .mount(&server)
        .await;
    let n = make("nctalks://cloud.example.com/room1?secret=BOTsecret123", &server);
    let o = n.send(&Transport::for_tests(), &msg()).await;
    assert!(matches!(o, Outcome::Accepted { .. }), "{o:?}");
    let reqs = server.received_requests().await.expect("recorded");
    let req = &reqs[0];
    let h = |k: &str| req.headers.get(k).and_then(|v| v.to_str().ok()).expect("header").to_string();
    let body: Value = serde_json::from_slice(&req.body).expect("json");
    let text = body["message"].as_str().expect("message");
    let mut mac = Hmac::<Sha256>::new_from_slice(b"BOTsecret123").expect("hmac");
    mac.update(format!("{}{text}", h("X-Nextcloud-Talk-Bot-Random")).as_bytes());
    assert_eq!(h("X-Nextcloud-Talk-Bot-Signature"), hex::encode(mac.finalize().into_bytes()));
    assert!(req.headers.get("authorization").is_none());
}

#[tokio::test]
async fn twist_login_resolve_post_logout() {
    let server = MockServer::start().await;
    let reply = |v: Value| ResponseTemplate::new(200).set_body_json(v);
    let post = |p: &'static str| Mock::given(method("POST")).and(path(p));
    post("/api/v3/users/login")
        .and(body_string_contains("email=ops%40example.com"))
        .respond_with(reply(json!({ "token": "TWtoken", "default_workspace": 7 })))
        .expect(1)
        .mount(&server)
        .await;
    post("/api/v3/channels/get")
        .and(header("Authorization", "Bearer TWtoken"))
        .and(body_string_contains("workspace_id=7"))
        .respond_with(reply(json!([{ "name": "Alerts", "id": 99 }])))
        .expect(1)
        .mount(&server)
        .await;
    post("/api/v3/threads/add")
        .and(body_string_contains("channel_id=99"))
        .respond_with(reply(json!({ "id": 5 })))
        .expect(1)
        .mount(&server)
        .await;
    post("/api/v3/users/logout").respond_with(reply(json!({}))).expect(1).mount(&server).await;
    let o = make("twist://TWISTsecretPW:ops@example.com/alerts", &server).send(&Transport::for_tests(), &msg()).await;
    assert_eq!(o, Outcome::Accepted { provider_id: Some("5".into()) });
}

#[tokio::test]
async fn wechat_fetches_access_token() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/cgi-bin/gettoken"))
        .and(query_param("corpid", "corp1"))
        .and(query_param("corpsecret", "WCsecretKEY"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "errcode": 0, "access_token": "WXtoken" })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/cgi-bin/message/send"))
        .and(query_param("access_token", "WXtoken"))
        .and(body_partial_json(
            json!({ "agentid": 1000002, "touser": "alice|@all", "toparty": "5", "msgtype": "text" }),
        ))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "errcode": 0, "msgid": "m" })))
        .expect(1)
        .mount(&server)
        .await;
    let o = make("wechat://corp1:WCsecretKEY@1000002/@alice/all?to=%235", &server)
        .send(&Transport::for_tests(), &msg())
        .await;
    assert_eq!(o, Outcome::Accepted { provider_id: Some("m".into()) });
}

#[tokio::test]
async fn ringcentral_oauth_then_sms() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/restapi/oauth/token"))
        .and(body_string_contains("grant_type=password"))
        .and(header_exists("Authorization"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "access_token": "RCaccess" })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/restapi/v1.0/account/~/extension/~/sms"))
        .and(header("Authorization", "Bearer RCaccess"))
        .and(body_partial_json(
            json!({ "from": { "phoneNumber": "+15551234567" }, "to": [{ "phoneNumber": "+15557654321" }] }),
        ))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "id": 11 })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/restapi/oauth/revoke"))
        .respond_with(ResponseTemplate::new(200))
        .expect(1)
        .mount(&server)
        .await;
    let url = "ringc://15551234567:RCsecretPW@RCclientID/RCclientSECRET/15557654321";
    let o = make(url, &server).send(&Transport::for_tests(), &msg()).await;
    assert_eq!(o, Outcome::Accepted { provider_id: Some("11".into()) });
}

#[tokio::test]
async fn error_mapping() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/api/v3/incoming/KEY"))
        .respond_with(ResponseTemplate::new(401))
        .mount(&server)
        .await;
    let o = make("kook://KEY/?mode=webhook", &server).send(&Transport::for_tests(), &msg()).await;
    assert!(matches!(o, Outcome::Rejected { .. }), "401 should reject: {o:?}");

    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "errcode": 93000, "errmsg": "invalid key" })))
        .mount(&server)
        .await;
    let o = make("wecombot://WECOMsecretKEY", &server).send(&Transport::for_tests(), &msg()).await;
    assert!(matches!(o, Outcome::Rejected { .. }), "API errcode should reject: {o:?}");

    let server = MockServer::start().await;
    Mock::given(method("POST")).respond_with(ResponseTemplate::new(503)).mount(&server).await;
    let o = make("qq://QQsecretTOKEN0123456789abcd", &server).send(&Transport::for_tests(), &msg()).await;
    assert!(matches!(o, Outcome::Transient { .. }), "503 should be transient: {o:?}");
}

#[test]
fn sogs_parsing_and_protobuf() {
    for url in [
        format!("session://{SOGS_PK}:{SOGS_SEED}@sogs.example.org:8080/lobby"),
        format!("sogs://open.example.org/lobby?key={SOGS_PK}&seed={SOGS_SEED}"),
        format!("sessions://open.example.org/?public_key={SOGS_PK}&seed={SOGS_SEED}&to=lobby,dev"),
    ] {
        assert_eq!(parse(&url).expect("parse").service().id, "sogs", "{url}");
    }
    for bad in [
        format!("sessions://{SOGS_PK}:{SOGS_SEED}@open.example.org/"),
        format!("sessions://{SOGS_PK}:{SOGS_SEED}@open.example.org/bad%20room"),
        format!("sessions://{SOGS_PK}@open.example.org/lobby"),
        format!("sessions://zz{}:{SOGS_SEED}@open.example.org/lobby", &SOGS_PK[2..]),
    ] {
        assert!(parse(&bad).is_err(), "{bad}");
    }
    assert_eq!(sogs::session_message("hi"), [0x0a, 0x04, 0x0a, 0x02, b'h', b'i', 0x80]);
    let long = sogs::session_message(&"x".repeat(200));
    assert_eq!(&long[..6], &[0x0a, 0xcb, 0x01, 0x0a, 0xc8, 0x01]);
}

#[tokio::test]
async fn sogs_signed_post() {
    use base64::Engine as _;
    use blake2::Digest as _;
    use ed25519_dalek::{Signature, Verifier, VerifyingKey};
    let b64 = |s: &str| base64::engine::general_purpose::STANDARD.decode(s).expect("base64");

    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/room/general/message"))
        .and(header("Content-Type", "application/json"))
        .and(header_exists("X-SOGS-Nonce"))
        .respond_with(ResponseTemplate::new(201).set_body_json(json!({ "id": 1 })))
        .expect(1)
        .mount(&server)
        .await;
    let url = format!("sessions://{SOGS_PK}:{SOGS_SEED}@open.example.org/General");
    let o = make(&url, &server).send(&Transport::for_tests(), &msg()).await;
    assert!(matches!(o, Outcome::Accepted { .. }), "{o:?}");

    let reqs = server.received_requests().await.expect("recorded");
    let req = &reqs[0];
    let h = |k: &str| req.headers.get(k).and_then(|v| v.to_str().ok()).expect("header").to_string();
    let pubkey = h("X-SOGS-Pubkey");
    assert!(pubkey.starts_with("00") && pubkey.len() == 66);
    let seed: [u8; 32] = hex::decode(SOGS_SEED).expect("hex").try_into().expect("32");
    let expected_vk = ed25519_dalek::SigningKey::from_bytes(&seed).verifying_key();
    assert_eq!(pubkey[2..], hex::encode(expected_vk.to_bytes()));
    let vk = VerifyingKey::from_bytes(&hex::decode(&pubkey[2..]).expect("hex").try_into().expect("32")).expect("vk");

    let body: Value = serde_json::from_slice(&req.body).expect("json");
    let data = b64(body["data"].as_str().expect("data"));
    let msg_sig = Signature::from_slice(&b64(body["signature"].as_str().expect("sig"))).expect("sig");
    vk.verify(&data, &msg_sig).expect("message signature");
    assert_eq!(*data.last().expect("pad"), 0x80);
    assert!(String::from_utf8_lossy(&data).contains("Download complete"));

    let nonce = b64(&h("X-SOGS-Nonce"));
    assert_eq!(nonce.len(), 16);
    let mut signed = hex::decode(SOGS_PK).expect("hex");
    signed.extend_from_slice(&nonce);
    signed.extend_from_slice(h("X-SOGS-Timestamp").as_bytes());
    signed.extend_from_slice(b"POST/room/general/message");
    signed.extend_from_slice(&blake2::Blake2b512::digest(&req.body));
    let req_sig = Signature::from_slice(&b64(&h("X-SOGS-Signature"))).expect("sig");
    vk.verify(&signed, &req_sig).expect("request signature");
}
