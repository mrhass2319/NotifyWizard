//! social batch tests: parsing, redaction and wiremock contracts.

use ::url::Url;
use k256::schnorr::{Signature, SigningKey, VerifyingKey};
use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use wiremock::matchers::{body_string_contains, header, header_exists, method, path, query_param};
use wiremock::{Mock, MockServer, ResponseTemplate};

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

fn uri(server: &MockServer, suffix: &str) -> Url {
    Url::parse(&format!("{}{suffix}", server.uri())).expect("mock url")
}

const NSEC_HEX: &str = "67dea2ed018072d675f5415ecfaed7d2597555e202d85b3d65ea4e58d2d92ffa";
const NSEC: &str = "nsec1vl029mgpspedva04g90vltkh6fvh240zqtv9k0t9af8935ke9laqsnlfe5";
const NPUB: &str = "npub10elfcs4fr0l0r8af98jlmgdh9c8tcxjvz9qkw038js35mp4dma8qzvjptg";
const NPUB_HEX: &str = "7e7e9c42a91bfef19fa929e5fda1b72e0ebc1a4c1141673e2794234d86addf4e";

/// (valid URL, secrets hidden by `redacted_url`, invalid URL)
fn cases() -> Vec<(String, Vec<&'static str>, &'static str)> {
    vec![
        ("threema://*THREEMA@THsecret123/ABCD1234".into(), vec!["THsecret123"], "threema://short@THsecret123/ABCD1234"),
        ("viber://VIBERsecretTOKEN/receiver1".into(), vec!["VIBERsecretTOKEN"], "viber://VIBERsecretTOKEN"),
        (
            "wayvz://Sender@sk_live_WAYVZsecretKEY/15551234567".into(),
            vec!["WAYVZsecretKEY"],
            "wayvz://Sender@WAYVZsecretKEY/15551234567",
        ),
        ("wxpusher://AT_WXsecret/UID_abc".into(), vec!["AT_WXsecret"], "wxpusher://BAD_token/UID_abc"),
        ("youlmk://k_ABCDEFGHIJ1234".into(), vec!["k_ABCDEFGHIJ1234"], "youlmk://k_short"),
        ("zalo://12345:ZALOsecret/chat1".into(), vec!["ZALOsecret"], "zalo://abc:def/chat1"),
        ("whapi://WHAPIsecretTOKEN/15551234567".into(), vec!["WHAPIsecretTOKEN"], "whapi://WHAPI%21bad/15551234567"),
        (
            "wahas://WAHAsecretKEY@waha.example.com/15551234567".into(),
            vec!["WAHAsecretKEY"],
            "wahas://k@waha.example.com/x",
        ),
        (
            "evolutions://EVOsecretKEY@evo.example.com/inst1/15551234567".into(),
            vec!["EVOsecretKEY"],
            "evolutions://EVOsecretKEY@evo.example.com",
        ),
        (
            "whatsapp://WAsecretTOKEN@123456789/15551234567".into(),
            vec!["WAsecretTOKEN"],
            "whatsapp://WAsecretTOKEN@abc/15551234567",
        ),
        (
            "kakaotalk://CLIENTid/KAKAOrefreshTOKEN".into(),
            vec!["CLIENTid", "KAKAOrefreshTOKEN"],
            "kakaotalk://CLIENTid",
        ),
        ("embys://user:EMBYsecretPW@emby.example.com".into(), vec!["EMBYsecretPW"], "embys://"),
        ("jellyfins://user:JFsecretPW@jf.example.com".into(), vec!["JFsecretPW"], "jellyfins://"),
        ("kodis://user:KODIsecretPW@kodi.example.com".into(), vec!["KODIsecretPW"], "kodis://"),
        ("enigma2s://user:E2secretPW@e2.example.com".into(), vec!["E2secretPW"], "enigma2s://"),
        (
            "synologys://syno.example.com/SYNOsecretTOKEN".into(),
            vec!["SYNOsecretTOKEN"],
            "synologys://syno.example.com",
        ),
        (
            "misskeys://MISSKEYsecret@misskey.example.com".into(),
            vec!["MISSKEYsecret"],
            "misskeys://tok@misskey.example.com?visibility=bogus",
        ),
        (
            "mastodons://MASTOsecret@mastodon.example.com".into(),
            vec!["MASTOsecret"],
            "mastodons://mastodon.example.com",
        ),
        ("bsky://alice@BSKYsecretPW".into(), vec!["BSKYsecretPW"], "bsky://alice"),
        (
            "reddit://bob:REDDITpw@REDDITappID/REDDITappSECRET/apprise".into(),
            vec!["REDDITpw", "REDDITappID", "REDDITappSECRET"],
            "reddit://bob:REDDITpw@REDDITappID/REDDITappSECRET",
        ),
        (
            "x://TWckey/TWcsecret/TWakey/TWasecret/@alice".into(),
            vec!["TWckey", "TWcsecret", "TWakey", "TWasecret"],
            "x://TWckey/TWcsecret",
        ),
        ("instagram://IGsecretTOKEN/1234567890".into(), vec!["IGsecretTOKEN"], "instagram://IGsecretTOKEN/abc"),
        ("vk://VKsecretTOKEN/12345".into(), vec!["VKsecretTOKEN"], "vk://short/12345"),
        (
            "callmebot://CMBsecretKEY/15551234567".into(),
            vec!["CMBsecretKEY"],
            "callmebot://CMBsecretKEY/15551234567?mode=fax",
        ),
        ("lametric://LMsecretKEY@lametric.example.com".into(), vec!["LMsecretKEY"], "lametric://"),
        (format!("nostr://{NSEC_HEX}/{NPUB}?mode=nip04"), vec![NSEC_HEX, NSEC], "nostr://npub1notakey"),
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
        assert!(parse(&red).is_ok() || red.contains(crate::services::MASK), "{good}: `{red}`");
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
        ("twitter://ck/cs/ak/as", "twitter"),
        ("tweet://ck/cs/ak/as", "twitter"),
        ("toot://MASTOsecret@mastodon.example.com", "mastodon"),
        ("bluesky://alice@pw", "bluesky"),
        ("xbmc://kodi.example.com", "kodi"),
        ("synology://syno.example.com/tok", "synology"),
    ] {
        assert_eq!(parse(url).unwrap_or_else(|e| panic!("{url}: {e}")).service().id, id, "{url}");
    }
    assert!(parse("tweet://ck/cs/ak/as").expect("tweet").redacted_url().contains("mode=tweet"));
}

#[test]
fn native_urls() {
    for (url, id, secret) in [
        ("https://youlmk.com/k/k_ABCDEFGHIJ1234", "youlmk", "k_ABCDEFGHIJ1234"),
        (
            "https://api.callmebot.com/whatsapp.php?phone=15551234567&apikey=CMBsecretKEY&text=hi",
            "callmebot",
            "CMBsecretKEY",
        ),
    ] {
        let n = parse(url).unwrap_or_else(|e| panic!("{url}: {e}"));
        assert_eq!(n.service().id, id, "{url}");
        assert!(!n.redacted_url().contains(secret), "{url}");
    }
}

#[test]
fn nostr_keys_and_modes() {
    let (hrp, data) = nostr::bech32_decode(NPUB).expect("npub");
    assert_eq!((hrp.as_str(), hex::encode(data)), ("npub", NPUB_HEX.to_string()));
    let (_, data) = nostr::bech32_decode(NSEC).expect("nsec");
    assert_eq!(hex::encode(data), NSEC_HEX);
    assert!(nostr::bech32_decode("npub10elfcs4fr0l0r8af98jlmgdh9c8tcxjvz9qkw038js35mp4dma8qzvjpta").is_none());
    assert!(parse(&format!("nostr://{NSEC}")).is_ok(), "public note");
    assert!(!parse(&format!("nostr://{NSEC}/{NPUB}")).expect("nip17").redacted_url().contains("mode="));
    assert!(parse(&format!("nostr://{NSEC}/{NPUB}?mode=nip99")).is_err());
    assert!(parse(&format!("nostr://{NSEC}/alice@example.com?mode=nip04")).is_ok(), "NIP-05 target");
    assert!(parse(&format!("nostr://{NSEC}?relay=https://relay.example.com")).is_err());
}

#[test]
fn nostr_nip04_round_trip() {
    use aes_gcm::aes::cipher::{generic_array::GenericArray, BlockDecrypt, KeyInit};
    use base64::Engine as _;
    let a = SigningKey::from_slice(&[1u8; 32]).expect("a");
    let b = SigningKey::from_slice(&[2u8; 32]).expect("b");
    let (pa, pb): ([u8; 32], [u8; 32]) = (a.verifying_key().to_bytes().into(), b.verifying_key().to_bytes().into());
    let ab = nostr::shared_x(&a, &pb).expect("ab");
    let ba = nostr::shared_x(&b, &pa).expect("ba");
    assert_eq!(ab, ba);
    let ct = nostr::nip04_encrypt("hello nostr, sixteen+ bytes", &ab, [7u8; 16]);
    let (data, iv) = ct.split_once("?iv=").expect("iv");
    let b64 = base64::engine::general_purpose::STANDARD;
    let (data, iv) = (b64.decode(data).expect("ct"), b64.decode(iv).expect("iv"));
    let cipher = aes_gcm::aes::Aes256::new(GenericArray::from_slice(&ab));
    let mut prev = iv;
    let mut plain = Vec::new();
    for c in data.chunks(16) {
        let mut blk = GenericArray::clone_from_slice(c);
        cipher.decrypt_block(&mut blk);
        plain.extend(blk.iter().zip(&prev).map(|(x, p)| x ^ p));
        prev = c.to_vec();
    }
    let pad = usize::from(*plain.last().expect("pad"));
    plain.truncate(plain.len() - pad);
    assert_eq!(plain, b"hello nostr, sixteen+ bytes");
}

#[test]
fn twitter_oauth1_known_vector() {
    let url = Url::parse(
        "https://api.twitter.com/1.1/statuses/update.json?include_entities=true&status=Hello%20Ladies%20%2B%20Gentlemen%2C%20a%20signed%20OAuth%20request%21",
    )
    .expect("url");
    let h = twitter::oauth1_header(
        "POST",
        &url,
        [
            "xvz1evFS4wEEPTGEFPHBog",
            "kAcSOqF21Fu85e7zjz7ZN2U4ZRhfV3WpwPAoE3Z7kBw",
            "370773112-GmHxMAgYyLbNEtIKZeRNFsMKPR9EyMZeS9weJAEb",
            "LswwdoUaIvS8ltyTt5jkRh4J50vUPVVHtR2YPi5kE",
        ],
        "kYjzVBB8Y0ZFabxSWbWovY3uYSQ2pTgmZeNu2VS4cg",
        "1318622958",
    )
    .expect("header");
    assert!(h.contains("oauth_signature=\"hCtSmYh%2BiHYCEqBWrE7C7hYmtUk%3D\""), "{h}");
}

fn ok_json(v: Value) -> ResponseTemplate {
    ResponseTemplate::new(200).set_body_json(v)
}

async fn mount(server: &MockServer, verb: &str, p: &str, resp: ResponseTemplate) {
    Mock::given(method(verb)).and(path(p)).respond_with(resp).expect(1..).mount(server).await;
}

async fn accepted(n: &dyn Notifier, label: &str) {
    let o = n.send(&Transport::for_tests(), &msg()).await;
    assert!(matches!(o, Outcome::Accepted { .. }), "{label}: {o:?}");
}

#[tokio::test]
async fn fixed_endpoint_contracts() {
    let server = MockServer::start().await;
    macro_rules! go {
        ($ty:ty, $url:expr, $suffix:expr, $verb:expr, $path:expr, $resp:expr) => {{
            mount(&server, $verb, $path, $resp).await;
            let mut n = <$ty>::from_url($url).expect($url);
            n.base = uri(&server, $suffix);
            accepted(&n, $url).await;
        }};
    }
    go!(
        threema::Threema,
        "threema://*THREEMA@THsecret/ABCD1234",
        "/threema",
        "POST",
        "/threema",
        ok_json(json!("id1"))
    );
    go!(
        viber::Viber,
        "viber://VIBERtok/rcv1",
        "/viber",
        "POST",
        "/viber",
        ok_json(json!({"status": 0, "message_token": 1}))
    );
    go!(wayvz::Wayvz, "wayvz://Sender@sk_test_WAYVZkey/15551234567", "/wayvz", "POST", "/wayvz", ok_json(json!({})));
    go!(
        wxpusher::WxPusher,
        "wxpusher://AT_WXsecret/UID_abc",
        "/wx/send",
        "POST",
        "/wx/send",
        ok_json(json!({"code": 1000, "success": true, "data": [{"code": 1000}]}))
    );
    go!(youlmk::YouLmk, "youlmk://k_ABCDEFGHIJ1234", "/", "POST", "/k/k_ABCDEFGHIJ1234", ok_json(json!({})));
    go!(
        zalo::Zalo,
        "zalo://12345:ZALOsecret/chat1",
        "/",
        "POST",
        "/bot12345:ZALOsecret/sendMessage",
        ok_json(json!({"ok": true}))
    );
    go!(
        whapi::Whapi,
        "whapi://WHAPItok/15551234567",
        "/whapi",
        "POST",
        "/whapi",
        ok_json(json!({"sent": true, "message": {"id": "m1"}}))
    );
    go!(
        whatsapp::WhatsApp,
        "whatsapp://WAtoken@123456789/15551234567",
        "/v21.0/",
        "POST",
        "/v21.0/123456789/messages",
        ok_json(json!({"messages": [{"id": "wamid"}]}))
    );
    go!(
        instagram::Instagram,
        "instagram://IGsecretTOKEN/1234567890",
        "/v26.0",
        "POST",
        "/v26.0/me/messages",
        ok_json(json!({"message_id": "m"}))
    );
    go!(
        vk::Vk,
        "vk://VKsecretTOKEN/12345",
        "/method/",
        "POST",
        "/method/messages.send",
        ok_json(json!({"response": 5}))
    );
    go!(twitter::Twitter, "tweet://ck/cs/ak/as", "/", "POST", "/2/tweets", ok_json(json!({"data": {"id": "1"}})));
}

#[tokio::test]
async fn self_hosted_contracts() {
    let server = MockServer::start().await;
    let h = server.address().to_string();
    let t = Transport::for_tests();
    let cases: Vec<(String, &str, &str, ResponseTemplate)> = vec![
        (
            format!("waha://WAHAkey@{h}/15551234567"),
            "POST",
            "/api/sendText",
            ok_json(json!({"id": {"_serialized": "x"}})),
        ),
        (
            format!("evolution://EVOkey@{h}/inst1/15551234567"),
            "POST",
            "/message/sendText/inst1",
            ok_json(json!({"key": {"id": "k"}})),
        ),
        (format!("kodi://user:pw@{h}"), "POST", "/jsonrpc", ok_json(json!({"result": "OK"}))),
        (format!("enigma2://user:pw@{h}"), "GET", "/api/message", ok_json(json!({"result": true}))),
        (format!("synology://{h}/SYNOtoken"), "POST", "/webapi/entry.cgi", ok_json(json!({"success": true}))),
        (
            format!("misskey://MISSKEYtok@{h}"),
            "POST",
            "/api/notes/create",
            ok_json(json!({"createdNote": {"id": "n"}})),
        ),
        (format!("mastodon://MASTOtok@{h}"), "POST", "/api/v1/statuses", ok_json(json!({"id": "1"}))),
        (
            format!("lametric://LMkey@{h}"),
            "POST",
            "/api/v2/device/notifications",
            ok_json(json!({"success": {"id": "1"}})),
        ),
    ];
    for (url, verb, p, resp) in cases {
        server.reset().await;
        mount(&server, verb, p, resp).await;
        let n = parse(&url).unwrap_or_else(|e| panic!("{url}: {e}"));
        let o = n.send(&t, &msg()).await;
        assert!(matches!(o, Outcome::Accepted { .. }), "{url}: {o:?}");
        server.verify().await;
    }
}

#[tokio::test]
async fn emby_and_jellyfin_contract() {
    for schema in ["emby", "jellyfin"] {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/Users/AuthenticateByName"))
            .and(body_string_contains("EMBYpw"))
            .respond_with(ok_json(json!({"AccessToken": "TOK", "User": {"Id": "u1"}})))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/Sessions"))
            .and(query_param("ControllableByUserId", "u1"))
            .respond_with(ok_json(json!([{"Id": "s1"}])))
            .expect(1)
            .mount(&server)
            .await;
        mount(&server, "POST", "/Sessions/s1/Message", ResponseTemplate::new(204)).await;
        mount(&server, "POST", "/Sessions/Logout", ResponseTemplate::new(204)).await;
        let n = parse(&format!("{schema}://user:EMBYpw@{}", server.address())).expect("parse");
        assert_eq!(n.service().id, schema);
        accepted(n.as_ref(), schema).await;
    }
}

#[tokio::test]
async fn kakaotalk_contract() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/oauth/token"))
        .and(body_string_contains("refresh_token=KAKAOrefresh"))
        .respond_with(ok_json(json!({"access_token": "AT", "expires_in": 3600})))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/v2/api/talk/memo/default/send"))
        .and(header("authorization", "Bearer AT"))
        .respond_with(ok_json(json!({"result_code": 0})))
        .expect(1)
        .mount(&server)
        .await;
    let mut n = kakaotalk::KakaoTalk::from_url("kakaotalk://CLIENTid/KAKAOrefresh").expect("parse");
    n.auth_base = uri(&server, "/");
    n.base = uri(&server, "/");
    accepted(&n, "kakaotalk").await;
}

#[tokio::test]
async fn reddit_contract() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/api/v1/access_token"))
        .and(header_exists("authorization"))
        .and(body_string_contains("grant_type=password"))
        .respond_with(ok_json(json!({"access_token": "RT", "expires_in": 3600})))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/api/submit"))
        .and(header("authorization", "Bearer RT"))
        .and(body_string_contains("sr=apprise"))
        .respond_with(ok_json(json!({"json": {"errors": [], "data": {"id": "abc"}}})))
        .expect(1)
        .mount(&server)
        .await;
    let mut n = reddit::Reddit::from_url("reddit://bob:pw@APPid/APPsecret/apprise").expect("parse");
    n.auth_base = uri(&server, "/");
    n.base = uri(&server, "/");
    accepted(&n, "reddit").await;
}

#[tokio::test]
async fn bluesky_contract() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/xrpc/com.atproto.identity.resolveHandle"))
        .and(query_param("handle", "alice.bsky.social"))
        .respond_with(ok_json(json!({"did": "did:plc:abc123"})))
        .mount(&server)
        .await;
    mount(
        &server,
        "GET",
        "/did:plc:abc123",
        ok_json(json!({"service": [{"type": "AtprotoPersonalDataServer", "serviceEndpoint": server.uri()}]})),
    )
    .await;
    mount(&server, "POST", "/xrpc/com.atproto.server.createSession", ok_json(json!({"accessJwt": "JWT"}))).await;
    Mock::given(method("POST"))
        .and(path("/xrpc/com.atproto.repo.createRecord"))
        .and(header("authorization", "Bearer JWT"))
        .respond_with(ok_json(json!({"uri": "at://x"})))
        .expect(1)
        .mount(&server)
        .await;
    let mut n = bluesky::BlueSky::from_url("bsky://alice@BSKYpw").expect("parse");
    n.resolver = uri(&server, "/");
    n.plc = uri(&server, "/");
    n.allow_http_pds = true;
    accepted(&n, "bluesky").await;
}

#[tokio::test]
async fn callmebot_contract() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/whatsapp.php"))
        .and(query_param("apikey", "CMBkey"))
        .and(query_param("phone", "+15551234567"))
        .respond_with(ResponseTemplate::new(200).set_body_string("Message queued. You will receive it shortly."))
        .expect(1)
        .mount(&server)
        .await;
    let mut n = callmebot::CallMeBot::from_url("callmebot://CMBkey/15551234567").expect("parse");
    n.base = Some(uri(&server, "/"));
    accepted(&n, "callmebot").await;
}

#[tokio::test]
async fn client_error_is_rejected() {
    let server = MockServer::start().await;
    mount(&server, "POST", "/viber", ResponseTemplate::new(403).set_body_string("forbidden")).await;
    let mut n = viber::Viber::from_url("viber://VIBERtok/rcv1").expect("parse");
    n.base = uri(&server, "/viber");
    let o = n.send(&Transport::for_tests(), &msg()).await;
    assert!(matches!(o, Outcome::Rejected { .. }), "{o:?}");
}

async fn read_frame(s: &mut TcpStream) -> (u8, Vec<u8>) {
    let mut h = [0u8; 2];
    s.read_exact(&mut h).await.expect("hdr");
    let mut len = u64::from(h[1] & 0x7F);
    if len == 126 {
        let mut b = [0u8; 2];
        s.read_exact(&mut b).await.expect("len");
        len = u64::from(u16::from_be_bytes(b));
    } else if len == 127 {
        let mut b = [0u8; 8];
        s.read_exact(&mut b).await.expect("len");
        len = u64::from_be_bytes(b);
    }
    assert!(h[1] & 0x80 != 0, "client frames must be masked");
    let mut mask = [0u8; 4];
    s.read_exact(&mut mask).await.expect("mask");
    let mut p = vec![0u8; usize::try_from(len).expect("len")];
    s.read_exact(&mut p).await.expect("payload");
    p.iter_mut().enumerate().for_each(|(i, b)| *b ^= mask[i % 4]);
    (h[0] & 0x0F, p)
}

async fn write_text(s: &mut TcpStream, v: Value) {
    let p = v.to_string().into_bytes();
    let mut f = vec![0x81];
    if p.len() < 126 {
        f.push(u8::try_from(p.len()).expect("len"));
    } else {
        f.push(126);
        f.extend_from_slice(&u16::try_from(p.len()).expect("len").to_be_bytes());
    }
    f.extend(p);
    s.write_all(&f).await.expect("write");
}

fn verify_event(ev: &Value) -> String {
    let id = ev["id"].as_str().expect("id");
    let ser = json!([0, ev["pubkey"], ev["created_at"], ev["kind"], ev["tags"], ev["content"]]).to_string();
    use sha2::Digest;
    assert_eq!(hex::encode(sha2::Sha256::digest(ser.as_bytes())), id);
    let vk = VerifyingKey::from_slice(&hex::decode(ev["pubkey"].as_str().expect("pk")).expect("hex")).expect("vk");
    let sig = Signature::try_from(hex::decode(ev["sig"].as_str().expect("sig")).expect("hex").as_slice()).expect("sig");
    vk.verify_raw(&hex::decode(id).expect("hex"), &sig).expect("schnorr signature");
    id.to_string()
}

async fn accept_ws(listener: &TcpListener) -> TcpStream {
    let (mut s, _) = listener.accept().await.expect("accept");
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        let mut b = [0u8; 1];
        s.read_exact(&mut b).await.expect("handshake");
        head.push(b[0]);
    }
    let head = String::from_utf8(head).expect("utf8");
    let key = head.lines().find_map(|l| l.strip_prefix("Sec-WebSocket-Key: ")).expect("key").trim().to_string();
    let resp = format!(
        "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {}\r\n\r\n",
        ws::accept_key(&key)
    );
    s.write_all(resp.as_bytes()).await.expect("101");
    s
}

fn next(v: Vec<u8>) -> Value {
    serde_json::from_slice(&v).expect("json")
}

/// A local relay that demands NIP-42 auth before accepting the event.
async fn relay(listener: TcpListener) -> Value {
    let mut s = accept_ws(&listener).await;
    let (op, p) = read_frame(&mut s).await;
    assert_eq!(op, 1);
    let ev = next(p)[1].clone();
    let id = verify_event(&ev);
    write_text(&mut s, json!(["AUTH", "challenge-1"])).await;
    write_text(&mut s, json!(["OK", id, false, "auth-required: sign in"])).await;
    let (_, p) = read_frame(&mut s).await;
    let auth = next(p);
    assert_eq!(auth[0], "AUTH");
    assert_eq!(auth[1]["kind"], 22242);
    assert_eq!(auth[1]["tags"][1], json!(["challenge", "challenge-1"]));
    let auth_id = verify_event(&auth[1]);
    write_text(&mut s, json!(["OK", auth_id, true, ""])).await;
    let (_, p) = read_frame(&mut s).await;
    assert_eq!(next(p)[1]["id"], id);
    write_text(&mut s, json!(["OK", id, true, ""])).await;
    ev
}

#[tokio::test]
async fn nostr_publishes_signed_note_with_auth() {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let port = listener.local_addr().expect("addr").port();
    let server = tokio::spawn(relay(listener));
    let n = parse(&format!("nostr://{NSEC}?relay=ws://127.0.0.1:{port}")).expect("parse");
    let o = n.send(&Transport::for_tests(), &msg()).await;
    let ev = server.await.expect("relay");
    assert!(matches!(&o, Outcome::Accepted { provider_id: Some(id) } if *id == ev["id"]), "{o:?}");
    assert_eq!(ev["kind"], 1);
    let sk = SigningKey::from_slice(&hex::decode(NSEC_HEX).expect("hex")).expect("sk");
    assert_eq!(ev["pubkey"], hex::encode(sk.verifying_key().to_bytes()));
    assert!(ev["content"].as_str().expect("content").contains("Download complete"));
}

fn h32(s: &str) -> [u8; 32] {
    hex::decode(s).expect("hex").try_into().expect("32 bytes")
}

fn sk(s: &str) -> SigningKey {
    SigningKey::from_slice(&h32(s)).expect("secret key")
}

#[test]
fn nip44_official_vectors() {
    // paulmillr/nip44 nip44.vectors.json (v2.valid / v2.invalid).
    let conv = nip44::conversation_key(
        &sk("315e59ff51cb9209768cf7da80791ddcaae56ac9775eb25b6dee1234bc5d2268"),
        &h32("c2f9d9948dc8c7c38321e4b85c8558872eafa0641cd269db76848a6073e69133"),
    );
    assert_eq!(
        conv.map(hex::encode).as_deref(),
        Some("3dfef0ce2a4d80a25e7a328accf73448ef67096f65f79588e358d9a0eb9013f1")
    );
    let (k, n, m) = nip44::message_keys(
        &h32("a1a3d60f3470a8612633924e91febf96dc5366ce130f658b1f0fc652c20b3b54"),
        &h32("e1e6f880560d6d149ed83dcc7e5861ee62a5ee051f7fde9975fe5d25d2a02d72"),
    )
    .expect("keys");
    assert_eq!(hex::encode(k), "f145f3bed47cb70dbeaac07f3a3fe683e822b3715edb7c4fe310829014ce7d76");
    assert_eq!(hex::encode(n), "c4ad129bb01180c0933a160c");
    assert_eq!(hex::encode(m), "027c1db445f05e2eee864a0975b0ddef5b7110583c8c192de3732571ca5838c4");
    for (len, padded) in
        [(16, 32), (32, 32), (33, 64), (37, 64), (64, 64), (65, 96), (100, 128), (200, 224), (250, 256)]
    {
        assert_eq!(nip44::padded_len(len), padded, "{len}");
    }
    let vectors = [
        (
            "0000000000000000000000000000000000000000000000000000000000000001",
            "0000000000000000000000000000000000000000000000000000000000000002",
            "c41c775356fd92eadc63ff5a0dc1da211b268cbea22316767095b2871ea1412d",
            "0000000000000000000000000000000000000000000000000000000000000001",
            "a",
            "AgAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAABee0G5VSK0/9YypIObAtDKfYEAjD35uVkHyB0F4DwrcNaCXlCWZKaArsGrY6M9wnuTMxWfp1RTN9Xga8no+kF5Vsb",
        ),
        (
            "0000000000000000000000000000000000000000000000000000000000000002",
            "0000000000000000000000000000000000000000000000000000000000000001",
            "c41c775356fd92eadc63ff5a0dc1da211b268cbea22316767095b2871ea1412d",
            "f00000000000000000000000000000f00000000000000000000000000000000f",
            "\u{1F355}\u{1FAC3}",
            "AvAAAAAAAAAAAAAAAAAAAPAAAAAAAAAAAAAAAAAAAAAPSKSK6is9ngkX2+cSq85Th16oRTISAOfhStnixqZziKMDvB0QQzgFZdjLTPicCJaV8nDITO+QfaQ61+KbWQIOO2Yj",
        ),
        (
            "5c0c523f52a5b6fad39ed2403092df8cebc36318b39383bca6c00808626fab3a",
            "4b22aa260e4acb7021e32f38a6cdf4b673c6a277755bfce287e370c924dc936d",
            "3e2b52a63be47d34fe0a80e34e73d436d6963bc8f39827f327057a9986c20a45",
            "b635236c42db20f021bb8d1cdff5ca75dd1a0cc72ea742ad750f33010b24f73b",
            "表ポあA鷗ŒéＢ逍Üßªąñ丂㐀𠀀",
            "ArY1I2xC2yDwIbuNHN/1ynXdGgzHLqdCrXUPMwELJPc7s7JqlCMJBAIIjfkpHReBPXeoMCyuClwgbT419jUWU1PwaNl4FEQYKCDKVJz+97Mp3K+Q2YGa77B6gpxB/lr1QgoqpDf7wDVrDmOqGoiPjWDqy8KzLueKDcm9BVP8xeTJIxs=",
        ),
    ];
    for (sec1, sec2, conv, nonce, plain, payload) in vectors {
        let (a, b) = (sk(sec1), sk(sec2));
        let pb: [u8; 32] = b.verifying_key().to_bytes().into();
        let pa: [u8; 32] = a.verifying_key().to_bytes().into();
        let c = nip44::conversation_key(&a, &pb).expect("conv");
        assert_eq!(hex::encode(c), conv);
        assert_eq!(nip44::conversation_key(&b, &pa), Some(c));
        assert_eq!(nip44::encrypt(plain, &c, &h32(nonce)).as_deref(), Some(payload));
        assert_eq!(nip44::decrypt(payload, &c).as_deref(), Some(plain));
    }
    let c = h32("ca2527a037347b91bea0c8a30fc8d9600ffd81ec00038671e3a0f0cb0fc9f642");
    assert!(nip44::decrypt("#Atqupco0WyaOW2IGDKcshwxI9xO8HgD/P8Ddt46CbxDbrhdG8VmJdU0MIDf06CUvEvdnr1cp1fiMtlM/GrE92xAc1K5odTpCzUB+mjXgbaqtntBUbTToSUoT0ovrlPwzGjyp", &c).is_none());
    let c = h32("cff7bd6a3e29a450fd27f6c125d5edeb0987c475fd1e8d97591e0d4d8a89763c");
    let bad_mac = "Agn/l3ULCEAS4V7LhGFM6IGA17jsDUaFCKhrbXDANholyySBfeh+EN8wNB9gaLlg4j6wdBYh+3oK+mnxWu3NKRbSvQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
    assert!(nip44::decrypt(bad_mac, &c).is_none(), "invalid MAC");
    assert!(nip44::encrypt("", &c, &[0u8; 32]).is_none());
}

/// Unwrap a NIP-59 gift wrap for `recipient`, checking every signature.
fn unwrap_gift(wrap: &Value, recipient: &SigningKey, sender: &[u8; 32]) -> Value {
    assert_eq!(wrap["kind"], 1059);
    verify_event(wrap);
    let wpk = h32(wrap["pubkey"].as_str().expect("pubkey"));
    assert_ne!(&wpk, sender, "wrapper must be a throwaway key");
    let conv = nip44::conversation_key(recipient, &wpk).expect("conv");
    let seal: Value = serde_json::from_str(&nip44::decrypt(wrap["content"].as_str().expect("c"), &conv).expect("seal"))
        .expect("seal json");
    assert_eq!(seal["kind"], 13);
    assert_eq!(seal["pubkey"], hex::encode(sender));
    assert_eq!(seal["tags"], json!([]));
    verify_event(&seal);
    let conv = nip44::conversation_key(recipient, sender).expect("conv");
    let rumor: Value =
        serde_json::from_str(&nip44::decrypt(seal["content"].as_str().expect("c"), &conv).expect("rumor"))
            .expect("rumor json");
    assert!(rumor.get("sig").is_none(), "rumors are unsigned");
    rumor
}

#[tokio::test]
async fn nostr_nip17_gift_wraps_to_inbox_relays() {
    let recipient = sk("4b22aa260e4acb7021e32f38a6cdf4b673c6a277755bfce287e370c924dc936d");
    let rpk: [u8; 32] = recipient.verifying_key().to_bytes().into();
    let sender = sk(NSEC_HEX);
    let spk: [u8; 32] = sender.verifying_key().to_bytes().into();
    let lookup = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let inbox = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let (lport, iport) = (lookup.local_addr().expect("a").port(), inbox.local_addr().expect("a").port());
    let list = nip44::sign_event(
        &recipient,
        10050,
        "",
        json!([["relay", format!("ws://127.0.0.1:{iport}")], ["relay", "wss://"]]),
        1_700_000_000,
    )
    .expect("10050");
    let lookup_srv = tokio::spawn(async move {
        // First the recipient's relay list, then ours (none listed).
        for (author, reply) in [(hex::encode(rpk), Some(list)), (hex::encode(spk), None)] {
            let mut s = accept_ws(&lookup).await;
            let req = next(read_frame(&mut s).await.1);
            assert_eq!(req[0], "REQ");
            assert_eq!(req[2], json!({"kinds": [10050], "authors": [author], "limit": 1}));
            if let Some(ev) = reply {
                write_text(&mut s, json!(["EVENT", req[1], ev])).await;
            } else {
                write_text(&mut s, json!(["EOSE", req[1]])).await;
            }
            assert_eq!(next(read_frame(&mut s).await.1)[0], "CLOSE");
        }
    });
    let inbox_srv = tokio::spawn(async move {
        let mut s = accept_ws(&inbox).await;
        let wrap = next(read_frame(&mut s).await.1)[1].clone();
        write_text(&mut s, json!(["OK", wrap["id"], true, ""])).await;
        wrap
    });
    let mut n = nostr::Nostr::from_url(&format!("nostr://{NSEC}/{}?relay=ws://127.0.0.1:{lport}", hex::encode(rpk)))
        .expect("parse");
    n.insecure_inbox = true;
    let o = n.send(&Transport::for_tests(), &msg()).await;
    let wrap = inbox_srv.await.expect("inbox");
    lookup_srv.await.expect("lookup");
    assert!(matches!(&o, Outcome::Accepted { provider_id: Some(id) } if *id == wrap["id"]), "{o:?}");
    assert_eq!(wrap["tags"], json!([["p", hex::encode(rpk)]]));
    let rumor = unwrap_gift(&wrap, &recipient, &spk);
    assert_eq!(rumor["kind"], 14);
    assert_eq!(rumor["tags"], json!([["p", hex::encode(rpk)]]));
    assert!(rumor["content"].as_str().expect("content").contains("Download complete"));

    // Without the test override, a private inbox relay is refused.
    let lookup = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let lport = lookup.local_addr().expect("a").port();
    let list = nip44::sign_event(&recipient, 10050, "", json!([["relay", "wss://127.0.0.1:1"]]), 1).expect("10050");
    let srv = tokio::spawn(async move {
        let mut s = accept_ws(&lookup).await;
        let req = next(read_frame(&mut s).await.1);
        write_text(&mut s, json!(["EVENT", req[1], list])).await;
    });
    let n = nostr::Nostr::from_url(&format!("nostr://{NSEC}/{}?relay=ws://127.0.0.1:{lport}", hex::encode(rpk)))
        .expect("parse");
    let o = n.send(&Transport::for_tests(), &msg()).await;
    srv.await.expect("srv");
    assert!(matches!(&o, Outcome::Rejected { reason } if reason.contains("private")), "{o:?}");
}
