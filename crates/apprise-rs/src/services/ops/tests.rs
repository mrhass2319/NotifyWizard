//! Ops batch tests: parsing, redaction and wiremock contracts.

use ::url::Url;
use serde_json::json;
use wiremock::matchers::{any, body_partial_json, body_string_contains, header, method, path, query_param};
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

const NM_KEY: &str = "nextmsg_live_0123456789abcdef0123456789abcdef0123456789abcdef";
const UUID: &str = "0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0";
const TRIGV: &str = "trgv_abcd1234_abcdefghijABCDEFGHIJ0123456789xy";
const K32: &str = "abcdef0123456789SECRET0123456789";

/// (valid URL, expected id, secrets hidden by `redacted_url`, invalid URL)
fn cases() -> Vec<(String, &'static str, Vec<&'static str>, &'static str)> {
    vec![
        (format!("spike://{K32}"), "spike", vec![K32], "spike://short"),
        (
            "signl4://S4SECRETteam?action=map&service=sonarr".into(),
            "signl4",
            vec!["S4SECRETteam"],
            "signl4://S4SECRET?action=bogus",
        ),
        ("selfping://SELFPINGsecret12345678".into(), "selfping", vec!["SELFPINGsecret12345678"], "selfping://short"),
        ("callmemcp://(555)%20123-4567".into(), "callmemcp", vec!["5551234567"], "callmemcp://0551234567"),
        (
            "pingaling://ping.example.com/in/PINGsecret0123456789abcd".into(),
            "pingaling",
            vec!["PINGsecret0123456789abcd"],
            "pingaling://ping.example.com/a/b",
        ),
        (format!("lfg://{K32}"), "lfgalarm", vec![K32], "lfg://bad-token"),
        (
            "flowtriqs://FTsecretKEY@ft.example.com/hooks/in".into(),
            "flowtriq",
            vec!["FTsecretKEY"],
            "flowtriqs://FTsecretKEY@ft.example.com",
        ),
        (
            "signalgrid://SGsecretKEY/ops/?to=dev&critical=yes".into(),
            "signalgrid",
            vec!["SGsecretKEY"],
            "signalgrid://SGsecretKEY",
        ),
        (
            "dapnet://DL1ABC:DapPassSECRET@DF1XYZ-10/DB0ABC?priority=emergency&batch=yes".into(),
            "dapnet",
            vec!["DapPassSECRET"],
            "dapnet://DL1ABC:pw@notacallsign!",
        ),
        (
            "ifttt://IFTTTsecretID@alarm/backup?+value4=x&-value3".into(),
            "ifttt",
            vec!["IFTTTsecretID"],
            "ifttt://IFTTTsecretID",
        ),
        (
            "nowlark://nlk_SECRETabcdefghij0123456789/sonarr?priority=high".into(),
            "nowlark",
            vec!["nlk_SECRETabcdefghij0123456789"],
            "nowlark://badkey",
        ),
        (format!("nextmsg://{NM_KEY}/ops"), "nextmsg", vec![NM_KEY], "nextmsg://nextmsg_live_short"),
        (
            "lauther://lpt_SECRET123?priority=high&sound=bell".into(),
            "lauther",
            vec!["lpt_SECRET123"],
            "lauther://lpt_x?priority=9",
        ),
        (
            "amonit://AMsecretTOK@myteam?priority=2&alias=disk".into(),
            "amonit",
            vec!["AMsecretTOK"],
            "amonit://AMtok@-bad-",
        ),
        (
            "xmatters://XMsecretKEY@acme/int-1/ops-team?recipients=bob".into(),
            "xmatters",
            vec!["XMsecretKEY"],
            "xmatters://key@acme",
        ),
        (
            "xmatters://bob:XMpassSECRET@acme.xmatters.com/int-1".into(),
            "xmatters",
            vec!["XMpassSECRET"],
            "xmatters://bob@acme/-bad",
        ),
        (
            "taskade://TaskadeSECRETtoken/proj1/proj2".into(),
            "taskade",
            vec!["TaskadeSECRETtoken"],
            "taskade://TaskadeSECRETtoken",
        ),
        (
            format!("goalerts://goalert.example.com/sub/{UUID}?action=close&+env=prod"),
            "goalert",
            vec![UUID],
            "goalerts://goalert.example.com/not-a-key",
        ),
        (
            format!("teampager://0123456789/tpwh_SECRET123/{UUID}?action=trigger"),
            "teampager",
            vec!["tpwh_SECRET123"],
            "teampager://0123456789/notasecret",
        ),
        (
            "incidentio://01ABCDEF/IncTokenSecret1?action=trigger&+env=prod".into(),
            "incidentio",
            vec!["IncTokenSecret1"],
            "incidentio://bad-source!/tok",
        ),
        (
            "ilert://IlertKeySecret1?priority=low&+team=ops".into(),
            "ilert",
            vec!["IlertKeySecret1"],
            "ilert://IlertKey?priority=urgent",
        ),
        (
            "squadcast://SquadKeySecret1?region=eu&priority=2&+env=prod".into(),
            "squadcast",
            vec!["SquadKeySecret1"],
            "squadcast://SquadKey?region=asia",
        ),
        (
            "pagertree://int_Secret12345?urgency=high&tags=a,b&+X-Token=HdrSecret1&:extra=1".into(),
            "pagertree",
            vec!["int_Secret12345", "HdrSecret1"],
            "pagertree://notint_12345",
        ),
        (
            "betterstack://BsTokenSecret1/ops@example.com/TeamA?alert=sms,call&team_wait=5".into(),
            "betterstack",
            vec!["BsTokenSecret1"],
            "betterstack://tok?alert=pigeon",
        ),
        (
            "firehydrant://FhTokenSecret1?priority=high&tags=a,b&+svc=api".into(),
            "firehydrant",
            vec!["FhTokenSecret1"],
            "firehydrant://bad!token",
        ),
        (
            "victorops://route1@SplunkKeySecret1/my/entity?:failure=warning".into(),
            "splunk",
            vec!["SplunkKeySecret1"],
            "splunk://route1@key?:info=bogus",
        ),
        (
            "opsimates://OpsiTokenSecret1@opsi.example.com/base?severity=warn&+env=prod".into(),
            "opsimate",
            vec!["OpsiTokenSecret1"],
            "opsimates://tok@opsi.example.com?severity=extreme",
        ),
        (
            format!("trigv://{TRIGV}/alerts/ops?urgency=time_sensitive"),
            "trigv",
            vec![&TRIGV[14..]],
            "trigv://trgv_short/alerts",
        ),
        (
            "dot://DotKeySecret1@DEV123/?signature=arr&dither_type=ordered".into(),
            "dot",
            vec!["DotKeySecret1"],
            "dot://key@DEV123/?mode=image",
        ),
        (
            "github://ghp_GhTokenSecret1@octo/repo/pull/12".into(),
            "github",
            vec!["ghp_GhTokenSecret1"],
            "github://tok@octo/repo/pull",
        ),
        (
            format!("jira://joe@JiraKeySecret1/%23ops/*{UUID}?priority=high&:info=new&+env=prod"),
            "jira",
            vec!["JiraKeySecret1"],
            "jira://key?region=asia",
        ),
        (
            "opsgenie://GenieKeySecret1/@joe?region=eu&batch=yes".into(),
            "opsgenie",
            vec!["GenieKeySecret1"],
            "opsgenie://key?:panic=new",
        ),
        (
            "vikunjas://VikTokenSecret1@vik.example.com/%23Inbox/42?labels=arr&due=2h&remind=30m".into(),
            "vikunja",
            vec!["VikTokenSecret1"],
            "vikunja://VikTokenSecret1@vik.example.com/",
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
        assert!(parse(bad).is_err(), "{bad} should be rejected");
    }
}

/// Placeholder values for `example` URLs; per-service overrides first.
fn placeholder(id: &str, name: &str) -> String {
    let special = match (id, name) {
        ("lfgalarm", "token") => Some(K32),
        ("pingaling", "token") => Some("abcdefghijklmnop01234567"),
        ("nextmsg", "apikey") => Some(NM_KEY),
        ("nowlark", "apikey") => Some("nlk_abcdefghij0123456789xyz"),
        ("lauther", "token") => Some("lpt_abc123"),
        ("dapnet", "callsign") => Some("DL1ABC"),
        ("goalert", "integration_key") => Some(UUID),
        ("teampager", "org_id") => Some("0123456789"),
        ("teampager", "secret") => Some("tpwh_abc123"),
        ("taskade", "token") => Some("TaskadeToken1"),
        ("incidentio", "source") => Some("01ABCDEF"),
        ("pagertree", "integration") => Some("int_abc12345"),
        ("trigv", "api_key") => Some(TRIGV),
        _ => None,
    };
    if let Some(v) = special {
        return v.into();
    }
    match name {
        "integration_key" => K32.into(),
        "apikey" => "abcdefghij0123456789AB".into(),
        "number" => "5551234567".into(),
        "host" => "example.com".into(),
        "path" => "hooks".into(),
        _ => format!("{}Value1", name.replace('_', "")),
    }
}

#[test]
fn examples_parse() {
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

#[test]
fn native_urls() {
    let n = parse(&format!("https://api.spike.sh/v1/alerts/{K32}")).expect("spike native");
    assert_eq!(n.service().id, "spike");
    let n = parse(&format!("https://api.lfg.gm/horn/{K32}")).expect("lfg native");
    assert_eq!(n.service().id, "lfgalarm");
    for (u, id) in [
        ("https://maker.ifttt.com/use/HookId123/evt1/evt2", "ifttt"),
        (&format!("https://api.nextmsg.app/p/{NM_KEY}"), "nextmsg"),
        ("https://team1.amonit.dev/api/v1/integrations/TOK123/events", "amonit"),
        ("https://acme.xmatters.com/api/integration/1/functions/abc-123/triggers?apiKey=k1", "xmatters"),
        ("https://api.incident.io/v2/alert_events/http/01ABCDEF?token=tok1", "incidentio"),
        ("https://api.eu.squadcast.com/v2/incidents/api/SquadKey1", "squadcast"),
        ("https://signals.firehydrant.com/v1/process/FhTok.1=", "firehydrant"),
        ("https://alert.victorops.com/integrations/generic/20131114/alert/key-1/route1/ent", "splunk"),
    ] {
        assert_eq!(parse(u).unwrap_or_else(|e| panic!("{u}: {e}")).service().id, id);
    }
}

async fn accepted(n: Box<dyn Notifier>, server: &MockServer) {
    let o = n.send(&Transport::for_tests(), &msg()).await;
    assert!(matches!(o, Outcome::Accepted { .. }), "{o:?}");
    server.verify().await;
}

#[tokio::test]
async fn error_mapping() {
    let server = MockServer::start().await;
    Mock::given(any()).respond_with(ResponseTemplate::new(401).set_body_string("nope")).mount(&server).await;
    let mut n = spike::Spike::from_url(&format!("spike://{K32}")).expect("parse");
    n.base = base(&server, "/v1/alerts/");
    let o = n.send(&Transport::for_tests(), &msg()).await;
    assert!(matches!(o, Outcome::Rejected { .. }), "{o:?}");
    let server = MockServer::start().await;
    Mock::given(any()).respond_with(ResponseTemplate::new(503)).mount(&server).await;
    n.base = base(&server, "/v1/alerts/");
    let o = n.send(&Transport::for_tests(), &msg()).await;
    assert!(matches!(o, Outcome::Transient { .. }), "{o:?}");
}

#[tokio::test]
async fn spike_contract() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path(format!("/v1/alerts/{K32}")))
        .and(body_partial_json(json!({ "message": "Download complete", "description": "Movie imported" })))
        .respond_with(ResponseTemplate::new(200))
        .expect(1)
        .mount(&server)
        .await;
    let mut n = spike::Spike::from_url(&format!("spike://{K32}")).expect("parse");
    n.base = base(&server, "/v1/alerts/");
    accepted(Box::new(n), &server).await;
}

#[tokio::test]
async fn signl4_contract() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/webhook/TeamSecret/"))
        .and(header("content-type", "application/json"))
        .and(body_partial_json(json!({
            "title": "Download complete",
            "X-S4-Service": "sonarr",
            "X-S4-Status": "resolved",
        })))
        .respond_with(ResponseTemplate::new(201))
        .expect(1)
        .mount(&server)
        .await;
    let mut n = signl4::Signl4::from_url("signl4://TeamSecret?action=resolve&service=sonarr").expect("parse");
    n.base = base(&server, "/webhook/");
    accepted(Box::new(n), &server).await;
}

#[tokio::test]
async fn selfping_contract() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/api/sms"))
        .and(header("authorization", "Bearer abcdefghij0123456789AB"))
        .and(body_partial_json(json!({ "message": "Download complete\r\nMovie imported" })))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "remaining": 3 })))
        .expect(1)
        .mount(&server)
        .await;
    let mut n = selfping::SelfPing::from_url("selfping://abcdefghij0123456789AB").expect("parse");
    n.base = base(&server, "/api/sms");
    accepted(Box::new(n), &server).await;
}

#[tokio::test]
async fn callmemcp_contract() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/text"))
        .and(body_partial_json(json!({ "to": "5551234567", "from": "NotifyWizard" })))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "delivered": true })))
        .expect(1)
        .mount(&server)
        .await;
    let mut n = callmemcp::CallMeMcp::from_url("callmemcp://?to=555-123-4567").expect("parse");
    n.base = base(&server, "/text");
    accepted(Box::new(n), &server).await;

    let server = MockServer::start().await;
    Mock::given(any())
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "delivered": false, "notice": "quiet hours" })))
        .mount(&server)
        .await;
    let mut n = callmemcp::CallMeMcp::from_url("callmemcp://5551234567").expect("parse");
    n.base = base(&server, "/text");
    let o = n.send(&Transport::for_tests(), &msg()).await;
    assert_eq!(o, Outcome::Rejected { reason: "quiet hours".into() });
}

#[tokio::test]
async fn pingaling_contract() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/in/abcdefghijklmnop01234567"))
        .and(body_partial_json(json!({ "title": "Download complete", "type": "failure" })))
        .respond_with(ResponseTemplate::new(204))
        .expect(1)
        .mount(&server)
        .await;
    let mut n = pingaling::Pingaling::from_url("pingaling://example.com/abcdefghijklmnop01234567").expect("parse");
    n.base = base(&server, "/");
    accepted(Box::new(n), &server).await;
}

#[tokio::test]
async fn lfgalarm_contract() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path(format!("/horn/{K32}")))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "fired": true, "devices": 2 })))
        .expect(1)
        .mount(&server)
        .await;
    let mut n = lfgalarm::LfgAlarm::from_url(&format!("lfg://{K32}")).expect("parse");
    n.base = base(&server, "/horn/");
    accepted(Box::new(n), &server).await;
}

#[tokio::test]
async fn flowtriq_contract() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/hooks/in"))
        .and(header("x-api-key", "FTkey"))
        .and(body_partial_json(json!({ "title": "Download complete", "severity": "critical", "source": "apprise" })))
        .respond_with(ResponseTemplate::new(202))
        .expect(1)
        .mount(&server)
        .await;
    let addr = server.address();
    let n = flowtriq::Flowtriq::from_url(&format!("flowtriq://FTkey@{}:{}/hooks/in", addr.ip(), addr.port()))
        .expect("parse");
    accepted(Box::new(n), &server).await;
}

#[tokio::test]
async fn signalgrid_contract() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/v1/push"))
        .and(body_string_contains("client_key=SGkey"))
        .and(body_string_contains("type=CRIT"))
        .respond_with(ResponseTemplate::new(200))
        .expect(2)
        .mount(&server)
        .await;
    let mut n = signalgrid::Signalgrid::from_url("signalgrid://SGkey/ops/dev").expect("parse");
    n.base = base(&server, "/v1/push");
    accepted(Box::new(n), &server).await;
}

#[tokio::test]
async fn dapnet_contract() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/api/calls"))
        .and(header("authorization", "Basic REwxQUJDOnB3"))
        .and(body_partial_json(json!({
            "callSignNames": ["DF1XYZ", "DB0ABC"],
            "transmitterGroupNames": ["dl-all"],
            "emergency": false,
        })))
        .respond_with(ResponseTemplate::new(201))
        .expect(1)
        .mount(&server)
        .await;
    let mut n = dapnet::Dapnet::from_url("dapnet://DL1ABC:pw@DF1XYZ-10/db0abc?batch=yes").expect("parse");
    n.base = base(&server, "/api/calls");
    accepted(Box::new(n), &server).await;
}

#[tokio::test]
async fn ifttt_contract() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/trigger/backup/with/key/HookId"))
        .and(body_partial_json(json!({ "value1": "Download complete", "value4": "x" })))
        .respond_with(ResponseTemplate::new(200))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(body_string_contains("value3")).respond_with(ResponseTemplate::new(400)).mount(&server).await;
    let mut n = ifttt::Ifttt::from_url("ifttt://HookId@backup?+value4=x&-value3").expect("parse");
    n.base = base(&server, "/");
    accepted(Box::new(n), &server).await;
}

#[tokio::test]
async fn nowlark_contract() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/v1/notify"))
        .and(header("authorization", "Bearer nlk_abcdefghij0123456789xyz"))
        .and(body_partial_json(json!({ "source": "sonarr", "priority": 2, "title": "Download complete" })))
        .respond_with(ResponseTemplate::new(200))
        .expect(1)
        .mount(&server)
        .await;
    let mut n =
        nowlark::Nowlark::from_url("nowlark://nlk_abcdefghij0123456789xyz/sonarr?priority=emergency").expect("parse");
    n.base = base(&server, "/v1/notify");
    accepted(Box::new(n), &server).await;
}

#[tokio::test]
async fn nextmsg_contract() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/v1/send"))
        .and(header("authorization", format!("Bearer {NM_KEY}").as_str()))
        .and(body_partial_json(json!({ "message": "**Download complete**\nMovie **imported**" })))
        .respond_with(ResponseTemplate::new(200))
        .expect(2)
        .mount(&server)
        .await;
    let mut n = nextmsg::NextMsg::from_url(&format!("nextmsg://{NM_KEY}/ops?to=dev")).expect("parse");
    n.base = base(&server, "/v1/send");
    accepted(Box::new(n), &server).await;
}

#[tokio::test]
async fn lauther_contract() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/v1/push"))
        .and(header("authorization", "Bearer lpt_abc123"))
        .and(body_partial_json(json!({ "priority": 1, "sound": "bell", "tag": "media", "url": "https://x.example" })))
        .respond_with(ResponseTemplate::new(200))
        .expect(1)
        .mount(&server)
        .await;
    let mut n =
        lauther::Lauther::from_url("lauther://lpt_abc123?priority=high&sound=bell&group=media&click=https://x.example")
            .expect("parse");
    n.base = base(&server, "/v1/push");
    accepted(Box::new(n), &server).await;
}

#[tokio::test]
async fn amonit_contract() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/api/v1/integrations/events"))
        .and(header("authorization", "Bearer TOK123"))
        .and(body_partial_json(json!({
            "action": "trigger",
            "priority": "P2",
            "alias": "disk",
            "message": "Download complete\r\nMovie imported",
        })))
        .respond_with(ResponseTemplate::new(202))
        .expect(1)
        .mount(&server)
        .await;
    let mut n = amonit::Amonit::from_url("amonit://TOK123@team1?priority=2&alias=disk").expect("parse");
    n.base = base(&server, "/api/v1/integrations/events");
    accepted(Box::new(n), &server).await;
}

#[tokio::test]
async fn xmatters_contract() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/api/integration/1/functions/int-1/triggers"))
        .and(query_param("apiKey", "XMkey"))
        .and(body_partial_json(json!({ "summary": "Download complete", "recipients": "ops,bob" })))
        .respond_with(ResponseTemplate::new(202))
        .expect(1)
        .mount(&server)
        .await;
    let mut n = xmatters::XMatters::from_url("xmatters://XMkey@acme/int-1/ops?to=bob").expect("parse");
    n.base = base(&server, "/");
    accepted(Box::new(n), &server).await;
}

#[tokio::test]
async fn taskade_contract() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/api/v1/projects/proj1/tasks/"))
        .and(header("authorization", "Bearer TaskadeToken1"))
        .and(body_partial_json(json!({ "tasks": [{ "contentType": "text/plain", "content": "Download complete" }] })))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "ok": true, "item": [{ "id": "t-42" }] })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("PUT"))
        .and(path("/api/v1/projects/proj1/tasks/t-42/note"))
        .and(body_partial_json(json!({ "type": "text/markdown", "value": "Movie **imported**" })))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "ok": true })))
        .expect(1)
        .mount(&server)
        .await;
    let mut n = taskade::Taskade::from_url("taskade://TaskadeToken1/proj1").expect("parse");
    n.base = base(&server, "/api/v1/");
    accepted(Box::new(n), &server).await;
}

#[tokio::test]
async fn goalert_contract() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/sub/api/v2/generic/incoming"))
        .and(header("authorization", format!("Bearer {UUID}").as_str()))
        .and(body_partial_json(json!({
            "summary": "Download complete",
            "details": "Movie **imported**",
            "action": "close",
            "meta": { "env": "prod" },
        })))
        .respond_with(ResponseTemplate::new(204))
        .expect(1)
        .mount(&server)
        .await;
    let addr = server.address();
    let n = goalert::GoAlert::from_url(&format!(
        "goalert://{}:{}/sub/{UUID}?action=close&+env=prod",
        addr.ip(),
        addr.port()
    ))
    .expect("parse");
    accepted(Box::new(n), &server).await;
}

#[tokio::test]
async fn teampager_contract() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/webhooks/0123456789"))
        .and(query_param("scheduleId", UUID))
        .and(header("x-webhook-key", "tpwh_abc123"))
        .and(body_partial_json(json!({ "summary": "Download complete", "status": "firing" })))
        .respond_with(ResponseTemplate::new(200))
        .expect(1)
        .mount(&server)
        .await;
    let mut n = teampager::TeamPager::from_url(&format!("teampager://0123456789/tpwh_abc123/{UUID}")).expect("parse");
    n.base = base(&server, "/webhooks/");
    accepted(Box::new(n), &server).await;
}

#[tokio::test]
async fn incidentio_contract() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/v2/alert_events/http/01ABCDEF"))
        .and(header("authorization", "Bearer IncTok1"))
        .and(body_partial_json(json!({
            "title": "Download complete",
            "status": "firing",
            "deduplication_key": "fixed1",
            "metadata": { "env": "prod" },
        })))
        .respond_with(ResponseTemplate::new(202).set_body_json(json!({ "deduplication_key": "fixed1" })))
        .expect(1)
        .mount(&server)
        .await;
    let mut n =
        incidentio::IncidentIo::from_url("incidentio://01ABCDEF/IncTok1?dedup=fixed1&+env=prod").expect("parse");
    n.base = base(&server, "/v2/alert_events/http/");
    accepted(Box::new(n), &server).await;
}

#[tokio::test]
async fn ilert_contract() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/api/events"))
        .and(body_partial_json(json!({
            "integrationKey": "IlertKey1",
            "eventType": "ALERT",
            "summary": "Download complete",
            "priority": "LOW",
            "labels": { "team": "ops" },
        })))
        .respond_with(ResponseTemplate::new(202))
        .expect(1)
        .mount(&server)
        .await;
    let mut n = ilert::ILert::from_url("ilert://IlertKey1?priority=low&+team=ops").expect("parse");
    n.base = base(&server, "/api/events");
    accepted(Box::new(n), &server).await;
}

#[tokio::test]
async fn squadcast_contract() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/v2/incidents/api/SquadKey1"))
        .and(body_partial_json(json!({
            "message": "Download complete",
            "description": "Movie **imported**",
            "status": "trigger",
            "priority": "P2",
            "tags": { "env": "prod" },
        })))
        .respond_with(ResponseTemplate::new(202))
        .expect(1)
        .mount(&server)
        .await;
    let mut n = squadcast::Squadcast::from_url("squadcast://SquadKey1?priority=2&+env=prod").expect("parse");
    n.base = base(&server, "/v2/incidents/api/");
    accepted(Box::new(n), &server).await;
}

#[tokio::test]
async fn pagertree_contract() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/integration/int_abc12345"))
        .and(header("x-token", "hdr1"))
        .and(body_partial_json(json!({
            "event_type": "create",
            "title": "Download complete",
            "urgency": "high",
            "tags": ["a", "b"],
            "meta": { "m": "1" },
            "extra": "1",
        })))
        .respond_with(ResponseTemplate::new(200))
        .expect(1)
        .mount(&server)
        .await;
    let mut n =
        pagertree::PagerTree::from_url("pagertree://int_abc12345?urgency=high&tags=a,b&+X-Token=hdr1&:extra=1&-m=1")
            .expect("parse");
    n.base = base(&server, "/integration/");
    accepted(Box::new(n), &server).await;
}

#[tokio::test]
async fn betterstack_contract() {
    let server = MockServer::start().await;
    for team in ["TeamA", "TeamB"] {
        Mock::given(method("POST"))
            .and(path("/api/v3/incidents"))
            .and(header("authorization", "Bearer bsTok1"))
            .and(body_partial_json(json!({
                "summary": "Download complete",
                "name": "Download complete",
                "requester_email": "ops@example.com",
                "team_name": team,
                "sms": true,
                "call": false,
            })))
            .respond_with(ResponseTemplate::new(201))
            .expect(1)
            .mount(&server)
            .await;
    }
    let mut n = betterstack::BetterStack::from_url("betterstack://bsTok1/ops@example.com/TeamA/TeamB?alert=sms")
        .expect("parse");
    n.base = base(&server, "/api/v3/incidents");
    accepted(Box::new(n), &server).await;
}

#[tokio::test]
async fn betterstack_logs_contract() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/"))
        .and(header("authorization", "Bearer srcTok1"))
        .and(body_partial_json(json!({ "level": "error", "title": "Download complete" })))
        .respond_with(ResponseTemplate::new(202))
        .expect(1)
        .mount(&server)
        .await;
    let addr = server.address();
    let n = betterstack::BetterStack::from_url(&format!("betterstack://srcTok1@{}:{}", addr.ip(), addr.port()))
        .expect("parse");
    let mut n = n;
    n.base = base(&server, "/");
    accepted(Box::new(n), &server).await;
}

#[tokio::test]
async fn firehydrant_contract() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/v1/process/fhTok1"))
        .and(body_partial_json(json!({
            "summary": "Download complete",
            "level": "ERROR",
            "status": "OPEN",
            "annotations": { "signals.firehydrant.com/notification-priority": "HIGH", "svc": "api" },
            "tags": ["a", "b"],
        })))
        .respond_with(ResponseTemplate::new(202))
        .expect(1)
        .mount(&server)
        .await;
    let mut n =
        firehydrant::FireHydrant::from_url("firehydrant://fhTok1?priority=high&tags=a,b&+svc=api").expect("parse");
    n.base = base(&server, "/v1/process/");
    accepted(Box::new(n), &server).await;
}

#[tokio::test]
async fn splunk_contract() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/alert/key1/route1"))
        .and(body_partial_json(json!({
            "entity_id": "my/entity",
            "message_type": "WARNING",
            "entity_display_name": "Download complete",
        })))
        .respond_with(ResponseTemplate::new(200))
        .expect(1)
        .mount(&server)
        .await;
    let mut n = splunk::Splunk::from_url("splunk://route1@key1/my/entity?:failure=warning").expect("parse");
    n.base = base(&server, "/alert/");
    accepted(Box::new(n), &server).await;
}

#[tokio::test]
async fn opsimate_contract() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/base/api/v1/alerts/custom"))
        .and(header("x-api-token", "opsiTok1"))
        .and(body_partial_json(json!({
            "alertName": "Download complete",
            "status": "firing",
            "severity": "critical",
            "tags": { "source": "apprise", "env": "prod" },
        })))
        .respond_with(ResponseTemplate::new(201))
        .expect(1)
        .mount(&server)
        .await;
    let addr = server.address();
    let n = opsimate::OpsiMate::from_url(&format!("opsimate://opsiTok1@{}:{}/base?+env=prod", addr.ip(), addr.port()))
        .expect("parse");
    accepted(Box::new(n), &server).await;
}

#[tokio::test]
async fn trigv_contract() {
    let server = MockServer::start().await;
    for ch in ["alerts", "general"] {
        Mock::given(method("POST"))
            .and(path("/v1/events"))
            .and(header("authorization", format!("Bearer {TRIGV}").as_str()))
            .and(body_partial_json(json!({
                "channel": ch,
                "title": "Download complete",
                "level": "error",
                "delivery_urgency": "time_sensitive",
            })))
            .respond_with(ResponseTemplate::new(202))
            .expect(1)
            .mount(&server)
            .await;
    }
    let mut n = trigv::Trigv::from_url(&format!("trigv://{TRIGV}/alerts/general")).expect("parse");
    n.base = base(&server, "/v1/events");
    accepted(Box::new(n), &server).await;
}

#[tokio::test]
async fn dot_contract() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/device/DEV1/text"))
        .and(header("authorization", "Bearer dotKey1"))
        .and(body_partial_json(json!({ "title": "Download complete", "refreshNow": true, "signature": "arr" })))
        .respond_with(ResponseTemplate::new(200))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/device/DEV1/image"))
        .and(body_partial_json(json!({ "image": "aGk=", "ditherType": "ORDERED" })))
        .respond_with(ResponseTemplate::new(200))
        .expect(1)
        .mount(&server)
        .await;
    let mut n =
        dot::Dot::from_url("dot://dotKey1@DEV1/?signature=arr&image=aGk%3D&dither_type=ordered").expect("parse");
    n.base = base(&server, "/device/");
    accepted(Box::new(n), &server).await;
}

#[tokio::test]
async fn github_issue_contract() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/repos/octo/repo/issues"))
        .and(header("authorization", "Bearer ghTok1"))
        .and(header("x-github-api-version", "2022-11-28"))
        .and(body_partial_json(
            json!({ "title": "Download complete", "body": "Movie **imported**", "labels": ["arr"] }),
        ))
        .respond_with(ResponseTemplate::new(201).set_body_json(json!({ "id": 7 })))
        .expect(1)
        .mount(&server)
        .await;
    let mut n = github::GitHub::from_url("github://ghTok1@octo/repo?labels=arr").expect("parse");
    n.base = base(&server, "/");
    accepted(Box::new(n), &server).await;
}

#[tokio::test]
async fn github_discussion_contract() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/graphql"))
        .and(body_string_contains("discussionCategories"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "data": { "repository": {
            "id": "R1",
            "discussionCategories": { "nodes": [{ "id": "C1", "name": "Alerts", "slug": "alerts" }] },
        } } })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/graphql"))
        .and(body_partial_json(
            json!({ "variables": { "repo": "R1", "category": "C1", "title": "Download complete" } }),
        ))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(json!({ "data": { "createDiscussion": { "discussion": { "number": 3 } } } })),
        )
        .expect(1)
        .mount(&server)
        .await;
    let mut n = github::GitHub::from_url("github://ghTok1@octo/repo/discussions?category=alerts").expect("parse");
    n.base = base(&server, "/");
    accepted(Box::new(n), &server).await;
}

#[tokio::test]
async fn opsgenie_contract() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/v2/alerts"))
        .and(header("authorization", "GenieKey gKey1"))
        .and(body_partial_json(json!({
            "message": "Download complete",
            "priority": "P2",
            "alias": "a1",
            "responders": [{ "type": "team", "name": "ops" }],
            "details": { "type": "failure" },
        })))
        .respond_with(ResponseTemplate::new(202).set_body_json(json!({ "requestId": "r1" })))
        .expect(1)
        .mount(&server)
        .await;
    let mut n = opsgenie::Opsgenie::from_url("opsgenie://gKey1/%23ops?priority=high&alias=a1").expect("parse");
    n.0.base = base(&server, "/v2/alerts");
    accepted(Box::new(n), &server).await;
}

#[tokio::test]
async fn jira_close_contract() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/v2/alerts/a1/close"))
        .and(query_param("identifierType", "alias"))
        .and(body_partial_json(json!({ "source": "NotifyWizard Notifications" })))
        .respond_with(ResponseTemplate::new(202))
        .expect(1)
        .mount(&server)
        .await;
    let mut n = jira::Jira::from_url("jira://jKey1?alias=a1&action=close").expect("parse");
    n.0.base = base(&server, "/v2/alerts");
    accepted(Box::new(n), &server).await;
}

#[tokio::test]
async fn vikunja_contract() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/api/v1/projects"))
        .and(query_param("s", "Inbox"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!([{ "id": 5, "title": "Inbox" }])))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/api/v1/labels"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!([{ "id": 9, "title": "arr" }])))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("PUT"))
        .and(path("/api/v1/projects/5/tasks"))
        .and(header("authorization", "Bearer vikToken1"))
        .and(body_partial_json(json!({ "title": "Download complete", "priority": 4, "hex_color": "A32037" })))
        .respond_with(ResponseTemplate::new(201).set_body_json(json!({ "id": 77 })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/api/v1/tasks/77/labels/bulk"))
        .and(body_partial_json(json!({ "labels": [{ "id": 9 }] })))
        .respond_with(ResponseTemplate::new(201))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("PUT"))
        .and(path("/api/v1/tasks/42/comments"))
        .and(body_string_contains("<strong>Download complete</strong>"))
        .respond_with(ResponseTemplate::new(201))
        .expect(1)
        .mount(&server)
        .await;
    let addr = server.address();
    let n = vikunja::Vikunja::from_url(&format!(
        "vikunja://vikToken1@{}:{}/%23Inbox/42?labels=arr",
        addr.ip(),
        addr.port()
    ))
    .expect("parse");
    accepted(Box::new(n), &server).await;
}
