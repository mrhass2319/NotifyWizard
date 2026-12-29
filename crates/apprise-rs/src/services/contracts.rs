//! Table-driven contract tests: every catalogued service has one entry that
//! (a) parses a representative URL and rejects a malformed one, (b) sends
//! through [`Transport::redirected`] to a local mock server and checks the
//! requested production URL, method, auth headers and payload (title/body
//! escaping and notify-type mapping), and (c) maps upstream 401/500 to
//! failures. Non-HTTP protocols are listed in [`NON_HTTP`] with the tests
//! that exercise them against local stubs.

use std::collections::HashSet;
use std::time::Duration;

use serde_json::Value;
use wiremock::matchers::{any, path_regex};
use wiremock::{Mock, MockServer, Request, ResponseTemplate};

use crate::{parse, services, BodyFormat, Message, NotifyType, Outcome, Transport};

const T: &str = "Alert \"1\" <&>";
const B: &str = "Line1 & <b>x</b>\nLine2 'q' ü";
/// Title and body merged the way SMS-like services do.
const TB: &str = "Alert \"1\" <&>\r\nLine1 & <b>x</b>\nLine2 'q' ü";
/// HTML-escaped forms.
const T_HTML: &str = "Alert &quot;1&quot; &lt;&amp;&gt;";

fn msg() -> Message {
    Message {
        title: T.into(),
        body: B.into(),
        format: BodyFormat::Text,
        notify_type: NotifyType::Failure,
        ..Default::default()
    }
}

enum Check {
    Header(&'static str, String),
    HeaderPrefix(&'static str, String),
    NoHeader(&'static str),
    Query(&'static str, String),
    Json(&'static str, Value),
    JsonContains(&'static str, &'static str),
    Form(&'static str, String),
    Body(String),
}

struct Call {
    method: &'static str,
    url: String,
    checks: Vec<Check>,
}

struct Case {
    id: &'static str,
    url: String,
    bad: String,
    calls: Vec<Call>,
    replies: Vec<(&'static str, u16, String)>,
    fallback: (u16, String),
}

fn case(id: &'static str, url: impl Into<String>, bad: impl Into<String>) -> Case {
    Case { id, url: url.into(), bad: bad.into(), calls: Vec::new(), replies: Vec::new(), fallback: (200, "{}".into()) }
}

impl Case {
    /// Expect a request `method url` (URL as the service requested it,
    /// without query; a trailing `*` matches any suffix); following checks
    /// apply to that request.
    fn call(mut self, method: &'static str, url: impl Into<String>) -> Self {
        self.calls.push(Call { method, url: url.into(), checks: Vec::new() });
        self
    }
    fn check(mut self, c: Check) -> Self {
        #[allow(clippy::expect_used)]
        self.calls.last_mut().expect("call() before checks").checks.push(c);
        self
    }
    fn header(self, k: &'static str, v: impl Into<String>) -> Self {
        self.check(Check::Header(k, v.into()))
    }
    fn header_prefix(self, k: &'static str, v: impl Into<String>) -> Self {
        self.check(Check::HeaderPrefix(k, v.into()))
    }
    fn no_header(self, k: &'static str) -> Self {
        self.check(Check::NoHeader(k))
    }
    fn bearer(self, tok: &str) -> Self {
        self.header("authorization", format!("Bearer {tok}"))
    }
    fn basic(self, user: &str, pass: &str) -> Self {
        use base64::Engine as _;
        let enc = base64::engine::general_purpose::STANDARD.encode(format!("{user}:{pass}"));
        self.header("authorization", format!("Basic {enc}"))
    }
    fn query(self, k: &'static str, v: impl Into<String>) -> Self {
        self.check(Check::Query(k, v.into()))
    }
    fn json(self, pointer: &'static str, v: impl Into<Value>) -> Self {
        self.check(Check::Json(pointer, v.into()))
    }
    fn json_contains(self, pointer: &'static str, needle: &'static str) -> Self {
        self.check(Check::JsonContains(pointer, needle))
    }
    fn form(self, k: &'static str, v: impl Into<String>) -> Self {
        self.check(Check::Form(k, v.into()))
    }
    fn body(self, needle: impl Into<String>) -> Self {
        self.check(Check::Body(needle.into()))
    }
    /// Success reply for requests whose path matches `re`.
    fn reply(mut self, re: &'static str, status: u16, body: impl Into<String>) -> Self {
        self.replies.push((re, status, body.into()));
        self
    }
    /// Success reply for all other requests (default `200 {}`).
    fn ok(mut self, status: u16, body: impl Into<String>) -> Self {
        self.fallback = (status, body.into());
        self
    }
}

struct Seen {
    method: String,
    url: ::url::Url,
    req: Request,
}

impl Seen {
    fn header(&self, k: &str) -> Option<String> {
        self.req.headers.get(k).and_then(|v| v.to_str().ok()).map(str::to_string)
    }
    fn json(&self) -> Value {
        serde_json::from_slice(&self.req.body).unwrap_or(Value::Null)
    }
    fn form(&self, k: &str) -> Option<String> {
        ::url::form_urlencoded::parse(&self.req.body).find(|(key, _)| key == k).map(|(_, v)| v.into_owned())
    }
    fn query(&self, k: &str) -> Option<String> {
        self.url.query_pairs().find(|(key, _)| key == k).map(|(_, v)| v.into_owned())
    }
}

fn verify(c: &Case, seen: &[Seen]) {
    let id = c.id;
    for call in &c.calls {
        let found = seen.iter().find(|s| {
            let mut u = s.url.clone();
            u.set_query(None);
            let matches = match call.url.strip_suffix('*') {
                Some(prefix) => u.as_str().starts_with(prefix),
                None => u.as_str() == call.url,
            };
            s.method == call.method && matches
        });
        let Some(s) = found else {
            let got: Vec<String> = seen.iter().map(|s| format!("{} {}", s.method, s.url)).collect();
            panic!("{id}: no request `{} {}`; got {got:#?}", call.method, call.url);
        };
        for check in &call.checks {
            match check {
                Check::Header(k, v) => assert_eq!(s.header(k).as_deref(), Some(v.as_str()), "{id}: header {k}"),
                Check::HeaderPrefix(k, v) => {
                    let h = s.header(k).unwrap_or_default();
                    assert!(h.starts_with(v.as_str()), "{id}: header {k} = `{h}` lacks prefix `{v}`");
                }
                Check::NoHeader(k) => assert_eq!(s.header(k), None, "{id}: unexpected header {k}"),
                Check::Query(k, v) => assert_eq!(s.query(k).as_deref(), Some(v.as_str()), "{id}: query {k}"),
                Check::Json(p, v) => {
                    let body = s.json();
                    assert_eq!(body.pointer(p), Some(v), "{id}: json {p} in {body}");
                }
                Check::JsonContains(p, n) => {
                    let body = s.json();
                    let v = body.pointer(p).and_then(Value::as_str).unwrap_or_default();
                    assert!(v.contains(n), "{id}: json {p} lacks `{n}` in {body}");
                }
                Check::Form(k, v) => assert_eq!(s.form(k).as_deref(), Some(v.as_str()), "{id}: form {k}"),
                Check::Body(n) => {
                    let body = String::from_utf8_lossy(&s.req.body);
                    assert!(body.contains(n.as_str()), "{id}: body lacks `{n}`: {body}");
                }
            }
        }
    }
}

async fn run(n: &dyn crate::Notifier, server: &MockServer) -> (Outcome, Vec<Seen>) {
    let t = Transport::redirected(server.address().port());
    let out = tokio::time::timeout(Duration::from_secs(10), n.send(&t, &msg()))
        .await
        .unwrap_or_else(|_| Outcome::Unknown { reason: "test timeout".into() });
    let reqs = server.received_requests().await.unwrap_or_default();
    let urls = t.requested();
    assert_eq!(reqs.len(), urls.len(), "{}: request/URL mismatch", n.service().id);
    let seen = reqs.into_iter().zip(urls).map(|(req, url)| Seen { method: req.method.to_string(), url, req }).collect();
    (out, seen)
}

async fn check_case(c: &Case) {
    let id = c.id;
    let n = parse(&c.url).unwrap_or_else(|e| panic!("{id}: `{}` rejected: {e}", c.url));
    assert_eq!(n.service().id, id, "{}", c.url);
    assert!(parse(&c.bad).is_err(), "{id}: `{}` should be rejected", c.bad);

    let server = MockServer::start().await;
    for (re, status, body) in &c.replies {
        Mock::given(path_regex(*re))
            .respond_with(ResponseTemplate::new(*status).set_body_string(body.clone()))
            .with_priority(1)
            .mount(&server)
            .await;
    }
    Mock::given(any())
        .respond_with(ResponseTemplate::new(c.fallback.0).set_body_string(c.fallback.1.clone()))
        .with_priority(10)
        .mount(&server)
        .await;
    let (out, seen) = run(n.as_ref(), &server).await;
    assert!(matches!(out, Outcome::Accepted { .. }), "{id}: expected accepted, got {out:?}");
    assert!(!c.calls.is_empty(), "{id}: no expected calls");
    verify(c, &seen);

    for (status, transient) in [(401u16, false), (500, true)] {
        let server = MockServer::start().await;
        Mock::given(any())
            .respond_with(ResponseTemplate::new(status).set_body_string(r#"{"error":"upstream"}"#))
            .mount(&server)
            .await;
        let (out, seen) = run(n.as_ref(), &server).await;
        assert!(!seen.is_empty(), "{id}: nothing sent for HTTP {status}");
        match (&out, transient) {
            (Outcome::Transient { .. }, true) | (Outcome::Rejected { .. }, false) => {}
            _ => panic!("{id}: HTTP {status} mapped to {out:?}"),
        }
    }
}

/// Services that do not speak HTTP(S) to their provider, with the tests that
/// cover them against local stubs.
const NON_HTTP: &[(&str, &str)] = &[
    ("email", "email::tests (parsing, MIME building, SMTP stubs: no STARTTLS -> Rejected without AUTH, 554)"),
    ("deltachat", "chat::tests parsing; sends through email::Email (email::tests)"),
    ("nostr", "social::tests::nostr_* (local websocket relay stub)"),
    ("amqp", "proto::tests::amqp_contract + upstream_refusals"),
    ("aprs", "proto::tests::aprs_contract + upstream_refusals"),
    ("growl", "proto::tests::growl_contract + rejection_mapping"),
    ("irc", "proto::tests::irc_contract + upstream_refusals"),
    ("mqtt", "proto::tests::mqtt_contract_qos1 + rejection_mapping"),
    ("rsyslog", "proto::tests::rsyslog_contract (UDP: no upstream error channel)"),
    ("smpp", "proto::tests::smpp_contract + upstream_refusals"),
    ("xmpp", "proto::tests::xmpp_contract + xmpp_requires_starttls_offer + upstream_refusals"),
];

#[test]
fn every_service_has_a_contract() {
    let mut covered: HashSet<&str> = cases().iter().map(|c| c.id).collect();
    for (id, _) in NON_HTTP {
        assert!(covered.insert(id), "{id} listed twice");
    }
    let ids: HashSet<&str> = services().iter().map(|s| s.id).collect();
    let missing: Vec<_> = ids.difference(&covered).collect();
    let unknown: Vec<_> = covered.difference(&ids).collect();
    assert!(missing.is_empty(), "services without a contract case: {missing:?}");
    assert!(unknown.is_empty(), "contract cases for unknown services: {unknown:?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn http_service_contracts() {
    let limit = std::sync::Arc::new(tokio::sync::Semaphore::new(16));
    let mut tasks = Vec::new();
    for c in cases() {
        let limit = limit.clone();
        tasks.push((
            c.id,
            tokio::spawn(async move {
                let _permit = limit.acquire().await;
                check_case(&c).await;
            }),
        ));
    }
    let mut failed = Vec::new();
    for (id, task) in tasks {
        if task.await.is_err() {
            failed.push(id);
        }
    }
    assert!(failed.is_empty(), "contract failures (see panics above): {failed:?}");
}

fn twilio_sid() -> String {
    format!("AC{}", "0123456789abcdef".repeat(2))
}

fn cases() -> Vec<Case> {
    vec![
        case("acs", r#"acs://alerts@example.com/c2VjcmV0S2V5MTIzNA==/res.communication.azure.com/ops@example.com"#, r#"acs://alerts@example.com/not*base64/res.communication.azure.com"#)
            .call("POST", "https://res.communication.azure.com/emails:send")
            .header_prefix("authorization", "HMAC-SHA256 ")
            .query("api-version", "2023-03-31")
            .json("/content/plainText", B)
            .json("/content/subject", T),
        case("africas_talking", r#"atalk://myapp@ATsecretKEY123/+254711000111"#, r#"atalk://myapp@ATsecretKEY123/123"#)
            .call("POST", "https://api.africastalking.com/version1/messaging")
            .header("apikey", "ATsecretKEY123")
            .form("message", TB),
        case("amonit", r#"amonit://AMsecretTOK@myteam?priority=2&alias=disk"#, r#"amonit://AMtok@-bad-"#)
            .call("POST", "https://myteam.amonit.dev/api/v1/integrations/events")
            .bearer("AMsecretTOK")
            .json("/message", TB)
            .json("/priority", "P2"),
        case("anypush", r#"anypush://abcdefghijklmnopqrstuvwxyz234567?priority=high"#, r#"anypush://short1"#)
            .call("POST", "https://anypush.app/h/abcdefghijklmnopqrstuvwxyz234567")
            .json("/message", B)
            .json("/priority", "high")
            .json("/title", T),
        case("apprise_api", r#"apprise://localhost/APIsecretTok"#, r#"apprise://localhost/tok?method=xml"#)
            .call("POST", "http://localhost/notify")
            .header("x-apprise-config-id", "APIsecretTok")
            .header("x-apprise-recursion-count", "1")
            .form("title", T)
            .form("body", B)
            .form("type", "failure")
            .form("format", "text"),
        case("arabybot", r#"arabybot://abk_0123456789abcdef0123456789abcdef0123456789abcdef/15551234567"#, r#"arabybot://abk_short/15551234567"#)
            .call("POST", "https://app.arabybot.com/api/v1/messages/text")
            .bearer("abk_0123456789abcdef0123456789abcdef0123456789abcdef")
            .json("/text", TB),
        case("awswhatsapp", r#"awswhatsapp://AKIAIOSFODNN7EXAMPLE/wJalrXUtnFEMIK7MDENGbPxRfiCYEXAMPLEKEY/us-east-1/phone-number-id-abc/+15551234567"#, r#"awswhatsapp://AKIAIOSFODNN7EXAMPLE/wJalrXUtnFEMIK7MDENGbPxRfiCYEXAMPLEKEY/us-east-1"#)
            .call("POST", "https://social-messaging.us-east-1.amazonaws.com/v1/whatsapp/send")
            .header_prefix("authorization", "AWS4-HMAC-SHA256 "),
        case("bale", r#"bale://12345:BALEsecretTOKEN/-100123"#, r#"bale://12345:BALEsecretTOKEN"#)
            .call("POST", "https://tapi.bale.ai/bot12345:BALEsecretTOKEN/sendMessage")
            .form("text", TB),
        case("bark", r#"barks://api.day.app/SECRETdevicekey"#, r#"barks://api.day.app"#)
            .call("POST", "https://api.day.app/push")
            .json("/body", B)
            .json("/title", T),
        case("beepo", r#"beepo://BEEPOkey0123456789ab"#, r#"beepo://short"#)
            .call("POST", "https://in.beepo.dev/h/apprise/BEEPOkey0123456789ab")
            .header("priority", "normal")
            .header("status", "error")
            .header("title", T)
            .header("content-type", "text/plain; charset=utf-8")
            .body(B),
        case("betterstack", r#"betterstack://BsTokenSecret1/ops@example.com/TeamA?alert=sms,call&team_wait=5"#, r#"betterstack://tok?alert=pigeon"#)
            .call("POST", "https://incidents.betterstack.com/api/v3/incidents")
            .bearer("BsTokenSecret1")
            .json("/description", B)
            .json("/name", T)
            .json("/summary", T),
        case("bluesky", r#"bsky://alice@BSKYsecretPW"#, r#"bsky://alice"#)
            .ok(200, r#"{"did":"did:plc:abc","service":[{"type":"AtprotoPersonalDataServer","serviceEndpoint":"https://pds.example.com"}],"accessJwt":"jwt1","uri":"at://p1"}"#)
            .call("GET", "https://public.api.bsky.app/xrpc/com.atproto.identity.resolveHandle")
            .query("handle", "alice.bsky.social")
            .call("GET", "https://plc.directory/did:plc:abc")
            .call("POST", "https://pds.example.com/xrpc/com.atproto.server.createSession")
            .call("POST", "https://pds.example.com/xrpc/com.atproto.repo.createRecord")
            .bearer("jwt1")
            .json("/record/text", TB),
        case("brevo", r#"brevo://BRVsecret:noreply@example.com/to@example.com"#, r#"brevo://BRVsecret:noreply@example.com/not-an-email"#)
            .call("POST", "https://api.brevo.com/v3/smtp/email")
            .header("api-key", "BRVsecret")
            .json("/htmlContent", "Line1 &amp; &lt;b&gt;x&lt;/b&gt;<br>Line2 'q' ü")
            .json("/subject", T)
            .json("/textContent", B),
        case("bulksms", r#"bulksms://TOKENID:BULKsecret99@15551234567/@ops"#, r#"bulksms://TOKENID:BULKsecret99@15551234567?route=bogus"#)
            .call("POST", "https://api.bulksms.com/v1/messages")
            .basic("TOKENID", "BULKsecret99")
            .json("/body", TB),
        case("bulkvs", r#"bulkvs://bvuser:BVSsecret@15551234567/15557654321"#, r#"bulkvs://bvuser:BVSsecret@123"#)
            .call("POST", "https://portal.bulkvs.com/api/v1.0/messageSend")
            .basic("bvuser", "BVSsecret")
            .json("/Message", TB),
        case("burstsms", r#"burstsms://BSkey:BURSTsecret9@MySender/15551234567"#, r#"burstsms://BSkey:BURSTsecret9@MySender"#)
            .call("POST", "https://api.transmitsms.com/send-sms.json")
            .basic("BSkey", "BURSTsecret9")
            .form("message", TB),
        case("callmebot", r#"callmebot://CMBsecretKEY/15551234567"#, r#"callmebot://CMBsecretKEY/15551234567?mode=fax"#)
            .ok(200, r#"Message queued. You will receive it in a few seconds."#)
            .call("GET", "https://api.callmebot.com/whatsapp.php")
            .query("phone", "+15551234567")
            .query("apikey", "CMBsecretKEY")
            .query("text", TB),
        case("callmemcp", r#"callmemcp://(555)%20123-4567"#, r#"callmemcp://0551234567"#)
            .ok(200, r#"{"delivered":true}"#)
            .call("POST", "https://callmemcp.com/text")
            .json("/body", TB),
        case("chanify", r#"chanify://CHsecret.token"#, r#"chanify://bad%20token"#)
            .call("POST", "https://api.chanify.net/v1/sender/CHsecret.token/")
            .form("text", TB),
        case("clawdcall", r#"clawdcall://CLAWDsecretKEY/15551234567"#, r#"clawdcall://CLAWDsecretKEY"#)
            .call("POST", "https://api.clawdcall.com/external/v1/agent/outbound")
            .bearer("CLAWDsecretKEY")
            .query("conversionFlag", "1")
            .json_contains("/tasks", TB),
        case("clickatell", r#"clickatell://CLKsecretKEY/15551234567"#, r#"clickatell://CLKsecretKEY/12"#)
            .call("GET", "https://platform.clickatell.com/messages/http/send")
            .query("apiKey", "CLKsecretKEY")
            .query("content", TB)
            .query("to", "15551234567"),
        case("clicksend", r#"clicksend://csuser:CSsecretKEY@15551234567"#, r#"clicksend://csuser@15551234567"#)
            .call("POST", "https://rest.clicksend.com/v3/sms/send")
            .basic("csuser", "CSsecretKEY")
            .json("/messages/0/body", TB),
        case("cliq", r#"cliq://1001.CLIQsecret99/alerts/@mybot"#, r#"cliq://nodots/alerts"#)
            .call("POST", "https://cliq.zoho.com/api/v2/channelsbyname/alerts/message")
            .query("zapikey", "1001.CLIQsecret99")
            .json("/card/theme", "modern-inline")
            .json("/card/title", T)
            .json("/text", B)
            .call("POST", "https://cliq.zoho.com/api/v2/bots/mybot/message")
            .query("zapikey", "1001.CLIQsecret99")
            .json("/card/theme", "modern-inline")
            .json("/card/title", T)
            .json("/text", B),
        case("cm", r#"cm://0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0/15551234567"#, r#"cm://not-a-uuid/15551234567"#)
            .call("POST", "https://gw.messaging.cm.com/v1.0/message")
            .header("x-cm-producttoken", "0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0")
            .json("/messages/msg/0/body/content", TB)
            .json("/messages/msg/0/body/type", "auto"),
        case("d7networks", r#"d7sms://D7secretTOKEN@15551234567"#, r#"d7sms://15551234567"#)
            .call("POST", "https://api.d7networks.com/messages/v1/send")
            .bearer("D7secretTOKEN")
            .json("/messages/0/content", TB),
        case("dapnet", r#"dapnet://DL1ABC:DapPassSECRET@DF1XYZ-10/DB0ABC?priority=emergency&batch=yes"#, r#"dapnet://DL1ABC:pw@notacallsign!"#)
            .call("POST", "https://hampager.de/api/calls")
            .basic("DL1ABC", "DapPassSECRET")
            .json("/text", TB),
        case("dingtalk", r#"dingtalk://SIGNsecret@DINGsecretTOKEN/"#, r#"dingtalk://bad-token/"#)
            .ok(200, r#"{"errcode":0}"#)
            .call("POST", "https://oapi.dingtalk.com/robot/send")
            .query("access_token", "DINGsecretTOKEN")
            .json("/msgtype", "text")
            .json("/text/content", TB),
        case("discord", r#"discord://123456789/AbCdEfSECRETtok_qr-st"#, r#"discord://notdigits/tok"#)
            .call("POST", "https://discord.com/api/webhooks/123456789/AbCdEfSECRETtok_qr-st")
            .query("wait", "true")
            .json("/embeds/0/color", 10690615)
            .json("/embeds/0/description", B)
            .json("/embeds/0/title", T),
        case("dot", r#"dot://DotKeySecret1@DEV123/?signature=arr&dither_type=ordered"#, r#"dot://key@DEV123/?mode=image"#)
            .call("POST", "https://dot.mindreset.tech/api/authV2/open/device/DEV123/text")
            .bearer("DotKeySecret1")
            .json("/message", B)
            .json("/title", T),
        case("easysendsms", r#"easysendsms://ESsecretKEY/MyBrand/15551234567"#, r#"easysendsms://ESsecretKEY/MyBrand"#)
            .ok(200, r#"{"status":"OK","messageIds":["OK: m1"]}"#)
            .call("POST", "https://restapi.easysendsms.app/v1/rest/sms/send")
            .header("apikey", "ESsecretKEY")
            .json("/text", TB)
            .json("/type", "0"),
        case("echonotify", r#"echonotify://ECHOid01?secret=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"#, r#"echonotify://id?secret=zz"#)
            .ok(200, r#"{"code":200,"result":{"message_id":"m1"}}"#)
            .call("POST", "https://echo.dorimu.cn/push/ECHOid01")
            .json("/content", B)
            .json("/title", T),
        case("eight00com", r#"eight00com://E8secretTOKEN@15551234567/15557654321"#, r#"eight00com://E8secretTOKEN@abc"#)
            .call("POST", "https://api.800.com/message")
            .bearer("E8secretTOKEN")
            .json("/message", TB),
        case("emby", r#"embys://user:EMBYsecretPW@emby.example.com"#, r#"embys://"#)
            .reply(r#"/Users/AuthenticateByName$"#, 200, r#"{"AccessToken":"at1","User":{"Id":"u1"}}"#)
            .reply(r#"/Sessions$"#, 200, r#"[{"Id":"s1"}]"#)
            .ok(200, r#"{}"#)
            .call("POST", "https://emby.example.com:8096/Users/AuthenticateByName")
            .header_prefix("x-emby-authorization", r#"MediaBrowser Client="NotifyWizard", Device="NotifyWizard", DeviceId=""#)
            .call("GET", "https://emby.example.com:8096/Sessions")
            .header_prefix("x-emby-authorization", r#"MediaBrowser Client="NotifyWizard", Device="NotifyWizard", DeviceId=""#)
            .header("x-mediabrowser-token", "at1")
            .query("ControllableByUserId", "u1")
            .call("POST", "https://emby.example.com:8096/Sessions/s1/Message")
            .header_prefix("x-emby-authorization", r#"MediaBrowser Client="NotifyWizard", Device="NotifyWizard", DeviceId=""#)
            .header("x-mediabrowser-token", "at1")
            .json("/Header", T)
            .json("/Text", B)
            .call("POST", "https://emby.example.com:8096/Sessions/Logout")
            .header_prefix("x-emby-authorization", r#"MediaBrowser Client="NotifyWizard", Device="NotifyWizard", DeviceId=""#)
            .header("x-mediabrowser-token", "at1"),
        case("enigma2", r#"enigma2s://user:E2secretPW@e2.example.com"#, r#"enigma2s://"#)
            .ok(200, r#"{"result":true}"#)
            .call("GET", "https://e2.example.com/api/message")
            .basic("user", "E2secretPW")
            .query("text", TB)
            .query("type", "3")
            .query("timeout", "13"),
        case("evolution", r#"evolutions://EVOsecretKEY@evo.example.com/inst1/15551234567"#, r#"evolutions://EVOsecretKEY@evo.example.com"#)
            .call("POST", "https://evo.example.com/message/sendText/inst1")
            .header("apikey", "EVOsecretKEY")
            .json("/text", TB),
        case("exotel", r#"exotel://EXOsid:EXOsecretTOKEN@15551234567/919876543210"#, r#"exotel://EXOsid:EXOsecretTOKEN@15551234567?region=xx"#)
            .call("POST", "https://api.exotel.com/v1/Accounts/EXOsid/Sms/send")
            .basic("EXOsid", "EXOsecretTOKEN")
            .form("Body", TB)
            .form("Priority", "normal"),
        case("farazsms", r#"farazsms://FZsecretKEY/3000505/09121234567"#, r#"farazsms://FZsecretKEY/3000505/15551234567"#)
            .ok(200, r#"{"status":"success"}"#)
            .call("POST", "https://api.iranpayamak.com/ws/v1/sms/simple")
            .header("api-key", "FZsecretKEY")
            .json("/text", TB),
        case("fcm", r#"fcm://FCMlegacyKey/device1/%23news"#, r#"fcm://project/device?mode=oauth2&keyfile=/etc/passwd"#)
            .call("POST", "https://fcm.googleapis.com/fcm/send")
            .header("authorization", "key=FCMlegacyKey")
            .json("/notification/body", B)
            .json("/notification/color", "#a32037")
            .json("/notification/title", T),
        case("feishu", r#"feishu://FEISHUsecretTOKEN"#, r#"feishu://"#)
            .call("POST", "https://open.feishu.cn/open-apis/bot/v2/hook/FEISHUsecretTOKEN/")
            .json("/content/text", TB),
        case("firehydrant", r#"firehydrant://FhTokenSecret1?priority=high&tags=a,b&+svc=api"#, r#"firehydrant://bad!token"#)
            .call("POST", "https://signals.firehydrant.com/v1/process/FhTokenSecret1")
            .json("/body", B)
            .json("/level", "ERROR")
            .json("/status", "OPEN")
            .json("/summary", T),
        case("flock", r#"flock://FLOCKsecret123"#, r#"flock://FLOCKsecret123/%21bad"#)
            .call("POST", "https://api.flock.com/hooks/sendMessage/FLOCKsecret123")
            .json("/flockml", "<flockml><b>Alert &quot;1&quot; &lt;&amp;&gt;</b><br/>Line1 &amp; &lt;b&gt;x&lt;/b&gt;\nLine2 &#39;q&#39; ü</flockml>"),
        case("flowtriq", r#"flowtriqs://FTsecretKEY@ft.example.com/hooks/in"#, r#"flowtriqs://FTsecretKEY@ft.example.com"#)
            .call("POST", "https://ft.example.com/hooks/in")
            .header("x-api-key", "FTsecretKEY")
            .json("/body", B)
            .json("/severity", "critical")
            .json("/title", T)
            .json("/type", "failure"),
        case("fluxer", r#"fluxer://1234567890123/FLUXERsecretTOKEN0123"#, r#"fluxer://123/FLUXERsecretTOKEN0123"#)
            .call("POST", "https://api.fluxer.app/webhooks/1234567890123/FLUXERsecretTOKEN0123")
            .json("/content", TB),
        case("form", r#"forms://hooks.example.com/in?method=PUT"#, r#"forms://hooks.example.com/?method=TRACE"#)
            .call("PUT", "https://hooks.example.com/in")
            .form("title", T)
            .form("message", B)
            .form("type", "failure"),
        case("fortysixelks", r#"46elks://elkuser:ELKSsecretPW@15551234567/15557654321"#, r#"46elks://elkuser@15551234567/15557654321"#)
            .call("POST", "https://api.46elks.com/a1/sms")
            .basic("elkuser", "ELKSsecretPW")
            .form("message", TB),
        case("freemobile", r#"freemobile://fmuser@FMsecretPASS"#, r#"freemobile://FMsecretPASS"#)
            .call("POST", "https://smsapi.free-mobile.fr/sendmsg")
            .json("/msg", TB),
        case("gchat", r#"gchat://AAAAworkspace/SECRETkey123/SECRETtok456"#, r#"gchat://ws/keyonly"#)
            .call("POST", "https://chat.googleapis.com/v1/spaces/AAAAworkspace/messages")
            .query("key", "SECRETkey123")
            .query("token", "SECRETtok456")
            .json("/text", "**Alert \"1\" <&>**\r\nLine1 & <b>x</b>\nLine2 'q' ü"),
        case("github", r#"github://ghp_GhTokenSecret1@octo/repo/pull/12"#, r#"github://tok@octo/repo/pull"#)
            .call("POST", "https://api.github.com/repos/octo/repo/issues/12/comments")
            .bearer("ghp_GhTokenSecret1")
            .header("x-github-api-version", "2022-11-28")
            .json("/body", "**Alert \"1\" <&>**\r\nLine1 & <b>x</b>\nLine2 'q' ü"),
        case("goalert", r#"goalerts://goalert.example.com/sub/0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0?action=close&+env=prod"#, r#"goalerts://goalert.example.com/not-a-key"#)
            .call("POST", "https://goalert.example.com/sub/api/v2/generic/incoming")
            .bearer("0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0")
            .json("/details", B)
            .json("/summary", T),
        case("gorush", r#"gorushs://push.example.com/DEVsecretTOKEN?platform=ios"#, r#"gorush://push.example.com/t?platform=web"#)
            .call("POST", "https://push.example.com/api/push")
            .json("/notifications/0/message", B)
            .json("/notifications/0/title", T),
        case("gotify", r#"gotifys://gotify.example.com/sub/AbCdEf123SECRET"#, r#"gotifys://gotify.example.com"#)
            .call("POST", "https://gotify.example.com/sub/message")
            .header("x-gotify-key", "AbCdEf123SECRET")
            .json("/message", B)
            .json("/priority", 5)
            .json("/title", T),
        case("groundmail", r#"groundmail://GMsecret:noreply@example.com/to@example.com"#, r#"groundmail://GMsecret:noreply@example.com/@@"#)
            .call("POST", "https://api.groundmail.dev/emails")
            .bearer("GMsecret")
            .json("/html", "Line1 &amp; &lt;b&gt;x&lt;/b&gt;<br>Line2 'q' ü")
            .json("/subject", T)
            .json("/text", B),
        case("groupme", r#"groupme://GMbot123/GMsecretTOKEN"#, r#"groupme://bot_id_bad"#)
            .call("POST", "https://api.groupme.com/v3/bots/post")
            .json("/text", TB),
        case("guilded", r#"guilded://abcdef01-2345/GUILDEDsecretTOKEN"#, r#"guilded://xyz/tok"#)
            .call("POST", "https://media.guilded.gg/webhooks/abcdef01-2345/GUILDEDsecretTOKEN")
            .json("/embeds/0/color", 10690615)
            .json("/embeds/0/description", B)
            .json("/embeds/0/title", T),
        case("gupshup", r#"gupshup://myapp:GSsecretKEY@15551234567/15557654321?template=tpl1&:1=hello&:body=2"#, r#"gupshup://myapp:GSsecretKEY@15551234567/15557654321?:bogus=x"#)
            .call("POST", "https://api.gupshup.io/wa/api/v1/template/msg")
            .header("apikey", "GSsecretKEY")
            .form("template", r#"{"id":"tpl1","params":["hello","Alert \"1\" <&>\r\nLine1 & <b>x</b>\nLine2 'q' ü"]}"#),
        case("hassio", r#"hassios://ha.example.com/eyJhbGciOiJIUzI1NiJ9.SECRETpayload.sig"#, r#"hassios://ha.example.com"#)
            .call("POST", "https://ha.example.com/api/services/persistent_notification/create")
            .bearer("eyJhbGciOiJIUzI1NiJ9.SECRETpayload.sig")
            .json("/message", B)
            .json("/title", T),
        case("hook2push", r#"hook2push://0123456789abcdef0123456789abcdef"#, r#"hook2push://nothex"#)
            .call("POST", "https://hook2push.com/h/0123456789abcdef0123456789abcdef")
            .json("/body", B)
            .json("/title", T),
        case("httpsms", r#"httpsms://HSsecretKEY@15551234567/15557654321"#, r#"httpsms://HSsecretKEY@12"#)
            .call("POST", "https://api.httpsms.com/v1/messages/send")
            .header("x-api-key", "HSsecretKEY")
            .json("/content", TB),
        case("humhub", r#"humhubs://HUMsecretTOKEN@humhub.example.com/42"#, r#"humhubs://tok@humhub.example.com/0"#)
            .call("POST", "https://humhub.example.com/api/v1/post/container/42")
            .bearer("HUMsecretTOKEN")
            .json("/data/message", TB),
        case("ifttt", r#"ifttt://IFTTTsecretID@alarm/backup?+value4=x&-value3"#, r#"ifttt://IFTTTsecretID"#)
            .call("POST", "https://maker.ifttt.com/trigger/alarm/with/key/IFTTTsecretID")
            .json("/value1", T)
            .json("/value2", B)
            .call("POST", "https://maker.ifttt.com/trigger/backup/with/key/IFTTTsecretID")
            .json("/value1", T)
            .json("/value2", B),
        case("ilert", r#"ilert://IlertKeySecret1?priority=low&+team=ops"#, r#"ilert://IlertKey?priority=urgent"#)
            .call("POST", "https://api.ilert.com/api/events")
            .json("/details", B)
            .json("/priority", "LOW")
            .json("/summary", T),
        case("incidentio", r#"incidentio://01ABCDEF/IncTokenSecret1?action=trigger&+env=prod"#, r#"incidentio://bad-source!/tok"#)
            .call("POST", "https://api.incident.io/v2/alert_events/http/01ABCDEF")
            .bearer("IncTokenSecret1")
            .json("/description", B)
            .json("/status", "firing")
            .json("/title", T),
        case("infobip", r#"infobip://IBsecretKEY@abc123/15551234567"#, r#"infobip://IBsecretKEY@abc123"#)
            .call("POST", "https://abc123.api.infobip.com/sms/3/messages")
            .header("authorization", "App IBsecretKEY")
            .json("/messages/0/content/text", TB),
        case("instagram", r#"instagram://IGsecretTOKEN/1234567890"#, r#"instagram://IGsecretTOKEN/abc"#)
            .call("POST", "https://graph.instagram.com/v26.0/me/messages")
            .bearer("IGsecretTOKEN")
            .json("/message/text", TB),
        case("jellyfin", r#"jellyfins://user:JFsecretPW@jf.example.com"#, r#"jellyfins://"#)
            .reply(r#"/Users/AuthenticateByName$"#, 200, r#"{"AccessToken":"at1","User":{"Id":"u1"}}"#)
            .reply(r#"/Sessions$"#, 200, r#"[{"Id":"s1"}]"#)
            .ok(200, r#"{}"#)
            .call("POST", "https://jf.example.com:8096/Users/AuthenticateByName")
            .header_prefix("x-emby-authorization", r#"MediaBrowser Client="NotifyWizard", Device="NotifyWizard", DeviceId=""#)
            .call("GET", "https://jf.example.com:8096/Sessions")
            .header_prefix("x-emby-authorization", r#"MediaBrowser Client="NotifyWizard", Device="NotifyWizard", DeviceId=""#)
            .header("x-mediabrowser-token", "at1")
            .query("ControllableByUserId", "u1")
            .call("POST", "https://jf.example.com:8096/Sessions/s1/Message")
            .header_prefix("x-emby-authorization", r#"MediaBrowser Client="NotifyWizard", Device="NotifyWizard", DeviceId=""#)
            .header("x-mediabrowser-token", "at1")
            .json("/Header", T)
            .json("/Text", B)
            .call("POST", "https://jf.example.com:8096/Sessions/Logout")
            .header_prefix("x-emby-authorization", r#"MediaBrowser Client="NotifyWizard", Device="NotifyWizard", DeviceId=""#)
            .header("x-mediabrowser-token", "at1"),
        case("jira", r#"jira://joe@JiraKeySecret1/%23ops/*0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0?priority=high&:info=new&+env=prod"#, r#"jira://key?region=asia"#)
            .call("POST", "https://api.atlassian.com/jsm/ops/integration/v2/alerts")
            .header("authorization", "GenieKey JiraKeySecret1")
            .json("/description", B)
            .json("/details/type", "failure")
            .json("/message", T)
            .json("/priority", "P2")
            .json("/responders/0/type", "team"),
        case("join", r#"join://0123456789abcdef0123456789abcdef/device1"#, r#"join://short/device"#)
            .call("POST", "https://joinjoaomgcd.appspot.com/_ah/api/messaging/v1/sendPush")
            .query("apikey", "0123456789abcdef0123456789abcdef")
            .query("priority", "0")
            .query("title", T)
            .query("text", B)
            .query("deviceNames", "device1")
            .query("icon", "https://github.com/caronc/apprise/raw/master/apprise/assets/themes/default/apprise-failure-72x72.png"),
        case("json", r#"jsons://user:WebPassSECRET@hooks.example.com/path?+X-Api-Key=HdrSECRET9"#, r#"jsons://hooks.example.com/?+Host=evil"#)
            .call("POST", "https://hooks.example.com/path")
            .basic("user", "WebPassSECRET")
            .header("x-api-key", "HdrSECRET9")
            .json("/message", B)
            .json("/title", T)
            .json("/type", "failure"),
        case("kakaotalk", r#"kakaotalk://CLIENTid/KAKAOrefreshTOKEN"#, r#"kakaotalk://CLIENTid"#)
            .ok(200, r#"{"access_token":"at1","result_code":0}"#)
            .call("POST", "https://kauth.kakao.com/oauth/token")
            .call("POST", "https://kapi.kakao.com/v2/api/talk/memo/default/send")
            .bearer("at1")
            .form("template_object", r#"{"link":{"mobile_web_url":"https://developers.kakao.com","web_url":"https://developers.kakao.com"},"object_type":"text","text":"Alert \"1\" <&>\r\nLine1 & <b>x</b>\nLine2 'q' ü"}"#),
        case("kaleyra", r#"kaleyra://KLsid:KLsecretKEY@MySender/15551234567?region=eu&type=otp"#, r#"kaleyra://KLsid:KLsecretKEY@MySender/15551234567?region=moon"#)
            .call("POST", "https://api.eu.kaleyra.io/v1/KLsid/messages")
            .header("api-key", "KLsecretKEY")
            .json("/body", TB)
            .json("/type", "OTP"),
        case("kavenegar", r#"kavenegar://KAVsecret123/09121234567"#, r#"kavenegar://KAV-secret/09121234567"#)
            .call("POST", "https://api.kavenegar.com/v1/KAVsecret123/sms/send.json")
            .query("receptor", "09121234567")
            .query("message", TB),
        case("kodi", r#"kodis://user:KODIsecretPW@kodi.example.com"#, r#"kodis://"#)
            .call("POST", "https://kodi.example.com/jsonrpc")
            .basic("user", "KODIsecretPW")
            .json("/params/message", "Line1 & <b>x</b>\r\nLine2 'q' ü")
            .json("/params/title", T)
            .json("/type", "error"),
        case("kook", r#"kook://KOOKsecretTOKEN/1234567/@7654321"#, r#"kook://KOOKsecretTOKEN/abc"#)
            .call("POST", "https://www.kookapp.cn/api/v3/message/create")
            .header("authorization", "Bot KOOKsecretTOKEN")
            .json("/content", "**Alert \"1\" <&>**\r\nLine1 & <b>x</b>\nLine2 'q' ü")
            .json("/type", 9)
            .call("POST", "https://www.kookapp.cn/api/v3/direct-message/create")
            .header("authorization", "Bot KOOKsecretTOKEN")
            .json("/content", "**Alert \"1\" <&>**\r\nLine1 & <b>x</b>\nLine2 'q' ü")
            .json("/type", 9),
        case("kumulos", r#"kumulos://8f14e45f-ceea-467a-9a6b-0a1b2c3d4e5f/KUMserverKEY0123456789abcdefghijklmn"#, r#"kumulos://not-a-uuid/key"#)
            .call("POST", "https://messages.kumulos.com/v2/notifications")
            .basic("8f14e45f-ceea-467a-9a6b-0a1b2c3d4e5f", "KUMserverKEY0123456789abcdefghijklmn")
            .json("/content/message", B)
            .json("/content/title", T),
        case("lametric", r#"lametric://LMsecretKEY@lametric.example.com"#, r#"lametric://"#)
            .call("POST", "http://lametric.example.com:8080/api/v2/device/notifications")
            .basic("dev", "LMsecretKEY")
            .json("/model/frames/0/icon", "i9184")
            .json("/model/frames/0/text", TB)
            .json("/priority", "info"),
        case("lark", r#"lark://LARKsecretTOKEN"#, r#"lark://bad_token"#)
            .call("POST", "https://open.larksuite.com/open-apis/bot/v2/hook/LARKsecretTOKEN")
            .json("/content/text", "Alert \"1\" <&>\nLine1 & <b>x</b>\nLine2 'q' ü"),
        case("lauther", r#"lauther://lpt_SECRET123?priority=high&sound=bell"#, r#"lauther://lpt_x?priority=9"#)
            .call("POST", "https://api.lauther.id/v1/push")
            .bearer("lpt_SECRET123")
            .json("/message", B)
            .json("/priority", 1)
            .json("/sound", "bell")
            .json("/title", T),
        case("lfgalarm", r#"lfg://abcdef0123456789SECRET0123456789"#, r#"lfg://bad-token"#)
            .ok(200, r#"{"fired":true}"#)
            .call("POST", "https://api.lfg.gm/horn/abcdef0123456789SECRET0123456789")
            .no_header("authorization"),
        case("line", r#"line://LINEsecretTOKEN=/U1234567890"#, r#"line://LINEsecretTOKEN="#)
            .call("POST", "https://api.line.me/v2/bot/message/push")
            .bearer("LINEsecretTOKEN=")
            .json("/messages/0/text", TB)
            .json("/messages/0/type", "text"),
        case("mailersend", r#"mailersend://MSsecret:noreply@example.com/to@example.com"#, r#"mailersend://bad%20key:noreply@example.com"#)
            .call("POST", "https://api.mailersend.com/v1/email")
            .bearer("MSsecret")
            .json("/html", "Line1 &amp; &lt;b&gt;x&lt;/b&gt;<br>Line2 'q' ü")
            .json("/subject", T)
            .json("/text", B),
        case("mailgun", r#"mailgun://noreply@example.com/MGsecret/to@example.com?region=eu"#, r#"mailgun://noreply@example.com"#)
            .call("POST", "https://api.eu.mailgun.net/v3/example.com/messages")
            .basic("api", "MGsecret")
            .form("subject", T)
            .form("html", "Line1 &amp; &lt;b&gt;x&lt;/b&gt;<br>Line2 'q' ü"),
        case("mastodon", r#"mastodons://MASTOsecret@mastodon.example.com"#, r#"mastodons://mastodon.example.com"#)
            .call("POST", "https://mastodon.example.com/api/v1/statuses")
            .bearer("MASTOsecret")
            .json("/status", TB),
        case("matrix", r#"matrixs://syt_tokenSECRET123@matrix.example.org/#alerts"#, r#"matrixs://matrix.example.org/#alerts"#)
            .ok(200, r#"{"room_id":"!r1:matrix.example.org","event_id":"$e1"}"#)
            .call("POST", "https://matrix.example.org/_matrix/client/v3/join/%23alerts:matrix.example.org")
            .bearer("syt_tokenSECRET123")
            .call("PUT", "https://matrix.example.org/_matrix/client/v3/rooms/!r1:matrix.example.org/send/m.room.message/*")
            .bearer("syt_tokenSECRET123")
            .json("/body", TB)
            .json("/format", "org.matrix.custom.html")
            .json("/formatted_body", "<h4>Alert &quot;1&quot; &lt;&amp;&gt;</h4>Line1 &amp; &lt;b&gt;x&lt;/b&gt;<br>Line2 'q' ü")
            .json("/msgtype", "m.text"),
        case("mattermost", r#"mmosts://chat.example.com/SECRETwebhook123?channel=town-square"#, r#"mmosts://chat.example.com"#)
            .call("POST", "https://chat.example.com/hooks/SECRETwebhook123")
            .json("/text", "**Alert \"1\" <&>**\r\nLine1 & <b>x</b>\nLine2 'q' ü"),
        case("max", r#"max://MAXsecretTOKEN/-1001234/@42"#, r#"max://MAXsecretTOKEN/abc"#)
            .call("POST", "https://platform-api.max.ru/messages")
            .header("authorization", "MAXsecretTOKEN")
            .query("chat_id", "-1001234")
            .json("/text", TB),
        case("messagebird", r#"msgbird://MBsecret0123456789abcdefg/15551234567"#, r#"msgbird://short/15551234567"#)
            .call("POST", "https://rest.messagebird.com/messages")
            .header("authorization", "AccessKey MBsecret0123456789abcdefg")
            .form("body", TB),
        case("misskey", r#"misskeys://MISSKEYsecret@misskey.example.com"#, r#"misskeys://tok@misskey.example.com?visibility=bogus"#)
            .call("POST", "https://misskey.example.com/api/notes/create")
            .json("/text", TB),
        case("mobilemessage", r#"mobilemessage://mmuser:MMsecretPW@MyBrand/0412345678?max_parts=3"#, r#"mobilemessage://mmuser:MMsecretPW@MyBrand/15551234567"#)
            .ok(200, r#"{"status":"complete","results":[{"status":"success"}]}"#)
            .call("POST", "https://api.mobilemessage.com.au/v1/messages")
            .basic("mmuser", "MMsecretPW")
            .json("/messages/0/message", TB),
        case("msg91", r#"msg91://tmpl_1@MSGsecretKEY91/15551234567?:var=x"#, r#"msg91://tmpl_1@MSG-bad/15551234567"#)
            .call("POST", "https://control.msg91.com/api/v5/flow/")
            .header("authkey", "MSGsecretKEY91")
            .json("/recipients/0/body", TB)
            .json("/recipients/0/type", "failure"),
        case("nextcloud", r#"nclouds://admin:NCsecretPW@cloud.example.com/alice?+X-Extra=HDRsecret"#, r#"nclouds://admin:NCsecretPW@cloud.example.com/"#)
            .call("POST", "https://cloud.example.com/ocs/v2.php/apps/notifications/api/v2/admin_notifications/alice")
            .basic("admin", "NCsecretPW")
            .header("ocs-apirequest", "true")
            .header("x-extra", "HDRsecret")
            .form("shortMessage", T)
            .form("longMessage", B),
        case("nextcloudtalk", r#"nctalks://admin:NCTsecretPW@cloud.example.com/roomtoken1"#, r#"nctalks://cloud.example.com/roomtoken1"#)
            .call("POST", "https://cloud.example.com/ocs/v2.php/apps/spreed/api/v1/chat/roomtoken1")
            .basic("admin", "NCTsecretPW")
            .header("ocs-apirequest", "true")
            .json("/message", TB),
        case("nextmsg", r#"nextmsg://nextmsg_live_0123456789abcdef0123456789abcdef0123456789abcdef/ops"#, r#"nextmsg://nextmsg_live_short"#)
            .call("POST", "https://api.nextmsg.app/v1/send")
            .bearer("nextmsg_live_0123456789abcdef0123456789abcdef0123456789abcdef")
            .json("/message", "**Alert \"1\" <&>**\nLine1 & <b>x</b>\nLine2 'q' ü"),
        case("notica", r#"notica://NTsecret123"#, r#"notica://"#)
            .call("POST", "https://notica.us/")
            .query("NTsecret123", "")
            .body(format!("d:{TB}")),
        case("notifiarr", r#"notifiarr://NFRsecretKey/123456"#, r#"notifiarr://NFRsecretKey"#)
            .call("POST", "https://notifiarr.com/api/v1/notification/apprise")
            .header("x-api-key", "NFRsecretKey")
            .json("/discord/color", "#A32037")
            .json("/discord/text/description", B)
            .json("/discord/text/title", T)
            .json("/type", "failure"),
        case("notifico", r#"notifico://1234/NTCOhookSECRET"#, r#"notifico://abc/hook"#)
            .call("GET", "https://n.tkte.ch/h/1234/NTCOhookSECRET")
            .query("payload", "\u{3}04[✗]\u{3} \u{2}NotifyWizard\u{f}: Alert \"1\" <&>\r\nLine1 & <b>x</b>\nLine2 'q' ü\u{f}"),
        case("notifly", r#"notifly://NFLYsecret/wf/sub1"#, r#"notifly://NFLYsecret/wf"#)
            .call("POST", "https://api.notifly.io/v1/events/trigger")
            .header("authorization", "ApiKey NFLYsecret")
            .json("/payload/body", B)
            .json("/payload/title", T)
            .json("/payload/type", "failure"),
        case("notifyapp", r#"notifyapp://device1/NAPPsecret"#, r#"notifyapp://device1"#)
            .call("POST", "https://push.getnotifyapp.com/notify-json/device1")
            .query("token", "NAPPsecret")
            .json("/text", B)
            .json("/title", T),
        case("notifyre", r#"notifyre://NotifyreKEY123/+15551234567?mode=fax"#, r#"notifyre://NotifyreKEY123/123"#)
            .call("POST", "https://api.notifyre.com/20220711/fax/send")
            .header("x-api-token", "NotifyreKEY123")
            .json("/documents/0/contentType", "text/plain")
            .json("/recipients/0/type", "fax_number")
            .json("/subject", TB),
        case("nowlark", r#"nowlark://nlk_SECRETabcdefghij0123456789/sonarr?priority=high"#, r#"nowlark://badkey"#)
            .call("POST", "https://nowlark.com/v1/notify")
            .bearer("nlk_SECRETabcdefghij0123456789")
            .json("/body", B)
            .json("/priority", 1)
            .json("/title", T),
        case("ntfy", r#"ntfys://alice:Pa55wordSECRET@ntfy.example.com/alerts"#, r#"ntfys://ntfy.example.com/b%21d"#)
            .call("POST", "https://ntfy.example.com/")
            .basic("alice", "Pa55wordSECRET")
            .json("/message", B)
            .json("/title", T),
        case("octopush", r#"octopush://ops@example.com/OctoKEYsecret/+33612345678"#, r#"octopush://ops@example.com/OctoKEYsecret"#)
            .ok(201, r#"{"ticket_number":"t1"}"#)
            .call("POST", "https://api.octopush.com/v1/public/sms-campaign/send")
            .header("api-key", "OctoKEYsecret")
            .header("api-login", "ops@example.com")
            .json("/text", TB)
            .json("/type", "sms_premium"),
        case("office365", r#"o365://noreply@example.com/tenant-1/client-1/O365secret/to@example.com"#, r#"o365://noreply@example.com/tenant-1/client-1/O365secret?mode=bogus"#)
            .ok(200, r#"{"access_token":"at1","expires_in":3600}"#)
            .call("POST", "https://login.microsoftonline.com/tenant-1/oauth2/v2.0/token")
            .call("POST", "https://graph.microsoft.com/v1.0/users/noreply@example.com/sendMail")
            .bearer("at1")
            .json("/message/body/content", "Line1 &amp; &lt;b&gt;x&lt;/b&gt;<br>Line2 'q' ü")
            .json("/message/body/contentType", "HTML")
            .json("/message/subject", T),
        case("one_signal", r#"onesignal://appid@OSsecretKey/player1"#, r#"onesignal://appid@OSsecretKey"#)
            .call("POST", "https://api.onesignal.com/notifications")
            .header("authorization", "Basic OSsecretKey")
            .json("/contents/en", B)
            .json("/headings/en", T),
        case("onebot", r#"onebots://OBsecretTOKEN@bot.example.com/@10001"#, r#"onebots://bot.example.com/abc"#)
            .call("POST", "https://bot.example.com/send_private_msg")
            .bearer("OBsecretTOKEN")
            .json("/message/0/data/text", TB)
            .json("/message/0/type", "text"),
        case("opsgenie", r#"opsgenie://GenieKeySecret1/@joe?region=eu&batch=yes"#, r#"opsgenie://key?:panic=new"#)
            .call("POST", "https://api.eu.opsgenie.com/v2/alerts")
            .header("authorization", "GenieKey GenieKeySecret1")
            .json("/description", B)
            .json("/details/type", "failure")
            .json("/message", T)
            .json("/priority", "P3")
            .json("/responders/0/type", "user"),
        case("opsimate", r#"opsimates://OpsiTokenSecret1@opsi.example.com/base?severity=warn&+env=prod"#, r#"opsimates://tok@opsi.example.com?severity=extreme"#)
            .call("POST", "https://opsi.example.com/base/api/v1/alerts/custom")
            .header("x-api-token", "OpsiTokenSecret1")
            .json("/alertName", T)
            .json("/severity", "warning")
            .json("/status", "firing")
            .json("/summary", B),
        case("opush", r#"opush://OPUSHkey0123456789abcd"#, r#"opush://tooshort"#)
            .call("POST", "https://opu.sh/OPUSHkey0123456789abcd")
            .json("/body", B)
            .json("/icon", "https://github.com/caronc/apprise/raw/master/apprise/assets/themes/default/apprise-failure-128x128.png")
            .json("/title", T),
        case("pagerduty", r#"pagerduty://IntegSECRET123@ApiSECRET456/sonarr"#, r#"pagerduty://ApiOnly"#)
            .call("POST", "https://events.pagerduty.com/v2/enqueue")
            .header("authorization", "Token token=ApiSECRET456")
            .json("/event_action", "trigger")
            .json("/payload/severity", "critical")
            .json("/payload/summary", TB),
        case("pagertree", r#"pagertree://int_Secret12345?urgency=high&tags=a,b&+X-Token=HdrSecret1&:extra=1"#, r#"pagertree://notint_12345"#)
            .call("POST", "https://api.pagertree.com/integration/int_Secret12345")
            .header("x-token", "HdrSecret1")
            .json("/description", B)
            .json("/title", T)
            .json("/urgency", "high"),
        case("parseplatform", r#"parseps://appid:PRSmaster@parse.example.com"#, r#"parseps://parse.example.com"#)
            .call("POST", "https://parse.example.com/parse/push/")
            .header("x-parse-application-id", "appid")
            .header("x-parse-master-key", "PRSmaster")
            .json("/data/alert", B)
            .json("/data/title", T),
        case("pingaling", r#"pingaling://ping.example.com/in/PINGsecret0123456789abcd"#, r#"pingaling://ping.example.com/a/b"#)
            .call("POST", "https://ping.example.com/in/PINGsecret0123456789abcd")
            .json("/message", B)
            .json("/title", T)
            .json("/type", "failure"),
        case("pinglet", r#"pinglets://PLsecret@pl.example.com/ns/topic?priority=u"#, r#"pinglets://PLsecret@pl.example.com/topic"#)
            .call("POST", "https://pl.example.com/ns/topic")
            .bearer("PLsecret")
            .json("/level", "error")
            .json("/message", B)
            .json("/priority", "urgent")
            .json("/title", T),
        case("pingram", r#"pingram://pingram_sk_SECRETabc/user@example.com/+15551234567"#, r#"pingram://badkey/user@example.com"#)
            .call("POST", "https://api.pingram.io/send")
            .bearer("pingram_sk_SECRETabc")
            .json("/email/html", "Line1 &amp; &lt;b&gt;x&lt;/b&gt;<br/>Line2 &#39;q&#39; ü")
            .json("/email/subject", T)
            .json("/sms/message", "Alert \"1\" <&>\nLine1 & <b>x</b>\nLine2 'q' ü")
            .json("/type", "apprise"),
        case("plivo", r#"plivo://MAAAAAAAAAAAAAAAAAAA@PlivoTokenSecret0123456789abcdef/15551234567/15557654321"#, r#"plivo://MAAAAAAAAAAAAAAAAAAA@short/15551234567"#)
            .call("POST", "https://api.plivo.com/v1/Account/MAAAAAAAAAAAAAAAAAAA/Message/")
            .basic("MAAAAAAAAAAAAAAAAAAA", "PlivoTokenSecret0123456789abcdef")
            .json("/text", TB),
        case("postmark", r#"postmark://PMsecret:noreply@example.com/to@example.com?format=text"#, r#"postmark://PMsecret:noreply@example.com?format=pdf"#)
            .call("POST", "https://api.postmarkapp.com/email")
            .header("x-postmark-server-token", "PMsecret")
            .json("/Subject", T)
            .json("/TextBody", B),
        case("prowl", r#"prowl://ABCDEFGHIJ0123456789abcdefghij0123456789"#, r#"prowl://short"#)
            .call("POST", "https://api.prowlapp.com/publicapi/add")
            .form("event", T)
            .form("description", B)
            .form("priority", "0"),
        case("pushbullet", r#"pbul://o.SECRETaccesstoken123/%23channel/me@example.com"#, r#"pbul://"#)
            .call("POST", "https://api.pushbullet.com/v2/pushes")
            .header("access-token", "o.SECRETaccesstoken123")
            .json("/body", B)
            .json("/title", T)
            .json("/type", "note"),
        case("pushdeer", r#"pushdeer://PDsecret123"#, r#"pushdeer://bad-key!"#)
            .ok(200, r#"{"code":0}"#)
            .call("POST", "https://api2.pushdeer.com/message/push")
            .query("pushkey", "PDsecret123")
            .form("text", T)
            .form("type", "text")
            .form("desp", B),
        case("pushed", r#"pushed://PSHkey/PSHsecret/%23chan/@user"#, r#"pushed://key"#)
            .call("POST", "https://api.pushed.co/1/push")
            .json("/content", TB),
        case("pushjet", r#"pjets://pj.example.com/PJsecret"#, r#"pjets://pj.example.com"#)
            .call("POST", "https://pj.example.com/message/")
            .query("secret", "PJsecret")
            .body(r#""title":"Alert \"1\" <&>""#)
            .body(r#""message":"Line1 & <b>x</b>\nLine2"#),
        case("pushme", r#"pushme://PMEsecret"#, r#"pushme://"#)
            .ok(200, r#"success"#)
            .call("POST", "https://push.i-i.me/")
            .query("push_key", "PMEsecret")
            .query("title", r#"[!] Alert "1" <&>"#)
            .query("content", B)
            .query("type", "text"),
        case("pushover", r#"pover://uQiRzpo4DXghDmr9QzzfQu27cmVRsG@azGDORePK8gMaC0QOYAMyEEuzJnyUi/phone"#, r#"pover://short@token"#)
            .call("POST", "https://api.pushover.net/1/messages.json")
            .form("message", B)
            .form("priority", "0")
            .form("title", T),
        case("pushplus", r#"pushplus://PPtoken0123456789abcdef0123456789/%23topic1/@friend"#, r#"pushplus://short"#)
            .ok(200, r#"{"code":200,"data":"p1"}"#)
            .call("POST", "https://www.pushplus.plus/send")
            .json("/content", "Line1 &amp; &lt;b&gt;x&lt;/b&gt;<br/>Line2 &#39;q&#39; ü")
            .json("/title", T),
        case("pushsafer", r#"psafers://PSFsecret01/device1?priority=high&sound=ok&vibration=2"#, r#"psafers://PSFsecret01?vibration=9"#)
            .ok(200, r#"{"status":1}"#)
            .call("POST", "https://www.pushsafer.com/api")
            .form("t", T)
            .form("m", B),
        case("pushward", r#"pushward://hlk_PWsecret?key=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef&ack=yes"#, r#"pushward://notakey"#)
            .call("POST", "https://api.pushward.app/notifications")
            .bearer("hlk_PWsecret")
            .json("/level", "time-sensitive"),
        case("pushy", r#"pushy://PYsecret/@device1/%23topic"#, r#"pushy://PYsecret"#)
            .ok(200, r#"{"success":true,"id":"p1"}"#)
            .call("POST", "https://api.pushy.me/push")
            .query("api_key", "PYsecret")
            .json("/data/message", B)
            .json("/notification/body", B)
            .json("/notification/title", T),
        case("qq", r#"qq://QQsecretTOKEN0123456789abcd"#, r#"qq://short"#)
            .call("POST", "https://qmsg.zendee.cn/send/QQsecretTOKEN0123456789abcd")
            .form("msg", "Alert \"1\" <&>\nLine1 & <b>x</b>\nLine2 'q' ü"),
        case("reddit", r#"reddit://bob:REDDITpw@REDDITappID/REDDITappSECRET/apprise"#, r#"reddit://bob:REDDITpw@REDDITappID/REDDITappSECRET"#)
            .ok(200, r#"{"access_token":"at1","json":{"errors":[],"data":{"id":"p1"}}}"#)
            .call("POST", "https://www.reddit.com/api/v1/access_token")
            .basic("REDDITappID", "REDDITappSECRET")
            .call("POST", "https://oauth.reddit.com/api/submit")
            .bearer("at1")
            .form("title", T)
            .form("kind", "self")
            .form("text", B),
        case("resend", r#"resend://RSsecret:noreply@example.com/to@example.com"#, r#"resend://RSsecret@"#)
            .call("POST", "https://api.resend.com/emails")
            .bearer("RSsecret")
            .json("/html", "Line1 &amp; &lt;b&gt;x&lt;/b&gt;<br>Line2 'q' ü")
            .json("/subject", T),
        case("revolt", r#"stoat://STOATsecretBOTtoken/01HCHANNELID"#, r#"stoat://STOATsecretBOTtoken"#)
            .call("POST", "https://api.stoat.chat/channels/01HCHANNELID/messages")
            .header("x-bot-token", "STOATsecretBOTtoken")
            .json("/content", "Alert \"1\" <&>\nLine1 & <b>x</b>\nLine2 'q' ü"),
        case("ringcentral", r#"ringc://15551234567:RCsecretPW@RCclientID/RCclientSECRET/15557654321"#, r#"ringc://15551234567:RCsecretPW@RCclientID/RCclientSECRET/123"#)
            .ok(200, r#"{"access_token":"at1","id":"m1"}"#)
            .call("POST", "https://platform.ringcentral.com/restapi/oauth/token")
            .basic("RCclientID", "RCclientSECRET")
            .call("POST", "https://platform.ringcentral.com/restapi/v1.0/account/~/extension/~/sms")
            .bearer("at1")
            .json("/text", TB)
            .call("POST", "https://platform.ringcentral.com/restapi/oauth/revoke")
            .basic("RCclientID", "RCclientSECRET"),
        case("rocketchat", r#"rockets://AbcHookId/SECRETtoken123@chat.example.com/#general"#, r#"rockets://chat.example.com/#general"#)
            .call("POST", "https://chat.example.com/hooks/AbcHookId/SECRETtoken123")
            .json("/text", "**Alert \"1\" <&>**\r\nLine1 & <b>x</b>\nLine2 'q' ü"),
        case("ryver", r#"ryver://myorg/RYVERsecret1234"#, r#"ryver://myorg/short"#)
            .call("POST", "https://myorg.ryver.com/application/webhook/RYVERsecret1234")
            .json("/body", "**Alert \"1\" <&>**\r\nLine1 & <b>x</b>\nLine2 'q' ü"),
        case("selfping", r#"selfping://SELFPINGsecret12345678"#, r#"selfping://short"#)
            .call("POST", "https://www.selfping.com/api/sms")
            .bearer("SELFPINGsecret12345678")
            .json("/message", TB),
        case("sendgrid", r#"sendgrid://SGsecret:noreply@example.com/to@example.com?template=d-abc&+name=Bob"#, r#"sendgrid://SGsecret:noreply@example.com/x@"#)
            .call("POST", "https://api.sendgrid.com/v3/mail/send")
            .bearer("SGsecret")
            .json("/content/0/type", "text/html")
            .json("/content/0/value", "Line1 &amp; &lt;b&gt;x&lt;/b&gt;<br>Line2 'q' ü")
            .json("/subject", T),
        case("sendpulse", r#"sendpulse://noreply@example.com/SPid/SPsecret/to@example.com"#, r#"sendpulse://noreply@example.com/SPid"#)
            .ok(200, r#"{"access_token":"at1","id":"e1"}"#)
            .call("POST", "https://api.sendpulse.com/oauth/access_token")
            .call("POST", "https://api.sendpulse.com/smtp/emails")
            .bearer("at1")
            .json("/email/subject", T)
            .json("/email/text", B),
        case("sequenzy", r#"sequenzy://SeqKEYsecret:noreply@example.com/user@example.org?cc=a@example.org"#, r#"sequenzy://SeqKEYsecret:noreply@example.com/notanemail"#)
            .call("POST", "https://api.sequenzy.com/api/v1/transactional/send")
            .bearer("SeqKEYsecret")
            .json("/body", "Line1 &amp; &lt;b&gt;x&lt;/b&gt;<br/>Line2 &#39;q&#39; ü")
            .json("/subject", T),
        case("serverchan", r#"schan://SCTsecret123"#, r#"schan://sctpabc"#)
            .ok(200, r#"{"code":0}"#)
            .call("POST", "https://sctapi.ftqq.com/SCTsecret123.send")
            .form("title", T)
            .form("desp", B),
        case("serwersms", r#"serwersms://user1:SerwerPassSECRET@Sender1/+48123456789/%2312"#, r#"serwersms://user1:pw@WayTooLongSender/+48123456789"#)
            .ok(200, r#"{"success":true}"#)
            .call("POST", "https://api2.serwersms.pl/messages/send_sms")
            .json("/text", TB),
        case("ses", r#"ses://noreply@example.com/AKIAIOSFODNN7EXAMPLE/wJalrXUtnFEMIK7MDENGbPxRfiCYEXAMPLEKEY/us-east-1/to@example.com"#, r#"ses://noreply@example.com/AKIAIOSFODNN7EXAMPLE/wJalrXUtnFEMIK7MDENGbPxRfiCYEXAMPLEKEY"#)
            .call("POST", "https://email.us-east-1.amazonaws.com/")
            .header_prefix("authorization", "AWS4-HMAC-SHA256 "),
        case("seven", r#"seven://SevenKEYsecret/+4915112345678"#, r#"seven://SevenKEYsecret/12"#)
            .ok(200, r#"100"#)
            .call("POST", "https://gateway.seven.io/api/sms")
            .header("x-api-key", "SevenKEYsecret")
            .json("/text", TB),
        case("sfr", r#"sfr://svcuser:SfrPassSECRET@spaceid1/0612345678"#, r#"sfr://svcuser@spaceid1/0612345678"#)
            .ok(200, r#"{"success":true}"#)
            .call("POST", "https://www.dmc.sfr-sh.fr/DmcWS/1.5.8/JsonService/MessagesUnitairesWS/addSingleCall")
            .query("authenticate", r#"{"lang":"fr_FR","serviceId":"svcuser","servicePassword":"SfrPassSECRET","spaceId":"spaceid1"}"#)
            .query("messageUnitaire", r#"{"from":"","media":"SMSUnicode","textMsg":"Alert \"1\" <&>\r\nLine1 & <b>x</b>\nLine2 'q' ü","timeout":2880,"to":"0612345678","ttsVoice":"claire08s"}"#),
        case("signal", r#"signals://user:SigPassSECRET@signal.example.com:8080/+15551234567/+15557654321"#, r#"signal://signal.example.com/123"#)
            .call("POST", "https://signal.example.com:8080/v2/send")
            .basic("user", "SigPassSECRET")
            .json("/message", TB),
        case("signalgrid", r#"signalgrid://SGsecretKEY/ops/?to=dev&critical=yes"#, r#"signalgrid://SGsecretKEY"#)
            .call("POST", "https://api.signalgrid.co/v1/push")
            .form("title", T)
            .form("body", B)
            .form("type", "CRIT"),
        case("signl4", r#"signl4://S4SECRETteam?action=map&service=sonarr"#, r#"signl4://S4SECRET?action=bogus"#)
            .call("POST", "https://connect.signl4.com/webhook/S4SECRETteam/")
            .json("/body", B)
            .json("/title", T),
        case("simplepush", r#"spush://SPpass99@SPsecret01/topic1?priority=max&critical_volume=0.5"#, r#"spush://pw@spi_abc.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA/@m"#)
            .call("POST", "https://api.simplepu.sh/v1/tasks/json")
            .header("api-token", "SPsecret01")
            .json("/encryption/type", "personal")
            .json("/priority", 5),
        case("sinch", r#"sinch://abcdef0123:fedcba9876abcdef@15551234567/15557654321?region=eu"#, r#"sinch://abc:def@123/15557654321"#)
            .call("POST", "https://eu.sms.api.sinch.com/xms/v1/abcdef0123/batches")
            .bearer("fedcba9876abcdef")
            .json("/body", TB),
        case("slack", r#"slack://T1JJ3T3L2/A1BRTD4JD/TIiajkdnSECRETvi7FQ/#general"#, r#"slack://T1JJ3T3L2/A1BRTD4JD"#)
            .call("POST", "https://hooks.slack.com/services/T1JJ3T3L2/A1BRTD4JD/TIiajkdnSECRETvi7FQ")
            .json("/attachments/0/color", "#A32037")
            .json("/attachments/0/text", "Line1 &amp; &lt;b&gt;x&lt;/b&gt;\nLine2 'q' ü")
            .json("/attachments/0/title", r#"Alert "1" &lt;&amp;&gt;"#),
        case("smsc", r#"smsc://user1:SmscPassSECRET@79161234567"#, r#"smsc://user1@79161234567"#)
            .call("POST", "https://smsc.ru/sys/send.php")
            .form("mes", TB),
        case("smseagle", r#"smseagles://EagleTokSECRET@sms.example.com/+48123456789/%23group1?to=@alice"#, r#"smseagles://EagleTokSECRET@sms.example.com/"#)
            .ok(200, r#"{"result":{"status":"ok"}}"#)
            .call("POST", "https://sms.example.com/jsonrpc/sms")
            .json("/params/message", TB),
        case("smsmanager", r#"smsmgr://MgrKEYsecret@420777123456"#, r#"smsmgr://MgrKEYsecret@12"#)
            .call("GET", "https://http-api.smsmanager.cz/Send")
            .query("apikey", "MgrKEYsecret")
            .query("gateway", "high")
            .query("number", "420777123456")
            .query("message", TB),
        case("smstunnel", r#"smstunnel://TunnelKEYsecret/+15551234567"#, r#"smstunnel://TunnelKEYsecret/0551234567"#)
            .call("POST", "https://smstunnel.io/api/v1/sms/send")
            .header("x-api-key", "TunnelKEYsecret")
            .json("/message", TB),
        case("smtp2go", r#"smtp2go://noreply@example.com/S2Gsecret/to@example.com"#, r#"smtp2go://example.com/S2Gsecret"#)
            .call("POST", "https://api.smtp2go.com/v3/email/send")
            .json("/html_body", "Line1 &amp; &lt;b&gt;x&lt;/b&gt;<br>Line2 'q' ü")
            .json("/subject", T),
        case("sns", r#"sns://AKIAIOSFODNN7EXAMPLE/wJalrXUtnFEMIK7MDENGbPxRfiCYEXAMPLEKEY/us-east-1/+15551234567/%23alerts"#, r#"sns://AKIAIOSFODNN7EXAMPLE/wJalrXUtnFEMIK7MDENGbPxRfiCYEXAMPLEKEY/us-east-1"#)
            .ok(200, r#"<CreateTopicResponse><CreateTopicResult><TopicArn>arn:aws:sns:us-east-1:123456789012:alerts</TopicArn></CreateTopicResult></CreateTopicResponse>"#)
            .call("POST", "https://sns.us-east-1.amazonaws.com/")
            .header_prefix("authorization", "AWS4-HMAC-SHA256 ")
            .form("Message", TB),
        case("sogs", r#"sessions://a03c383cf63c3c4efe67acc52112a6dd734b3a946b9545f488aaa93da7991238:5eed5eed00112233445566778899aabbccddeeff0123456789abcdef5eed5eed@open.example.org/general"#, r#"sessions://a03c:5eed@open.example.org/general"#)
            .call("POST", "https://open.example.org/room/general/message")
            .header("x-sogs-pubkey", "00241f970a34c0db39705b9a4a7e8d1838f985174ac23abce2bcb43502d3eaa992"),
        case("sparetext", r#"sparetext://SpareKEYsecret/+15551234567"#, r#"sparetext://SpareKEYsecret"#)
            .ok(201, r#"{}"#)
            .call("POST", "https://sparetext.dev/api/v1/messages")
            .header("x-api-key", "SpareKEYsecret")
            .json("/text", TB),
        case("sparkpost", r#"sparkpost://noreply@example.com/SPKsecret/to@example.com"#, r#"sparkpost://noreply@example.com/SPKsecret?region=mars"#)
            .call("POST", "https://api.sparkpost.com/api/v1/transmissions/")
            .header("authorization", "SPKsecret")
            .json("/content/html", "Line1 &amp; &lt;b&gt;x&lt;/b&gt;<br>Line2 'q' ü")
            .json("/content/subject", T)
            .json("/substitution_data/app_body", "Line1 &amp; &lt;b&gt;x&lt;/b&gt;<br>Line2 'q' ü")
            .json("/substitution_data/app_title", T),
        case("spike", r#"spike://abcdef0123456789SECRET0123456789"#, r#"spike://short"#)
            .call("POST", "https://api.spike.sh/v1/alerts/abcdef0123456789SECRET0123456789")
            .json("/description", B)
            .json("/message", T),
        case("splunk", r#"victorops://route1@SplunkKeySecret1/my/entity?:failure=warning"#, r#"splunk://route1@key?:info=bogus"#)
            .call("POST", "https://alert.victorops.com/integrations/generic/20131114/alert/SplunkKeySecret1/route1")
            .json("/entity_display_name", T)
            .json("/state_message", B),
        case("spugpush", r#"spugpush://0123456789abcdef0123456789abcdef"#, r#"spugpush://short"#)
            .call("POST", "https://push.spug.dev/send/0123456789abcdef0123456789abcdef")
            .json("/content", B)
            .json("/title", T),
        case("squadcast", r#"squadcast://SquadKeySecret1?region=eu&priority=2&+env=prod"#, r#"squadcast://SquadKey?region=asia"#)
            .call("POST", "https://api.eu.squadcast.com/v2/incidents/api/SquadKeySecret1")
            .json("/description", B)
            .json("/message", T)
            .json("/priority", "P2")
            .json("/status", "trigger"),
        case("stackfield", r#"stackfield://0123abcd-4567-89ab-cdef-0123456789ab"#, r#"stackfield://not-a-uuid"#)
            .call("POST", "https://www.stackfield.com/apiwh/0123abcd-4567-89ab-cdef-0123456789ab")
            .json("/Title", TB),
        case("streamlabs", r#"strmlabs://ABCDEFGHIJ0123456789abcdefghij0123456789/?call=donations&amount=5"#, r#"strmlabs://short"#)
            .call("POST", "https://streamlabs.com/api/v1.0/donations")
            .form("message", TB),
        case("supabird", r#"supabird://SupabirdKEYsecret0123/myset?networks=x,linkedin"#, r#"supabird://short/myset"#)
            .call("POST", "https://api.supabird.io/v1/drafts")
            .bearer("SupabirdKEYsecret0123")
            .json("/text", TB),
        case("synology", r#"synologys://syno.example.com/SYNOsecretTOKEN"#, r#"synologys://syno.example.com"#)
            .call("POST", "https://syno.example.com/webapi/entry.cgi")
            .query("api", "SYNO.Chat.External")
            .query("method", "incoming")
            .query("version", "2")
            .query("token", "SYNOsecretTOKEN")
            .form("payload", r#"{"text":"Alert \"1\" <&>\r\nLine1 & <b>x</b>\nLine2 'q' ü"}"#),
        case("taskade", r#"taskade://TaskadeSECRETtoken/proj1/proj2"#, r#"taskade://TaskadeSECRETtoken"#)
            .ok(200, r#"{"item":[{"id":"t1"}]}"#)
            .call("POST", "https://www.taskade.com/api/v1/projects/proj1/tasks/")
            .bearer("TaskadeSECRETtoken")
            .json("/tasks/0/content", T)
            .json("/tasks/0/contentType", "text/plain")
            .call("PUT", "https://www.taskade.com/api/v1/projects/proj1/tasks/t1/note")
            .bearer("TaskadeSECRETtoken")
            .json("/type", "text/plain")
            .json("/value", "Line1 & <b>x</b> Line2 'q' ü")
            .call("POST", "https://www.taskade.com/api/v1/projects/proj2/tasks/")
            .bearer("TaskadeSECRETtoken")
            .json("/tasks/0/content", T)
            .json("/tasks/0/contentType", "text/plain")
            .call("PUT", "https://www.taskade.com/api/v1/projects/proj2/tasks/t1/note")
            .bearer("TaskadeSECRETtoken")
            .json("/type", "text/plain")
            .json("/value", "Line1 & <b>x</b> Line2 'q' ü"),
        case("tdcomms", r#"tdcomms://TdTokenSECRET/abcdefghijk1234567/+ABCDEFGHJK12345678"#, r#"tdcomms://TdTokenSECRET/short"#)
            .call("POST", "https://comms.todoist.com/api/v1.0/threads/add")
            .bearer("TdTokenSECRET")
            .json("/content", B)
            .json("/title", T)
            .call("POST", "https://comms.todoist.com/api/v1.0/comments/add")
            .bearer("TdTokenSECRET")
            .json("/content", "# Alert \"1\" <&>\r\nLine1 & <b>x</b>\nLine2 'q' ü"),
        case("teampager", r#"teampager://0123456789/tpwh_SECRET123/0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0?action=trigger"#, r#"teampager://0123456789/notasecret"#)
            .call("POST", "https://hooks.teampager.io/webhooks/0123456789")
            .header("x-webhook-key", "tpwh_SECRET123")
            .query("scheduleId", "0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0")
            .json("/description", B)
            .json("/status", "firing")
            .json("/summary", T),
        case("techuluspush", r#"push://8f14e45f-ceea-467a-9a6b-0a1b2c3d4e5f"#, r#"push://not-a-uuid"#)
            .call("POST", "https://push.techulus.com/api/v1/notify")
            .header("x-api-key", "8f14e45f-ceea-467a-9a6b-0a1b2c3d4e5f")
            .json("/body", B)
            .json("/title", T),
        case("telegram", r#"tgram://123456789:AABBccSECRET_dd/-100123456/@mychannel"#, r#"tgram://123456789:AABBccSECRET_dd"#)
            .call("POST", "https://api.telegram.org/bot123456789:AABBccSECRET_dd/sendMessage")
            .json("/parse_mode", "HTML")
            .json("/text", "<b>Alert &quot;1&quot; &lt;&amp;&gt;</b>\r\nLine1 &amp; &lt;b&gt;x&lt;/b&gt;\nLine2 &#39;q&#39; ü"),
        case("telesign", r#"telesign://CustID123:TeleKEYsecret@15551234567"#, r#"telesign://CustID123:TeleKEYsecret@15551234567?type=bogus"#)
            .call("POST", "https://rest-ww.telesign.com/v1/messaging")
            .basic("CustID123", "TeleKEYsecret")
            .form("message", TB),
        case("telnyx", r#"telnyx://TelnyxKEYsecret@15551234567/15557654321"#, r#"telnyx://TelnyxKEYsecret@123"#)
            .call("POST", "https://api.telnyx.com/v2/messages")
            .bearer("TelnyxKEYsecret")
            .json("/text", TB),
        case("teltonika", r#"teltonikas://admin:TeltPassSECRET@router.local/+15551234567"#, r#"teltonikas://admin:pw@router.local/+15551234567?modem=abc"#)
            .reply(r#"/login$"#, 200, r#"{"success":true,"data":{"token":"tk1"}}"#)
            .reply(r#"/modems/status$"#, 200, r#"{"success":true,"data":[{"id":"1-1","primary":true}]}"#)
            .ok(200, r#"{"success":true}"#)
            .call("POST", "https://router.local/api/login")
            .call("GET", "https://router.local/api/modems/status")
            .bearer("tk1")
            .call("POST", "https://router.local/api/messages/actions/send")
            .bearer("tk1")
            .json("/data/message", TB),
        case("textbee", r#"textbee://TextbeeKEYsecret/+15551234567"#, r#"textbee://TextbeeKEYsecret/+15551234567?sim=9"#)
            .ok(201, r#"{"data":{"success":true,"smsBatchId":"b1"}}"#)
            .call("POST", "https://api.textbee.dev/api/v1/gateway/send-sms")
            .header("x-api-key", "TextbeeKEYsecret")
            .json("/message", TB),
        case("threema", r#"threema://*THREEMA@THsecret123/ABCD1234"#, r#"threema://short@THsecret123/ABCD1234"#)
            .call("POST", "https://msgapi.threema.ch/send_simple")
            .form("text", TB),
        case("trigv", r#"trigv://trgv_abcd1234_abcdefghijABCDEFGHIJ0123456789xy/alerts/ops?urgency=time_sensitive"#, r#"trigv://trgv_short/alerts"#)
            .call("POST", "https://api.trigv.com/v1/events")
            .bearer("trgv_abcd1234_abcdefghijABCDEFGHIJ0123456789xy")
            .json("/description", B)
            .json("/level", "error")
            .json("/title", T),
        // Assembled at runtime so the fake SID never appears as a literal for secret scanners.
        case("twilio", format!("twilio://{}:TwilioTokSECRET@15551234567/15557654321", twilio_sid()), r#"twilio://XX0123:TwilioTokSECRET@15551234567/15557654321"#)
            .call("POST", format!("https://api.twilio.com/2010-04-01/Accounts/{}/Messages.json", twilio_sid()))
            .basic(&twilio_sid(), "TwilioTokSECRET")
            .form("Body", TB),
        case("twist", r#"twist://TWISTsecretPW:ops@example.com/alerts"#, r#"twist://ops@example.com"#)
            .reply(r#"/users/login$"#, 200, r#"{"token":"tk1","default_workspace":1}"#)
            .reply(r#"/channels/get$"#, 200, r#"[{"name":"alerts","id":5}]"#)
            .ok(200, r#"{"id":9}"#)
            .call("POST", "https://api.twist.com/api/v3/users/login")
            .call("POST", "https://api.twist.com/api/v3/channels/get")
            .bearer("tk1")
            .call("POST", "https://api.twist.com/api/v3/threads/add")
            .bearer("tk1")
            .form("title", T)
            .form("content", B)
            .call("POST", "https://api.twist.com/api/v3/users/logout")
            .bearer("tk1"),
        case("twitter", r#"x://TWckey/TWcsecret/TWakey/TWasecret/@alice"#, r#"x://TWckey/TWcsecret"#)
            .ok(200, r#"{"data":[{"username":"alice","id":"42"}]}"#)
            .call("GET", "https://api.twitter.com/2/users/by")
            .header_prefix("authorization", "OAuth ")
            .query("usernames", "alice")
            .call("POST", "https://api.twitter.com/2/dm_conversations/with/42/messages")
            .header_prefix("authorization", "OAuth ")
            .json("/text", TB),
        case("unlimitedmessaging", r#"umsg://UmsgTokSECRET/+15551234567/user@example.com"#, r#"umsg://UmsgTokSECRET/notvalid"#)
            .call("POST", "https://api.unlimitedmessaging.app/message")
            .bearer("UmsgTokSECRET")
            .header("x-um-client", "apprise")
            .header("x-um-language", "rust")
            .json("/text", TB),
        case("vapid", r#"vapid://ops@example.com/BCVxsr7N_eNgVRqvHtD0zTZsEc6-VV-JvLexhqUzORcxaOzi6-AYWXvTBHm4bjyPjs7Vd8pZGH6SRpkNtoIAiw4/BTBZMqHH6r4Tts7J_aSIgg/push.example.net/wpush/abc/yfWPiYE-n46HLnH0KqZOF1fJJU3MYrct3AELtAQ-oRw"#, r#"vapid://ops@example.com/BCVxsr7N_eNgVRqvHtD0zTZsEc6-VV-JvLexhqUzORcxaOzi6-AYWXvTBHm4bjyPjs7Vd8pZGH6SRpkNtoIAiw4/BTBZMqHH6r4Tts7J_aSIgg/push.example.net/wpush/abc/short"#)
            .call("POST", "https://push.example.net/wpush/abc")
            .header_prefix("authorization", "vapid t=")
            .header("content-type", "application/octet-stream")
            .header("content-encoding", "aes128gcm"),
        case("viber", r#"viber://VIBERsecretTOKEN/receiver1"#, r#"viber://VIBERsecretTOKEN"#)
            .ok(200, r#"{"status":0,"message_token":"m1"}"#)
            .call("POST", "https://chatapi.viber.com/pa/send_message")
            .header("x-viber-auth-token", "VIBERsecretTOKEN")
            .json("/text", TB)
            .json("/type", "text"),
        case("vikunja", r#"vikunjas://VikTokenSecret1@vik.example.com/%23Inbox/42?labels=arr&due=2h&remind=30m"#, r#"vikunja://VikTokenSecret1@vik.example.com/"#)
            .reply(r#"/projects$"#, 200, r#"[{"id":7,"title":"Inbox"}]"#)
            .ok(200, r#"{"id":100}"#)
            .call("GET", "https://vik.example.com/api/v1/projects")
            .bearer("VikTokenSecret1")
            .query("s", "Inbox")
            .call("GET", "https://vik.example.com/api/v1/labels")
            .bearer("VikTokenSecret1")
            .query("s", "arr")
            .call("PUT", "https://vik.example.com/api/v1/labels")
            .bearer("VikTokenSecret1")
            .call("PUT", "https://vik.example.com/api/v1/projects/7/tasks")
            .bearer("VikTokenSecret1")
            .json("/description", "Line1 &amp; &lt;b&gt;x&lt;/b&gt;<br/>Line2 &#39;q&#39; ü")
            .json("/priority", 4)
            .json("/title", T)
            .call("POST", "https://vik.example.com/api/v1/tasks/100/labels/bulk")
            .bearer("VikTokenSecret1")
            .call("PUT", "https://vik.example.com/api/v1/tasks/42/comments")
            .bearer("VikTokenSecret1")
            .json("/comment", "<p><strong>Alert &quot;1&quot; &lt;&amp;&gt;</strong></p>Line1 &amp; &lt;b&gt;x&lt;/b&gt;<br/>Line2 &#39;q&#39; ü"),
        case("vk", r#"vk://VKsecretTOKEN/12345"#, r#"vk://short/12345"#)
            .ok(200, r#"{"response":1}"#)
            .call("POST", "https://api.vk.ru/method/messages.send")
            .bearer("VKsecretTOKEN")
            .form("message", TB),
        case("voipms", r#"voipms://VoipPassSECRET:me@example.com/15551234567/15557654321"#, r#"voipms://VoipPassSECRET:me@example.com/15551234567/442071234567"#)
            .ok(200, r#"{"status":"success"}"#)
            .call("GET", "https://voip.ms/api/v1/rest.php")
            .query("api_username", "me@example.com")
            .query("api_password", "VoipPassSECRET")
            .query("did", "5551234567")
            .query("message", TB)
            .query("method", "sendSMS")
            .query("dst", "5557654321"),
        case("vonage", r#"nexmo://VonKey1:VonSecretSECRET@15551234567/15557654321"#, r#"vonage://VonKey1:VonSecretSECRET@15551234567?ttl=1"#)
            .call("POST", "https://rest.nexmo.com/sms/json")
            .form("text", TB),
        case("waha", r#"wahas://WAHAsecretKEY@waha.example.com/15551234567"#, r#"wahas://k@waha.example.com/x"#)
            .call("POST", "https://waha.example.com/api/sendText")
            .header("x-api-key", "WAHAsecretKEY")
            .json("/text", TB),
        case("wayvz", r#"wayvz://Sender@sk_live_WAYVZsecretKEY/15551234567"#, r#"wayvz://Sender@WAYVZsecretKEY/15551234567"#)
            .call("POST", "https://api.wayvzgroup.com/v1/messages")
            .bearer("sk_live_WAYVZsecretKEY")
            .json("/messages/0/content/text", TB)
            .json("/options/type", "transactional"),
        case("webexteams", r#"wxteams://WXhook0123456789WXhook0123456789WXhook0123456789WXhook0123456789WXhook0123456789AB"#, r#"wxteams://shorttoken"#)
            .call("POST", "https://api.ciscospark.com/v1/webhooks/incoming/WXhook0123456789WXhook0123456789WXhook0123456789WXhook0123456789WXhook0123456789AB")
            .json("/markdown", "**Alert \"1\" <&>**\r\nLine1 & <b>x</b>\nLine2 'q' ü"),
        case("wechat", r#"wechat://corp1:WCsecretKEY@1000002/@alice"#, r#"wechat://corp1:WCsecretKEY@abc/@alice"#)
            .ok(200, r#"{"errcode":0,"access_token":"at1"}"#)
            .call("GET", "https://qyapi.weixin.qq.com/cgi-bin/gettoken")
            .query("corpid", "corp1")
            .query("corpsecret", "WCsecretKEY")
            .call("POST", "https://qyapi.weixin.qq.com/cgi-bin/message/send")
            .query("access_token", "at1")
            .json("/msgtype", "text")
            .json("/text/content", TB),
        case("wecombot", r#"wecombot://WECOMsecretKEY"#, r#"wecombot://"#)
            .call("POST", "https://qyapi.weixin.qq.com/cgi-bin/webhook/send")
            .query("key", "WECOMsecretKEY")
            .json("/msgtype", "text")
            .json("/text/content", TB),
        case("whapi", r#"whapi://WHAPIsecretTOKEN/15551234567"#, r#"whapi://WHAPI%21bad/15551234567"#)
            .ok(200, r#"{"sent":true,"message":{"id":"w1"}}"#)
            .call("POST", "https://gate.whapi.cloud/messages/text")
            .bearer("WHAPIsecretTOKEN")
            .json("/body", TB),
        case("whatsapp", r#"whatsapp://WAsecretTOKEN@123456789/15551234567"#, r#"whatsapp://WAsecretTOKEN@abc/15551234567"#)
            .call("POST", "https://graph.facebook.com/v21.0/123456789/messages")
            .bearer("WAsecretTOKEN")
            .json("/text/body", TB),
        case("wirepusher", r#"wirepusher://WPRid0001?password=WPpass&type=t"#, r#"wirepusher://x?password=p"#)
            .ok(200, r#"{"results":{"WPRid0001":"success"}}"#)
            .call("POST", "https://wirepusher.com/send")
            .form("type", "t")
            .form("id", "WPRid0001"),
        case("workflows", r#"workflows://prod-01.westus.logic.azure.com/abc123/SIGSECRET123"#, r#"workflows://prod-01.westus.logic.azure.com/abc123"#)
            .call("POST", "https://prod-01.westus.logic.azure.com/workflows/abc123/triggers/manual/paths/invoke")
            .query("api-version", "2016-06-01")
            .query("sp", "/triggers/manual/run")
            .query("sv", "1.0")
            .query("sig", "SIGSECRET123")
            .json("/attachments/0/content/body/0/style", "heading")
            .json("/attachments/0/content/body/0/text", T)
            .json("/attachments/0/content/body/0/type", "TextBlock")
            .json("/attachments/0/content/body/1/style", "default")
            .json("/attachments/0/content/body/1/text", B)
            .json("/attachments/0/content/body/1/type", "TextBlock")
            .json("/attachments/0/content/type", "AdaptiveCard")
            .json("/attachments/0/contentType", "application/vnd.microsoft.card.adaptive")
            .json("/type", "message"),
        case("wpush", r#"wpush://WPUSHabcdefghijklmnopqrstuvwxyz0?channel=sms,app"#, r#"wpush://NOTWPUSHkey?channel=x"#)
            .ok(200, r#"{"code":0}"#)
            .call("POST", "https://api.wpush.cn/api/v1/send")
            .header("x-api-key", "WPUSHabcdefghijklmnopqrstuvwxyz0")
            .json("/content", B)
            .json("/title", T),
        case("wxpusher", r#"wxpusher://AT_WXsecret/UID_abc"#, r#"wxpusher://BAD_token/UID_abc"#)
            .ok(200, r#"{"code":1000,"data":[{"code":1000}]}"#)
            .call("POST", "https://wxpusher.zjiecode.com/api/send/message")
            .json("/content", B)
            .json("/contentType", 1)
            .json("/summary", T),
        case("xmatters", r#"xmatters://XMsecretKEY@acme/int-1/ops-team?recipients=bob"#, r#"xmatters://key@acme"#)
            .call("POST", "https://acme.xmatters.com/api/integration/1/functions/int-1/triggers")
            .query("apiKey", "XMsecretKEY")
            .json("/message", B)
            .json("/summary", T),
        case("xml", r#"xmls://hooks.example.com/in?:message=Body"#, r#"xmls://hooks.example.com/?:message=1bad"#)
            .call("POST", "https://hooks.example.com/in")
            .header("content-type", "application/xml; charset=utf-8")
            .body(T_HTML),
        case("youlmk", r#"youlmk://k_ABCDEFGHIJ1234"#, r#"youlmk://k_short"#)
            .call("POST", "https://youlmk.com/k/k_ABCDEFGHIJ1234")
            .json("/body", B)
            .json("/priority", "high")
            .json("/title", T),
        case("zalo", r#"zalo://12345:ZALOsecret/chat1"#, r#"zalo://abc:def/chat1"#)
            .call("POST", "https://bot-api.zaloplatforms.com/bot12345:ZALOsecret/sendMessage")
            .json("/text", TB),
        case("zoom", r#"zoom://ZOOMwebhookID/ZOOMsecretTOKEN"#, r#"zoom://ZOOMwebhookID/t?mode=bogus"#)
            .call("POST", "https://inbots.zoom.us/incoming/hook/ZOOMwebhookID")
            .header("authorization", "ZOOMsecretTOKEN")
            .query("format", "full")
            .json("/content/body/0/text", B)
            .json("/content/body/0/type", "message")
            .json("/content/head/text", T),
        case("zulip", r#"zulip://apprise-bot@myorg/abcdefghijklmnopqrstuvwxyzABCDEF/alerts"#, r#"zulip://apprise@myorg/shorttoken"#)
            .call("POST", "https://myorg.zulipchat.com/api/v1/messages")
            .basic("apprise-bot@myorg.zulipchat.com", "abcdefghijklmnopqrstuvwxyzABCDEF")
            .form("type", "stream")
            .form("topic", T)
            .form("content", B),
    ]
}
