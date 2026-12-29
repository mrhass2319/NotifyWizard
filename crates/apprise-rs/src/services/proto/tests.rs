//! Proto batch tests: parsing, redaction and loopback protocol contracts.

use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};

use crate::{parse, BodyFormat, Message, NotifyType, Outcome, Transport};

fn msg() -> Message {
    Message {
        title: "Download complete".into(),
        body: "Movie imported\nSecond line".into(),
        format: BodyFormat::Text,
        notify_type: NotifyType::Info,
        ..Default::default()
    }
}

/// (valid URL, expected id, secrets hidden by `redacted_url`, invalid URL)
fn cases() -> Vec<(&'static str, &'static str, Vec<&'static str>, &'static str)> {
    vec![
        ("rsyslog://logs.example.com/local5?logpid=no", "rsyslog", vec![], "rsyslog://logs.example.com/bogus"),
        (
            "mqtts://bob:MqttSECRET@broker.example.com/home/alerts?qos=1",
            "mqtt",
            vec!["MqttSECRET"],
            "mqtt://broker.example.com/home/%23",
        ),
        (
            "ircs://bot:IrcSECRET@irc.example.com/#ops:KeySECRET/alice",
            "irc",
            vec!["IrcSECRET", "KeySECRET"],
            "irc://irc.example.com/bad%20nick",
        ),
        (
            "growl://GrowlSECRET@growl.example.com?priority=high",
            "growl",
            vec!["GrowlSECRET"],
            "growl://h.example.com?version=3",
        ),
        ("aprs://n0call:12345@w1aw-5?locale=noam", "aprs", vec!["12345"], "aprs://N0CALL:-1@W1AW"),
        (
            "smpps://esme:SmppSEC@smsc.example.com/15551234567/15557654321",
            "smpp",
            vec!["SmppSEC"],
            "smpp://esme:pw@smsc.example.com/15551234567/123",
        ),
        (
            "amqps://rabbit:AmqpSECRET@mq.example.com/alerts?exchange=ex&+X-Run=1",
            "amqp",
            vec!["AmqpSECRET"],
            "amqp://mq.example.com/q?version=1.0",
        ),
        (
            "xmpps://bot:XmppSECRET@chat.example.com/alice/%23room@conf.example.com",
            "xmpp",
            vec!["XmppSECRET"],
            "xmpp://bot:pw@chat.example.com/a@b@c",
        ),
    ]
}

#[test]
fn parse_redact_and_reject() {
    for (url, id, secrets, bad) in cases() {
        let n = parse(url).unwrap_or_else(|e| panic!("{url}: {e}"));
        assert_eq!(n.service().id, id, "{url}");
        let red = n.redacted_url();
        for s in secrets {
            assert!(!red.contains(s), "{url} leaked {s} in {red}");
        }
        assert!(id == "aprs" || parse(&red.replace("****", "x")).is_ok(), "{red} does not reparse");
        assert!(parse(bad).is_err(), "{bad} should be rejected");
    }
}

#[test]
fn examples_parse() {
    let fill = [
        ("{callsign}", "N0CALL"),
        ("{passcode}", "12345"),
        ("{target_callsign}", "W1AW"),
        ("{password}", "pw"),
        ("{user}", "bob"),
        ("{host}", "example.com"),
        ("{channel}", "ops"),
        ("{topic}", "alerts"),
        ("{routing_key}", "alerts"),
        ("{from_phone}", "15551234567"),
        ("{to_phone}", "15557654321"),
        ("{target_jid}", "alice@example.com"),
    ];
    for (info, _) in super::REGISTRY {
        let mut url = info.example.to_string();
        for (k, v) in fill {
            url = url.replace(k, v);
        }
        assert!(!url.contains('{'), "unfilled placeholder in {url}");
        let n = parse(&url).unwrap_or_else(|e| panic!("{url}: {e}"));
        assert_eq!(n.service().id, info.id);
        assert_eq!(info.tier, 2);
    }
}

#[test]
fn strict_validation() {
    for bad in [
        "mqtt://broker.example.com/a+b",
        "mqtt://broker.example.com/t?version=5",
        "mqtt://broker.example.com/t?qos=3",
        "irc://irc.example.com/#ops?mode=bogus",
        "aprs://N0CALL:abc@W1AW",
        "aprs://N0CALL:12345@NOTACALL",
        "aprs://N0CALL:12345@W1AW?delay=9",
        "smpp://waytoolongsystemid:pw@smsc.example.com/15551234567/15557654321",
        "smpp://esme:pw@smsc.example.com/15551234567",
        "amqp://mq.example.com",
        "amqp://mq.example.com/q?priority=256",
        "xmpp://bot:pw@chat.example.com/x?mode=bogus",
        "xmpp://chat.example.com/x",
        "growl://h.example.com?priority=bogus&version=0",
    ] {
        assert!(parse(bad).is_err(), "{bad} should be rejected");
    }
}

// ---- loopback servers ---------------------------------------------------------

async fn listener() -> (TcpListener, u16) {
    let l = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let port = l.local_addr().expect("addr").port();
    (l, port)
}

/// Read from `s` into `buf` until it contains `needle`; returns the text.
async fn read_to(s: &mut TcpStream, buf: &mut Vec<u8>, needle: &str) -> String {
    let mut chunk = [0u8; 4096];
    while !String::from_utf8_lossy(buf).contains(needle) {
        let n = s.read(&mut chunk).await.expect("read");
        assert!(n > 0, "eof waiting for {needle}: {}", String::from_utf8_lossy(buf));
        buf.extend_from_slice(&chunk[..n]);
    }
    let text = String::from_utf8_lossy(buf).into_owned();
    buf.clear();
    text
}

#[tokio::test]
async fn rsyslog_contract() {
    let sock = UdpSocket::bind("127.0.0.1:0").await.expect("bind");
    let port = sock.local_addr().expect("addr").port();
    let n = parse(&format!("rsyslog://127.0.0.1:{port}/local0")).expect("parse");
    assert_eq!(n.send(&Transport::for_tests(), &msg()).await, Outcome::Accepted { provider_id: None });
    let mut buf = [0u8; 2048];
    let (len, _) = sock.recv_from(&mut buf).await.expect("recv");
    let text = String::from_utf8_lossy(&buf[..len]);
    // local0 (128) + info (6)
    assert!(text.starts_with("<134>- "), "{text}");
    assert!(text.contains("Download complete") && text.contains("Movie imported"), "{text}");
}

async fn mqtt_read(s: &mut TcpStream) -> (u8, Vec<u8>) {
    let h = s.read_u8().await.expect("header");
    let (mut len, mut shift) = (0usize, 0);
    loop {
        let b = s.read_u8().await.expect("len");
        len |= usize::from(b & 0x7f) << shift;
        shift += 7;
        if b & 0x80 == 0 {
            break;
        }
    }
    let mut body = vec![0u8; len];
    s.read_exact(&mut body).await.expect("body");
    (h, body)
}

#[tokio::test]
async fn mqtt_contract_qos1() {
    let (l, port) = listener().await;
    let server = tokio::spawn(async move {
        let (mut s, _) = l.accept().await.expect("accept");
        let (h, connect) = mqtt_read(&mut s).await;
        assert_eq!(h, 0x10);
        assert_eq!(&connect[..7], b"\x00\x04MQTT\x04");
        assert!(connect.windows(9).any(|w| w == b"MqttS3cr!"), "password sent");
        s.write_all(&[0x20, 2, 0, 0]).await.expect("connack");
        let (h, publish) = mqtt_read(&mut s).await;
        assert_eq!(h, 0x32, "QoS 1 publish");
        assert_eq!(&publish[..13], b"\x00\x0bhome/alerts");
        let pid = &publish[13..15];
        assert!(String::from_utf8_lossy(&publish[15..]).contains("Movie imported"));
        s.write_all(&[0x40, 2, pid[0], pid[1]]).await.expect("puback");
        let (h, _) = mqtt_read(&mut s).await;
        assert_eq!(h, 0xE0, "disconnect");
    });
    let n = parse(&format!("mqtt://bob:MqttS3cr!@127.0.0.1:{port}/home/alerts?qos=1")).expect("parse");
    assert_eq!(n.send(&Transport::for_tests(), &msg()).await, Outcome::Accepted { provider_id: None });
    server.await.expect("server");
}

/// Batch rejection mapping: broker/server refusals map to the right outcome.
#[tokio::test]
async fn rejection_mapping() {
    for (rc, permanent) in [(4u8, true), (5, true), (3, false)] {
        let (l, port) = listener().await;
        tokio::spawn(async move {
            let (mut s, _) = l.accept().await.expect("accept");
            let _ = mqtt_read(&mut s).await;
            s.write_all(&[0x20, 2, 0, rc]).await.expect("connack");
        });
        let n = parse(&format!("mqtt://bob:BadSECRET@127.0.0.1:{port}/t")).expect("parse");
        let out = n.send(&Transport::for_tests(), &msg()).await;
        match out {
            Outcome::Rejected { reason } if permanent => assert!(!reason.contains("BadSECRET")),
            Outcome::Transient { .. } if !permanent => {}
            o => panic!("rc={rc}: unexpected {o:?}"),
        }
    }
    for (code, permanent) in [("402", true), ("500", false)] {
        let (l, port) = listener().await;
        tokio::spawn(async move {
            let (mut s, _) = l.accept().await.expect("accept");
            let mut buf = Vec::new();
            read_to(&mut s, &mut buf, "Enabled: True\r\n\r\n").await;
            let reply = format!("GNTP/1.0 -ERROR NONE\r\nError-Code: {code}\r\nError-Description: nope\r\n\r\n");
            s.write_all(reply.as_bytes()).await.expect("reply");
        });
        let n = parse(&format!("growl://127.0.0.1:{port}")).expect("parse");
        let out = n.send(&Transport::for_tests(), &msg()).await;
        assert_eq!(matches!(out, Outcome::Rejected { .. }), permanent, "{code}: {out:?}");
        assert_eq!(matches!(out, Outcome::Transient { .. }), !permanent, "{code}: {out:?}");
    }
}

#[tokio::test]
async fn irc_contract() {
    let (l, port) = listener().await;
    let server = tokio::spawn(async move {
        let (mut s, _) = l.accept().await.expect("accept");
        let mut buf = Vec::new();
        let mut hello = read_to(&mut s, &mut buf, "USER ").await;
        if !hello.split("USER ").nth(1).is_some_and(|r| r.contains("\r\n")) {
            hello += &read_to(&mut s, &mut buf, "\r\n").await;
        }
        assert!(hello.contains("PASS IrcS3cret\r\n") && hello.contains("NICK bot\r\n"), "{hello}");
        s.write_all(b"PING :x1\r\n:srv 001 bot :Welcome\r\n").await.expect("welcome");
        let join = read_to(&mut s, &mut buf, "JOIN #ops").await;
        assert!(join.contains("PONG :x1"), "{join}");
        s.write_all(b":bot!b@h JOIN #ops\r\n").await.expect("joined");
        let rest = read_to(&mut s, &mut buf, "QUIT").await;
        assert!(rest.contains("PRIVMSG #ops :Download complete\r\n"), "{rest}");
        assert!(rest.contains("PRIVMSG #ops :Movie imported\r\n"), "{rest}");
        assert!(rest.contains("PRIVMSG alice :Second line\r\n"), "{rest}");
    });
    let n = parse(&format!("irc://bot:IrcS3cret@127.0.0.1:{port}/#ops/alice")).expect("parse");
    assert_eq!(n.send(&Transport::for_tests(), &msg()).await, Outcome::Accepted { provider_id: None });
    server.await.expect("server");
}

#[tokio::test]
async fn growl_contract() {
    let (l, port) = listener().await;
    let server = tokio::spawn(async move {
        let mut seen = Vec::new();
        for _ in 0..2 {
            let (mut s, _) = l.accept().await.expect("accept");
            let mut buf = Vec::new();
            let req = read_to(&mut s, &mut buf, "\r\n\r\n").await;
            let req = if req.starts_with("GNTP/1.0 REGISTER") && !req.contains("Enabled: True\r\n\r\n") {
                req + &read_to(&mut s, &mut buf, "\r\n\r\n").await
            } else {
                req
            };
            s.write_all(b"GNTP/1.0 -OK NONE\r\n\r\n").await.expect("ok");
            seen.push(req);
        }
        seen
    });
    let n = parse(&format!("growl://GrowlPw@127.0.0.1:{port}")).expect("parse");
    assert_eq!(n.send(&Transport::for_tests(), &msg()).await, Outcome::Accepted { provider_id: None });
    let seen = server.await.expect("server");
    assert!(seen[0].starts_with("GNTP/1.0 REGISTER NONE SHA256:"), "{}", seen[0]);
    let notify = &seen[1];
    assert!(notify.contains("Notification-Title: Download complete\r\n"), "{notify}");
    assert!(notify.contains("Notification-Text: Movie imported Second line\r\n"), "{notify}");
    // Verify the GNTP key hash: hex(sha256(sha256(password + salt))).
    let auth = notify.lines().next().and_then(|l| l.rsplit("SHA256:").next()).expect("auth");
    let (hash, salt) = auth.split_once('.').expect("salt");
    let mut basis = b"GrowlPw".to_vec();
    basis.extend(hex::decode(salt).expect("hex"));
    assert_eq!(hash, hex::encode_upper(Sha256::digest(Sha256::digest(&basis))));
}

#[tokio::test]
async fn aprs_contract() {
    let (l, port) = listener().await;
    let server = tokio::spawn(async move {
        let (mut s, _) = l.accept().await.expect("accept");
        s.write_all(b"# aprsc 2.1.14\r\n").await.expect("banner");
        let mut buf = Vec::new();
        let login = read_to(&mut s, &mut buf, "\r\n").await;
        assert!(login.starts_with("user N0CALL pass 12345 vers apprise"), "{login}");
        s.write_all(b"# logresp N0CALL verified, server T2TEST\r\n").await.expect("logresp");
        read_to(&mut s, &mut buf, "\r\n").await
    });
    let n = super::aprs::parse_at("aprs://n0call:12345@w1aw", "127.0.0.1", port).expect("parse");
    assert_eq!(n.send(&Transport::for_tests(), &msg()).await, Outcome::Accepted { provider_id: None });
    let line = server.await.expect("server");
    assert_eq!(line, "N0CALL>APPRIS::W1AW     :Download complete Movie imported Second line\r\n");
}

async fn smpp_read(s: &mut TcpStream) -> (u32, u32, Vec<u8>) {
    let len = s.read_u32().await.expect("len") as usize;
    let cmd = s.read_u32().await.expect("cmd");
    let _status = s.read_u32().await.expect("status");
    let seq = s.read_u32().await.expect("seq");
    let mut body = vec![0u8; len - 16];
    s.read_exact(&mut body).await.expect("body");
    (cmd, seq, body)
}

async fn smpp_reply(s: &mut TcpStream, cmd: u32, seq: u32, body: &[u8]) {
    let mut out = Vec::new();
    for v in [16 + body.len() as u32, cmd | 0x8000_0000, 0, seq] {
        out.extend_from_slice(&v.to_be_bytes());
    }
    out.extend_from_slice(body);
    s.write_all(&out).await.expect("reply");
}

#[tokio::test]
async fn smpp_contract() {
    let (l, port) = listener().await;
    let server = tokio::spawn(async move {
        let (mut s, _) = l.accept().await.expect("accept");
        let (cmd, seq, body) = smpp_read(&mut s).await;
        assert_eq!(cmd, 2, "bind_transmitter");
        assert!(body.starts_with(b"esme\0SmppPw\0\0\x34"), "{body:?}");
        smpp_reply(&mut s, cmd, seq, b"SMSC\0").await;
        let (cmd, seq, body) = smpp_read(&mut s).await;
        assert_eq!(cmd, 4, "submit_sm");
        assert!(body.starts_with(b"\0\x01\x0115551234567\0\x01\x0115557654321\0\0\0\0\0\0\x01\0\0\0"), "{body:?}");
        let text: &[u8] = b"Download complete\r\nMovie imported\nSecond line";
        assert!(body.ends_with(text), "{body:?}");
        assert_eq!(usize::from(body[body.len() - text.len() - 1]), text.len(), "sm_length");
        smpp_reply(&mut s, cmd, seq, b"msg-1\0").await;
        let (cmd, seq, _) = smpp_read(&mut s).await;
        assert_eq!(cmd, 6, "unbind");
        smpp_reply(&mut s, cmd, seq, b"").await;
    });
    let n = parse(&format!("smpp://esme:SmppPw@127.0.0.1:{port}/15551234567/15557654321")).expect("parse");
    assert_eq!(n.send(&Transport::for_tests(), &msg()).await, Outcome::Accepted { provider_id: Some("msg-1".into()) });
    server.await.expect("server");
}

async fn amqp_read(s: &mut TcpStream) -> (u8, Vec<u8>) {
    let kind = s.read_u8().await.expect("type");
    let _channel = s.read_u16().await.expect("channel");
    let len = s.read_u32().await.expect("size") as usize;
    let mut payload = vec![0u8; len];
    s.read_exact(&mut payload).await.expect("payload");
    assert_eq!(s.read_u8().await.expect("end"), 0xCE);
    (kind, payload)
}

async fn amqp_method(s: &mut TcpStream, channel: u16, class: u16, id: u16, args: &[u8]) {
    let mut p = Vec::new();
    p.extend_from_slice(&class.to_be_bytes());
    p.extend_from_slice(&id.to_be_bytes());
    p.extend_from_slice(args);
    let mut f = vec![1];
    f.extend_from_slice(&channel.to_be_bytes());
    f.extend_from_slice(&(p.len() as u32).to_be_bytes());
    f.extend_from_slice(&p);
    f.push(0xCE);
    s.write_all(&f).await.expect("write");
}

fn method_id(p: &[u8]) -> (u16, u16) {
    (u16::from_be_bytes([p[0], p[1]]), u16::from_be_bytes([p[2], p[3]]))
}

#[tokio::test]
async fn amqp_contract() {
    let (l, port) = listener().await;
    let server = tokio::spawn(async move {
        let (mut s, _) = l.accept().await.expect("accept");
        let mut hdr = [0u8; 8];
        s.read_exact(&mut hdr).await.expect("protocol header");
        assert_eq!(&hdr, b"AMQP\x00\x00\x09\x01");
        // connection.start: version, empty properties, mechanisms, locales
        let mut start = vec![0, 9, 0, 0, 0, 0];
        start.extend_from_slice(&14u32.to_be_bytes());
        start.extend_from_slice(b"AMQPLAIN PLAIN");
        start.extend_from_slice(&5u32.to_be_bytes());
        start.extend_from_slice(b"en_US");
        amqp_method(&mut s, 0, 10, 10, &start).await;
        let (_, ok) = amqp_read(&mut s).await;
        assert_eq!(method_id(&ok), (10, 11));
        assert!(ok.windows(18).any(|w| w == b"\0rabbit\0AmqpS3cret"), "PLAIN response");
        let mut tune = 2047u16.to_be_bytes().to_vec();
        tune.extend_from_slice(&131_072u32.to_be_bytes());
        tune.extend_from_slice(&60u16.to_be_bytes());
        amqp_method(&mut s, 0, 10, 30, &tune).await;
        assert_eq!(method_id(&amqp_read(&mut s).await.1), (10, 31));
        let (_, open) = amqp_read(&mut s).await;
        assert_eq!(method_id(&open), (10, 40));
        assert_eq!(&open[4..7], b"\x02vh");
        amqp_method(&mut s, 0, 10, 41, &[0]).await;
        assert_eq!(method_id(&amqp_read(&mut s).await.1), (20, 10));
        amqp_method(&mut s, 1, 20, 11, &[0, 0, 0, 0]).await;
        assert_eq!(method_id(&amqp_read(&mut s).await.1), (85, 10));
        amqp_method(&mut s, 1, 85, 11, &[]).await;
        let (_, publish) = amqp_read(&mut s).await;
        assert_eq!(method_id(&publish), (60, 40));
        assert_eq!(&publish[6..], b"\x02ex\x06alerts\x01");
        let (kind, header) = amqp_read(&mut s).await;
        assert_eq!(kind, 2);
        let size = u64::from_be_bytes(header[4..12].try_into().expect("size"));
        assert!(header.windows(25).any(|w| w == b"text/plain; charset=utf-8"), "content type");
        assert!(header.windows(5).any(|w| w == b"X-Run"), "custom header");
        let (kind, body) = amqp_read(&mut s).await;
        assert_eq!(kind, 3);
        assert_eq!(body.len() as u64, size);
        assert_eq!(body, b"Download complete\r\nMovie imported\nSecond line");
        let mut ack = 1u64.to_be_bytes().to_vec();
        ack.push(0);
        amqp_method(&mut s, 1, 60, 80, &ack).await;
        assert_eq!(method_id(&amqp_read(&mut s).await.1), (10, 50));
        amqp_method(&mut s, 0, 10, 51, &[]).await;
    });
    let url = format!("amqp://rabbit:AmqpS3cret@127.0.0.1:{port}/alerts?exchange=ex&vhost=vh&+X-Run=7");
    let n = parse(&url).expect("parse");
    assert_eq!(n.send(&Transport::for_tests(), &msg()).await, Outcome::Accepted { provider_id: None });
    server.await.expect("server");
}

#[tokio::test]
async fn xmpp_contract() {
    const OPEN: &str = "<?xml version='1.0'?><stream:stream from='example.com' id='s1' version='1.0' \
                        xmlns='jabber:client' xmlns:stream='http://etherx.jabber.org/streams'>";
    let (l, port) = listener().await;
    let server = tokio::spawn(async move {
        let (mut s, _) = l.accept().await.expect("accept");
        let mut buf = Vec::new();
        read_to(&mut s, &mut buf, "<stream:stream").await;
        let features = "<stream:features><mechanisms xmlns='urn:ietf:params:xml:ns:xmpp-sasl'>\
                        <mechanism>SCRAM-SHA-1</mechanism><mechanism>PLAIN</mechanism></mechanisms></stream:features>";
        s.write_all(format!("{OPEN}{features}").as_bytes()).await.expect("features");
        let auth = read_to(&mut s, &mut buf, "</auth>").await;
        let b64 = auth.split('>').nth(1).and_then(|x| x.split('<').next()).expect("b64");
        use base64::Engine;
        let creds = base64::engine::general_purpose::STANDARD.decode(b64).expect("base64");
        assert_eq!(creds, b"\0bot\0XmppS3cret");
        s.write_all(b"<success xmlns='urn:ietf:params:xml:ns:xmpp-sasl'/>").await.expect("success");
        read_to(&mut s, &mut buf, "<stream:stream").await;
        let features = "<stream:features><bind xmlns='urn:ietf:params:xml:ns:xmpp-bind'/>\
                        <session xmlns='urn:ietf:params:xml:ns:xmpp-session'><optional/></session></stream:features>";
        s.write_all(format!("{OPEN}{features}").as_bytes()).await.expect("features");
        let bind = read_to(&mut s, &mut buf, "</iq>").await;
        assert!(bind.contains("<resource>Apprise</resource>"), "{bind}");
        s.write_all(
            b"<iq type=\"result\" id=\"bind1\"><bind xmlns='urn:ietf:params:xml:ns:xmpp-bind'>\
                      <jid>bot@example.com/Apprise</jid></bind></iq>",
        )
        .await
        .expect("bound");
        read_to(&mut s, &mut buf, "</stream:stream>").await
    });
    let n = parse(&format!("xmpp://bot:XmppS3cret@127.0.0.1:{port}/alice@example.com?subject=yes")).expect("parse");
    // The JID domain comes from the URL host here.
    assert_eq!(n.send(&Transport::for_tests(), &msg()).await, Outcome::Accepted { provider_id: None });
    let rest = server.await.expect("server");
    assert!(!rest.contains("<iq type='set' id='sess1'"), "optional session must be skipped: {rest}");
    assert!(rest.contains("<presence/>"), "{rest}");
    assert!(
        rest.contains(
            "<message to='alice@example.com' type='chat' id='apprise0'><subject>Download complete</subject>\
             <body>Movie imported\nSecond line</body></message>"
        ),
        "{rest}"
    );
}

#[tokio::test]
async fn xmpp_requires_starttls_offer() {
    let (l, port) = listener().await;
    tokio::spawn(async move {
        let (mut s, _) = l.accept().await.expect("accept");
        let mut buf = Vec::new();
        read_to(&mut s, &mut buf, "<stream:stream").await;
        let _ = s
            .write_all(
                b"<stream:stream xmlns:stream='http://etherx.jabber.org/streams'><stream:features>\
                  <mechanisms><mechanism>PLAIN</mechanism></mechanisms></stream:features>",
            )
            .await;
        let _ = s.read(&mut [0u8; 64]).await;
    });
    let n = parse(&format!("xmpps://bot:XmppS3cret@127.0.0.1:{port}/alice")).expect("parse");
    let out = n.send(&Transport::for_tests(), &msg()).await;
    assert!(matches!(&out, Outcome::Rejected { reason } if reason.contains("STARTTLS")), "{out:?}");
}

/// Per-protocol refusals (auth failures, error statuses) map to failures.
#[tokio::test]
async fn upstream_refusals() {
    // SMPP: bind_transmitter_resp with ESME_RINVPASWD / ESME_RTHROTTLED.
    for (status, transient) in [(0x0Eu32, false), (0x58, true)] {
        let (l, port) = listener().await;
        tokio::spawn(async move {
            let (mut s, _) = l.accept().await.expect("accept");
            let (cmd, seq, _) = smpp_read(&mut s).await;
            let mut out = Vec::new();
            for v in [16u32, cmd | 0x8000_0000, status, seq] {
                out.extend_from_slice(&v.to_be_bytes());
            }
            s.write_all(&out).await.expect("reply");
        });
        let n = parse(&format!("smpp://esme:SmppPw@127.0.0.1:{port}/15551234567/15557654321")).expect("parse");
        let out = n.send(&Transport::for_tests(), &msg()).await;
        assert_eq!(matches!(out, Outcome::Transient { .. }), transient, "smpp {status:#x}: {out:?}");
        assert_eq!(matches!(out, Outcome::Rejected { .. }), !transient, "smpp {status:#x}: {out:?}");
    }

    // AMQP: broker drops the connection after bad PLAIN credentials.
    let (l, port) = listener().await;
    tokio::spawn(async move {
        let (mut s, _) = l.accept().await.expect("accept");
        let mut hdr = [0u8; 8];
        s.read_exact(&mut hdr).await.expect("protocol header");
        let mut start = vec![0, 9, 0, 0, 0, 0];
        start.extend_from_slice(&5u32.to_be_bytes());
        start.extend_from_slice(b"PLAIN");
        start.extend_from_slice(&5u32.to_be_bytes());
        start.extend_from_slice(b"en_US");
        amqp_method(&mut s, 0, 10, 10, &start).await;
        let _ = amqp_read(&mut s).await;
    });
    let n = parse(&format!("amqp://rabbit:BadS3cret@127.0.0.1:{port}/alerts")).expect("parse");
    let out = n.send(&Transport::for_tests(), &msg()).await;
    assert!(matches!(&out, Outcome::Rejected { reason } if !reason.contains("BadS3cret")), "amqp: {out:?}");

    // IRC: 464 Password incorrect.
    let (l, port) = listener().await;
    tokio::spawn(async move {
        let (mut s, _) = l.accept().await.expect("accept");
        let mut buf = Vec::new();
        read_to(&mut s, &mut buf, "USER ").await;
        let _ = s.write_all(b":srv 464 bot :Password incorrect\r\n").await;
        let _ = s.read(&mut [0u8; 256]).await;
    });
    let n = parse(&format!("irc://bot:IrcS3cret@127.0.0.1:{port}/#ops")).expect("parse");
    let out = n.send(&Transport::for_tests(), &msg()).await;
    assert!(matches!(&out, Outcome::Rejected { reason } if reason.contains("Password incorrect")), "irc: {out:?}");

    // XMPP: SASL <failure/>.
    let (l, port) = listener().await;
    tokio::spawn(async move {
        let (mut s, _) = l.accept().await.expect("accept");
        let mut buf = Vec::new();
        read_to(&mut s, &mut buf, "<stream:stream").await;
        let _ = s
            .write_all(
                b"<stream:stream xmlns:stream='http://etherx.jabber.org/streams' version='1.0'><stream:features>\
                  <mechanisms xmlns='urn:ietf:params:xml:ns:xmpp-sasl'><mechanism>PLAIN</mechanism></mechanisms>\
                  </stream:features>",
            )
            .await;
        read_to(&mut s, &mut buf, "</auth>").await;
        let _ = s.write_all(b"<failure xmlns='urn:ietf:params:xml:ns:xmpp-sasl'><not-authorized/></failure>").await;
        let _ = s.read(&mut [0u8; 256]).await;
    });
    let n = parse(&format!("xmpp://bot:XmppS3cret@127.0.0.1:{port}/alice@example.com")).expect("parse");
    let out = n.send(&Transport::for_tests(), &msg()).await;
    assert!(matches!(&out, Outcome::Rejected { reason } if reason.contains("authentication")), "xmpp: {out:?}");

    // APRS-IS: unverified login.
    let (l, port) = listener().await;
    tokio::spawn(async move {
        let (mut s, _) = l.accept().await.expect("accept");
        s.write_all(b"# aprsc 2.1.14\r\n").await.expect("banner");
        let mut buf = Vec::new();
        read_to(&mut s, &mut buf, "\r\n").await;
        let _ = s.write_all(b"# logresp N0CALL unverified, server T2TEST\r\n").await;
        let _ = s.read(&mut [0u8; 256]).await;
    });
    let n = super::aprs::parse_at("aprs://n0call:12345@w1aw", "127.0.0.1", port).expect("parse");
    let out = n.send(&Transport::for_tests(), &msg()).await;
    assert!(matches!(&out, Outcome::Rejected { reason } if reason.contains("passcode")), "aprs: {out:?}");
}
