//! MQTT 3.1 / 3.1.1 publisher. Ported from Apprise `mqtt.py` (which uses
//! paho-mqtt); the minimal client protocol is implemented here directly.

use async_trait::async_trait;
use secrecy::SecretString;

use super::net::{self, Conn};
use crate::format::merged;
use crate::services::*;
use crate::transport::rejected;
use crate::url::{enc, split_list, AppriseUrl};
use crate::{BodyFormat, Message, Transport};

pub(crate) static INFO: ServiceInfo = ServiceInfo {
    id: "mqtt",
    name: "MQTT Notification",
    schemas: &["mqtt", "mqtts"],
    docs_url: "https://appriseit.com/services/mqtt/",
    tier: 2,
    supports_markdown: false,
    supports_html: false,
    max_body_len: Some(MAX_REMAINING),
    example: "mqtts://{user}:{password}@{host}/{topic}",
};

const MAX_REMAINING: usize = 268_435_455;
const KEEPALIVE: u16 = 30;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Version {
    V31,
    V311,
}

impl Version {
    fn label(self) -> &'static str {
        match self {
            Version::V31 => "v3.1",
            Version::V311 => "v3.1.1",
        }
    }
}

pub(crate) struct Mqtt {
    secure: bool,
    host: String,
    port: u16,
    user: Option<String>,
    password: Option<SecretString>,
    topics: Vec<String>,
    version: Version,
    qos: u8,
    client_id: Option<String>,
    session: bool,
    retain: bool,
}

fn valid_topic(t: &str) -> bool {
    !t.is_empty() && t.len() <= 65535 && !t.chars().any(|c| c.is_control() || c == '+' || c == '#')
}

pub(crate) fn parse(url: &str) -> Result<Box<dyn Notifier>, ParseError> {
    let u = AppriseUrl::parse(url)?;
    let secure = u.schema == "mqtts";
    let host = u.hostname()?;
    let mut topics = split_list(&u.path.join("/"));
    topics.extend(u.get_list("to"));
    if topics.is_empty() {
        return Err(ParseError::Missing("topic"));
    }
    if let Some(bad) = topics.iter().find(|t| !valid_topic(t)) {
        return Err(invalid("topic", format!("`{bad}` is not a valid publish topic")));
    }
    let version = match u.get("version").map(|v| v.chars().filter(char::is_ascii_digit).collect::<String>()) {
        None => Version::V311,
        Some(v) if v == "311" => Version::V311,
        Some(v) if v == "31" => Version::V31,
        Some(v) if v == "5" || v == "50" => return Err(invalid("version", "MQTT v5 is not supported")),
        Some(_) => return Err(invalid("version", "expected v3.1.1 or v3.1")),
    };
    let qos = match u.get("qos") {
        None => 0,
        Some(q) => {
            q.trim().parse::<u8>().ok().filter(|q| *q <= 2).ok_or_else(|| invalid("qos", "expected 0, 1 or 2"))?
        }
    };
    let client_id = match u.get("client_id") {
        Some(c) => Some(token(Some(c), "client_id", 1..=64, |c| c.is_ascii_graphic())?),
        None => None,
    };
    let user = u.user.clone();
    if let Some(user) = &user {
        if user.len() > 65535 || user.chars().any(char::is_control) {
            return Err(invalid("user", "unexpected format"));
        }
    }
    if u.password.as_ref().is_some_and(|p| p.len() > 65535) {
        return Err(invalid("password", "too long"));
    }
    Ok(Box::new(Mqtt {
        secure,
        host,
        port: u.port.unwrap_or(if secure { 8883 } else { 1883 }),
        password: u.password.clone().filter(|_| user.is_some()).map(secret),
        user,
        topics,
        version,
        qos,
        session: client_id.is_some() && u.get_bool("session", false),
        client_id,
        retain: u.get_bool("retain", false),
    }))
}

fn put_str(out: &mut Vec<u8>, s: &[u8]) {
    let len = u16::try_from(s.len()).unwrap_or(u16::MAX);
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(&s[..usize::from(len)]);
}

fn packet(header: u8, body: &[u8]) -> Result<Vec<u8>, Outcome> {
    if body.len() > MAX_REMAINING {
        return Err(rejected("MQTT packet too large"));
    }
    let mut out = vec![header];
    let mut n = body.len();
    loop {
        let mut b = (n % 128) as u8;
        n /= 128;
        if n > 0 {
            b |= 0x80;
        }
        out.push(b);
        if n == 0 {
            break;
        }
    }
    out.extend_from_slice(body);
    Ok(out)
}

async fn read_packet(conn: &mut Conn) -> Result<(u8, Vec<u8>), Outcome> {
    let header = conn.read_exact(1).await?[0];
    let mut len = 0usize;
    for i in 0..4 {
        let b = conn.read_exact(1).await?[0];
        len |= usize::from(b & 0x7f) << (7 * i);
        if b & 0x80 == 0 {
            return Ok((header, conn.read_exact(len).await?));
        }
    }
    Err(rejected("malformed MQTT packet length"))
}

/// Wait for a packet of type `kind` carrying packet identifier `pid`.
async fn expect_ack(conn: &mut Conn, kind: u8, pid: u16) -> Result<(), Outcome> {
    loop {
        let (h, body) = read_packet(conn).await?;
        if h >> 4 == kind && body.get(..2) == Some(&pid.to_be_bytes()[..]) {
            return Ok(());
        }
    }
}

impl Mqtt {
    fn connect_packet(&self) -> Result<Vec<u8>, Outcome> {
        let mut b = Vec::new();
        match self.version {
            Version::V311 => {
                put_str(&mut b, b"MQTT");
                b.push(4);
            }
            Version::V31 => {
                put_str(&mut b, b"MQIsdp");
                b.push(3);
            }
        }
        let mut flags = 0u8;
        if !self.session {
            flags |= 0x02;
        }
        if self.user.is_some() {
            flags |= 0x80;
            if self.password.is_some() {
                flags |= 0x40;
            }
        }
        b.push(flags);
        b.extend_from_slice(&KEEPALIVE.to_be_bytes());
        let generated;
        let client_id = match &self.client_id {
            Some(c) => c.as_str(),
            None => {
                generated = format!("apprise{}", &uuid::Uuid::new_v4().simple().to_string()[..16]);
                generated.as_str()
            }
        };
        put_str(&mut b, client_id.as_bytes());
        if let Some(user) = &self.user {
            put_str(&mut b, user.as_bytes());
            if let Some(pw) = &self.password {
                put_str(&mut b, expose(pw).as_bytes());
            }
        }
        packet(0x10, &b)
    }

    async fn publish(&self, conn: &mut Conn, topic: &str, payload: &[u8], pid: u16) -> Result<(), Outcome> {
        let mut b = Vec::with_capacity(payload.len() + topic.len() + 4);
        put_str(&mut b, topic.as_bytes());
        if self.qos > 0 {
            b.extend_from_slice(&pid.to_be_bytes());
        }
        b.extend_from_slice(payload);
        let header = 0x30 | (self.qos << 1) | u8::from(self.retain);
        conn.write_all(&packet(header, &b)?).await?;
        match self.qos {
            1 => expect_ack(conn, 4, pid).await.map_err(net::after_send),
            2 => {
                expect_ack(conn, 5, pid).await.map_err(net::after_send)?;
                conn.write_all(&packet(0x62, &pid.to_be_bytes())?).await.map_err(net::after_send)?;
                expect_ack(conn, 7, pid).await.map_err(net::after_send)
            }
            _ => Ok(()),
        }
    }

    async fn run(&self, transport: &Transport, payload: &[u8]) -> Result<(), Outcome> {
        let secrets = self.password.iter().map(|p| expose(p).to_string()).collect();
        let mut conn = Conn::connect(transport, &self.host, self.port, self.secure, false, secrets).await?;
        conn.write_all(&self.connect_packet()?).await?;
        let (h, body) = read_packet(&mut conn).await?;
        if h != 0x20 || body.len() < 2 {
            return Err(rejected("unexpected reply to MQTT CONNECT"));
        }
        match body[1] {
            0 => {}
            3 => return Err(Outcome::Transient { reason: "MQTT server unavailable".into(), retry_after: None }),
            1 => return Err(rejected("MQTT protocol version refused")),
            2 => return Err(rejected("MQTT client identifier rejected")),
            4 => return Err(rejected("MQTT bad user name or password")),
            5 => return Err(rejected("MQTT not authorized")),
            rc => return Err(rejected(&format!("MQTT connection refused (rc={rc})"))),
        }
        for (i, topic) in self.topics.iter().enumerate() {
            let pid = u16::try_from(i % 65535 + 1).unwrap_or(1);
            self.publish(&mut conn, topic, payload, pid).await?;
        }
        let _ = conn.write_all(&[0xE0, 0x00]).await;
        conn.shutdown().await;
        Ok(())
    }
}

#[async_trait]
impl Notifier for Mqtt {
    fn service(&self) -> &'static ServiceInfo {
        &INFO
    }

    fn redacted_url(&self) -> String {
        let schema = if self.secure { "mqtts" } else { "mqtt" };
        let auth = match (&self.user, &self.password) {
            (Some(u), Some(_)) => format!("{}:{MASK}@", enc(u)),
            (Some(u), None) => format!("{}@", enc(u)),
            _ => String::new(),
        };
        let topics: Vec<String> = self.topics.iter().map(|t| enc(t)).collect();
        let mut q = format!(
            "version={}&qos={}&session={}&retain={}",
            self.version.label(),
            self.qos,
            if self.session { "yes" } else { "no" },
            if self.retain { "yes" } else { "no" }
        );
        if let Some(c) = &self.client_id {
            q.push_str(&format!("&client_id={}", enc(c)));
        }
        format!("{schema}://{auth}{}:{}/{}?{q}", self.host, self.port, topics.join(","))
    }

    fn target_hosts(&self) -> Vec<String> {
        vec![format!("{}:{}", self.host, self.port)]
    }

    async fn send(&self, transport: &Transport, message: &Message) -> Outcome {
        let body = merged(message, BodyFormat::Text, INFO.max_body_len);
        match self.run(transport, body.as_bytes()).await {
            Ok(()) => Outcome::Accepted { provider_id: None },
            Err(o) => o,
        }
    }
}
