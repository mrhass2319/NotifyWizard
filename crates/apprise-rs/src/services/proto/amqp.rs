//! AMQP 0-9-1 (RabbitMQ) publishing with publisher confirms. Ported from
//! Apprise `amqp` (which uses pika); the protocol is implemented here
//! directly. AMQP 1.0 is not supported.

use std::time::{SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use secrecy::SecretString;

use super::net::{self, Conn};
use crate::format::merged;
use crate::services::*;
use crate::transport::rejected;
use crate::url::{enc, split_list, AppriseUrl};
use crate::{BodyFormat, Message, Transport};

pub(crate) static INFO: ServiceInfo = ServiceInfo {
    id: "amqp",
    name: "AMQP",
    schemas: &["amqp", "amqps"],
    docs_url: "https://appriseit.com/services/amqp/",
    tier: 2,
    supports_markdown: true,
    supports_html: true,
    max_body_len: Some(1024 * 1024),
    example: "amqps://{user}:{password}@{host}/{routing_key}",
};

const SHORTSTR_MAX: usize = 255;
const FRAME_METHOD: u8 = 1;
const FRAME_HEADER: u8 = 2;
const FRAME_BODY: u8 = 3;
const FRAME_HEARTBEAT: u8 = 8;
const FRAME_END: u8 = 0xCE;
const FRAME_MAX: u32 = 131_072;
const CHANNEL: u16 = 1;

pub(crate) struct Amqp {
    secure: bool,
    host: String,
    port: u16,
    user: Option<String>,
    password: Option<SecretString>,
    vhost: String,
    exchange: String,
    targets: Vec<String>,
    persistent: bool,
    mandatory: bool,
    priority: Option<u8>,
    ttl: Option<u32>,
    headers: Vec<(String, String)>,
}

fn shortstr_ok(field: &'static str, v: &str) -> Result<(), ParseError> {
    if v.len() > SHORTSTR_MAX {
        return Err(invalid(field, format!("longer than {SHORTSTR_MAX} bytes")));
    }
    if v.chars().any(char::is_control) {
        return Err(invalid(field, "contains control characters"));
    }
    Ok(())
}

fn bool_arg(u: &AppriseUrl, key: &str, default: bool) -> bool {
    u.get(key).filter(|v| !v.is_empty()).map_or(default, |_| u.get_bool(key, default))
}

pub(crate) fn parse(url: &str) -> Result<Box<dyn Notifier>, ParseError> {
    let u = AppriseUrl::parse(url)?;
    let secure = u.schema == "amqps";
    let host = u.hostname()?;
    if let Some(v) = u.get("version").or_else(|| u.get("ver")).filter(|v| !v.trim().is_empty()) {
        let digits: String = v.chars().filter(char::is_ascii_digit).collect();
        let valid = v.trim().chars().all(|c| c.is_ascii_digit() || matches!(c, '.' | '-' | '_' | 'v' | 'V'));
        match digits.as_str() {
            "0" | "09" | "091" if valid => {}
            "1" | "10" if valid => return Err(invalid("version", "AMQP 1.0 is not supported; use 0-9-1")),
            _ => return Err(invalid("version", "expected 0-9-1")),
        }
    }
    let exchange = u.get("exchange").unwrap_or_default().to_string();
    shortstr_ok("exchange", &exchange)?;
    let vhost = u.get("vhost").filter(|v| !v.is_empty()).unwrap_or("/").to_string();
    shortstr_ok("vhost", &vhost)?;
    let mut targets: Vec<String> = u.path.iter().flat_map(|p| split_list(p)).collect();
    targets.extend(u.get_list("to"));
    for t in &targets {
        shortstr_ok("routing_key", t)?;
    }
    if targets.is_empty() {
        if exchange.is_empty() {
            return Err(ParseError::Missing("targets"));
        }
        targets.push(String::new());
    }
    let priority = match u.get("priority").filter(|v| !v.is_empty()) {
        None => None,
        Some(p) => Some(p.trim().parse::<u8>().map_err(|_| invalid("priority", "expected 0 to 255"))?),
    };
    let ttl = match u.get("ttl").filter(|v| !v.is_empty()) {
        None => None,
        Some(t) => Some(t.trim().parse::<u32>().map_err(|_| invalid("ttl", "expected 0 to 4294967295"))?),
    };
    let mut headers = Vec::new();
    for (k, v) in &u.headers {
        if k.is_empty() {
            return Err(invalid("header", "empty header name"));
        }
        shortstr_ok("header", k)?;
        headers.push((k.clone(), v.clone()));
    }
    let user = u.user.clone().filter(|s| !s.is_empty());
    if let Some(user) = &user {
        if user.contains('\0') {
            return Err(invalid("user", "contains NUL"));
        }
    }
    if u.password.as_deref().is_some_and(|p| p.contains('\0')) {
        return Err(invalid("password", "contains NUL"));
    }
    Ok(Box::new(Amqp {
        port: u.port.unwrap_or(if secure { 5671 } else { 5672 }),
        secure,
        host,
        password: u.password.as_deref().map(secret),
        user,
        vhost,
        exchange,
        targets,
        persistent: bool_arg(&u, "persistent", true),
        mandatory: bool_arg(&u, "mandatory", true),
        priority,
        ttl,
        headers,
    }))
}

// ---- wire encoding ----------------------------------------------------------

fn put_short(out: &mut Vec<u8>, s: &str) {
    let b = &s.as_bytes()[..s.len().min(SHORTSTR_MAX)];
    out.push(u8::try_from(b.len()).unwrap_or(u8::MAX));
    out.extend_from_slice(b);
}

fn put_long(out: &mut Vec<u8>, b: &[u8]) {
    out.extend_from_slice(&u32::try_from(b.len()).unwrap_or(u32::MAX).to_be_bytes());
    out.extend_from_slice(b);
}

/// Field table of string values (`S`) and nested tables (`F`).
enum Field<'a> {
    Str(&'a str),
    Bool(bool),
    Table(Vec<(&'a str, Field<'a>)>),
}

fn put_table(out: &mut Vec<u8>, entries: &[(&str, Field<'_>)]) {
    let mut t = Vec::new();
    for (k, v) in entries {
        put_short(&mut t, k);
        match v {
            Field::Str(s) => {
                t.push(b'S');
                put_long(&mut t, s.as_bytes());
            }
            Field::Bool(b) => t.extend_from_slice(&[b't', u8::from(*b)]),
            Field::Table(inner) => {
                t.push(b'F');
                put_table(&mut t, inner);
            }
        }
    }
    put_long(out, &t);
}

fn frame(kind: u8, channel: u16, payload: &[u8]) -> Vec<u8> {
    let mut f = Vec::with_capacity(payload.len() + 8);
    f.push(kind);
    f.extend_from_slice(&channel.to_be_bytes());
    put_long(&mut f, payload);
    f.push(FRAME_END);
    f
}

fn method(class: u16, id: u16, args: &[u8]) -> Vec<u8> {
    let mut p = Vec::with_capacity(args.len() + 4);
    p.extend_from_slice(&class.to_be_bytes());
    p.extend_from_slice(&id.to_be_bytes());
    p.extend_from_slice(args);
    p
}

/// Cursor over a received method frame's arguments.
struct Reader<'a>(&'a [u8]);

impl Reader<'_> {
    fn take(&mut self, n: usize) -> Result<&[u8], Outcome> {
        if self.0.len() < n {
            return Err(rejected("truncated AMQP frame"));
        }
        let (a, b) = self.0.split_at(n);
        self.0 = b;
        Ok(a)
    }
    fn u16(&mut self) -> Result<u16, Outcome> {
        let b = self.take(2)?;
        Ok(u16::from_be_bytes([b[0], b[1]]))
    }
    fn u32(&mut self) -> Result<u32, Outcome> {
        let b = self.take(4)?;
        Ok(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
    }
    fn short(&mut self) -> Result<String, Outcome> {
        let n = usize::from(self.take(1)?[0]);
        Ok(String::from_utf8_lossy(self.take(n)?).into_owned())
    }
    fn long(&mut self) -> Result<&[u8], Outcome> {
        let n = self.u32()? as usize;
        self.take(n)
    }
}

struct Frame {
    kind: u8,
    channel: u16,
    payload: Vec<u8>,
}

impl Frame {
    fn method_id(&self) -> Option<(u16, u16)> {
        (self.kind == FRAME_METHOD && self.payload.len() >= 4).then(|| {
            let p = &self.payload;
            (u16::from_be_bytes([p[0], p[1]]), u16::from_be_bytes([p[2], p[3]]))
        })
    }
    fn args(&self) -> Reader<'_> {
        Reader(self.payload.get(4..).unwrap_or_default())
    }
}

fn close_outcome(what: &str, f: &Frame) -> Outcome {
    let mut r = f.args();
    let code = r.u16().unwrap_or(0);
    let text: String = r.short().unwrap_or_default().chars().filter(|c| !c.is_control()).take(200).collect();
    let reason = format!("AMQP {what} closed by broker: {code} {text}");
    match code {
        // connection-forced, resource-error, internal-error
        320 | 506 | 541 => Outcome::Transient { reason, retry_after: None },
        _ => Outcome::Rejected { reason },
    }
}

struct Session {
    conn: Conn,
    frame_max: usize,
}

impl Session {
    async fn read_frame(&mut self) -> Result<Frame, Outcome> {
        loop {
            let head = self.conn.read_exact(7).await?;
            let size = u32::from_be_bytes([head[3], head[4], head[5], head[6]]) as usize;
            if size > self.frame_max.max(4096) {
                return Err(rejected("AMQP frame exceeds negotiated size"));
            }
            let mut payload = self.conn.read_exact(size + 1).await?;
            if payload.pop() != Some(FRAME_END) {
                return Err(rejected("malformed AMQP frame"));
            }
            if head[0] == FRAME_HEARTBEAT {
                self.conn.write_all(&frame(FRAME_HEARTBEAT, 0, &[])).await?;
                continue;
            }
            return Ok(Frame { kind: head[0], channel: u16::from_be_bytes([head[1], head[2]]), payload });
        }
    }

    async fn send_method(&mut self, channel: u16, payload: &[u8]) -> Result<(), Outcome> {
        self.conn.write_all(&frame(FRAME_METHOD, channel, payload)).await
    }

    /// Wait for a specific method, failing on connection/channel close.
    async fn expect(&mut self, want: (u16, u16)) -> Result<Frame, Outcome> {
        loop {
            let f = self.read_frame().await?;
            match f.method_id() {
                Some(id) if id == want => return Ok(f),
                Some((10, 50)) => {
                    let _ = self.send_method(0, &method(10, 51, &[])).await;
                    return Err(close_outcome("connection", &f));
                }
                Some((20, 40)) => {
                    let _ = self.send_method(f.channel, &method(20, 41, &[])).await;
                    return Err(close_outcome("channel", &f));
                }
                _ => {}
            }
        }
    }
}

impl Amqp {
    fn properties(&self, format: BodyFormat) -> (u16, Vec<u8>) {
        let mut flags = 0u16;
        let mut p = Vec::new();
        let content_type = match format {
            BodyFormat::Markdown => "text/markdown; charset=utf-8",
            BodyFormat::Html => "text/html; charset=utf-8",
            _ => "text/plain; charset=utf-8",
        };
        flags |= 1 << 15;
        put_short(&mut p, content_type);
        if !self.headers.is_empty() {
            flags |= 1 << 13;
            let entries: Vec<(&str, Field<'_>)> =
                self.headers.iter().map(|(k, v)| (k.as_str(), Field::Str(v.as_str()))).collect();
            put_table(&mut p, &entries);
        }
        flags |= 1 << 12;
        p.push(if self.persistent { 2 } else { 1 });
        if let Some(pr) = self.priority {
            flags |= 1 << 11;
            p.push(pr);
        }
        if let Some(ttl) = self.ttl {
            flags |= 1 << 8;
            put_short(&mut p, &ttl.to_string());
        }
        flags |= 1 << 6;
        let now = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs());
        p.extend_from_slice(&now.to_be_bytes());
        flags |= 1 << 3;
        put_short(&mut p, "Apprise");
        (flags, p)
    }

    async fn handshake(&self, transport: &Transport) -> Result<Session, Outcome> {
        let password = self.password.as_ref().map(expose).unwrap_or_default();
        let secrets = if password.is_empty() { Vec::new() } else { vec![password.to_string()] };
        let mut conn = Conn::connect(transport, &self.host, self.port, self.secure, false, secrets).await?;
        conn.write_all(b"AMQP\x00\x00\x09\x01").await?;
        let mut s = Session { conn, frame_max: 4096 };
        let start = s.expect((10, 10)).await?;
        let mut r = start.args();
        r.take(2)?;
        r.long()?; // server-properties
        let mechanisms = String::from_utf8_lossy(r.long()?).into_owned();
        if !mechanisms.split(' ').any(|m| m == "PLAIN") {
            return Err(rejected("AMQP broker does not offer PLAIN authentication"));
        }
        let (user, password) = match &self.user {
            Some(u) => (u.as_str(), password),
            None => ("guest", "guest"),
        };
        let mut args = Vec::new();
        put_table(
            &mut args,
            &[
                ("product", Field::Str("Apprise")),
                ("platform", Field::Str("Rust")),
                ("version", Field::Str(env!("CARGO_PKG_VERSION"))),
                (
                    "capabilities",
                    Field::Table(vec![("publisher_confirms", Field::Bool(true)), ("basic.nack", Field::Bool(true))]),
                ),
            ],
        );
        put_short(&mut args, "PLAIN");
        put_long(&mut args, format!("\0{user}\0{password}").as_bytes());
        put_short(&mut args, "en_US");
        s.send_method(0, &method(10, 11, &args)).await?;

        // Bad credentials make RabbitMQ drop the connection without a close.
        let tune = s.expect((10, 30)).await.map_err(|o| match o {
            Outcome::Transient { .. } | Outcome::Unknown { .. } => {
                rejected("AMQP authentication failed (connection closed)")
            }
            o => o,
        })?;
        let mut r = tune.args();
        let channel_max = r.u16()?;
        let server_frame_max = r.u32()?;
        let frame_max = if server_frame_max == 0 { FRAME_MAX } else { server_frame_max.min(FRAME_MAX) };
        if frame_max < 4096 {
            return Err(rejected("AMQP broker frame_max too small"));
        }
        let mut args = Vec::new();
        args.extend_from_slice(&channel_max.to_be_bytes());
        args.extend_from_slice(&frame_max.to_be_bytes());
        args.extend_from_slice(&0u16.to_be_bytes()); // no heartbeats
        s.send_method(0, &method(10, 31, &args)).await?;
        s.frame_max = frame_max as usize;

        let mut args = Vec::new();
        put_short(&mut args, &self.vhost);
        put_short(&mut args, "");
        args.push(0);
        s.send_method(0, &method(10, 40, &args)).await?;
        s.expect((10, 41)).await?;
        s.send_method(CHANNEL, &method(20, 10, &[0])).await?;
        s.expect((20, 11)).await?;
        s.send_method(CHANNEL, &method(85, 10, &[0])).await?;
        s.expect((85, 11)).await?;
        Ok(s)
    }

    async fn publish(&self, s: &mut Session, tag: u64, key: &str, body: &[u8], format: BodyFormat) -> Outcome {
        let mut args = vec![0, 0];
        put_short(&mut args, &self.exchange);
        put_short(&mut args, key);
        args.push(u8::from(self.mandatory));
        let (flags, props) = self.properties(format);
        let mut header = Vec::with_capacity(props.len() + 14);
        header.extend_from_slice(&60u16.to_be_bytes());
        header.extend_from_slice(&0u16.to_be_bytes());
        header.extend_from_slice(&(body.len() as u64).to_be_bytes());
        header.extend_from_slice(&flags.to_be_bytes());
        header.extend_from_slice(&props);
        let mut out = frame(FRAME_METHOD, CHANNEL, &method(60, 40, &args));
        out.extend(frame(FRAME_HEADER, CHANNEL, &header));
        for chunk in body.chunks(s.frame_max - 8) {
            out.extend(frame(FRAME_BODY, CHANNEL, chunk));
        }
        if let Err(o) = s.conn.write_all(&out).await {
            return o;
        }
        let mut returned: Option<Outcome> = None;
        loop {
            let f = match s.read_frame().await {
                Ok(f) => f,
                Err(o) => return net::after_send(o),
            };
            match f.method_id() {
                Some((60, 50)) => {
                    let mut r = f.args();
                    let code = r.u16().unwrap_or(0);
                    let text: String = r.short().unwrap_or_default().chars().filter(|c| !c.is_control()).collect();
                    returned = Some(Outcome::Rejected { reason: format!("AMQP message returned: {code} {text}") });
                }
                Some((60, 80)) | Some((60, 120)) => {
                    let mut r = f.args();
                    let acked = r.take(8).map(|b| u64::from_be_bytes(b.try_into().unwrap_or_default())).unwrap_or(0);
                    let multiple = r.take(1).map(|b| b[0] & 1 == 1).unwrap_or(false);
                    if acked != tag && !(multiple && acked >= tag) {
                        continue;
                    }
                    if f.method_id() == Some((60, 120)) {
                        return Outcome::Transient {
                            reason: "AMQP broker nacked the message".into(),
                            retry_after: None,
                        };
                    }
                    return returned.unwrap_or(Outcome::Accepted { provider_id: None });
                }
                Some((10, 50)) => {
                    let _ = s.send_method(0, &method(10, 51, &[])).await;
                    return close_outcome("connection", &f);
                }
                Some((20, 40)) => {
                    let _ = s.send_method(f.channel, &method(20, 41, &[])).await;
                    return close_outcome("channel", &f);
                }
                _ => {} // returned message content frames, etc.
            }
        }
    }
}

#[async_trait]
impl Notifier for Amqp {
    fn service(&self) -> &'static ServiceInfo {
        &INFO
    }

    fn redacted_url(&self) -> String {
        let schema = if self.secure { "amqps" } else { "amqp" };
        let auth = match (&self.user, &self.password) {
            (Some(u), Some(_)) => format!("{}:{MASK}@", enc(u)),
            (Some(u), None) => format!("{}@", enc(u)),
            (None, _) => String::new(),
        };
        let path: Vec<String> = self.targets.iter().filter(|t| !t.is_empty()).map(|t| enc(t)).collect();
        let mut q = format!(
            "?version=0-9-1&persistent={}&mandatory={}&vhost={}",
            if self.persistent { "yes" } else { "no" },
            if self.mandatory { "yes" } else { "no" },
            enc(&self.vhost)
        );
        if !self.exchange.is_empty() {
            q.push_str(&format!("&exchange={}", enc(&self.exchange)));
        }
        if let Some(p) = self.priority {
            q.push_str(&format!("&priority={p}"));
        }
        if let Some(t) = self.ttl {
            q.push_str(&format!("&ttl={t}"));
        }
        for (k, v) in &self.headers {
            q.push_str(&format!("&%2B{}={}", enc(k), enc(v)));
        }
        format!("{schema}://{auth}{}:{}/{}{q}", self.host, self.port, path.join("/"))
    }

    fn target_hosts(&self) -> Vec<String> {
        vec![format!("{}:{}", self.host, self.port)]
    }

    async fn send(&self, transport: &Transport, message: &Message) -> Outcome {
        let mut s = match self.handshake(transport).await {
            Ok(s) => s,
            Err(o) => return o,
        };
        let body = merged(message, message.format, INFO.max_body_len);
        let mut outcomes = Vec::new();
        for (i, key) in self.targets.iter().enumerate() {
            let o = self.publish(&mut s, i as u64 + 1, key, body.as_bytes(), message.format).await;
            let fatal = !matches!(o, Outcome::Accepted { .. } | Outcome::Rejected { .. }) || s.conn_closed(&o);
            outcomes.push(o);
            if fatal {
                break;
            }
        }
        let mut args = Vec::new();
        args.extend_from_slice(&200u16.to_be_bytes());
        put_short(&mut args, "Normal shutdown");
        args.extend_from_slice(&[0, 0, 0, 0]);
        if s.send_method(0, &method(10, 50, &args)).await.is_ok() {
            let _ = s.expect((10, 51)).await;
        }
        s.conn.shutdown().await;
        combine(outcomes)
    }
}

impl Session {
    /// After a broker close the session can't publish further targets.
    fn conn_closed(&self, o: &Outcome) -> bool {
        matches!(o, Outcome::Rejected { reason } | Outcome::Transient { reason, .. } if reason.contains("closed by broker"))
    }
}
