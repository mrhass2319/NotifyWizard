//! SMPP 3.4 (bind_transmitter + submit_sm). Ported from Apprise `smpp.py`
//! (which uses smpplib); the PDUs are implemented here directly.

use async_trait::async_trait;
use rand::Rng;
use secrecy::SecretString;

use super::net::{self, Conn};
use crate::format::merged;
use crate::services::*;
use crate::transport::rejected;
use crate::url::{split_list, AppriseUrl};
use crate::{BodyFormat, Message, Transport};

pub(crate) static INFO: ServiceInfo = ServiceInfo {
    id: "smpp",
    name: "SMPP",
    schemas: &["smpp", "smpps"],
    docs_url: "https://appriseit.com/services/smpp/",
    tier: 2,
    supports_markdown: false,
    supports_html: false,
    max_body_len: Some(32768),
    example: "smpps://{user}:{password}@{host}/{from_phone}/{to_phone}",
};

const BIND_TRANSMITTER: u32 = 0x0000_0002;
const SUBMIT_SM: u32 = 0x0000_0004;
const UNBIND: u32 = 0x0000_0006;
const ENQUIRE_LINK: u32 = 0x0000_0015;
const GENERIC_NACK: u32 = 0x8000_0000;
const RESP: u32 = 0x8000_0000;
const MAX_PDU: usize = 64 * 1024;

pub(crate) struct Smpp {
    secure: bool,
    host: String,
    port: u16,
    user: String,
    password: SecretString,
    source: String,
    targets: Vec<String>,
}

/// Apprise `is_phone_no` (min length 10): returns digits only.
fn phone(v: &str) -> Option<String> {
    let v = v.trim();
    if v.is_empty() || !v.chars().all(|c| c.is_ascii_digit() || matches!(c, ' ' | '(' | ')' | '+' | '-')) {
        return None;
    }
    let digits: String = v.chars().filter(char::is_ascii_digit).collect();
    (10..=14).contains(&digits.len()).then_some(digits)
}

pub(crate) fn parse(url: &str) -> Result<Box<dyn Notifier>, ParseError> {
    let u = AppriseUrl::parse(url)?;
    let secure = u.schema == "smpps";
    let host = u.hostname()?;
    let user = token(u.user.as_deref(), "user", 1..=15, |c| c.is_ascii_graphic())?;
    let password = token(u.password.as_deref(), "password", 1..=8, |c| c.is_ascii_graphic())?;
    let mut targets: Vec<String> = u.path.iter().flat_map(|p| split_list(p)).collect();
    targets.extend(u.get_list("to"));
    let source = match u.get("from") {
        Some(f) => f.to_string(),
        None if !targets.is_empty() => targets.remove(0),
        None => return Err(ParseError::Missing("from_phone")),
    };
    let source = phone(&source).ok_or_else(|| invalid("from_phone", "invalid phone number"))?;
    let targets = targets
        .iter()
        .map(|t| phone(t).ok_or_else(|| invalid("target", format!("`{t}` is not a valid phone number"))))
        .collect::<Result<Vec<_>, _>>()?;
    if targets.is_empty() {
        return Err(ParseError::Missing("targets"));
    }
    Ok(Box::new(Smpp {
        port: u.port.unwrap_or(if secure { 3550 } else { 2775 }),
        secure,
        host,
        user,
        password: secret(password),
        source,
        targets,
    }))
}

/// GSM 03.38 default alphabet (ESC at 0x1B is not encodable text).
const GSM: &str = "@£$¥èéùìòÇ\nØø\rÅåΔ_ΦΓΛΩΠΨΣΘΞ\u{1b}ÆæßÉ !\"#¤%&'()*+,-./0123456789:;<=>?\
                   ¡ABCDEFGHIJKLMNOPQRSTUVWXYZÄÖÑÜ§¿abcdefghijklmnopqrstuvwxyzäöñüà";
const GSM_EXT: &[(char, u8)] = &[
    ('\u{c}', 0x0A),
    ('^', 0x14),
    ('{', 0x28),
    ('}', 0x29),
    ('\\', 0x2F),
    ('[', 0x3C),
    ('~', 0x3D),
    (']', 0x3E),
    ('|', 0x40),
    ('€', 0x65),
];

fn gsm_encode(text: &str) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(text.len());
    for c in text.chars() {
        if c == '\u{1b}' {
            return None;
        }
        if let Some(i) = GSM.chars().position(|g| g == c) {
            out.push(u8::try_from(i).ok()?);
        } else {
            let (_, b) = GSM_EXT.iter().find(|(e, _)| *e == c)?;
            out.extend_from_slice(&[0x1B, *b]);
        }
    }
    Some(out)
}

/// smpplib `make_parts`: (parts, data_coding, esm_class).
fn make_parts(text: &str) -> Result<(Vec<Vec<u8>>, u8, u8), Outcome> {
    let (encoded, coding, single, part) = match gsm_encode(text) {
        Some(e) => (e, 0u8, 160usize, 153usize),
        None => (text.encode_utf16().flat_map(u16::to_be_bytes).collect(), 8u8, 140, 134),
    };
    if encoded.len() <= single {
        return Ok((vec![encoded], coding, 0));
    }
    let chunks: Vec<&[u8]> = encoded.chunks(part).collect();
    let total = u8::try_from(chunks.len()).map_err(|_| rejected("message too long for SMS concatenation"))?;
    let uid: u8 = rand::thread_rng().gen();
    let parts = chunks
        .iter()
        .enumerate()
        .map(|(i, c)| {
            let mut p = vec![0x05, 0x00, 0x03, uid, total, u8::try_from(i + 1).unwrap_or(total)];
            p.extend_from_slice(c);
            p
        })
        .collect();
    Ok((parts, coding, 0x40))
}

fn cstr(out: &mut Vec<u8>, s: &str) {
    out.extend_from_slice(s.as_bytes());
    out.push(0);
}

fn pdu(command: u32, seq: u32, body: &[u8]) -> Vec<u8> {
    let len = u32::try_from(16 + body.len()).unwrap_or(u32::MAX);
    let mut out = Vec::with_capacity(16 + body.len());
    for v in [len, command, 0, seq] {
        out.extend_from_slice(&v.to_be_bytes());
    }
    out.extend_from_slice(body);
    out
}

fn status_outcome(what: &str, status: u32) -> Outcome {
    let reason = format!("SMPP {what} failed: status 0x{status:08X}");
    match status {
        // ESME_RSYSERR, ESME_RMSGQFUL, ESME_RTHROTTLED, ESME_RX_T_APPN
        0x08 | 0x14 | 0x58 | 0x64 => Outcome::Transient { reason, retry_after: None },
        _ => Outcome::Rejected { reason },
    }
}

struct Session {
    conn: Conn,
    seq: u32,
}

impl Session {
    /// Send a request and wait for its response: (status, body).
    async fn call(&mut self, command: u32, body: &[u8]) -> Result<(u32, Vec<u8>), Outcome> {
        self.seq = self.seq.wrapping_add(1).max(1);
        let seq = self.seq;
        self.conn.write_all(&pdu(command, seq, body)).await?;
        loop {
            let head = self.conn.read_exact(16).await.map_err(net::after_send)?;
            let word = |i: usize| u32::from_be_bytes([head[i], head[i + 1], head[i + 2], head[i + 3]]);
            let (len, cmd, status, rseq) = (word(0) as usize, word(4), word(8), word(12));
            if !(16..=MAX_PDU).contains(&len) {
                return Err(rejected("malformed SMPP PDU"));
            }
            let rbody = self.conn.read_exact(len - 16).await.map_err(net::after_send)?;
            if cmd == ENQUIRE_LINK {
                self.conn.write_all(&pdu(ENQUIRE_LINK | RESP, rseq, &[])).await?;
                continue;
            }
            if rseq == seq && (cmd == command | RESP || cmd == GENERIC_NACK) {
                return Ok((status, rbody));
            }
        }
    }
}

impl Smpp {
    fn submit_body(&self, target: &str, part: &[u8], coding: u8, esm: u8) -> Vec<u8> {
        let mut b = Vec::with_capacity(part.len() + 64);
        cstr(&mut b, ""); // service_type
        b.extend_from_slice(&[1, 1]); // source TON intl, NPI ISDN
        cstr(&mut b, &self.source);
        b.extend_from_slice(&[1, 1]);
        cstr(&mut b, target);
        b.extend_from_slice(&[esm, 0, 0]); // esm_class, protocol_id, priority_flag
        cstr(&mut b, ""); // schedule_delivery_time
        cstr(&mut b, ""); // validity_period
        b.extend_from_slice(&[1, 0, coding, 0]); // registered_delivery, replace, data_coding, default_msg_id
        b.push(u8::try_from(part.len()).unwrap_or(u8::MAX));
        b.extend_from_slice(part);
        b
    }

    async fn run(&self, transport: &Transport, text: &str) -> Result<Vec<Outcome>, Outcome> {
        let (parts, coding, esm) = make_parts(text)?;
        if parts.iter().any(|p| p.len() > 254) {
            return Err(rejected("SMS part too long"));
        }
        let secrets = vec![expose(&self.password).to_string()];
        let conn = Conn::connect(transport, &self.host, self.port, self.secure, false, secrets).await?;
        let mut s = Session { conn, seq: 0 };
        let mut bind = Vec::new();
        cstr(&mut bind, &self.user);
        cstr(&mut bind, expose(&self.password));
        cstr(&mut bind, ""); // system_type
        bind.extend_from_slice(&[0x34, 0, 0]); // interface_version, addr_ton, addr_npi
        cstr(&mut bind, ""); // address_range
        let (status, _) = s.call(BIND_TRANSMITTER, &bind).await.map_err(|o| match o {
            Outcome::Unknown { reason } => Outcome::Transient { reason, retry_after: None },
            o => o,
        })?;
        if status != 0 {
            return Err(status_outcome("bind", status));
        }
        let mut outcomes = Vec::new();
        'targets: for target in &self.targets {
            let mut ids = Vec::new();
            for part in &parts {
                match s.call(SUBMIT_SM, &self.submit_body(target, part, coding, esm)).await {
                    Ok((0, body)) => {
                        let id: String =
                            body.iter().take_while(|b| **b != 0).map(|b| char::from(*b)).take(64).collect();
                        if !id.is_empty() {
                            ids.push(id);
                        }
                    }
                    Ok((status, _)) => {
                        outcomes.push(status_outcome("submit_sm", status));
                        continue 'targets;
                    }
                    Err(o) => {
                        outcomes.push(net::after_send(o));
                        return Ok(outcomes);
                    }
                }
            }
            outcomes.push(Outcome::Accepted { provider_id: (!ids.is_empty()).then(|| ids.join(",")) });
        }
        let _ = s.call(UNBIND, &[]).await;
        s.conn.shutdown().await;
        Ok(outcomes)
    }
}

#[async_trait]
impl Notifier for Smpp {
    fn service(&self) -> &'static ServiceInfo {
        &INFO
    }

    fn redacted_url(&self) -> String {
        let schema = if self.secure { "smpps" } else { "smpp" };
        format!(
            "{schema}://{}:{MASK}@{}:{}/{}/{}",
            crate::url::enc(&self.user),
            self.host,
            self.port,
            self.source,
            self.targets.join("/")
        )
    }

    fn target_hosts(&self) -> Vec<String> {
        vec![format!("{}:{}", self.host, self.port)]
    }

    async fn send(&self, transport: &Transport, message: &Message) -> Outcome {
        let text = merged(message, BodyFormat::Text, INFO.max_body_len);
        match self.run(transport, &text).await {
            Ok(outcomes) => combine(outcomes),
            Err(o) => o,
        }
    }
}
