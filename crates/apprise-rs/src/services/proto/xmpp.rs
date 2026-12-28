//! XMPP (RFC 6120 client: STARTTLS or direct TLS, SASL PLAIN, resource
//! bind, optional MUC join). Ported from Apprise `xmpp` (which uses
//! slixmpp); the protocol subset is implemented here directly.

use std::time::Duration;

use async_trait::async_trait;
use base64::Engine;
use secrecy::SecretString;

use super::net::{self, Conn};
use crate::format::{body_as, merged, title_text};
use crate::services::*;
use crate::transport::rejected;
use crate::url::{enc, split_list, AppriseUrl};
use crate::{BodyFormat, Message, Transport};

pub(crate) static INFO: ServiceInfo = ServiceInfo {
    id: "xmpp",
    name: "XMPP",
    schemas: &["xmpp", "xmpps"],
    docs_url: "https://appriseit.com/services/xmpp/",
    tier: 2,
    supports_markdown: false,
    supports_html: false,
    max_body_len: Some(32768),
    example: "xmpps://{user}:{password}@{host}/{target_jid}",
};

const MUC_WAIT: Duration = Duration::from_secs(5);
const RESOURCE: &str = "Apprise";

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Mode {
    None,
    StartTls,
    Tls,
}

impl Mode {
    fn as_str(self) -> &'static str {
        match self {
            Mode::None => "none",
            Mode::StartTls => "starttls",
            Mode::Tls => "tls",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Jid {
    local: String,
    domain: String,
    resource: Option<String>,
}

impl Jid {
    fn bare(&self) -> String {
        format!("{}@{}", self.local, self.domain)
    }
    fn full(&self) -> String {
        match &self.resource {
            Some(r) => format!("{}/{r}", self.bare()),
            None => self.bare(),
        }
    }
}

pub(crate) struct Xmpp {
    mode: Mode,
    host: String,
    connect_host: String,
    port: Option<u16>,
    jid: Jid,
    password: SecretString,
    /// (is_muc, jid)
    targets: Vec<(bool, Jid)>,
    subject: bool,
    nick: String,
}

fn jid_part_ok(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 1023
        && !s.chars().any(|c| c.is_whitespace() || c.is_control() || "@/<>&'\"".contains(c))
}

/// Apprise `normalize_jid`: `[#]local[@domain][/resource]`.
fn parse_jid(raw: &str, default_domain: &str) -> Option<(bool, Jid)> {
    let raw = raw.trim();
    let (muc, rest) = match raw.strip_prefix('#').or_else(|| raw.strip_prefix("%23")) {
        Some(r) => (true, r),
        None => (false, raw),
    };
    let (addr, resource) = match rest.split_once('/') {
        Some((a, r)) => (a, Some(r.split('/').next().unwrap_or_default())),
        None => (rest, None),
    };
    let (local, domain) = match addr.split_once('@') {
        Some((l, d)) => (l, d),
        None => (addr, default_domain),
    };
    let domain = domain.trim_start_matches('[').trim_end_matches(']');
    if !jid_part_ok(local) || !jid_part_ok(domain) || resource.is_some_and(|r| !jid_part_ok(r) || r.contains('%')) {
        return None;
    }
    Some((
        muc,
        Jid { local: local.to_string(), domain: domain.to_ascii_lowercase(), resource: resource.map(str::to_string) },
    ))
}

pub(crate) fn parse(url: &str) -> Result<Box<dyn Notifier>, ParseError> {
    let u = AppriseUrl::parse(url)?;
    let secure = u.schema == "xmpps";
    let host = u.hostname()?;
    let mode = match u.get("mode").map(str::trim).filter(|m| !m.is_empty()) {
        None if secure => Mode::StartTls,
        None => Mode::None,
        Some(m) => match m.to_ascii_lowercase().as_str() {
            "none" if secure => Mode::StartTls,
            "none" => Mode::None,
            "tls" => Mode::Tls,
            "starttls" => Mode::StartTls,
            _ => return Err(invalid("mode", "expected none, tls or starttls")),
        },
    };
    let connect_host = match u.get("xmpp").map(str::trim).filter(|h| !h.is_empty()) {
        Some(h) => AppriseUrl::parse(&format!("xmpp://{h}"))
            .and_then(|x| x.hostname())
            .map_err(|_| invalid("xmpp", "invalid server host name"))?,
        None => host.clone(),
    };
    let user = u.user.as_deref().map(str::trim).filter(|s| !s.is_empty()).ok_or(ParseError::Missing("user"))?;
    let (_, jid) = parse_jid(user, &host).filter(|(muc, _)| !muc).ok_or_else(|| invalid("user", "invalid XMPP JID"))?;
    let password = u.password.as_deref().filter(|p| !p.is_empty()).ok_or(ParseError::Missing("password"))?;
    if password.contains('\0') {
        return Err(invalid("password", "contains NUL"));
    }
    let mut raw: Vec<String> = u.path.clone();
    raw.extend(u.get_list("to"));
    let mut targets = Vec::new();
    for t in raw.iter().flat_map(|t| split_list(t)) {
        targets.push(parse_jid(&t, &host).ok_or_else(|| invalid("target", format!("`{t}` is not a valid JID")))?);
    }
    let nick = match u.get("name").map(str::trim).filter(|n| !n.is_empty()) {
        Some(n) if n.len() <= 64 && n.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') => n.to_string(),
        Some(_) => return Err(invalid("name", "expected letters, digits and underscores")),
        None => jid.local.clone(),
    };
    Ok(Box::new(Xmpp {
        mode,
        host,
        connect_host,
        port: u.port,
        jid,
        password: secret(password),
        targets,
        subject: u.get_bool("subject", false),
        nick,
    }))
}

// ---- minimal XML stream scanning -------------------------------------------

fn find(hay: &[u8], needle: &[u8], from: usize) -> Option<usize> {
    hay.get(from..)?.windows(needle.len()).position(|w| w == needle).map(|i| i + from)
}

/// End (exclusive) of the tag starting at `start` (`buf[start] == b'<'`),
/// honouring quoted attribute values.
fn tag_end(buf: &[u8], start: usize) -> Option<usize> {
    let mut quote = None;
    for (i, &b) in buf.iter().enumerate().skip(start + 1) {
        match (quote, b) {
            (Some(q), _) if b == q => quote = None,
            (Some(_), _) => {}
            (None, b'"' | b'\'') => quote = Some(b),
            (None, b'>') => return Some(i + 1),
            _ => {}
        }
    }
    None
}

/// Length of the next complete top-level stream item in `buf` (leading
/// whitespace included): an XML declaration, the stream open/close tag or a
/// full stanza.
fn next_item(buf: &[u8]) -> Option<usize> {
    let start = buf.iter().position(|b| !b.is_ascii_whitespace())?;
    if buf[start] != b'<' {
        // Stray text at stream level: consume up to the next tag.
        return Some(buf[start..].iter().position(|b| *b == b'<').map_or(buf.len(), |i| start + i));
    }
    let rest = &buf[start..];
    if rest.starts_with(b"<?") {
        return find(buf, b"?>", start).map(|i| i + 2);
    }
    let first_end = tag_end(buf, start)?;
    let name = tag_name(&buf[start..first_end]);
    if name == "stream" || rest.starts_with(b"</") || buf[first_end - 2] == b'/' {
        return Some(first_end);
    }
    let mut depth = 1usize;
    let mut i = first_end;
    while depth > 0 {
        let lt = buf[i..].iter().position(|b| *b == b'<')? + i;
        if buf[lt..].starts_with(b"<!--") {
            i = find(buf, b"-->", lt)? + 3;
            continue;
        }
        if buf[lt..].starts_with(b"<![CDATA[") {
            i = find(buf, b"]]>", lt)? + 3;
            continue;
        }
        let end = tag_end(buf, lt)?;
        if buf.get(lt + 1) == Some(&b'/') {
            depth -= 1;
        } else if buf[end - 2] != b'/' && buf.get(lt + 1) != Some(&b'?') {
            depth += 1;
        }
        i = end;
    }
    Some(i)
}

/// Local name of the first tag in `xml` (namespace prefix removed).
fn tag_name(xml: &[u8]) -> String {
    let s = String::from_utf8_lossy(xml);
    let s = s.trim_start().trim_start_matches('<').trim_start_matches('/');
    let name: String = s.chars().take_while(|c| !c.is_whitespace() && *c != '>' && *c != '/').collect();
    name.rsplit(':').next().unwrap_or_default().to_string()
}

/// Value of attribute `key` on the first tag of `xml`.
fn attr(xml: &str, key: &str) -> Option<String> {
    let end = tag_end(xml.as_bytes(), xml.find('<')?)?;
    let tag = &xml[..end];
    let mut from = 0;
    while let Some(i) = tag[from..].find(key).map(|i| i + from) {
        let before = tag[..i].chars().last();
        let after = tag[i + key.len()..].trim_start();
        if before.is_some_and(char::is_whitespace) {
            if let Some(v) = after.strip_prefix('=') {
                let v = v.trim_start();
                let q = v.chars().next()?;
                if q == '"' || q == '\'' {
                    return v[1..].split(q).next().map(str::to_string);
                }
            }
        }
        from = i + key.len();
    }
    None
}

/// Whether `xml` contains an element with local name `name`.
fn has_child(xml: &str, name: &str) -> bool {
    let b = xml.as_bytes();
    let mut i = 1;
    while let Some(lt) = b.get(i..).and_then(|r| r.iter().position(|c| *c == b'<')).map(|p| p + i) {
        if b.get(lt + 1) != Some(&b'/') && tag_name(&b[lt..]) == name {
            return true;
        }
        i = lt + 1;
    }
    false
}

/// RFC 3921 session establishment, unless advertised as `<optional/>`.
fn session_required(features: &str) -> bool {
    let Some(start) = features.find("<session") else {
        return false;
    };
    let rest = &features[start..];
    let Some(end) = tag_end(rest.as_bytes(), 0) else {
        return false;
    };
    if rest.as_bytes()[end - 2] == b'/' {
        return true;
    }
    let close = rest.find("</session").unwrap_or(rest.len());
    !rest[..close].contains("<optional")
}

/// Text content of every `<…mechanism>` element.
fn mechanisms(xml: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut rest = xml;
    while let Some(i) = rest.find("mechanism>") {
        rest = &rest[i + 10..];
        if let Some(end) = rest.find('<') {
            let text = rest[..end].trim();
            if !text.is_empty() {
                out.push(text.to_string());
            }
        }
    }
    out
}

fn esc(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '\'' => out.push_str("&apos;"),
            '"' => out.push_str("&quot;"),
            '\t' | '\n' | '\r' => out.push(c),
            c if c.is_control() || c == '\u{FFFE}' || c == '\u{FFFF}' => {}
            c => out.push(c),
        }
    }
    out
}

fn stream_error(xml: &str) -> Outcome {
    let b = xml.as_bytes();
    let first_child = b.iter().skip(1).position(|c| *c == b'<').map(|i| tag_name(&b[i + 1..])).unwrap_or_default();
    let reason = format!("XMPP stream error: {first_child}");
    match first_child.as_str() {
        "connection-timeout" | "system-shutdown" | "resource-constraint" | "reset" | "internal-server-error" => {
            Outcome::Transient { reason, retry_after: None }
        }
        _ => Outcome::Rejected { reason },
    }
}

struct Stream {
    conn: Conn,
}

impl Stream {
    /// Next top-level item as a string; stream errors and closes fail.
    async fn next(&mut self) -> Result<String, Outcome> {
        loop {
            let raw = self.conn.read_until(next_item).await?;
            let s = String::from_utf8_lossy(&raw).trim().to_string();
            if s.is_empty() || s.starts_with("<?") {
                continue;
            }
            match tag_name(s.as_bytes()).as_str() {
                "error" if s.starts_with("<stream:error") || s.contains("urn:ietf:params:xml:ns:xmpp-streams") => {
                    return Err(stream_error(&s));
                }
                "stream" if s.starts_with("</") => {
                    return Err(net::after_send(rejected("XMPP stream closed by server")))
                }
                _ => return Ok(s),
            }
        }
    }

    /// Next item, but give up after `wait` (returns `None`).
    async fn next_within(&mut self, wait: Duration) -> Result<Option<String>, Outcome> {
        match tokio::time::timeout(wait, self.next()).await {
            Ok(r) => r.map(Some),
            Err(_) => Ok(None),
        }
    }

    async fn send(&mut self, xml: &str) -> Result<(), Outcome> {
        self.conn.write_all(xml.as_bytes()).await
    }

    /// Open a stream and return the server's `<features>`.
    async fn open(&mut self, domain: &str) -> Result<String, Outcome> {
        self.send(&format!(
            "<?xml version='1.0'?><stream:stream to='{}' version='1.0' xml:lang='en' \
             xmlns='jabber:client' xmlns:stream='http://etherx.jabber.org/streams'>",
            esc(domain)
        ))
        .await?;
        loop {
            let item = self.next().await?;
            match tag_name(item.as_bytes()).as_str() {
                "stream" => {}
                "features" => return Ok(item),
                _ => return Err(rejected("unexpected XMPP stream start")),
            }
        }
    }
}

impl Xmpp {
    fn port(&self) -> u16 {
        self.port.unwrap_or(if self.mode == Mode::Tls { 5223 } else { 5222 })
    }

    async fn session(&self, transport: &Transport, subject: &str, body: &str) -> Result<Vec<Outcome>, Outcome> {
        let secrets = vec![expose(&self.password).to_string()];
        let (host, port) = (&self.connect_host, self.port());
        let conn = match self.mode {
            Mode::None => Conn::connect(transport, host, port, false, false, secrets).await?,
            Mode::Tls => Conn::connect(transport, host, port, true, false, secrets).await?,
            Mode::StartTls => Conn::connect_starttls(transport, host, port, secrets).await?,
        };
        let mut s = Stream { conn };
        let domain = self.jid.domain.as_str();
        let mut features = s.open(domain).await?;
        if self.mode == Mode::StartTls {
            if !has_child(&features, "starttls") {
                return Err(rejected("XMPP server does not offer STARTTLS"));
            }
            s.send("<starttls xmlns='urn:ietf:params:xml:ns:xmpp-tls'/>").await?;
            let reply = s.next().await?;
            if tag_name(reply.as_bytes()) != "proceed" {
                return Err(rejected("XMPP STARTTLS refused"));
            }
            s.conn.start_tls().await?;
            features = s.open(domain).await?;
        }

        if !mechanisms(&features).iter().any(|m| m == "PLAIN") {
            return Err(rejected("XMPP server does not offer SASL PLAIN"));
        }
        let creds = format!("\0{}\0{}", self.jid.local, expose(&self.password));
        let b64 = base64::engine::general_purpose::STANDARD.encode(creds);
        s.send(&format!("<auth xmlns='urn:ietf:params:xml:ns:xmpp-sasl' mechanism='PLAIN'>{b64}</auth>")).await?;
        let reply = s.next().await?;
        match tag_name(reply.as_bytes()).as_str() {
            "success" => {}
            "failure" => return Err(rejected("XMPP authentication failed")),
            _ => return Err(rejected("unexpected XMPP authentication reply")),
        }
        let features = s.open(domain).await?;
        if !has_child(&features, "bind") {
            return Err(rejected("XMPP server does not offer resource binding"));
        }
        let resource = self.jid.resource.as_deref().unwrap_or(RESOURCE);
        s.send(&format!(
            "<iq type='set' id='bind1'><bind xmlns='urn:ietf:params:xml:ns:xmpp-bind'>\
             <resource>{}</resource></bind></iq>",
            esc(resource)
        ))
        .await?;
        self.await_iq(&mut s, "bind1", "resource binding").await?;
        if session_required(&features) {
            s.send("<iq type='set' id='sess1'><session xmlns='urn:ietf:params:xml:ns:xmpp-session'/></iq>").await?;
            self.await_iq(&mut s, "sess1", "session").await?;
        }
        s.send("<presence/>").await?;

        let self_target = [(false, Jid { resource: None, ..self.jid.clone() })];
        let targets: &[(bool, Jid)] = if self.targets.is_empty() { &self_target } else { &self.targets };
        let subject_xml =
            if subject.is_empty() { String::new() } else { format!("<subject>{}</subject>", esc(subject)) };
        let mut outcomes = Vec::new();
        for (i, (muc, jid)) in targets.iter().enumerate() {
            let kind = if *muc { "groupchat" } else { "chat" };
            let to = if *muc { jid.bare() } else { jid.full() };
            if *muc {
                if let Err(o) = self.join_muc(&mut s, &to).await {
                    outcomes.push(o);
                    continue;
                }
            }
            let stanza = format!(
                "<message to='{}' type='{kind}' id='apprise{i}'>{subject_xml}<body>{}</body></message>",
                esc(&to),
                esc(body)
            );
            match s.send(&stanza).await {
                Ok(()) => outcomes.push(Outcome::Accepted { provider_id: None }),
                Err(o) => {
                    outcomes.push(net::after_send(o));
                    return Ok(outcomes);
                }
            }
        }
        // Give the server a moment to bounce errors for the last stanzas.
        while let Ok(Some(item)) = s.next_within(Duration::from_millis(300)).await {
            if tag_name(item.as_bytes()) == "message" && attr(&item, "type").as_deref() == Some("error") {
                if let Some(id) = attr(&item, "id").and_then(|id| id.strip_prefix("apprise")?.parse::<usize>().ok()) {
                    if let Some(slot) = outcomes.get_mut(id) {
                        *slot = rejected("XMPP server bounced the message");
                    }
                }
            }
        }
        let _ = s.send("</stream:stream>").await;
        s.conn.shutdown().await;
        Ok(outcomes)
    }

    async fn await_iq(&self, s: &mut Stream, id: &str, what: &str) -> Result<(), Outcome> {
        loop {
            let item = s.next().await?;
            if tag_name(item.as_bytes()) != "iq" || attr(&item, "id").as_deref() != Some(id) {
                continue;
            }
            return match attr(&item, "type").as_deref() {
                Some("result") => Ok(()),
                _ => Err(rejected(&format!("XMPP {what} failed"))),
            };
        }
    }

    async fn join_muc(&self, s: &mut Stream, room: &str) -> Result<(), Outcome> {
        let occupant = format!("{room}/{}", self.nick);
        s.send(&format!(
            "<presence to='{}'><x xmlns='http://jabber.org/protocol/muc'><history maxstanzas='0'/></x></presence>",
            esc(&occupant)
        ))
        .await?;
        let deadline = tokio::time::Instant::now() + MUC_WAIT;
        loop {
            let left = deadline.saturating_duration_since(tokio::time::Instant::now());
            let Some(item) = s.next_within(left).await? else {
                return Ok(()); // no confirmation; try sending anyway
            };
            if tag_name(item.as_bytes()) != "presence" {
                continue;
            }
            let from = attr(&item, "from").unwrap_or_default();
            if !from.eq_ignore_ascii_case(&occupant) && !from.eq_ignore_ascii_case(room) {
                continue;
            }
            if attr(&item, "type").as_deref() == Some("error") {
                return Err(rejected(&format!("could not join XMPP room {room}")));
            }
            if from.eq_ignore_ascii_case(&occupant) {
                return Ok(());
            }
        }
    }
}

#[async_trait]
impl Notifier for Xmpp {
    fn service(&self) -> &'static ServiceInfo {
        &INFO
    }

    fn redacted_url(&self) -> String {
        let schema = if self.mode == Mode::None { "xmpp" } else { "xmpps" };
        let targets: Vec<String> = self
            .targets
            .iter()
            .map(|(muc, j)| format!("{}{}", if *muc { "%23" } else { "" }, enc(&j.full())))
            .collect();
        let mut q = format!("mode={}&subject={}", self.mode.as_str(), if self.subject { "yes" } else { "no" });
        if self.connect_host != self.host {
            q.push_str(&format!("&xmpp={}", enc(&self.connect_host)));
        }
        if self.nick != self.jid.local {
            q.push_str(&format!("&name={}", self.nick));
        }
        format!("{schema}://{}:{MASK}@{}:{}/{}?{q}", enc(&self.jid.full()), self.host, self.port(), targets.join("/"))
    }

    fn target_hosts(&self) -> Vec<String> {
        vec![format!("{}:{}", self.connect_host, self.port())]
    }

    async fn send(&self, transport: &Transport, message: &Message) -> Outcome {
        let (subject, body) = if self.subject {
            (title_text(message), body_as(message, BodyFormat::Text, INFO.max_body_len))
        } else {
            (String::new(), merged(message, BodyFormat::Text, INFO.max_body_len))
        };
        match self.session(transport, &subject, &body).await {
            Ok(outcomes) => combine(outcomes),
            Err(o) => o,
        }
    }
}
