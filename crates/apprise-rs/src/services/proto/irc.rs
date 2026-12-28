//! IRC. Ported from Apprise `irc/` (minimal notification client).

use std::time::Duration;

use async_trait::async_trait;
use rand::Rng;
use secrecy::SecretString;

use super::net::{self, strip_crlf, Conn};
use crate::format::merged;
use crate::services::*;
use crate::transport::rejected;
use crate::url::{enc, AppriseUrl};
use crate::{BodyFormat, Message, Transport};

pub(crate) static INFO: ServiceInfo = ServiceInfo {
    id: "irc",
    name: "IRC",
    schemas: &["irc", "ircs"],
    docs_url: "https://appriseit.com/services/irc/",
    tier: 2,
    supports_markdown: false,
    supports_html: false,
    max_body_len: Some(380),
    example: "ircs://{user}:{password}@{host}/#{channel}",
};

const REGISTER_TIMEOUT: Duration = Duration::from_secs(30);
const JOIN_TIMEOUT: Duration = Duration::from_secs(6);
const PUMP: Duration = Duration::from_millis(750);
const NICK_LEN: usize = 9;
const APP_DESC: &str = "Apprise Notifications";

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Mode {
    Znc,
    Server,
    NickServ,
    None,
}

impl Mode {
    fn label(self) -> &'static str {
        match self {
            Mode::Znc => "znc",
            Mode::Server => "server",
            Mode::NickServ => "nickserv",
            Mode::None => "none",
        }
    }
    fn parse(v: &str) -> Option<Self> {
        let v = v.trim().to_ascii_lowercase();
        if v.is_empty() {
            return None;
        }
        const ALL: [Mode; 4] = [Mode::Znc, Mode::Server, Mode::NickServ, Mode::None];
        ALL.into_iter().find(|m| m.label() == v).or_else(|| ALL.into_iter().find(|m| m.label().starts_with(&v)))
    }
}

struct Channel {
    name: String,
    key: Option<SecretString>,
}

pub(crate) struct Irc {
    secure: bool,
    host: String,
    port: u16,
    user: Option<String>,
    password: Option<SecretString>,
    nick: Option<String>,
    fullname: Option<String>,
    mode: Mode,
    join: bool,
    channels: Vec<Channel>,
    users: Vec<String>,
}

fn name_ok(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && !s.chars().any(|c| c.is_control() || matches!(c, ' ' | ',' | '@' | '#' | ':' | '!'))
}

/// (host suffix, secure, port, mode) — Apprise `irc/templates.py`.
const TEMPLATES: &[(&str, bool, u16, Mode)] = &[
    (".synirc.net", true, 6697, Mode::NickServ),
    (".libera.chat", true, 6697, Mode::NickServ),
    (".efnet.org", false, 6667, Mode::Server),
];

pub(crate) fn parse(url: &str) -> Result<Box<dyn Notifier>, ParseError> {
    let u = AppriseUrl::parse(url)?;
    let mut secure = u.schema == "ircs";
    let host = u.hostname()?;
    let mut mode = Mode::Server;
    let mut port = u.port;
    if port.is_none() {
        if let Some((_, s, p, m)) = TEMPLATES.iter().find(|(sfx, ..)| host.ends_with(sfx) && host.len() > sfx.len()) {
            // Never downgrade an explicit `ircs://` to plaintext.
            secure |= *s;
            port = Some(if secure { 6697 } else { *p });
            mode = *m;
        }
    }
    if let Some(m) = u.get("mode") {
        mode = Mode::parse(m).ok_or_else(|| invalid("mode", "expected server, nickserv, znc or none"))?;
    }
    let mut targets: Vec<String> = u.path.clone();
    targets.extend(u.get_list("to"));
    let (mut channels, mut users) = (Vec::new(), Vec::new());
    for t in targets.iter().map(|t| t.trim()) {
        if let Some(c) = t.strip_prefix('#') {
            let (name, key) = match c.split_once(':') {
                Some((n, k)) => (n, Some(k)),
                None => (c, None),
            };
            if !name_ok(name) || key.is_some_and(|k| k.is_empty() || k.chars().any(|c| c.is_control() || c == ' ')) {
                return Err(invalid("channel", format!("`#{name}` is not a valid channel")));
            }
            channels.push(Channel { name: format!("#{name}"), key: key.map(secret) });
        } else {
            let nick = t.strip_prefix('@').unwrap_or(t);
            if !name_ok(nick) {
                return Err(invalid("target", "expected #channel or @nickname"));
            }
            users.push(nick.to_string());
        }
    }
    if channels.is_empty() && users.is_empty() {
        return Err(ParseError::Missing("targets"));
    }
    let nick = u.get("nick").map(str::to_string).or_else(|| u.user.clone());
    if nick.as_deref().is_some_and(|n| !name_ok(n)) {
        return Err(invalid("nick", "unexpected format"));
    }
    if u.user.as_deref().is_some_and(|n| n.chars().any(char::is_control)) {
        return Err(invalid("user", "unexpected format"));
    }
    let fullname = u.get("name").map(strip_crlf).filter(|n| !n.trim().is_empty());
    Ok(Box::new(Irc {
        port: port.unwrap_or(if secure { 6697 } else { 6667 }),
        secure,
        host,
        user: u.user.clone(),
        password: u.password.as_deref().map(strip_crlf).map(secret),
        nick,
        fullname,
        mode,
        join: u.get_bool("join", true),
        channels,
        users,
    }))
}

/// Parsed IRC line: (command, params, trailing).
fn parse_line(line: &str) -> (String, Vec<String>, Option<String>) {
    let mut s = line;
    if let Some(rest) = s.strip_prefix(':') {
        s = rest.split_once(' ').map(|(_, r)| r).unwrap_or("");
    }
    let (head, trailing) = match s.split_once(" :") {
        Some((h, t)) => (h, Some(t.to_string())),
        None => (s, None),
    };
    let mut bits = head.split_whitespace();
    let command = bits.next().unwrap_or_default().to_ascii_uppercase();
    (command, bits.map(str::to_string).collect(), trailing)
}

fn gen_nick(prefix: &str, collision: usize) -> String {
    const CHARSET: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789_";
    let mut rng = rand::thread_rng();
    let base: String = prefix.chars().take(NICK_LEN - 3).collect::<String>().to_lowercase();
    let mut nick: String = base;
    for _ in 0..NICK_LEN {
        nick.push(char::from(CHARSET[rng.gen_range(0..CHARSET.len())]));
    }
    let mut nick: String = nick.chars().take(NICK_LEN).collect();
    if collision > 0 {
        nick = nick.chars().take(NICK_LEN - 1).collect();
        nick.push(char::from(b'0' + (collision % 10) as u8));
    }
    nick
}

struct Session<'a> {
    conn: Conn,
    irc: &'a Irc,
    collisions: usize,
}

impl Session<'_> {
    async fn line(&mut self, l: &str) -> Result<(), Outcome> {
        self.conn.write_all(format!("{}\r\n", strip_crlf(l)).as_bytes()).await
    }

    /// Read one server line within `wait`, answering PINGs and nick
    /// collisions. Returns the parsed line, or `None` on timeout.
    async fn next(&mut self, wait: Duration) -> Result<Option<(String, Vec<String>, Option<String>)>, Outcome> {
        let Some(line) = self.conn.read_line_within(Some(wait)).await? else {
            return Ok(None);
        };
        let (cmd, params, trailing) = parse_line(&line);
        match cmd.as_str() {
            "PING" => {
                let payload = trailing.clone().or_else(|| params.first().cloned()).unwrap_or_default();
                self.line(&format!("PONG :{payload}")).await?;
            }
            "432" | "433" => {
                if self.collisions >= 3 {
                    return Err(rejected("IRC nickname is already in use"));
                }
                self.collisions += 1;
                let nick = gen_nick("apprise", self.collisions);
                self.line(&format!("NICK {nick}")).await?;
            }
            "ERROR" => {
                let reason = trailing.unwrap_or_default();
                return Err(rejected(&format!("IRC server error: {}", strip_crlf(&reason))));
            }
            _ => {}
        }
        Ok(Some((cmd, params, trailing)))
    }

    async fn register(&mut self, nick: &str) -> Result<(), Outcome> {
        let irc = self.irc;
        let pass = match (irc.mode, &irc.password) {
            (Mode::Server, Some(p)) => Some(expose(p).to_string()),
            (Mode::Znc, Some(p)) => Some(format!("{}:{}", irc.user.as_deref().unwrap_or_default(), expose(p))),
            _ => None,
        };
        if let Some(p) = pass {
            self.line(&format!("PASS {p}")).await?;
        }
        self.line(&format!("NICK {nick}")).await?;
        let fullname = irc.fullname.as_deref().unwrap_or(APP_DESC);
        self.line(&format!("USER {nick} 0 * :{fullname}")).await?;
        let deadline = tokio::time::Instant::now() + REGISTER_TIMEOUT;
        loop {
            let left = deadline.saturating_duration_since(tokio::time::Instant::now());
            if left.is_zero() {
                return Err(Outcome::Transient { reason: "IRC registration timeout".into(), retry_after: None });
            }
            let Some((cmd, params, trailing)) = self.next(left).await? else { continue };
            match cmd.as_str() {
                "001" => return Ok(()),
                "464" | "465" | "468" => {
                    let what = match cmd.as_str() {
                        "464" => "Password incorrect",
                        "465" => "Banned from server",
                        _ => "Only registered users allowed",
                    };
                    let detail = trailing.unwrap_or_else(|| params.join(" "));
                    return Err(rejected(&format!("{what}: {}", strip_crlf(&detail))));
                }
                _ => {}
            }
        }
    }

    async fn pump(&mut self, wait: Duration) -> Result<(), Outcome> {
        let deadline = tokio::time::Instant::now() + wait;
        loop {
            let left = deadline.saturating_duration_since(tokio::time::Instant::now());
            if left.is_zero() || self.next(left).await?.is_none() {
                return Ok(());
            }
        }
    }

    async fn join(&mut self, chan: &Channel) -> Result<(), Outcome> {
        match &chan.key {
            Some(k) => self.line(&format!("JOIN {} {}", chan.name, expose(k))).await?,
            None => self.line(&format!("JOIN {}", chan.name)).await?,
        }
        let deadline = tokio::time::Instant::now() + JOIN_TIMEOUT;
        loop {
            let left = deadline.saturating_duration_since(tokio::time::Instant::now());
            if left.is_zero() {
                // Apprise proceeds to PRIVMSG even if the join was not confirmed.
                return Ok(());
            }
            let Some((cmd, params, trailing)) = self.next(left).await? else { return Ok(()) };
            let is = |c: &str| c.eq_ignore_ascii_case(&chan.name);
            match cmd.as_str() {
                "366" | "443" if params.get(1).is_some_and(|c| is(c)) => return Ok(()),
                "JOIN" if trailing.as_deref().or(params.first().map(String::as_str)).is_some_and(is) => return Ok(()),
                "403" | "471" | "473" | "474" | "475" | "476" | "477" | "489" => {
                    let detail = trailing.unwrap_or_else(|| params.join(" "));
                    return Err(rejected(&format!("cannot join {}: {cmd} {}", chan.name, strip_crlf(&detail))));
                }
                _ => {}
            }
        }
    }

    async fn privmsg(&mut self, target: &str, text: &str) -> Result<(), Outcome> {
        for l in text.lines().filter(|l| !l.trim().is_empty()) {
            self.line(&format!("PRIVMSG {target} :{l}")).await?;
        }
        Ok(())
    }

    async fn run(&mut self, text: &str) -> Result<(), Outcome> {
        let irc = self.irc;
        let nick = irc.nick.clone().unwrap_or_else(|| gen_nick("apprise", 0));
        self.register(&nick).await?;
        if irc.mode == Mode::NickServ {
            if let Some(p) = &irc.password {
                self.line(&format!("PRIVMSG NickServ :IDENTIFY {}", expose(p))).await?;
                self.pump(PUMP).await?;
            }
        }
        if irc.mode == Mode::Znc {
            self.line("PING :apprise").await?;
            let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
            loop {
                let left = deadline.saturating_duration_since(tokio::time::Instant::now());
                if left.is_zero() {
                    return Err(Outcome::Transient { reason: "ZNC connection check failed".into(), retry_after: None });
                }
                if let Some((cmd, ..)) = self.next(left).await? {
                    if cmd == "PONG" {
                        break;
                    }
                }
            }
        }
        for chan in &irc.channels {
            if irc.join || chan.key.is_some() {
                self.join(chan).await?;
            }
            self.privmsg(&chan.name, text).await.map_err(net::after_send)?;
        }
        for user in &irc.users {
            self.privmsg(user, text).await.map_err(net::after_send)?;
        }
        let _ = self.line(&format!("QUIT :{APP_DESC}")).await;
        Ok(())
    }
}

#[async_trait]
impl Notifier for Irc {
    fn service(&self) -> &'static ServiceInfo {
        &INFO
    }

    fn redacted_url(&self) -> String {
        let schema = if self.secure { "ircs" } else { "irc" };
        let auth = match (&self.user, &self.password) {
            (Some(u), Some(_)) => format!("{}:{MASK}@", enc(u)),
            (Some(u), None) => format!("{}@", enc(u)),
            (None, Some(_)) => format!(":{MASK}@"),
            (None, None) => String::new(),
        };
        let mut targets: Vec<String> = self
            .channels
            .iter()
            .map(|c| match c.key {
                Some(_) => format!("{}:{MASK}", enc(&c.name)),
                None => enc(&c.name),
            })
            .collect();
        targets.extend(self.users.iter().map(|u| format!("@{}", enc(u))));
        let mut q = format!("mode={}&join={}", self.mode.label(), if self.join { "yes" } else { "no" });
        if let Some(n) = &self.nick {
            q.push_str(&format!("&nick={}", enc(n)));
        }
        if let Some(n) = &self.fullname {
            q.push_str(&format!("&name={}", enc(n)));
        }
        format!("{schema}://{auth}{}:{}/{}?{q}", self.host, self.port, targets.join("/"))
    }

    fn target_hosts(&self) -> Vec<String> {
        vec![format!("{}:{}", self.host, self.port)]
    }

    async fn send(&self, transport: &Transport, message: &Message) -> Outcome {
        let mut secrets: Vec<String> = self.password.iter().map(|p| expose(p).to_string()).collect();
        secrets.extend(self.channels.iter().filter_map(|c| c.key.as_ref()).map(|k| expose(k).to_string()));
        let conn = match Conn::connect(transport, &self.host, self.port, self.secure, false, secrets).await {
            Ok(c) => c,
            Err(o) => return o,
        };
        let text = merged(message, BodyFormat::Text, INFO.max_body_len).replace('\0', "");
        let mut s = Session { conn, irc: self, collisions: 0 };
        let r = s.run(&text).await;
        s.conn.shutdown().await;
        match r {
            Ok(()) => Outcome::Accepted { provider_id: None },
            Err(o) => o,
        }
    }
}
