//! APRS via APRS-IS. Ported from Apprise `aprs.py`.

use std::time::Duration;

use async_trait::async_trait;
use secrecy::SecretString;

use super::net::{self, strip_crlf, Conn};
use crate::format::merged;
use crate::services::*;
use crate::transport::rejected;
use crate::url::{split_list, AppriseUrl};
use crate::{BodyFormat, Message, Transport};

pub(crate) static INFO: ServiceInfo = ServiceInfo {
    id: "aprs",
    name: "Aprs",
    schemas: &["aprs"],
    docs_url: "https://appriseit.com/services/aprs/",
    tier: 2,
    supports_markdown: false,
    supports_html: false,
    max_body_len: Some(67),
    example: "aprs://{callsign}:{passcode}@{target_callsign}",
};

const PORT: u16 = 10152;
const DEVICE_ID: &str = "APPRIS";
const LOCALES: &[(&str, &str)] = &[
    ("NOAM", "noam.aprs2.net"),
    ("SOAM", "soam.aprs2.net"),
    ("EURO", "euro.aprs2.net"),
    ("ASIA", "asia.aprs2.net"),
    ("AUNZ", "aunz.aprs2.net"),
    ("ROTA", "rotate.aprs2.net"),
];

pub(crate) struct Aprs {
    user: String,
    password: SecretString,
    targets: Vec<String>,
    locale: &'static str,
    delay: f64,
    host: String,
    port: u16,
}

/// Apprise `IS_CALL_SIGN`: `[0-9a-z]{1,2}[0-9][a-z0-9]{1,3}(-[0-9]{1,2})?`.
fn is_call_sign(s: &str) -> bool {
    let (call, ssid) = match s.split_once('-') {
        Some((c, ssid)) => (c, Some(ssid)),
        None => (s, None),
    };
    if ssid.is_some_and(|x| x.is_empty() || x.len() > 2 || !x.chars().all(|c| c.is_ascii_digit())) {
        return false;
    }
    if !(3..=6).contains(&call.len()) || !call.chars().all(|c| c.is_ascii_alphanumeric()) {
        return false;
    }
    // A digit at position 1..=2 with 1-2 leading and 1-3 trailing characters.
    let b = call.as_bytes();
    (1..=2).any(|i| b[i].is_ascii_digit() && (1..=3).contains(&(b.len() - i - 1)))
}

pub(crate) fn parse(url: &str) -> Result<Box<dyn Notifier>, ParseError> {
    Ok(Box::new(parse_aprs(url)?))
}

/// Parse with the APRS-IS server replaced (tests use a loopback server).
#[cfg(test)]
pub(crate) fn parse_at(url: &str, host: &str, port: u16) -> Result<Box<dyn Notifier>, ParseError> {
    let mut a = parse_aprs(url)?;
    a.host = host.to_string();
    a.port = port;
    Ok(Box::new(a))
}

fn parse_aprs(url: &str) -> Result<Aprs, ParseError> {
    let u = AppriseUrl::parse(url)?;
    let user = u.user.as_deref().map(str::trim).filter(|s| !s.is_empty()).ok_or(ParseError::Missing("user"))?;
    if !(1..=9).contains(&user.len()) || !user.chars().all(|c| c.is_ascii_alphanumeric() || c == '-') {
        return Err(invalid("user", "expected an amateur radio call sign"));
    }
    let password = u.password.as_deref().ok_or(ParseError::Missing("password"))?;
    if password == "-1" {
        return Err(invalid("password", "APRS read-only passwords are not supported"));
    }
    if !(1..=6).contains(&password.len()) || !password.chars().all(|c| c.is_ascii_digit()) {
        return Err(invalid("password", "invalid APRS-IS passcode"));
    }
    let mut targets: Vec<String> = Vec::new();
    for t in std::iter::once(u.host.clone()).chain(u.path.iter().cloned()).chain(u.get_list("to")) {
        targets.extend(split_list(&t));
    }
    let targets: Vec<String> = targets.into_iter().map(|t| t.to_ascii_uppercase()).collect();
    if targets.is_empty() {
        return Err(ParseError::Missing("targets"));
    }
    if let Some(bad) = targets.iter().find(|t| !is_call_sign(t)) {
        return Err(invalid("target", format!("`{bad}` is not a valid call sign")));
    }
    let locale = match u.get("locale") {
        None => "EURO",
        Some(l) => LOCALES
            .iter()
            .map(|(k, _)| *k)
            .find(|k| k.eq_ignore_ascii_case(l.trim()))
            .ok_or_else(|| invalid("locale", "expected NOAM, SOAM, EURO, ASIA, AUNZ or ROTA"))?,
    };
    let delay = match u.get("delay") {
        None => 0.0,
        Some(d) => d
            .trim()
            .parse::<f64>()
            .ok()
            .filter(|d| (0.0..5.0).contains(d))
            .ok_or_else(|| invalid("delay", "expected 0.0 to 5.0 seconds"))?,
    };
    let host = LOCALES.iter().find(|(k, _)| *k == locale).map_or("euro.aprs2.net", |(_, h)| h);
    Ok(Aprs {
        user: user.to_ascii_uppercase(),
        password: secret(password),
        targets,
        locale,
        delay,
        host: host.to_string(),
        port: PORT,
    })
}

/// Apprise payload cleanup: drop `{}|~`, transliterate umlauts, fold line
/// breaks into spaces and cut to 67 characters.
fn clean(body: &str) -> String {
    let mut out = String::new();
    for c in body.trim_matches(['\r', '\n']).chars() {
        match c {
            '{' | '}' | '|' | '~' => {}
            'Ä' => out.push_str("Ae"),
            'Ö' => out.push_str("Oe"),
            'Ü' => out.push_str("Ue"),
            'ä' => out.push_str("ae"),
            'ö' => out.push_str("oe"),
            'ü' => out.push_str("ue"),
            'ß' => out.push_str("ss"),
            c => out.push(c),
        }
    }
    let folded: Vec<&str> = out.split(['\r', '\n']).map(str::trim).filter(|l| !l.is_empty()).collect();
    strip_crlf(&folded.join(" ")).chars().take(67).collect()
}

impl Aprs {
    async fn login(&self, conn: &mut Conn) -> Result<(), Outcome> {
        let login = format!(
            "user {} pass {} vers apprise-rs {}\r\n",
            self.user,
            expose(&self.password),
            env!("CARGO_PKG_VERSION")
        );
        conn.write_all(login.as_bytes()).await?;
        for _ in 0..16 {
            let line = conn.read_line().await?;
            let mut parts = line.split(' ');
            if parts.next() != Some("#") || parts.next() != Some("logresp") {
                continue;
            }
            let call = parts.next().unwrap_or_default();
            let status = parts.next().unwrap_or_default();
            if call != self.user {
                return Err(rejected("APRS-IS login response callsign mismatch"));
            }
            if status.starts_with("unverified") {
                return Err(rejected("invalid APRS-IS passcode for the given call sign"));
            }
            return Ok(());
        }
        Err(rejected("no APRS-IS login response"))
    }
}

#[async_trait]
impl Notifier for Aprs {
    fn service(&self) -> &'static ServiceInfo {
        &INFO
    }

    fn redacted_url(&self) -> String {
        format!("aprs://{}:{MASK}@{}?locale={}&delay={:.2}", self.user, self.targets.join("/"), self.locale, self.delay)
    }

    fn target_hosts(&self) -> Vec<String> {
        vec![format!("{}:{}", self.host, self.port)]
    }

    async fn send(&self, transport: &Transport, message: &Message) -> Outcome {
        let secrets = vec![expose(&self.password).to_string()];
        let mut conn = match Conn::connect_public_plaintext(transport, &self.host, self.port, secrets).await {
            Ok(c) => c,
            Err(o) => return o,
        };
        if let Err(o) = self.login(&mut conn).await {
            conn.shutdown().await;
            return o;
        }
        let payload = clean(&merged(message, BodyFormat::Text, None));
        let mut result = Ok(());
        for (i, target) in self.targets.iter().enumerate() {
            if i > 0 && self.delay > 0.0 {
                tokio::time::sleep(Duration::from_secs_f64(self.delay)).await;
            }
            let line = format!("{}>{DEVICE_ID}::{target:<9}:{payload}\r\n", self.user);
            if let Err(o) = conn.write_all(line.as_bytes()).await {
                result = Err(if i > 0 { net::after_send(o) } else { o });
                break;
            }
        }
        conn.shutdown().await;
        match result {
            Ok(()) => Outcome::Accepted { provider_id: None },
            Err(o) => o,
        }
    }
}
