//! Growl (GNTP/1.0 over TCP). Ported from Apprise `growl.py` (which uses
//! the `gntp` package); the protocol is implemented here directly.

use async_trait::async_trait;
use rand::RngCore;
use secrecy::SecretString;
use sha2::{Digest, Sha256};

use super::net::{self, strip_crlf, Conn};
use crate::format::{body_as, title_text, truncate};
use crate::services::*;
use crate::transport::rejected;
use crate::{BodyFormat, Message, Transport};

pub(crate) static INFO: ServiceInfo = ServiceInfo {
    id: "growl",
    name: "Growl",
    schemas: &["growl"],
    docs_url: "https://appriseit.com/services/growl/",
    tier: 2,
    supports_markdown: false,
    supports_html: false,
    max_body_len: Some(32768),
    example: "growl://{password}@{host}",
};

const DEFAULT_PORT: u16 = 23053;
const NOTE_TYPE: &str = "New Messages";
const APP_NAME: &str = "Apprise";
const IMAGE_BASE: &str = "https://github.com/caronc/apprise/raw/master/apprise/assets/themes/default/apprise";

pub(crate) struct Growl {
    host: String,
    port: u16,
    password: Option<SecretString>,
    priority: i8,
    version: u8,
    image: bool,
    sticky: bool,
}

fn priority(v: &str) -> i8 {
    const MAP: &[(&str, i8)] =
        &[("l", -2), ("m", -1), ("n", 0), ("h", 1), ("e", 2), ("-2", -2), ("-1", -1), ("0", 0), ("1", 1), ("2", 2)];
    let v = v.trim().to_ascii_lowercase();
    MAP.iter().find(|(k, _)| v.starts_with(k)).map_or(0, |(_, p)| *p)
}

fn priority_label(p: i8) -> &'static str {
    match p {
        -2 => "low",
        -1 => "moderate",
        1 => "high",
        2 => "emergency",
        _ => "normal",
    }
}

pub(crate) fn parse(url: &str) -> Result<Box<dyn Notifier>, ParseError> {
    let u = crate::url::AppriseUrl::parse(url)?;
    let host = u.hostname()?;
    let password = u.password.clone().or_else(|| u.user.clone());
    if password.as_deref().is_some_and(|p| p.chars().any(char::is_control)) {
        return Err(invalid("password", "unexpected format"));
    }
    let version = match u.get("version") {
        None => 2,
        Some(v) => match v.trim().split('.').next().map(str::parse::<u8>) {
            Some(Ok(1)) => 1,
            Some(Ok(2)) => 2,
            _ => return Err(invalid("version", "expected 1 or 2")),
        },
    };
    Ok(Box::new(Growl {
        host,
        port: u.port.unwrap_or(DEFAULT_PORT),
        password: password.map(secret),
        priority: u.get("priority").map_or(0, priority),
        version,
        image: u.get_bool("image", true),
        sticky: u.get_bool("sticky", true),
    }))
}

/// GNTP header value: single line, no CR/LF.
fn value(s: &str) -> String {
    strip_crlf(&s.replace(['\r', '\n'], " "))
}

impl Growl {
    fn info_line(&self, kind: &str) -> String {
        match &self.password {
            None => format!("GNTP/1.0 {kind} NONE"),
            Some(pw) => {
                let mut salt = [0u8; 16];
                rand::thread_rng().fill_bytes(&mut salt);
                let mut basis = expose(pw).as_bytes().to_vec();
                basis.extend_from_slice(&salt);
                let key = Sha256::digest(&basis);
                let key_hash = Sha256::digest(key);
                format!("GNTP/1.0 {kind} NONE SHA256:{}.{}", hex::encode_upper(key_hash), hex::encode_upper(salt))
            }
        }
    }

    fn register(&self) -> String {
        format!(
            "{}\r\nApplication-Name: {APP_NAME}\r\nNotifications-Count: 1\r\n\r\n\
             Notification-Name: {NOTE_TYPE}\r\nNotification-Display-Name: {NOTE_TYPE}\r\n\
             Notification-Enabled: True\r\n\r\n",
            self.info_line("REGISTER")
        )
    }

    fn notify(&self, message: &Message) -> String {
        let body = body_as(message, BodyFormat::Text, INFO.max_body_len);
        // Apprise `body_max_line_count = 2`.
        let body: Vec<&str> = body.lines().filter(|l| !l.trim().is_empty()).take(2).collect();
        let mut out = format!(
            "{}\r\nApplication-Name: {APP_NAME}\r\nNotification-Name: {NOTE_TYPE}\r\n\
             Notification-Title: {}\r\nNotification-Text: {}\r\n\
             Notification-Sticky: {}\r\nNotification-Priority: {}\r\n",
            self.info_line("NOTIFY"),
            value(&truncate(&title_text(message), 250)),
            value(&body.join(" ")),
            if self.sticky { "True" } else { "False" },
            self.priority
        );
        if self.image && self.version >= 2 {
            out.push_str(&format!("Notification-Icon: {IMAGE_BASE}-{}-72x72.png\r\n", type_str(message.notify_type)));
        }
        out.push_str("\r\n");
        out
    }

    async fn exchange(&self, conn: &mut Conn, request: &str) -> Result<(), Outcome> {
        conn.write_all(request.as_bytes()).await?;
        let resp = conn.read_until(|b| b.windows(4).position(|w| w == b"\r\n\r\n").map(|i| i + 4)).await?;
        let text = String::from_utf8_lossy(&resp);
        let first = text.lines().next().unwrap_or_default();
        if first.starts_with("GNTP/1.0 -OK") {
            return Ok(());
        }
        let header = |name: &str| {
            text.lines()
                .find_map(|l| l.split_once(':').filter(|(k, _)| k.trim().eq_ignore_ascii_case(name)))
                .map(|(_, v)| v.trim().chars().take(200).collect::<String>())
                .unwrap_or_default()
        };
        let code = header("Error-Code");
        let reason = format!("Growl error {code}: {}", header("Error-Description"));
        match code.parse::<u16>() {
            Ok(200 | 201 | 500) => Err(Outcome::Transient { reason, retry_after: None }),
            Ok(_) => Err(rejected(&reason)),
            Err(_) => Err(rejected(&format!("unexpected Growl response: {}", strip_crlf(first)))),
        }
    }
}

#[async_trait]
impl Notifier for Growl {
    fn service(&self) -> &'static ServiceInfo {
        &INFO
    }

    fn redacted_url(&self) -> String {
        let auth = if self.password.is_some() { format!("{MASK}@") } else { String::new() };
        format!(
            "growl://{auth}{}:{}/?image={}&sticky={}&priority={}&version={}",
            self.host,
            self.port,
            if self.image { "yes" } else { "no" },
            if self.sticky { "yes" } else { "no" },
            priority_label(self.priority),
            self.version
        )
    }

    fn target_hosts(&self) -> Vec<String> {
        vec![format!("{}:{}", self.host, self.port)]
    }

    async fn send(&self, transport: &Transport, message: &Message) -> Outcome {
        let secrets = self.password.iter().map(|p| expose(p).to_string()).collect();
        let register = async {
            let mut conn = Conn::connect(transport, &self.host, self.port, false, false, secrets).await?;
            self.exchange(&mut conn, &self.register()).await?;
            conn.shutdown().await;
            Ok::<_, Outcome>(())
        };
        if let Err(o) = register.await {
            return o;
        }
        let secrets = self.password.iter().map(|p| expose(p).to_string()).collect();
        let notify = async {
            let mut conn = Conn::connect(transport, &self.host, self.port, false, false, secrets).await?;
            self.exchange(&mut conn, &self.notify(message)).await.map_err(net::after_send)?;
            conn.shutdown().await;
            Ok::<_, Outcome>(())
        };
        match notify.await {
            Ok(()) => Outcome::Accepted { provider_id: None },
            Err(o) => o,
        }
    }
}
