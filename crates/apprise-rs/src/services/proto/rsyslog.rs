//! Remote Syslog (RFC 5424 style, UDP). Ported from Apprise `rsyslog.py`.

use async_trait::async_trait;

use super::net;
use crate::format::{body_as, title_text};
use crate::services::*;
use crate::url::AppriseUrl;
use crate::{BodyFormat, Message, Transport};

pub(crate) static INFO: ServiceInfo = ServiceInfo {
    id: "rsyslog",
    name: "Remote Syslog",
    schemas: &["rsyslog"],
    docs_url: "https://appriseit.com/services/rsyslog/",
    tier: 2,
    supports_markdown: false,
    supports_html: false,
    max_body_len: Some(32768),
    example: "rsyslog://{host}:514/user",
};

const DEFAULT_PORT: u16 = 514;

const FACILITIES: &[(&str, u8)] = &[
    ("kern", 0),
    ("user", 8),
    ("mail", 16),
    ("daemon", 24),
    ("auth", 32),
    ("syslog", 40),
    ("lpr", 48),
    ("news", 56),
    ("uucp", 64),
    ("cron", 72),
    ("local0", 128),
    ("local1", 136),
    ("local2", 144),
    ("local3", 152),
    ("local4", 160),
    ("local5", 168),
    ("local6", 176),
    ("local7", 184),
];

/// Apprise `parse_choice`: exact match, else first choice with the prefix.
fn facility(v: &str) -> Option<(&'static str, u8)> {
    let v = v.trim().to_ascii_lowercase();
    if v.is_empty() {
        return None;
    }
    FACILITIES.iter().find(|(n, _)| *n == v).or_else(|| FACILITIES.iter().find(|(n, _)| n.starts_with(&v))).copied()
}

fn severity(t: crate::NotifyType) -> u8 {
    match t {
        crate::NotifyType::Info => 6,
        crate::NotifyType::Success => 5,
        crate::NotifyType::Warning => 4,
        crate::NotifyType::Failure => 2,
    }
}

pub(crate) struct RSyslog {
    host: String,
    port: u16,
    facility: (&'static str, u8),
    log_pid: bool,
}

pub(crate) fn parse(url: &str) -> Result<Box<dyn Notifier>, ParseError> {
    let u = AppriseUrl::parse(url)?;
    let host = u.hostname()?;
    let name = u.get("facility").map(str::to_string).or_else(|| u.path.last().cloned());
    let facility = match name {
        Some(n) => facility(&n).ok_or_else(|| invalid("facility", "unknown syslog facility"))?,
        None => ("user", 8),
    };
    Ok(Box::new(RSyslog { host, port: u.port.unwrap_or(DEFAULT_PORT), facility, log_pid: u.get_bool("logpid", true) }))
}

impl RSyslog {
    fn payload(&self, message: &Message) -> String {
        let title = title_text(message);
        let body = body_as(message, BodyFormat::Text, INFO.max_body_len);
        let body = if title.is_empty() { body } else { format!("{title}: {body}") };
        let priority = u16::from(self.facility.1) + u16::from(severity(message.notify_type));
        if self.log_pid {
            format!("<{priority}>- {} {body}", std::process::id())
        } else {
            format!("<{priority}>- {body}")
        }
    }
}

#[async_trait]
impl Notifier for RSyslog {
    fn service(&self) -> &'static ServiceInfo {
        &INFO
    }

    fn redacted_url(&self) -> String {
        format!(
            "rsyslog://{}:{}/{}/?logpid={}",
            self.host,
            self.port,
            self.facility.0,
            if self.log_pid { "yes" } else { "no" }
        )
    }

    fn target_hosts(&self) -> Vec<String> {
        vec![format!("{}:{}", self.host, self.port)]
    }

    async fn send(&self, transport: &Transport, message: &Message) -> Outcome {
        net::send_udp(transport, &self.host, self.port, self.payload(message).as_bytes()).await
    }
}
