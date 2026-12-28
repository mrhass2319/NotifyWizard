//! textbee (Android SMS gateway). Ported from Apprise `textbee.py`.

use async_trait::async_trait;
use chrono::{DateTime, Duration, FixedOffset, NaiveDateTime, SecondsFormat, TimeZone, Utc};
use secrecy::SecretString;
use serde_json::{json, Value};
use url::Url;

use super::common::{bool_arg, send_checked, sms_body};
use super::phone;
use crate::services::{alnum_dash, combine, display_host, expose, fixed_base, invalid, is_host, secret, token, MASK};
use crate::transport::{rejected, HttpRequest};
use crate::url::{enc, AppriseUrl};
use crate::{Message, Notifier, Outcome, ParseError, ServiceInfo, Transport};

pub(crate) static INFO: ServiceInfo = ServiceInfo {
    id: "textbee",
    name: "textbee",
    schemas: &["textbee"],
    docs_url: "https://appriseit.com/services/textbee/",
    tier: 2,
    supports_markdown: false,
    supports_html: false,
    max_body_len: Some(1500),
    example: "textbee://{apikey}/{phone}",
};

const API: &str = "https://api.textbee.dev/api/v1/gateway/send-sms";
const HOST: &str = "api.textbee.dev";
const BATCH: usize = 50;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Delay {
    After(Duration),
    At(DateTime<Utc>),
}

/// `1d2h30m15s` style duration (each part optional, at least one present).
fn parse_duration(s: &str) -> Option<Duration> {
    let mut total = Duration::zero();
    let mut num = String::new();
    let mut seen = Vec::new();
    for c in s.chars() {
        if c.is_ascii_digit() {
            num.push(c);
            continue;
        }
        let unit = c.to_ascii_lowercase();
        let order = "dhms".find(unit)?;
        if num.is_empty() || num.len() > 5 || seen.last().is_some_and(|l| *l >= order) {
            return None;
        }
        let n: i64 = num.parse().ok()?;
        total += match unit {
            'd' => Duration::days(n),
            'h' => Duration::hours(n),
            'm' => Duration::minutes(n),
            _ => Duration::seconds(n),
        };
        seen.push(order);
        num.clear();
    }
    (num.is_empty() && !seen.is_empty()).then_some(total)
}

/// ISO-ish `YYYY-MM-DD[T ]HH:MM[:SS[.fff]][Z|±HH[:]MM]`; no offset means UTC.
fn parse_time(s: &str) -> Option<DateTime<Utc>> {
    let s = s.replacen(' ', "T", 1);
    if s.len() < 16 {
        return None;
    }
    let (naive, offset) = if let Some(n) = s.strip_suffix(['Z', 'z']) {
        (n.to_string(), FixedOffset::east_opt(0)?)
    } else if let Some(pos) = s[16..].rfind(['+', '-']).map(|p| p + 16) {
        let off = s[pos + 1..].replace(':', "");
        if off.len() != 4 || !off.chars().all(|c| c.is_ascii_digit()) {
            return None;
        }
        let secs = off[..2].parse::<i32>().ok()? * 3600 + off[2..].parse::<i32>().ok()? * 60;
        let secs = if s[pos..].starts_with('-') { -secs } else { secs };
        (s[..pos].to_string(), FixedOffset::east_opt(secs)?)
    } else {
        (s.clone(), FixedOffset::east_opt(0)?)
    };
    let dt = NaiveDateTime::parse_from_str(&naive, "%Y-%m-%dT%H:%M:%S%.f")
        .or_else(|_| NaiveDateTime::parse_from_str(&naive, "%Y-%m-%dT%H:%M"))
        .ok()?;
    offset.from_local_datetime(&dt).single().map(|d| d.with_timezone(&Utc))
}

pub(crate) struct Textbee {
    apikey: SecretString,
    targets: Vec<String>,
    device: Option<String>,
    sim: Option<u8>,
    delay: Option<(String, Delay)>,
    batch: bool,
    pub(crate) base: Url,
}

impl Textbee {
    pub(crate) fn from_url(url: &str) -> Result<Self, ParseError> {
        let u = AppriseUrl::parse(url)?;
        let mut path = u.path.clone();
        let official = u.host.trim_end_matches('.').eq_ignore_ascii_case(HOST);
        let mut raw = Vec::new();
        let key = if let Some(k) = u.get("key") {
            if !official && !u.host.is_empty() {
                raw.push(u.host.clone());
            }
            Some(k.to_string())
        } else if !official {
            Some(u.host.clone())
        } else {
            (!path.is_empty()).then(|| path.remove(0))
        };
        let apikey = token(key.as_deref(), "apikey", 1..=128, alnum_dash)?;
        raw.extend(path);
        raw.extend(u.get_list("to"));
        let targets: Vec<String> = phone::list(&raw, 3)?.iter().map(|p| p.as_written()).collect();
        if targets.is_empty() {
            return Err(ParseError::Missing("targets"));
        }
        let device = match u.get("device").map(str::trim) {
            None => None,
            Some(d) if d.len() == 24 && d.chars().all(|c| c.is_ascii_hexdigit()) => Some(d.to_ascii_lowercase()),
            Some(_) => return Err(invalid("device", "expected a 24 character hex device id")),
        };
        let sim = match u.get("sim").map(str::trim) {
            None => None,
            Some(s) => match s.parse::<u8>() {
                Ok(n @ 1..=8) if s.chars().all(|c| c.is_ascii_digit()) => Some(n),
                _ => return Err(invalid("sim", "expected a SIM slot between 1 and 8")),
            },
        };
        let delay = match u.get_any(&["delay", "schedule"]).map(str::trim) {
            None => None,
            Some(d) => {
                let parsed = parse_duration(d)
                    .map(Delay::After)
                    .or_else(|| parse_time(d).map(Delay::At))
                    .ok_or_else(|| invalid("delay", "expected a duration like 1h30m or an ISO date/time"))?;
                Some((d.to_string(), parsed))
            }
        };
        Ok(Self {
            apikey: secret(apikey),
            targets,
            device,
            sim,
            delay,
            batch: bool_arg(&u, "batch", true)?,
            base: fixed_base(API),
        })
    }

    fn scheduled_at(&self) -> Result<Option<String>, Outcome> {
        let now = Utc::now();
        let when = match &self.delay {
            None => return Ok(None),
            Some((_, Delay::After(d))) => now + *d,
            Some((_, Delay::At(t))) if *t > now => *t,
            Some((raw, Delay::At(_))) => {
                return Err(rejected(&format!("textbee delay time ({raw}) has passed; nothing was sent")))
            }
        };
        Ok(Some(when.to_rfc3339_opts(SecondsFormat::Millis, true)))
    }
}

pub(crate) fn parse(url: &str) -> Result<Box<dyn Notifier>, ParseError> {
    Ok(Box::new(Textbee::from_url(url)?))
}

#[async_trait]
impl Notifier for Textbee {
    fn service(&self) -> &'static ServiceInfo {
        &INFO
    }

    fn redacted_url(&self) -> String {
        let mut q = vec![format!("batch={}", if self.batch { "yes" } else { "no" })];
        if let Some(d) = &self.device {
            q.push(format!("device={d}"));
        }
        if let Some(s) = self.sim {
            q.push(format!("sim={s}"));
        }
        if let Some((raw, _)) = &self.delay {
            q.push(format!("delay={}", enc(raw)));
        }
        let targets: Vec<String> = self.targets.iter().map(|t| enc(t)).collect();
        format!("textbee://{MASK}/{}?{}", targets.join("/"), q.join("&"))
    }

    fn target_hosts(&self) -> Vec<String> {
        vec![display_host(&self.base)]
    }

    async fn send(&self, transport: &Transport, message: &Message) -> Outcome {
        let scheduled = match self.scheduled_at() {
            Ok(s) => s,
            Err(o) => return o,
        };
        let body = sms_body(message, INFO.max_body_len);
        let size = if self.batch { BATCH } else { 1 };
        let mut outcomes = Vec::new();
        for chunk in self.targets.chunks(size) {
            let mut payload = json!({ "message": body, "recipients": chunk });
            if let Some(d) = &self.device {
                payload["deviceId"] = json!(d);
            }
            if let Some(s) = self.sim {
                payload["simSlotIndex"] = json!(s - 1);
            }
            if let Some(at) = &scheduled {
                payload["scheduledAt"] = json!(at);
            }
            let req = HttpRequest::post(self.base.clone())
                .header("Accept", "application/json")
                .header("x-api-key", expose(&self.apikey))
                .header("Idempotency-Key", uuid::Uuid::new_v4().to_string())
                .secret(expose(&self.apikey))
                .fixed(is_host(&self.base, HOST))
                .json(payload);
            outcomes.push(
                send_checked(transport, req, &[200, 201], |v| {
                    let data = v.get("data").unwrap_or(&Value::Null);
                    if data.get("success").and_then(Value::as_bool) == Some(true) {
                        Ok(crate::services::json_str(data, "smsBatchId"))
                    } else {
                        Err("textbee did not confirm the message".into())
                    }
                })
                .await,
            );
        }
        combine(outcomes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn delay_parsing() {
        assert_eq!(parse_duration("1h30m"), Some(Duration::minutes(90)));
        assert_eq!(parse_duration("45s"), Some(Duration::seconds(45)));
        assert_eq!(parse_duration("30m1h"), None);
        assert_eq!(parse_duration("h"), None);
        assert_eq!(parse_duration(""), None);
        let t = parse_time("2030-01-02 03:04").expect("time");
        assert_eq!(t.to_rfc3339_opts(SecondsFormat::Millis, true), "2030-01-02T03:04:00.000Z");
        let t = parse_time("2030-01-02T03:04:05.5+0200").expect("time");
        assert_eq!(t.to_rfc3339_opts(SecondsFormat::Millis, true), "2030-01-02T01:04:05.500Z");
        assert!(parse_time("2030-13-02T03:04").is_none());
        assert!(parse_time("tomorrow").is_none());
    }
}
