//! Pushsafer. Ported from Apprise `pushsafer.py` (attachments not supported).

use async_trait::async_trait;
use secrecy::SecretString;
use url::Url;

use super::common::*;
use crate::services::*;
use crate::transport::HttpRequest;
use crate::url::{enc, AppriseUrl};
use crate::{Message, Transport};

pub(crate) static INFO: ServiceInfo = ServiceInfo {
    id: "pushsafer",
    name: "Pushsafer",
    schemas: &["psafer", "psafers"],
    docs_url: "https://github.com/caronc/apprise/wiki/Notify_pushsafer",
    tier: 2,
    supports_markdown: false,
    supports_html: false,
    max_body_len: Some(5000),
    example: "psafers://{privatekey}",
};

const API: &str = "https://www.pushsafer.com/api";

const SOUNDS: &[(&str, u8)] = &[
    ("silent", 0),
    ("ahem", 1),
    ("applause", 2),
    ("arrow", 3),
    ("baby", 4),
    ("bell", 5),
    ("bicycle", 6),
    ("bike", 6),
    ("boing", 7),
    ("buzzer", 8),
    ("camera", 9),
    ("carhorn", 10),
    ("horn", 10),
    ("cashregister", 11),
    ("chime", 12),
    ("creakydoor", 13),
    ("cuckooclock", 14),
    ("cuckoo", 14),
    ("disconnect", 15),
    ("dog", 16),
    ("doorbell", 17),
    ("fanfare", 18),
    ("gunshot", 19),
    ("honk", 20),
    ("jawharp", 21),
    ("morse", 22),
    ("electric", 23),
    ("radiotuner", 24),
    ("sirens", 25),
    ("militarytrumpets", 26),
    ("military", 26),
    ("trumpets", 26),
    ("ufo", 27),
    ("whahwhah", 28),
    ("whah", 42),
    ("goodye", 29),
    ("hello", 30),
    ("no", 31),
    ("okay", 32),
    ("ok", 32),
    ("ooohhhweee", 33),
    ("warn", 34),
    ("warning", 34),
    ("welcome", 35),
    ("yeah", 36),
    ("yes", 37),
    ("beep", 38),
    ("beep1", 38),
    ("weee", 39),
    ("wee", 39),
    ("cutinout", 40),
    ("flickglass", 41),
    ("laser", 43),
    ("windchime", 44),
    ("echo", 45),
    ("zipper", 46),
    ("hihat", 47),
    ("beep2", 48),
    ("beep3", 49),
    ("beep4", 50),
    ("alarmarmed", 51),
    ("armed", 51),
    ("alarmdisarmed", 52),
    ("disarmed", 52),
    ("backupready", 53),
    ("dooropen", 55),
    ("dopen", 55),
    ("doorclosed", 54),
    ("dclosed", 54),
    ("windowopen", 57),
    ("wopen", 57),
    ("windowclosed", 56),
    ("wclosed", 56),
    ("lighton", 58),
    ("lon", 58),
    ("lightoff", 59),
    ("loff", 59),
    ("doorbellrang", 60),
];
const PRIORITIES: &[(&str, i8)] = &[("low", -2), ("medium", -1), ("normal", 0), ("high", 1), ("emergency", 2)];

pub(crate) struct Pushsafer {
    key: SecretString,
    targets: Vec<String>,
    priority: Option<i8>,
    sound: Option<u8>,
    vibration: Option<u8>,
    secure: bool,
    pub(crate) base: Url,
}

fn choice<T: Copy + PartialEq + std::str::FromStr>(
    v: Option<&str>,
    map: &[(&str, T)],
    field: &'static str,
) -> Result<Option<T>, ParseError> {
    let Some(v) = v.map(|v| v.trim().to_ascii_lowercase()) else { return Ok(None) };
    let found = match v.parse::<T>() {
        Ok(n) => map.iter().any(|(_, x)| *x == n).then_some(n),
        Err(_) => {
            map.iter().find(|(k, _)| *k == v).or_else(|| map.iter().find(|(k, _)| k.starts_with(&v))).map(|(_, x)| *x)
        }
    };
    found.map(Some).ok_or_else(|| invalid(field, format!("unsupported Pushsafer {field} `{v}`")))
}

impl Pushsafer {
    pub(crate) fn from_url(url: &str) -> Result<Self, ParseError> {
        let u = AppriseUrl::parse(url)?;
        let key = token(Some(&u.host), "privatekey", 1..=128, |c| c.is_ascii_alphanumeric())?;
        let mut targets = Vec::new();
        for t in u.path.iter().cloned().chain(u.get_list("to")) {
            let ok = t.chars().all(|c| c.is_ascii_alphanumeric() || "@._+-".contains(c));
            if t.is_empty() || t.len() > 254 || !ok {
                return Err(invalid("target", format!("`{t}` is not a valid device, group or email")));
            }
            targets.push(t);
        }
        let vibration = match u.get("vibration") {
            Some(v) => match v.trim().parse::<u8>() {
                Ok(n @ 1..=3) => Some(n),
                _ => return Err(invalid("vibration", "must be 1, 2 or 3")),
            },
            None => None,
        };
        Ok(Self {
            key: secret(key),
            targets,
            priority: choice(u.get("priority"), PRIORITIES, "priority")?,
            sound: choice(u.get("sound"), SOUNDS, "sound")?,
            vibration,
            secure: u.schema == "psafers",
            base: fixed_base(API),
        })
    }
}

pub(crate) fn parse(url: &str) -> Result<Box<dyn Notifier>, ParseError> {
    Ok(Box::new(Pushsafer::from_url(url)?))
}

#[async_trait]
impl Notifier for Pushsafer {
    fn service(&self) -> &'static ServiceInfo {
        &INFO
    }

    fn redacted_url(&self) -> String {
        let mut parts = vec![MASK.to_string()];
        parts.extend(self.targets.iter().map(|t| enc(t)));
        let parts: Vec<&str> = parts.iter().map(String::as_str).collect();
        let name = |m: &[(&str, _)], v| m.iter().find(|(_, x)| *x == v).map(|(k, _)| k.to_string());
        redacted(
            if self.secure { "psafers" } else { "psafer" },
            &parts,
            &[
                ("priority", self.priority.and_then(|p| name(PRIORITIES, p)).unwrap_or_default()),
                (
                    "sound",
                    self.sound
                        .and_then(|s| SOUNDS.iter().find(|(_, x)| *x == s).map(|(k, _)| k.to_string()))
                        .unwrap_or_default(),
                ),
                ("vibration", self.vibration.map(|v| v.to_string()).unwrap_or_default()),
            ],
        )
    }

    fn target_hosts(&self) -> Vec<String> {
        vec![display_host(&self.base)]
    }

    async fn send(&self, transport: &Transport, message: &Message) -> Outcome {
        let all = vec!["a".to_string()];
        let targets = if self.targets.is_empty() { &all } else { &self.targets };
        let mut outcomes = Vec::new();
        for d in targets {
            let mut form = vec![
                ("t".to_string(), title(message, 250)),
                ("m".to_string(), text(message, INFO.max_body_len)),
                ("i".to_string(), "25".to_string()),
                ("c".to_string(), color(message.notify_type).to_string()),
                ("d".to_string(), d.clone()),
                ("k".to_string(), expose(&self.key).to_string()),
            ];
            if let Some(p) = self.priority {
                form.push(("pr".into(), p.to_string()));
            }
            if let Some(s) = self.sound {
                form.push(("s".into(), s.to_string()));
            }
            if let Some(v) = self.vibration {
                form.push(("v".into(), v.to_string()));
            }
            let req = HttpRequest::post(self.base.clone())
                .form(form)
                .fixed(is_host(&self.base, "www.pushsafer.com"))
                .secret(expose(&self.key));
            outcomes.push(send_check(transport, req, |r| json_code(r, "status", &["1"]).map(|_| None)).await);
        }
        combine(outcomes)
    }
}
