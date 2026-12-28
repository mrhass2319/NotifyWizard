//! LaMetric Time (cloud widget or local device API). Ported from Apprise `lametric.py`.

use async_trait::async_trait;
use secrecy::SecretString;
use serde_json::json;
use url::Url;

use super::common::{choice, send_checked};
use crate::format::merged;
use crate::services::*;
use crate::transport::HttpRequest;
use crate::url::{base_url, enc, join, AppriseUrl};
use crate::{BodyFormat, Message, NotifyType, Transport};

pub(crate) static INFO: ServiceInfo = ServiceInfo {
    id: "lametric",
    name: "LaMetric",
    schemas: &["lametric", "lametrics"],
    docs_url: "https://appriseit.com/services/lametric/",
    tier: 2,
    supports_markdown: false,
    supports_html: false,
    max_body_len: None,
    example: "lametric://{apikey}@{device_host}",
};

const ALARMS: &str = "alarms";
const NOTIFS: &str = "notifications";
/// (category, aliases); the first alias is the sound id sent to the device.
const SOUNDS: &[(&str, &[&str])] = &[
    (ALARMS, &["alarm13", "a13"]),
    (ALARMS, &["alarm12", "a12"]),
    (ALARMS, &["alarm11", "a11"]),
    (ALARMS, &["alarm10", "a10"]),
    (ALARMS, &["alarm9", "a9", "a09"]),
    (ALARMS, &["alarm8", "a8", "a08"]),
    (ALARMS, &["alarm7", "a7", "a07"]),
    (ALARMS, &["alarm6", "a6", "a06"]),
    (ALARMS, &["alarm5", "a5", "a05"]),
    (ALARMS, &["alarm4", "a4", "a04"]),
    (ALARMS, &["alarm3", "a3", "a03"]),
    (ALARMS, &["alarm2", "a2", "a02"]),
    (ALARMS, &["alarm1", "a1", "a01"]),
    (NOTIFS, &["bicycle", "bike"]),
    (NOTIFS, &["car"]),
    (NOTIFS, &["cash"]),
    (NOTIFS, &["cat"]),
    (NOTIFS, &["dog2", "dog02"]),
    (NOTIFS, &["dog", "dog1", "dog01"]),
    (NOTIFS, &["energy"]),
    (NOTIFS, &["knock-knock", "knock"]),
    (NOTIFS, &["letter_email", "letter", "email"]),
    (NOTIFS, &["lose2", "lose02"]),
    (NOTIFS, &["lose1", "lose01", "lose"]),
    (NOTIFS, &["negative1", "negative01", "neg01", "neg1", "-"]),
    (NOTIFS, &["negative2", "negative02", "neg02", "neg2", "--"]),
    (NOTIFS, &["negative3", "negative03", "neg03", "neg3", "---"]),
    (NOTIFS, &["negative4", "negative04", "neg04", "neg4", "----"]),
    (NOTIFS, &["negative5", "negative05", "neg05", "neg5", "-----"]),
    (NOTIFS, &["notification4", "notification04", "not04", "not4"]),
    (NOTIFS, &["notification3", "notification03", "not03", "not3"]),
    (NOTIFS, &["notification2", "notification02", "not02", "not2"]),
    (NOTIFS, &["notification", "notification1", "notification01", "not01", "not1"]),
    (NOTIFS, &["open_door", "open", "door"]),
    (NOTIFS, &["positive1", "positive01", "pos01", "p1", "+"]),
    (NOTIFS, &["positive2", "positive02", "pos02", "p2", "++"]),
    (NOTIFS, &["positive3", "positive03", "pos03", "p3", "+++"]),
    (NOTIFS, &["positive4", "positive04", "pos04", "p4", "++++"]),
    (NOTIFS, &["positive5", "positive05", "pos05", "p5", "+++++"]),
    (NOTIFS, &["positive6", "positive06", "pos06", "p6", "++++++"]),
    (NOTIFS, &["statistic", "stat"]),
    (NOTIFS, &["thunder"]),
    (NOTIFS, &["water2", "water02"]),
    (NOTIFS, &["water1", "water01"]),
    (NOTIFS, &["wind"]),
    (NOTIFS, &["wind_short"]),
    (NOTIFS, &["win", "win01", "win1"]),
    (NOTIFS, &["win2", "win02"]),
];

fn sound(v: &str) -> Option<(&'static str, &'static str)> {
    let v = v.trim().to_ascii_lowercase();
    let exact = SOUNDS.iter().find(|(_, a)| a.contains(&v.as_str()));
    exact.or_else(|| SOUNDS.iter().find(|(_, a)| choice(&v, a).is_some())).and_then(|(c, a)| Some((*c, *a.first()?)))
}

enum Mode {
    Cloud { token: SecretString, app_id: String, app_ver: String },
    Device { user: Option<String>, apikey: SecretString, secure: bool },
}

pub(crate) struct Lametric {
    mode: Mode,
    priority: &'static str,
    icon_type: &'static str,
    icon: Option<String>,
    cycles: u64,
    sound: Option<(&'static str, &'static str)>,
    pub(crate) base: Url,
}

fn is_app_token(s: &str) -> bool {
    s.len() >= 82
        && s.ends_with("==")
        && s.get(..s.len() - 2).is_some_and(|b| b.chars().all(|c| c.is_ascii_alphanumeric()))
}

fn app_id_ok(s: &str) -> bool {
    !s.is_empty() && s.len() <= 64 && s.chars().all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-')
}

fn ver_ok(s: &str) -> bool {
    s.len() <= 9 && s.chars().next().is_some_and(|c| ('1'..='9').contains(&c)) && s.chars().all(|c| c.is_ascii_digit())
}

impl Lametric {
    pub(crate) fn from_url(url: &str) -> Result<Self, ParseError> {
        let u = AppriseUrl::parse(url)?;
        let secure = u.schema == "lametrics";
        let (user, password) = match (&u.user, &u.password) {
            (Some(us), None) => (None, Some(us.clone())),
            (us, pw) => (us.clone(), pw.clone()),
        };
        let mut entries = u.path.clone();
        let app_ver_q = u.get("app_ver").map(str::to_string);
        let app_ver = app_ver_q.clone().or_else(|| (!entries.is_empty()).then(|| entries.remove(0)));
        let has_app = u.get("app").is_some() || app_ver.is_some() || u.get("token").is_some();
        let mode = match u.get("mode") {
            Some(m) => choice(m, &["cloud", "device"]).ok_or_else(|| invalid("mode", "expected cloud|device"))?,
            None => {
                let host_ok = u.hostname().is_ok();
                let pw_dev = password.as_deref().is_some_and(|p| !p.is_empty() && !is_app_token(p));
                if host_ok && pw_dev && !has_app {
                    "device"
                } else {
                    "cloud"
                }
            }
        };
        let (mode, base) = if mode == "device" {
            let key = u.get("apikey").map(str::to_string).or(password).ok_or(ParseError::Missing("apikey"))?;
            let key = token(Some(&key), "apikey", 1..=256, token_char)?;
            let host = u.hostname()?;
            let base = base_url(secure, &host, Some(u.port.unwrap_or(8080)), &[])?;
            (Mode::Device { user, apikey: secret(key), secure }, base)
        } else {
            let raw_id = u.get("app").map(str::to_string).unwrap_or_else(|| u.host.clone());
            let raw_id = raw_id.strip_prefix("com.lametric.").unwrap_or(&raw_id).to_string();
            let (id, ver_in_id) = match raw_id.split_once('/') {
                Some((a, b)) => (a.to_string(), Some(b.to_string())),
                None => (raw_id, None),
            };
            if !app_id_ok(&id) {
                return Err(invalid("app_id", "expected [0-9a-z.-]{1,64}"));
            }
            let ver = app_ver.or(ver_in_id).unwrap_or_else(|| "1".into());
            if !ver_ok(&ver) {
                return Err(invalid("app_ver", "expected a positive integer"));
            }
            let tok = u.get("token").map(str::to_string).or(password).ok_or(ParseError::Missing("app_token"))?;
            if !is_app_token(&tok) || tok.len() > 1024 {
                return Err(invalid("app_token", "expected an 80+ character token ending in =="));
            }
            let base = fixed_base("https://developer.lametric.com/api/v1/dev/widget/update/");
            (Mode::Cloud { token: secret(tok), app_id: id, app_ver: ver }, base)
        };
        let priority = u
            .get("priority")
            .and_then(|p| ["info", "warning", "critical"].into_iter().find(|x| x.eq_ignore_ascii_case(p.trim())));
        let icon_type = u
            .get("icon_type")
            .and_then(|p| ["info", "alert", "none"].into_iter().find(|x| x.eq_ignore_ascii_case(p.trim())));
        let icon = match u
            .get("icon")
            .map(|i| i.trim_start_matches(|c: char| c == '#' || c.is_whitespace()).trim().to_lowercase())
        {
            Some(i) if i.len() > 64 || !i.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-') => {
                return Err(invalid("icon", "unexpected format"))
            }
            i => i.filter(|i| !i.is_empty()),
        };
        let cycles = u.get("cycles").and_then(|c| c.trim().trim_start_matches('-').parse::<u64>().ok()).unwrap_or(1);
        Ok(Self {
            mode,
            priority: priority.unwrap_or("info"),
            icon_type: icon_type.unwrap_or("none"),
            icon,
            cycles,
            sound: u.get("sound").and_then(sound),
            base,
        })
    }
}

pub(crate) fn parse(url: &str) -> Result<Box<dyn Notifier>, ParseError> {
    Ok(Box::new(Lametric::from_url(url)?))
}

/// Accept native `https://developer.lametric.com/api/v1/dev/widget/update/com.lametric.{id}/{ver}` URLs.
pub(crate) fn parse_native(url: &str) -> Option<Result<Box<dyn Notifier>, ParseError>> {
    let u = Url::parse(url).ok()?;
    if !u.host_str()?.eq_ignore_ascii_case("developer.lametric.com") {
        return None;
    }
    let segs: Vec<&str> = u.path_segments()?.filter(|s| !s.is_empty()).collect();
    let (api, rest) = match segs.as_slice() {
        ["api", api, "dev", "widget", "update", rest @ ..] => (*api, rest),
        _ => return None,
    };
    if !api.starts_with('v') || rest.is_empty() || rest.len() > 2 {
        return None;
    }
    let id = rest[0].strip_prefix("com.lametric.")?;
    let ver = rest.get(1).map(|v| format!("/{v}")).unwrap_or_default();
    let schema = if u.scheme() == "https" { "lametrics" } else { "lametric" };
    let q = u.query().map(|q| format!("?{q}")).unwrap_or_default();
    Some(parse(&format!("{schema}://{id}{ver}/{q}")))
}

#[async_trait]
impl Notifier for Lametric {
    fn service(&self) -> &'static ServiceInfo {
        &INFO
    }

    fn redacted_url(&self) -> String {
        let icon = self.icon.as_ref().map(|i| format!("&icon={}", enc(i))).unwrap_or_default();
        match &self.mode {
            Mode::Cloud { app_id, app_ver, .. } => {
                format!("lametric://{MASK}@{}/{app_ver}/?mode=cloud{icon}", enc(app_id))
            }
            Mode::Device { user, secure, .. } => {
                let auth = user.as_ref().map(|u| format!("{}:{MASK}@", enc(u))).unwrap_or_else(|| format!("{MASK}@"));
                let sound = self.sound.map(|(_, s)| format!("&sound={s}")).unwrap_or_default();
                format!(
                    "{}://{auth}{}/?mode=device&priority={}&icon_type={}&cycles={}{sound}{icon}",
                    if *secure { "lametrics" } else { "lametric" },
                    display_host(&self.base),
                    self.priority,
                    self.icon_type,
                    self.cycles
                )
            }
        }
    }

    fn target_hosts(&self) -> Vec<String> {
        vec![display_host(&self.base)]
    }

    async fn send(&self, transport: &Transport, message: &Message) -> Outcome {
        let text = merged(message, BodyFormat::Text, None);
        let icon = self.icon.clone().unwrap_or_else(|| {
            match message.notify_type {
                NotifyType::Info => "i620",
                NotifyType::Success => "i9182",
                NotifyType::Warning => "i9183",
                NotifyType::Failure => "i9184",
            }
            .to_string()
        });
        let req = match &self.mode {
            Mode::Cloud { token, app_id, app_ver } => {
                HttpRequest::post(join(&self.base, &[&format!("com.lametric.{app_id}"), app_ver]))
                    .fixed(true)
                    .header("X-Access-Token", expose(token))
                    .secret(expose(token))
                    .json(json!({ "frames": [{ "icon": icon, "text": text, "index": 0 }] }))
            }
            Mode::Device { user, apikey, .. } => {
                let mut payload = json!({
                    "priority": self.priority,
                    "icon_type": self.icon_type,
                    "lifetime": 120_000,
                    "model": { "cycles": self.cycles, "frames": [{ "icon": icon, "text": text }] },
                });
                if let Some((cat, id)) = self.sound {
                    payload["model"]["sound"] = json!({ "category": cat, "id": id, "repeat": 1 });
                }
                HttpRequest::post(join(&self.base, &["api", "v2", "device", "notifications"]))
                    .basic(user.as_deref().unwrap_or("dev"), Some(expose(apikey)))
                    .json(payload)
            }
        };
        let req = req.header("Accept", "application/json").header("Cache-Control", "no-cache");
        send_checked(transport, req, |_| Ok(None)).await
    }
}
