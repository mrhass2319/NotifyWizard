//! OneSignal. Ported from Apprise `one_signal.py`.

use async_trait::async_trait;
use base64::Engine;
use secrecy::SecretString;
use serde_json::{json, Map, Value};
use url::Url;

use super::common::*;
use crate::services::*;
use crate::transport::HttpRequest;
use crate::url::{enc, AppriseUrl};
use crate::{Message, Transport};

pub(crate) static INFO: ServiceInfo = ServiceInfo {
    id: "one_signal",
    name: "OneSignal",
    schemas: &["onesignal"],
    docs_url: "https://github.com/caronc/apprise/wiki/Notify_onesignal",
    tier: 2,
    supports_markdown: false,
    supports_html: false,
    max_body_len: None,
    example: "onesignal://{app_id}@{apikey}/{player_id}",
};

const API: &str = "https://api.onesignal.com/notifications";
const BATCH: usize = 2000;
const CATEGORIES: [&str; 4] =
    ["include_player_ids", "include_email_tokens", "include_external_user_ids", "included_segments"];

pub(crate) struct OneSignal {
    app: SecretString,
    apikey: SecretString,
    template: Option<SecretString>,
    /// Targets per category (same order as `CATEGORIES`), prefixes stripped.
    targets: [Vec<String>; 4],
    subtitle: Option<String>,
    language: String,
    include_image: bool,
    batch: bool,
    use_contents: bool,
    decode: bool,
    custom: Vec<(String, String)>,
    postback: Vec<(String, String)>,
    pub(crate) base: Url,
}

fn is_email(t: &str) -> bool {
    match t.split_once('@') {
        Some((l, d)) => !l.is_empty() && d.contains('.') && !d.starts_with('.') && !d.ends_with('.'),
        None => false,
    }
}

fn decode_value(v: &str) -> Value {
    if let Some(b) = v.strip_prefix("b64:") {
        let std: String = b
            .chars()
            .map(|c| match c {
                '-' => '+',
                '_' => '/',
                c => c,
            })
            .collect();
        if let Some(j) = base64::engine::general_purpose::STANDARD
            .decode(std)
            .ok()
            .and_then(|bytes| serde_json::from_slice::<Value>(&bytes).ok())
        {
            return j;
        }
    }
    json!(v)
}

impl OneSignal {
    pub(crate) fn from_url(url: &str) -> Result<Self, ParseError> {
        let u = AppriseUrl::parse(url)?;
        let (app, template) = match &u.password {
            Some(p) => (Some(p.clone()), u.user.clone()),
            None => (u.user.clone(), None),
        };
        let app = u.get("app").map(str::to_string).or(app);
        let template = u.get("template").map(str::to_string).or(template);
        let apikey = u.get("apikey").unwrap_or(&u.host);
        let apikey = token(Some(apikey), "apikey", 1..=256, token_char)?;
        let app = token(app.as_deref(), "app", 1..=128, token_char)?;
        let template = template.map(|t| token(Some(&t), "template", 1..=128, token_char)).transpose()?;
        let mut targets: [Vec<String>; 4] = Default::default();
        for t in u.path.iter().cloned().chain(u.get_list("to")) {
            let t = t.trim().to_string();
            if t.chars().count() < 2 {
                continue;
            }
            let ok = |s: &str| token(Some(s), "target", 1..=256, |c| c.is_ascii_graphic() || c == ' ');
            if let Some(user) = t.strip_prefix('@') {
                targets[2].push(ok(user)?);
            } else if let Some(seg) = t.strip_prefix('#') {
                targets[3].push(ok(seg)?);
            } else if is_email(&t) {
                targets[1].push(ok(&t)?);
            } else {
                targets[0].push(ok(&t)?);
            }
        }
        if targets.iter().all(Vec::is_empty) {
            return Err(ParseError::Missing("targets"));
        }
        let language = match u.get_any(&["language", "lang"]) {
            None => "en".to_string(),
            Some(l) => {
                let l: String = l.trim().to_ascii_lowercase().chars().take(2).collect();
                if l.len() != 2 || !l.chars().all(|c| c.is_ascii_alphabetic()) {
                    return Err(invalid("language", "expected a 2-letter language code"));
                }
                l
            }
        };
        Ok(Self {
            app: secret(app),
            apikey: secret(apikey),
            template: template.map(secret),
            targets,
            subtitle: u.get("subtitle").map(str::to_string),
            language,
            include_image: u.get_bool("image", true),
            batch: u.get_bool("batch", false),
            use_contents: u.get_bool("contents", true),
            decode: u.get_bool("decode", false),
            custom: u.payload_map.clone(),
            postback: u.headers.clone(),
            base: fixed_base(API),
        })
    }
}

pub(crate) fn parse(url: &str) -> Result<Box<dyn Notifier>, ParseError> {
    Ok(Box::new(OneSignal::from_url(url)?))
}

#[async_trait]
impl Notifier for OneSignal {
    fn service(&self) -> &'static ServiceInfo {
        &INFO
    }

    fn redacted_url(&self) -> String {
        let tp = if self.template.is_some() { format!("{MASK}:") } else { String::new() };
        let mut parts = vec![format!("{tp}{MASK}@{MASK}")];
        let prefixes = ["", "", "@", "#"];
        for (i, list) in self.targets.iter().enumerate() {
            parts.extend(list.iter().map(|t| format!("{}{}", prefixes[i], enc(t))));
        }
        let parts: Vec<&str> = parts.iter().map(String::as_str).collect();
        let yn = |b: bool| if b { "yes" } else { "no" }.to_string();
        let mut out = redacted(
            "onesignal",
            &parts,
            &[
                ("image", yn(self.include_image)),
                ("batch", yn(self.batch)),
                ("contents", yn(self.use_contents)),
                ("decode", yn(self.decode)),
                ("language", self.language.clone()),
                ("subtitle", self.subtitle.clone().unwrap_or_default()),
            ],
        );
        for (k, _) in &self.custom {
            out.push_str(&format!("&:{}={MASK}", enc(k)));
        }
        for (k, _) in &self.postback {
            out.push_str(&format!("&+{}={MASK}", enc(k)));
        }
        out
    }

    fn target_hosts(&self) -> Vec<String> {
        vec![display_host(&self.base)]
    }

    async fn send(&self, transport: &Transport, message: &Message) -> Outcome {
        let lang = self.language.as_str();
        let mut payload = Map::new();
        payload.insert("app_id".into(), json!(expose(&self.app)));
        payload.insert("contents".into(), json!({ lang: text(message, None) }));
        payload.insert("content_available".into(), json!(true));
        if let Some(t) = &self.template {
            payload.insert("template_id".into(), json!(expose(t)));
            if !self.use_contents {
                payload.remove("contents");
            }
        }
        if !self.custom.is_empty() {
            let m: Map<String, Value> = self
                .custom
                .iter()
                .map(|(k, v)| (k.clone(), if self.decode { decode_value(v) } else { json!(v) }))
                .collect();
            payload.insert("custom_data".into(), Value::Object(m));
        }
        if !self.postback.is_empty() {
            let m: Map<String, Value> = self.postback.iter().map(|(k, v)| (k.clone(), json!(v))).collect();
            payload.insert("data".into(), Value::Object(m));
        }
        let t = title(message, 250);
        if !t.is_empty() {
            payload.insert("headings".into(), json!({ lang: t }));
        }
        if let Some(s) = &self.subtitle {
            payload.insert("subtitle".into(), json!({ lang: s }));
        }
        if self.include_image {
            payload.insert("large_icon".into(), json!(image_url(message.notify_type, "72x72")));
            payload.insert("small_icon".into(), json!(image_url(message.notify_type, "32x32")));
        }
        let size = if self.batch { BATCH } else { 1 };
        let mut outcomes = Vec::new();
        for (cat, list) in CATEGORIES.iter().zip(&self.targets) {
            for chunk in list.chunks(size) {
                let mut data = payload.clone();
                data.insert((*cat).into(), json!(chunk));
                let req = HttpRequest::post(self.base.clone())
                    .header("Authorization", format!("Basic {}", expose(&self.apikey)))
                    .json(Value::Object(data))
                    .fixed(is_host(&self.base, "api.onesignal.com"))
                    .secret(expose(&self.apikey))
                    .secret(expose(&self.app));
                outcomes.push(transport.send(req, |v| json_str(v, "id")).await);
            }
        }
        combine(outcomes)
    }
}
