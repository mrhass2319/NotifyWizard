//! Splunk On-Call (VictorOps). Ported from Apprise `splunk.py`.

use async_trait::async_trait;
use secrecy::SecretString;
use serde_json::json;
use url::Url;

use super::super::*;
use super::common::{choice, choice_arg, APP_DESC};
use crate::format::{body_as, title_text, truncate};
use crate::transport::HttpRequest;
use crate::url::{enc, join, AppriseUrl};
use crate::{BodyFormat, Message, NotifyType, Transport};

pub(crate) static INFO: ServiceInfo = ServiceInfo {
    id: "splunk",
    name: "Splunk On-Call",
    schemas: &["splunk", "victorops"],
    docs_url: "https://appriseit.com/services/splunk/",
    tier: 2,
    supports_markdown: false,
    supports_html: false,
    max_body_len: Some(400),
    example: "splunk://{routing_key}@{apikey}",
};

const API: &str = "https://alert.victorops.com/integrations/generic/20131114/alert/";
const HOST: &str = "alert.victorops.com";
const ACTIONS: &[&str] = &["map", "info", "acknowledgement", "warning", "recovery", "resolve", "critical"];
const TYPES: &[&str] = &["CRITICAL", "WARNING", "ACKNOWLEDGEMENT", "INFO", "RECOVERY"];
const NOTIFY: &[&str] = &["info", "success", "warning", "failure"];

pub(crate) struct Splunk {
    apikey: SecretString,
    routing_key: String,
    entity_id: String,
    action: &'static str,
    /// Message type per notify type: info, success, warning, failure.
    mapping: [&'static str; 4],
    pub(crate) base: Url,
}

fn key(v: Option<&str>, field: &'static str) -> Result<String, ParseError> {
    token(v, field, 1..=256, alnum_dash)
}

fn idx(t: NotifyType) -> usize {
    match t {
        NotifyType::Success => 1,
        NotifyType::Warning => 2,
        NotifyType::Failure => 3,
        _ => 0,
    }
}

impl Splunk {
    pub(crate) fn from_url(url: &str) -> Result<Self, ParseError> {
        let u = AppriseUrl::parse(url)?;
        let apikey = key(u.get("apikey").or(Some(&u.host)), "apikey")?;
        let routing_key = key(u.get_any(&["routing_key", "route"]).or(u.user.as_deref()), "routing_key")?;
        let entity = u.get("entity_id").map(str::to_string).unwrap_or_else(|| u.path.join("/"));
        let entity = entity.trim_matches(|c: char| c.is_whitespace() || c == '/').to_string();
        if entity.len() > 512 || entity.chars().any(char::is_control) {
            return Err(invalid("entity_id", "invalid entity id"));
        }
        let entity_id = if entity.is_empty() { format!("{APP_ID}/{routing_key}") } else { entity };
        let mut mapping = ["INFO", "RECOVERY", "WARNING", "CRITICAL"];
        for (k, v) in &u.payload_map {
            let k = choice(k, NOTIFY).ok_or_else(|| invalid("mapping", format!("unknown notification type `{k}`")))?;
            let v = choice(&v.to_ascii_uppercase(), TYPES)
                .ok_or_else(|| invalid("mapping", format!("unknown message type `{v}`")))?;
            mapping[NOTIFY.iter().position(|x| *x == k).unwrap_or(0)] = v;
        }
        Ok(Self {
            apikey: secret(apikey),
            routing_key,
            entity_id,
            action: choice_arg(&u, &["action"], "action", ACTIONS, "map")?,
            mapping,
            base: fixed_base(API),
        })
    }
}

pub(crate) fn parse(url: &str) -> Result<Box<dyn Notifier>, ParseError> {
    Ok(Box::new(Splunk::from_url(url)?))
}

pub(crate) fn parse_native(url: &str) -> Option<Result<Box<dyn Notifier>, ParseError>> {
    let (scheme, rest) = url.split_once("://")?;
    if !scheme.eq_ignore_ascii_case("https") && !scheme.eq_ignore_ascii_case("http") {
        return None;
    }
    let (main, query) = rest.split_once('?').map_or((rest, None), |(m, q)| (m, Some(q)));
    let parts: Vec<&str> = main.trim_end_matches('/').split('/').collect();
    if parts.len() < 7 || !parts[0].eq_ignore_ascii_case(HOST) {
        return None;
    }
    if parts[1] != "integrations"
        || parts[2] != "generic"
        || !parts[3].chars().all(|c| c.is_ascii_digit())
        || parts[4] != "alert"
        || key(Some(parts[5]), "apikey").is_err()
    {
        return None;
    }
    let entity = parts[7..].join("/");
    let q = query.map(|q| format!("?{q}")).unwrap_or_default();
    Some(parse(&format!("splunk://{}@{}/{entity}{q}", parts[6], parts[5])))
}

#[async_trait]
impl Notifier for Splunk {
    fn service(&self) -> &'static ServiceInfo {
        &INFO
    }

    fn redacted_url(&self) -> String {
        let mut q = format!("action={}", self.action);
        let defaults = ["INFO", "RECOVERY", "WARNING", "CRITICAL"];
        for (i, n) in NOTIFY.iter().enumerate() {
            if self.mapping[i] != defaults[i] {
                q.push_str(&format!("&:{n}={}", self.mapping[i]));
            }
        }
        format!("splunk://{}@{MASK}/?entity_id={}&{q}", enc(&self.routing_key), enc(&self.entity_id))
    }

    fn target_hosts(&self) -> Vec<String> {
        vec![display_host(&self.base)]
    }

    async fn send(&self, transport: &Transport, message: &Message) -> Outcome {
        let message_type = match self.action {
            "map" => self.mapping[idx(message.notify_type)],
            "acknowledgement" => "ACKNOWLEDGEMENT",
            "info" => "INFO",
            "critical" => "CRITICAL",
            "warning" => "WARNING",
            _ => "RECOVERY",
        };
        let title = truncate(&title_text(message), 60);
        let payload = json!({
            "entity_id": self.entity_id,
            "message_type": message_type,
            "entity_display_name": if title.is_empty() { APP_DESC.to_string() } else { title },
            "state_message": body_as(message, BodyFormat::Text, INFO.max_body_len),
            "monitoring_tool": APP_ID,
        });
        let k = expose(&self.apikey);
        let req = HttpRequest::post(join(&self.base, &[k, &self.routing_key]))
            .json(payload)
            .secret(k)
            .fixed(is_host(&self.base, HOST));
        transport.send(req, |_| None).await
    }
}
