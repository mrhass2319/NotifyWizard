//! Shared Opsgenie-style alert API used by `opsgenie` and `jira` (JSM Ops).
//!
//! Upstream remembers the create `requestId`s in a persistent store to later
//! close/acknowledge/annotate/delete them. This port is stateless: every
//! alert is created with an `alias` (explicit, or derived from
//! entity/alias/title like upstream's store key) and follow-up actions address
//! the alert by that alias (`identifierType=alias`).

use reqwest::Method;
use secrecy::SecretString;
use serde_json::{json, Value};
use sha1::{Digest, Sha1};
use url::Url;

use super::super::*;
use super::common::{choice, choice_arg, pairs_json, pairs_query, plus_args, text, uuid_str, APP_DESC};
use crate::format::{body_as, title_text};
use crate::transport::HttpRequest;
use crate::url::{enc, join, split_list, AppriseUrl};
use crate::{BodyFormat, Message, NotifyType, Transport};

const ACTIONS: &[&str] = &["map", "new", "close", "delete", "acknowledge", "note"];
const NOTIFY: &[&str] = &["info", "success", "warning", "failure"];
const DEFAULT_MAP: [&str; 4] = ["note", "close", "new", "new"];
const PRIORITY_KEYS: &[(&str, u8)] = &[
    ("l", 5),
    ("m", 4),
    ("n", 3),
    ("h", 2),
    ("e", 1),
    ("1", 1),
    ("2", 2),
    ("3", 3),
    ("4", 4),
    ("5", 5),
    ("p1", 1),
    ("p2", 2),
    ("p3", 3),
    ("p4", 4),
    ("p5", 5),
];
const MESSAGE_MAX: usize = 130;

pub(crate) struct Genie {
    schema: &'static str,
    apikey: SecretString,
    user: Option<String>,
    eu: bool,
    targets: Vec<Value>,
    batch: bool,
    priority: u8,
    entity: Option<String>,
    alias: Option<String>,
    tags: Vec<String>,
    action: &'static str,
    /// Action per notify type: info, success, warning, failure.
    mapping: [&'static str; 4],
    details: Vec<(String, String)>,
    pub(crate) base: Url,
}

fn target(t: &str) -> Option<Value> {
    let t = t.trim();
    if t.chars().count() < 2 {
        return None;
    }
    let (kind, rest) = match t.chars().next() {
        Some('#') => ("team", &t[1..]),
        Some('*') => ("schedule", &t[1..]),
        Some('^') => ("escalation", &t[1..]),
        Some('@') => ("user", &t[1..]),
        _ => ("user", t),
    };
    Some(match uuid_str(rest) {
        Some(id) => json!({ "type": kind, "id": id }),
        None if kind == "user" => json!({ "type": kind, "username": rest }),
        None => json!({ "type": kind, "name": rest }),
    })
}

fn priority(v: Option<&str>) -> u8 {
    let v = v.map(|p| p.trim().to_ascii_lowercase()).unwrap_or_default();
    if v.is_empty() {
        return 3;
    }
    PRIORITY_KEYS.iter().find(|(k, _)| v.starts_with(k)).map_or(3, |(_, p)| *p)
}

fn ntype(t: NotifyType) -> usize {
    match t {
        NotifyType::Success => 1,
        NotifyType::Warning => 2,
        NotifyType::Failure => 3,
        _ => 0,
    }
}

impl Genie {
    pub(crate) fn from_url(url: &str, schema: &'static str, api_us: &str, api_eu: &str) -> Result<Self, ParseError> {
        let u = AppriseUrl::parse(url)?;
        let apikey = token(u.get("apikey").or(Some(&u.host)), "apikey", 1..=256, alnum_dash)?;
        let eu = match u.get("region").map(|r| r.trim().to_ascii_lowercase()).as_deref() {
            None | Some("us") => false,
            Some("eu") => true,
            Some(r) => return Err(invalid("region", format!("unsupported region `{r}`"))),
        };
        let mut raw: Vec<String> = u.path.clone();
        raw.extend(u.get("to").map(split_list).unwrap_or_default());
        let mut targets = Vec::new();
        for t in raw {
            if t.len() > 256 || t.chars().any(char::is_control) {
                return Err(invalid("targets", "invalid target"));
            }
            targets.extend(target(&t));
        }
        let mut mapping = DEFAULT_MAP;
        for (k, v) in &u.payload_map {
            let k = choice(k, NOTIFY).ok_or_else(|| invalid("mapping", format!("unknown notification type `{k}`")))?;
            let v = choice(v, &ACTIONS[1..]).ok_or_else(|| invalid("mapping", format!("unknown action `{v}`")))?;
            mapping[NOTIFY.iter().position(|x| *x == k).unwrap_or(0)] = v;
        }
        if let Some(user) = &u.user {
            if user.len() > 256 || user.chars().any(char::is_control) {
                return Err(invalid("user", "invalid user"));
            }
        }
        Ok(Self {
            schema,
            apikey: secret(apikey),
            user: u.user.clone(),
            eu,
            targets,
            batch: u.get_bool("batch", false),
            priority: priority(u.get("priority")),
            entity: text(&u, &["entity"], "entity", 512)?,
            alias: text(&u, &["alias"], "alias", 512)?,
            tags: u.get("tags").map(split_list).unwrap_or_default(),
            action: choice_arg(&u, &["action"], "action", ACTIONS, "map")?,
            mapping,
            details: plus_args(&u, "details")?,
            base: fixed_base(if eu { api_eu } else { api_us }),
        })
    }

    pub(crate) fn redacted_url(&self) -> String {
        let user = self.user.as_deref().map(|u| format!("{}@", enc(u))).unwrap_or_default();
        let targets: Vec<String> = self
            .targets
            .iter()
            .map(|t| {
                let prefix = match t["type"].as_str() {
                    Some("team") => "#",
                    Some("schedule") => "*",
                    Some("escalation") => "^",
                    _ => "@",
                };
                let v = t.get("id").or(t.get("name")).or(t.get("username")).and_then(Value::as_str).unwrap_or("");
                enc(&format!("{prefix}{v}"))
            })
            .collect();
        let mut q = format!(
            "region={}&priority={}&action={}&batch={}",
            if self.eu { "eu" } else { "us" },
            self.priority,
            self.action,
            if self.batch { "yes" } else { "no" }
        );
        for (k, v) in [("entity", &self.entity), ("alias", &self.alias)] {
            if let Some(v) = v {
                q.push_str(&format!("&{k}={}", enc(v)));
            }
        }
        if !self.tags.is_empty() {
            q.push_str(&format!("&tags={}", enc(&self.tags.join(","))));
        }
        for (i, n) in NOTIFY.iter().enumerate() {
            if self.mapping[i] != DEFAULT_MAP[i] {
                q.push_str(&format!("&:{n}={}", self.mapping[i]));
            }
        }
        q.push_str(&pairs_query(&self.details));
        format!("{}://{user}{MASK}/{}/?{q}", self.schema, targets.join("/"))
    }

    pub(crate) fn host(&self) -> String {
        display_host(&self.base)
    }

    fn request(&self, method: Method, url: Url, payload: Value) -> HttpRequest {
        let fixed = self.base.host_str().is_some_and(|h| h == "api.atlassian.com" || h.ends_with(".opsgenie.com"));
        HttpRequest::new(method, url)
            .header("Authorization", format!("GenieKey {}", expose(&self.apikey)))
            .secret(expose(&self.apikey))
            .json(payload)
            .fixed(fixed)
    }

    pub(crate) async fn send(&self, transport: &Transport, message: &Message) -> Outcome {
        let action = if self.action == "map" { self.mapping[ntype(message.notify_type)] } else { self.action };
        let title = title_text(message);
        let body = body_as(message, BodyFormat::Text, Some(15000));
        let seed =
            self.entity.as_deref().or(self.alias.as_deref()).unwrap_or(if title.is_empty() { APP_ID } else { &title });
        let base_alias =
            self.alias.clone().unwrap_or_else(|| hex::encode(Sha1::digest(seed.as_bytes()))[..10].to_string());
        let size = if self.batch { 50 } else { 1 };
        let chunks: Vec<&[Value]> =
            if self.targets.is_empty() { vec![&[]] } else { self.targets.chunks(size).collect() };
        let alias_for = |i: usize| if chunks.len() == 1 { base_alias.clone() } else { format!("{base_alias}-{i}") };
        let mut outcomes = Vec::new();
        if action == "new" {
            let tb = if title.is_empty() { body.clone() } else { title.clone() };
            let msg = if tb.chars().count() > MESSAGE_MAX {
                format!("{}...", tb.chars().take(MESSAGE_MAX - 3).collect::<String>())
            } else {
                tb
            };
            let mut details = self.details.clone();
            if !details.iter().any(|(k, _)| k == "type") {
                details.push(("type".into(), type_str(message.notify_type).into()));
            }
            for (i, chunk) in chunks.iter().enumerate() {
                let mut p = json!({
                    "source": APP_DESC,
                    "message": msg,
                    "description": body,
                    "details": pairs_json(&details),
                    "priority": format!("P{}", self.priority),
                    "alias": alias_for(i),
                });
                if !self.tags.is_empty() {
                    p["tags"] = json!(self.tags);
                }
                if let Some(e) = &self.entity {
                    p["entity"] = json!(e);
                }
                if let Some(u) = &self.user {
                    p["user"] = json!(u);
                }
                if !chunk.is_empty() {
                    p["responders"] = json!(chunk);
                }
                let req = self.request(Method::POST, self.base.clone(), p);
                outcomes.push(transport.send(req, |v| json_str(v, "requestId")).await);
            }
            return combine(outcomes);
        }
        let mut p = json!({ "source": APP_DESC, "note": body });
        if let Some(u) = &self.user {
            p["user"] = json!(u);
        }
        for i in 0..chunks.len() {
            let alias = alias_for(i);
            let (method, mut url) = match action {
                "delete" => (Method::DELETE, join(&self.base, &[&alias])),
                "acknowledge" => (Method::POST, join(&self.base, &[&alias, "acknowledge"])),
                "close" => (Method::POST, join(&self.base, &[&alias, "close"])),
                _ => (Method::POST, join(&self.base, &[&alias, "notes"])),
            };
            url.query_pairs_mut().append_pair("identifierType", "alias");
            let req = self.request(method, url, p.clone());
            outcomes.push(transport.send(req, |v| json_str(v, "requestId")).await);
        }
        combine(outcomes)
    }
}
