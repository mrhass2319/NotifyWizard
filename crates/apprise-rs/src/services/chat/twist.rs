//! Twist threads. Ported from Apprise `twist.py`: logs in with email and
//! password per send, resolves channel names, posts threads, then logs out.

use std::collections::HashMap;

use async_trait::async_trait;
use secrecy::SecretString;
use serde_json::Value;
use url::Url;

use super::common::opaque;
use crate::format::{body_as, title_text};
use crate::services::*;
use crate::transport::{rejected, HttpRequest};
use crate::url::{enc, join, validate_hostname, AppriseUrl};
use crate::{BodyFormat, Message, Transport};

pub(crate) static INFO: ServiceInfo = ServiceInfo {
    id: "twist",
    name: "Twist",
    schemas: &["twist"],
    docs_url: "https://appriseit.com/services/twist/",
    tier: 2,
    supports_markdown: true,
    supports_html: false,
    max_body_len: Some(1000),
    example: "twist://{password}:{user}@{domain}/#{channel}",
};

const API: &str = "https://api.twist.com/api/v3/";

#[derive(Debug, Clone, PartialEq, Eq)]
enum Target {
    Id(String),
    Name { workspace: Option<String>, channel: String },
}

pub(crate) struct Twist {
    email: String,
    password: SecretString,
    targets: Vec<Target>,
    pub(crate) base: Url,
}

fn target(t: &str) -> Option<Target> {
    let (ws, ch) = match t.split_once(':') {
        Some((w, c)) => (Some(w), c),
        None => (None, t),
    };
    let digits = |s: &str| !s.is_empty() && s.len() <= 20 && s.chars().all(|c| c.is_ascii_digit());
    if digits(ch) && ws.is_none_or(digits) {
        return Some(Target::Id(ch.to_string()));
    }
    let t = t.strip_prefix('#').unwrap_or(t);
    let (ws, ch) = match t.split_once(':') {
        Some((w, c)) if !w.is_empty() && w.chars().all(alnum_dash) => (Some(w.to_ascii_lowercase()), c),
        _ => (None, t),
    };
    let ok = !ch.is_empty() && ch.chars().count() <= 64 && ch.chars().all(|c| !c.is_whitespace() && !c.is_control());
    ok.then(|| Target::Name { workspace: ws, channel: ch.to_lowercase() })
}

impl Twist {
    pub(crate) fn from_url(url: &str) -> Result<Self, ParseError> {
        let u = AppriseUrl::parse(url)?;
        let mut path = u.path.clone();
        let (user, password) = match (&u.user, &u.password) {
            (Some(pw), Some(user)) => (user.clone(), pw.clone()),
            (Some(user), None) if !path.is_empty() => (user.clone(), path.remove(0)),
            (Some(_), None) => return Err(ParseError::Missing("password")),
            (None, _) => return Err(ParseError::Missing("user")),
        };
        let domain = validate_hostname(&u.host)?;
        if user.is_empty() || user.len() > 64 || !user.chars().all(|c| c.is_ascii_graphic() && !"@/\\?#&%".contains(c))
        {
            return Err(invalid("user", "invalid email local part"));
        }
        let password = opaque(Some(&password), "password")?;
        let mut targets = Vec::new();
        for t in path.into_iter().chain(u.get_list("to")) {
            let t = target(&t).ok_or_else(|| invalid("target", "invalid channel"))?;
            if !targets.contains(&t) {
                targets.push(t);
            }
        }
        if targets.is_empty() {
            targets.push(Target::Name { workspace: None, channel: "general".into() });
        }
        Ok(Self { email: format!("{user}@{domain}"), password: secret(password), targets, base: fixed_base(API) })
    }

    async fn call(
        &self,
        transport: &Transport,
        endpoint: &str,
        form: Vec<(String, String)>,
        tok: Option<&str>,
    ) -> Result<Value, Outcome> {
        let mut req = HttpRequest::post(join(&self.base, &endpoint.split('/').collect::<Vec<_>>()))
            .form(form)
            .fixed(is_host(&self.base, "api.twist.com"))
            .secret(expose(&self.password));
        if let Some(t) = tok {
            req = req.bearer(t);
        }
        let resp = transport.execute(req).await?;
        if !resp.ok() {
            return Err(resp.outcome(None));
        }
        Ok(resp.json().unwrap_or(Value::Null))
    }

    async fn named(
        &self,
        transport: &Transport,
        endpoint: &str,
        form: Vec<(String, String)>,
        tok: &str,
    ) -> HashMap<String, String> {
        let Ok(Value::Array(list)) = self.call(transport, endpoint, form, Some(tok)).await else {
            return HashMap::new();
        };
        list.iter().filter_map(|e| Some((e.get("name")?.as_str()?.to_lowercase(), json_str(e, "id")?))).collect()
    }

    async fn deliver(
        &self,
        transport: &Transport,
        message: &Message,
        tok: &str,
        default_ws: Option<String>,
    ) -> Outcome {
        let mut workspaces: Option<HashMap<String, String>> = None;
        let mut channels: HashMap<String, HashMap<String, String>> = HashMap::new();
        let title = title_text(message);
        let body = body_as(message, BodyFormat::Markdown, INFO.max_body_len);
        let mut outcomes = Vec::new();
        for t in &self.targets {
            let id = match t {
                Target::Id(id) => Some(id.clone()),
                Target::Name { workspace, channel } => {
                    let wid = match workspace {
                        Some(w) => {
                            if workspaces.is_none() {
                                workspaces = Some(self.named(transport, "workspaces/get", vec![], tok).await);
                            }
                            workspaces.as_ref().and_then(|m| m.get(w).cloned())
                        }
                        None => default_ws.clone(),
                    };
                    match wid {
                        Some(wid) => {
                            if !channels.contains_key(&wid) {
                                let form = vec![("workspace_id".into(), wid.clone())];
                                let map = self.named(transport, "channels/get", form, tok).await;
                                channels.insert(wid.clone(), map);
                            }
                            channels.get(&wid).and_then(|m| m.get(channel).cloned())
                        }
                        None => None,
                    }
                }
            };
            let Some(id) = id else {
                outcomes.push(rejected("Twist channel not found"));
                continue;
            };
            let form =
                vec![("channel_id".into(), id), ("title".into(), title.clone()), ("content".into(), body.clone())];
            outcomes.push(match self.call(transport, "threads/add", form, Some(tok)).await {
                Ok(v) => Outcome::Accepted { provider_id: json_str(&v, "id") },
                Err(o) => o,
            });
        }
        combine(outcomes)
    }
}

pub(crate) fn parse(url: &str) -> Result<Box<dyn Notifier>, ParseError> {
    Ok(Box::new(Twist::from_url(url)?))
}

#[async_trait]
impl Notifier for Twist {
    fn service(&self) -> &'static ServiceInfo {
        &INFO
    }

    fn redacted_url(&self) -> String {
        let (user, domain) = self.email.split_once('@').unwrap_or((&self.email, ""));
        let targets: Vec<String> = self
            .targets
            .iter()
            .map(|t| match t {
                Target::Id(id) => id.clone(),
                Target::Name { workspace: Some(w), channel } => enc(&format!("#{w}:{channel}")),
                Target::Name { workspace: None, channel } => enc(&format!("#{channel}")),
            })
            .collect();
        format!("twist://{MASK}:{}@{domain}/{}/", enc(user), targets.join("/"))
    }

    fn target_hosts(&self) -> Vec<String> {
        vec![display_host(&self.base)]
    }

    async fn send(&self, transport: &Transport, message: &Message) -> Outcome {
        let form = vec![("email".into(), self.email.clone()), ("password".into(), expose(&self.password).to_string())];
        let login = match self.call(transport, "users/login", form, None).await {
            Ok(v) => v,
            Err(o) => return o,
        };
        let Some(tok) = login.get("token").and_then(Value::as_str).filter(|t| !t.is_empty()).map(secret) else {
            return rejected("Twist login returned no token");
        };
        let outcome = self.deliver(transport, message, expose(&tok), json_str(&login, "default_workspace")).await;
        let _ = self.call(transport, "users/logout", vec![], Some(expose(&tok))).await;
        outcome
    }
}
