//! Vikunja tasks (cloud or self-hosted). Ported from Apprise `vikunja.py`.
//!
//! Stateless port: project/label/user lookups run on every send (upstream
//! caches them in its persistent store). Attachments are not supported.

use async_trait::async_trait;
use chrono::{Duration, Utc};
use reqwest::Method;
use secrecy::SecretString;
use serde_json::{json, Value};
use url::Url;

use super::super::*;
use super::common::{choice, APP_DESC};
use crate::format::{body_as, escape_html, html_to_text, title_text, truncate};
use crate::transport::HttpRequest;
use crate::url::{enc, join, split_list, AppriseUrl};
use crate::{BodyFormat, Message, NotifyType, Transport};

pub(crate) static INFO: ServiceInfo = ServiceInfo {
    id: "vikunja",
    name: "Vikunja",
    schemas: &["vikunja", "vikunjas"],
    docs_url: "https://appriseit.com/services/vikunja/",
    tier: 2,
    supports_markdown: false,
    supports_html: true,
    max_body_len: Some(32768),
    example: "vikunjas://{token}@{host}/{project}",
};

const CLOUD: &str = "https://app.vikunja.cloud/api/v1/";
const CLOUD_HOST: &str = "app.vikunja.cloud";
const UPDATES: &[&str] = &["comment", "append", "timestamp", "replace"];
const PRIORITIES: &[(&str, u8)] = &[("low", 1), ("medium", 2), ("high", 3), ("urgent", 4), ("now", 5), ("donow", 5)];

#[derive(Clone, PartialEq)]
enum Target {
    Task(u64),
    Project(String),
}

pub(crate) struct Vikunja {
    token: SecretString,
    cloud: bool,
    secure: bool,
    targets: Vec<Target>,
    update: &'static str,
    priority: Option<u8>,
    due: Option<(u64, char)>,
    remind: Vec<(u64, char)>,
    labels: Vec<String>,
    assignees: Vec<String>,
    color: bool,
    pub(crate) base: Url,
}

fn is_id(s: &str) -> Option<u64> {
    let ok = !s.is_empty() && s.len() <= 19 && !s.starts_with('0') && s.chars().all(|c| c.is_ascii_digit());
    if ok {
        s.parse().ok()
    } else {
        None
    }
}

fn names(v: Option<&str>) -> Vec<String> {
    v.map(|v| v.split(',').map(str::trim).filter(|x| !x.is_empty()).map(String::from).collect()).unwrap_or_default()
}

fn time_span(v: &str) -> Option<(u64, char)> {
    let v = v.trim();
    let (num, unit) = match v.chars().last() {
        Some(c) if c.is_ascii_alphabetic() => (v[..v.len() - 1].trim_end(), c.to_ascii_lowercase()),
        _ => (v, 'm'),
    };
    if !"smhdw".contains(unit) || num.is_empty() || num.len() > 4 || !num.chars().all(|c| c.is_ascii_digit()) {
        return None;
    }
    let n: u64 = num.parse().ok()?;
    (n > 0).then_some((n, unit))
}

fn span_secs((n, unit): (u64, char)) -> i64 {
    let mult = match unit {
        's' => 1,
        'm' => 60,
        'h' => 3600,
        'd' => 86400,
        _ => 604_800,
    };
    i64::try_from(n * mult).unwrap_or(i64::MAX)
}

fn checked(list: Vec<String>, field: &'static str) -> Result<Vec<String>, ParseError> {
    if list.iter().any(|x| x.len() > 256 || x.chars().any(char::is_control)) {
        return Err(invalid(field, "invalid entry"));
    }
    Ok(list)
}

/// First entry whose `fields` (case-insensitive) equals `name`.
fn find_id(entries: &Value, name: &str, fields: &[&str]) -> Option<u64> {
    let list = entries.as_array()?;
    let name = name.to_lowercase();
    fields.iter().find_map(|f| {
        list.iter().find(|x| x[*f].as_str().is_some_and(|s| s.to_lowercase() == name)).and_then(|x| x["id"].as_u64())
    })
}

impl Vikunja {
    pub(crate) fn from_url(url: &str) -> Result<Self, ParseError> {
        let u = AppriseUrl::parse(url)?;
        let secure = u.schema == "vikunjas";
        let mode = match u.get("mode") {
            None => None,
            Some(m) => Some(choice(m, &["cloud", "private"]).ok_or_else(|| invalid("mode", "expected cloud|private"))?),
        };
        let raw_token = u.get("token").or(u.user.as_deref()).map(String::from);
        let cloud = mode.map_or(raw_token.is_none(), |m| m == "cloud");
        let tok = if cloud { raw_token.unwrap_or_else(|| u.host.clone()) } else { raw_token.unwrap_or_default() };
        let tok = token(Some(&tok), "token", 8..=1024, |c| c.is_ascii_alphanumeric() || "_.-".contains(c))?;
        let base =
            if cloud { fixed_base(CLOUD) } else { u.base_url(secure, &["api".into(), "v1".into(), String::new()])? };
        let mut raw: Vec<String> = u.path.clone();
        raw.extend(names(u.get("to")));
        let mut targets = Vec::new();
        for t in raw {
            if let Some(id) = is_id(&t) {
                targets.push(Target::Task(id));
                continue;
            }
            let name = t.strip_prefix('#').unwrap_or(&t).trim();
            if name.is_empty() || name.len() > 256 || name.chars().any(char::is_control) {
                return Err(invalid("targets", format!("invalid target `{t}`")));
            }
            targets.push(Target::Project(name.to_string()));
        }
        if targets.is_empty() {
            return Err(invalid("targets", "at least one project or task is required"));
        }
        let update = match u.get("update").map(str::trim).filter(|v| !v.is_empty()) {
            None => "comment",
            Some(v) => {
                choice(v, UPDATES).ok_or_else(|| invalid("update", "expected comment|append|timestamp|replace"))?
            }
        };
        let priority = match u
            .get("priority")
            .map(|p| p.chars().filter(|c| !c.is_whitespace() && *c != '_' && *c != '-').collect::<String>())
        {
            None => None,
            Some(p) if p.is_empty() => None,
            Some(p) => {
                let p = p.to_ascii_lowercase();
                let hit = PRIORITIES
                    .iter()
                    .find(|(k, _)| *k == p)
                    .map(|(_, v)| *v)
                    .or_else(|| p.parse::<u8>().ok().filter(|n| (1..=5).contains(n)))
                    .or_else(|| {
                        let mut hits = PRIORITIES.iter().filter(|(k, _)| k.starts_with(&p));
                        match (hits.next(), hits.next()) {
                            (Some((_, v)), None) => Some(*v),
                            _ => None,
                        }
                    });
                Some(hit.ok_or_else(|| invalid("priority", "expected low|medium|high|urgent|now"))?)
            }
        };
        let due = match u.get("due").map(str::trim).filter(|v| !v.is_empty()) {
            None => None,
            Some(d) => Some(time_span(d).ok_or_else(|| invalid("due", "expected e.g. 30m, 2h, 1d"))?),
        };
        let mut remind = Vec::new();
        for r in u.get("remind").map(split_list).unwrap_or_default() {
            let span = time_span(&r).filter(|s| span_secs(*s) >= 60);
            remind.push(span.ok_or_else(|| invalid("remind", "reminders must be 1 minute or more"))?);
        }
        let mut assignees = names(u.get("assignees"));
        assignees.extend(names(u.get("assign")));
        let assignees = assignees.into_iter().map(|a| a.strip_prefix('@').map(String::from).unwrap_or(a)).collect();
        Ok(Self {
            token: secret(tok),
            cloud,
            secure,
            targets,
            update,
            priority,
            due,
            remind,
            labels: checked(names(u.get("labels")), "labels")?,
            assignees: checked(assignees, "assignees")?,
            color: u.get_bool("color", true),
            base,
        })
    }

    async fn call(
        &self,
        transport: &Transport,
        method: Method,
        path: &[&str],
        payload: Option<Value>,
        search: Option<&str>,
    ) -> Result<Value, Outcome> {
        let mut url = join(&self.base, path);
        if let Some(s) = search {
            url.query_pairs_mut().append_pair("s", s);
        }
        let mut req = HttpRequest::new(method, url)
            .header("Accept", "application/json")
            .bearer(expose(&self.token))
            .fixed(self.cloud && is_host(&self.base, CLOUD_HOST));
        if let Some(p) = payload {
            req = req.json(p);
        }
        let resp = transport.execute(req).await?;
        if resp.ok() {
            Ok(resp.json().unwrap_or(Value::Null))
        } else {
            Err(resp.outcome(None))
        }
    }

    fn with_title(title: &str, body: &str) -> String {
        if title.is_empty() {
            body.to_string()
        } else {
            format!("<p><strong>{}</strong></p>{body}", escape_html(title))
        }
    }

    async fn update_task(&self, transport: &Transport, id: u64, title: &str, body: &str) -> Result<(), Outcome> {
        if title.trim().is_empty() && body.trim().is_empty() {
            return Ok(());
        }
        let ids = id.to_string();
        if self.update == "comment" {
            let p = json!({ "comment": Self::with_title(title, body) });
            return self.call(transport, Method::PUT, &["tasks", &ids, "comments"], Some(p), None).await.map(|_| ());
        }
        let mut task = self.call(transport, Method::GET, &["tasks", &ids], None, None).await?;
        if !task.is_object() {
            return Err(Outcome::Rejected { reason: format!("task {id} not found") });
        }
        if self.update == "replace" {
            if !title.is_empty() {
                task["title"] = json!(truncate(title, 250));
            }
            if !body.is_empty() {
                task["description"] = json!(body);
            }
        } else {
            let stamp = if self.update == "timestamp" {
                format!("<p><strong>{}:</strong></p>", Utc::now().format("%Y-%m-%d %H:%M:%S"))
            } else {
                String::new()
            };
            let mut msg = Self::with_title(title, body);
            let lower = msg.trim_start().to_ascii_lowercase();
            let block = [
                "<p",
                "<h1",
                "<h2",
                "<h3",
                "<h4",
                "<h5",
                "<h6",
                "<ul",
                "<ol",
                "<pre",
                "<blockquote",
                "<table",
                "<div",
                "<hr",
            ]
            .iter()
            .any(|t| lower.starts_with(t) && lower[t.len()..].starts_with(|c: char| !c.is_ascii_alphanumeric()));
            if !block {
                msg = format!("<p>{msg}</p>");
            }
            let old = task["description"].as_str().unwrap_or("").to_string();
            task["description"] = json!(format!("{old}{stamp}{msg}"));
        }
        self.call(transport, Method::POST, &["tasks", &ids], Some(task), None).await.map(|_| ())
    }

    async fn label_ids(&self, transport: &Transport) -> Result<Vec<u64>, Outcome> {
        let mut ids = Vec::new();
        for name in &self.labels {
            let found = self.call(transport, Method::GET, &["labels"], None, Some(name)).await?;
            let id = match find_id(&found, name, &["title"]) {
                Some(id) => id,
                None => {
                    let made =
                        self.call(transport, Method::PUT, &["labels"], Some(json!({ "title": name })), None).await?;
                    made["id"]
                        .as_u64()
                        .ok_or_else(|| Outcome::Rejected { reason: format!("could not create label `{name}`") })?
                }
            };
            ids.push(id);
        }
        Ok(ids)
    }

    async fn user_ids(&self, transport: &Transport, project: u64) -> Result<Vec<u64>, Outcome> {
        let pid = project.to_string();
        let path = ["projects", pid.as_str(), "projectusers"];
        let mut users: Option<Value> = None;
        let mut ids = Vec::new();
        for name in &self.assignees {
            let found = if name.contains('@') {
                let list = self.call(transport, Method::GET, &path, None, Some(name)).await?;
                find_id(&list, name, &["email"])
            } else {
                if users.is_none() {
                    users = Some(self.call(transport, Method::GET, &path, None, None).await?);
                }
                users.as_ref().and_then(|u| find_id(u, name, &["username", "name"]))
            };
            match found.or_else(|| is_id(name)) {
                Some(id) => ids.push(id),
                None => return Err(Outcome::Rejected { reason: format!("assignee `{name}` not found in project") }),
            }
        }
        Ok(ids)
    }

    async fn new_task(&self, transport: &Transport, name: &str, message: &Message, body: &str) -> Result<(), Outcome> {
        let project = match is_id(name) {
            Some(id) => id,
            None => {
                let list = self.call(transport, Method::GET, &["projects"], None, Some(name)).await?;
                find_id(&list, name, &["title", "identifier"])
                    .ok_or_else(|| Outcome::Rejected { reason: format!("project `{name}` not found") })?
            }
        };
        let labels = self.label_ids(transport).await?;
        let users = self.user_ids(transport, project).await?;
        let title = title_text(message);
        let title = if title.is_empty() {
            html_to_text(body)
                .lines()
                .map(str::trim)
                .find(|l| !l.is_empty())
                .map_or_else(|| APP_DESC.to_string(), String::from)
        } else {
            title
        };
        let now = Utc::now();
        let fmt = |secs: i64| (now + Duration::seconds(secs)).format("%Y-%m-%dT%H:%M:%SZ").to_string();
        let mut task = json!({
            "title": truncate(&title, 250),
            "description": body,
            "priority": self.priority.unwrap_or(match message.notify_type {
                NotifyType::Warning => 3,
                NotifyType::Failure => 4,
                _ => 1,
            }),
        });
        if self.color {
            task["hex_color"] = json!(color(message.notify_type).trim_start_matches('#'));
        }
        if let Some(d) = self.due {
            task["due_date"] = json!(fmt(span_secs(d)));
        }
        if !self.remind.is_empty() {
            task["reminders"] =
                json!(self.remind.iter().map(|s| json!({ "reminder": fmt(span_secs(*s)) })).collect::<Vec<_>>());
        }
        let pid = project.to_string();
        let made = self.call(transport, Method::PUT, &["projects", &pid, "tasks"], Some(task), None).await?;
        let Some(tid) = made["id"].as_u64() else {
            return Err(Outcome::Rejected { reason: "Vikunja did not return a task id".into() });
        };
        let tid = tid.to_string();
        for (key, ids) in [("labels", labels), ("assignees", users)] {
            if ids.is_empty() {
                continue;
            }
            let p = json!({ key: ids.iter().map(|i| json!({ "id": i })).collect::<Vec<_>>() });
            self.call(transport, Method::POST, &["tasks", &tid, key, "bulk"], Some(p), None).await?;
        }
        Ok(())
    }
}

pub(crate) fn parse(url: &str) -> Result<Box<dyn Notifier>, ParseError> {
    Ok(Box::new(Vikunja::from_url(url)?))
}

#[async_trait]
impl Notifier for Vikunja {
    fn service(&self) -> &'static ServiceInfo {
        &INFO
    }

    fn redacted_url(&self) -> String {
        let schema = if self.secure { "vikunjas" } else { "vikunja" };
        let host = if self.cloud { MASK.to_string() } else { format!("{MASK}@{}", display_host(&self.base)) };
        let targets: Vec<String> = self
            .targets
            .iter()
            .map(|t| match t {
                Target::Task(id) => id.to_string(),
                Target::Project(p) => enc(&format!("#{p}")),
            })
            .collect();
        let mut q = format!(
            "mode={}&update={}&color={}",
            if self.cloud { "cloud" } else { "private" },
            self.update,
            if self.color { "yes" } else { "no" }
        );
        if let Some(p) = self.priority {
            q.push_str(&format!("&priority={p}"));
        }
        if let Some((n, u)) = self.due {
            q.push_str(&format!("&due={n}{u}"));
        }
        if !self.remind.is_empty() {
            let r: Vec<String> = self.remind.iter().map(|(n, u)| format!("{n}{u}")).collect();
            q.push_str(&format!("&remind={}", r.join(",")));
        }
        for (k, v) in [("labels", &self.labels), ("assignees", &self.assignees)] {
            if !v.is_empty() {
                q.push_str(&format!("&{k}={}", enc(&v.join(","))));
            }
        }
        format!("{schema}://{host}/{}/?{q}", targets.join("/"))
    }

    fn target_hosts(&self) -> Vec<String> {
        vec![display_host(&self.base)]
    }

    async fn send(&self, transport: &Transport, message: &Message) -> Outcome {
        let body = body_as(message, BodyFormat::Html, INFO.max_body_len);
        let title = title_text(message);
        let mut outcomes = Vec::new();
        for t in &self.targets {
            let r = match t {
                Target::Task(id) => self.update_task(transport, *id, &title, &body).await,
                Target::Project(p) => self.new_task(transport, p, message, &body).await,
            };
            outcomes.push(r.err().unwrap_or(Outcome::Accepted { provider_id: None }));
        }
        combine(outcomes)
    }
}
