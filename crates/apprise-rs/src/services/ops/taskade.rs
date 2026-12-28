//! Taskade. Ported from Apprise `taskade.py`.

use async_trait::async_trait;
use reqwest::Method;
use secrecy::SecretString;
use serde_json::json;
use url::Url;

use super::super::*;
use crate::format::{convert, title_text};
use crate::transport::HttpRequest;
use crate::url::{join, AppriseUrl};
use crate::{BodyFormat, Message, Transport};

pub(crate) static INFO: ServiceInfo = ServiceInfo {
    id: "taskade",
    name: "Taskade",
    schemas: &["taskade"],
    docs_url: "https://appriseit.com/services/taskade/",
    tier: 2,
    supports_markdown: true,
    supports_html: false,
    max_body_len: None,
    example: "taskade://{token}/{project_id}",
};

const API: &str = "https://www.taskade.com/api/v1/";
const HOST: &str = "www.taskade.com";
const TITLE_MAX: usize = 2000;

pub(crate) struct Taskade {
    token: SecretString,
    projects: Vec<String>,
    pub(crate) base: Url,
}

impl Taskade {
    pub(crate) fn from_url(url: &str) -> Result<Self, ParseError> {
        let u = AppriseUrl::parse(url)?;
        let mut projects = u.path.clone();
        let tok = match u.get("token") {
            Some(t) => {
                if !u.host.is_empty() {
                    projects.insert(0, u.host.clone());
                }
                t.to_string()
            }
            None => u.host.clone(),
        };
        let tok = token(Some(&tok), "token", 8..=1024, |c| alnum_dash(c) || c == '.')?;
        projects.extend(u.get_list("to"));
        for p in &projects {
            token(Some(p), "project_id", 1..=128, alnum_dash)?;
        }
        if projects.is_empty() {
            return Err(ParseError::Missing("project_id"));
        }
        Ok(Self { token: secret(tok), projects, base: fixed_base(API) })
    }
}

pub(crate) fn parse(url: &str) -> Result<Box<dyn Notifier>, ParseError> {
    Ok(Box::new(Taskade::from_url(url)?))
}

/// Split a message into Taskade task content and note (upstream semantics).
fn task_and_note(title: &str, body: &str) -> Option<(String, String)> {
    let lines: Vec<&str> = body.lines().map(str::trim).filter(|l| !l.is_empty()).collect();
    let (mut task, mut note) = if !title.is_empty() {
        let t: Vec<&str> = title.lines().map(str::trim).filter(|l| !l.is_empty()).collect();
        (t.join(" "), lines.join(" "))
    } else {
        let (first, rest) = lines.split_first()?;
        (first.to_string(), rest.join(" "))
    };
    if task.chars().count() > TITLE_MAX {
        let overflow: String = task.chars().skip(TITLE_MAX).collect();
        task = task.chars().take(TITLE_MAX).collect();
        note = format!("{overflow} {note}").trim().to_string();
    }
    Some((task, note))
}

#[async_trait]
impl Notifier for Taskade {
    fn service(&self) -> &'static ServiceInfo {
        &INFO
    }

    fn redacted_url(&self) -> String {
        format!("taskade://{MASK}/{}", self.projects.join("/"))
    }

    fn target_hosts(&self) -> Vec<String> {
        vec![display_host(&self.base)]
    }

    async fn send(&self, transport: &Transport, message: &Message) -> Outcome {
        let markdown = message.format == BodyFormat::Markdown;
        let body_type = if markdown { "text/markdown" } else { "text/plain" };
        let title = title_text(message);
        let body =
            convert(&message.body, message.format, if markdown { BodyFormat::Markdown } else { BodyFormat::Text });
        let task_type = if title.is_empty() { body_type } else { "text/plain" };
        let Some((task, note)) = task_and_note(&title, &body) else {
            return Outcome::Rejected { reason: "empty message".into() };
        };
        let tok = expose(&self.token);
        let fixed = is_host(&self.base, HOST);
        let mut out = Vec::new();
        for project in &self.projects {
            let create = HttpRequest::post(join(&self.base, &["projects", project, "tasks", ""]))
                .header("Accept", "application/json")
                .bearer(tok)
                .fixed(fixed)
                .json(json!({ "tasks": [{ "contentType": task_type, "content": task, "placement": "beforeend" }] }));
            let task_id = match transport.execute(create).await {
                Ok(resp) if resp.ok() => resp
                    .json()
                    .and_then(|v| v.get("item")?.get(0)?.get("id").and_then(|i| i.as_str().map(str::to_string))),
                Ok(resp) => {
                    out.push(resp.outcome(None));
                    continue;
                }
                Err(o) => {
                    out.push(o);
                    continue;
                }
            };
            let Some(task_id) = task_id.filter(|id| !id.is_empty() && id.chars().all(token_char)) else {
                out.push(Outcome::Rejected { reason: "Taskade response did not include a task id".into() });
                continue;
            };
            if note.is_empty() {
                out.push(Outcome::Accepted { provider_id: Some(task_id) });
                continue;
            }
            let put =
                HttpRequest::new(Method::PUT, join(&self.base, &["projects", project, "tasks", &task_id, "note"]))
                    .header("Accept", "application/json")
                    .bearer(tok)
                    .fixed(fixed)
                    .json(json!({ "type": body_type, "value": note }));
            let id = task_id.clone();
            out.push(transport.send(put, move |_| Some(id.clone())).await);
        }
        combine(out)
    }
}
