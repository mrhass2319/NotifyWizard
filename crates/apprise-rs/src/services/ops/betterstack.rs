//! Better Stack (incidents and logs). Ported from Apprise `betterstack.py`.

use async_trait::async_trait;
use secrecy::SecretString;
use serde_json::json;
use url::Url;

use super::super::*;
use super::common::{is_email, secret_token, text};
use crate::format::{body_as, title_text};
use crate::transport::HttpRequest;
use crate::url::{base_url, enc, split_list, validate_hostname, AppriseUrl};
use crate::{BodyFormat, Message, NotifyType, Transport};

pub(crate) static INFO: ServiceInfo = ServiceInfo {
    id: "betterstack",
    name: "Better Stack",
    schemas: &["betterstack"],
    docs_url: "https://appriseit.com/services/betterstack/",
    tier: 2,
    supports_markdown: false,
    supports_html: false,
    max_body_len: None,
    example: "betterstack://{token}",
};

const INCIDENTS: &str = "https://incidents.betterstack.com/api/v3/incidents";
const HOST: &str = "incidents.betterstack.com";
const ALERTS: &[(&str, &str)] =
    &[("call", "call"), ("sms", "sms"), ("email", "email"), ("push", "push"), ("critical", "critical_alert")];

pub(crate) struct BetterStack {
    token: SecretString,
    /// `Some` = logs mode (ingest host); `None` = incident mode.
    logs: bool,
    from: Option<String>,
    teams: Vec<String>,
    policy: Option<String>,
    alert: Option<Vec<String>>,
    team_wait: Option<u64>,
    pub(crate) base: Url,
}

impl BetterStack {
    pub(crate) fn from_url(url: &str) -> Result<Self, ParseError> {
        let u = AppriseUrl::parse(url)?;
        let (raw_token, logs) = match (u.get("token"), &u.user) {
            (Some(t), _) => (Some(t.to_string()), u.user.is_some()),
            (None, Some(user)) => (Some(user.clone()), true),
            (None, None) => (Some(u.host.clone()), false),
        };
        let tok = secret_token(raw_token.as_deref(), "token", 1..=512)?;
        let base =
            if logs { base_url(true, &validate_hostname(&u.host)?, u.port, &[])? } else { fixed_base(INCIDENTS) };
        let mut from = None;
        let mut teams = Vec::new();
        if let Some(f) = u.get("from") {
            if !is_email(f) {
                return Err(invalid("from", "invalid email address"));
            }
            from = Some(f.to_string());
        }
        for p in &u.path {
            if from.is_none() && is_email(p) {
                from = Some(p.clone());
            } else {
                teams.push(p.clone());
            }
        }
        teams.extend(u.get("to").map(split_list).unwrap_or_default());
        for t in &teams {
            if t.len() > 256 || t.chars().any(|c| c.is_control()) {
                return Err(invalid("targets", "invalid team name"));
            }
        }
        let alert = match u.get("alert").map(str::trim).filter(|a| !a.is_empty()) {
            None => None,
            Some(a) => {
                let mut out: Vec<String> = Vec::new();
                for m in split_list(a) {
                    let m = m.to_ascii_lowercase();
                    if !ALERTS.iter().any(|(k, _)| *k == m) {
                        return Err(invalid("alert", format!("unknown alert method `{m}`")));
                    }
                    if !out.contains(&m) {
                        out.push(m);
                    }
                }
                Some(out)
            }
        };
        let team_wait = match u.get("team_wait").filter(|v| !v.is_empty()) {
            None => None,
            Some(v) => {
                Some(v.trim().parse::<u64>().map_err(|_| invalid("team_wait", "expected a non-negative integer"))?)
            }
        };
        Ok(Self {
            token: secret(tok),
            logs,
            from,
            teams,
            policy: text(&u, &["policy"], "policy", 256)?,
            alert,
            team_wait,
            base,
        })
    }
}

pub(crate) fn parse(url: &str) -> Result<Box<dyn Notifier>, ParseError> {
    Ok(Box::new(BetterStack::from_url(url)?))
}

fn level(t: NotifyType) -> &'static str {
    match t {
        NotifyType::Warning => "warn",
        NotifyType::Failure => "error",
        _ => "info",
    }
}

#[async_trait]
impl Notifier for BetterStack {
    fn service(&self) -> &'static ServiceInfo {
        &INFO
    }

    fn redacted_url(&self) -> String {
        if self.logs {
            return format!("betterstack://{MASK}@{}/", display_host(&self.base));
        }
        let mut path = String::new();
        if let Some(f) = &self.from {
            path.push_str(&format!("/{}", enc(f)));
        }
        for t in &self.teams {
            path.push_str(&format!("/{}", enc(t)));
        }
        let mut q = Vec::new();
        if let Some(p) = &self.policy {
            q.push(format!("policy={}", enc(p)));
        }
        if let Some(a) = &self.alert {
            q.push(format!("alert={}", enc(&a.join(","))));
        }
        if let Some(w) = self.team_wait {
            q.push(format!("team_wait={w}"));
        }
        let q = if q.is_empty() { String::new() } else { format!("?{}", q.join("&")) };
        format!("betterstack://{MASK}{path}/{q}")
    }

    fn target_hosts(&self) -> Vec<String> {
        vec![display_host(&self.base)]
    }

    async fn send(&self, transport: &Transport, message: &Message) -> Outcome {
        let tok = expose(&self.token);
        let title = title_text(message);
        let body = body_as(message, BodyFormat::Text, None);
        if self.logs {
            let mut payload = json!({
                "dt": chrono::Utc::now().to_rfc3339(),
                "level": level(message.notify_type),
                "message": body,
            });
            if !title.is_empty() {
                payload["title"] = json!(title);
            }
            return transport.send(HttpRequest::post(self.base.clone()).bearer(tok).json(payload), |_| None).await;
        }
        let mut payload = json!({ "summary": if title.is_empty() { &body } else { &title } });
        if !title.is_empty() {
            payload["name"] = json!(title);
            payload["description"] = json!(body);
        }
        if let Some(f) = &self.from {
            payload["requester_email"] = json!(f);
        }
        if let Some(p) = &self.policy {
            payload["policy_id"] = json!(p);
        }
        if let Some(w) = self.team_wait {
            payload["team_wait"] = json!(w);
        }
        if let Some(a) = &self.alert {
            for (m, field) in ALERTS {
                payload[*field] = json!(a.iter().any(|x| x == m));
            }
        }
        let teams: Vec<Option<&String>> =
            if self.teams.is_empty() { vec![None] } else { self.teams.iter().map(Some).collect() };
        let mut outcomes = Vec::new();
        for team in teams {
            let mut p = payload.clone();
            if let Some(t) = team {
                p["team_name"] = json!(t);
            }
            let req = HttpRequest::post(self.base.clone()).bearer(tok).json(p).fixed(is_host(&self.base, HOST));
            outcomes.push(transport.send(req, |v| json_str(&v["data"], "id")).await);
        }
        combine(outcomes)
    }
}
