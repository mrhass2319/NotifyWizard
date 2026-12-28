//! SupaBird (social media drafts/posts). Ported from Apprise `supabird.py`.

use std::time::Duration;

use async_trait::async_trait;
use secrecy::SecretString;
use serde_json::{json, Value};
use url::Url;

use super::common::sms_body;
use crate::services::{alnum_dash, combine, display_host, expose, fixed_base, invalid, is_host, secret, token, MASK};
use crate::transport::{rejected, HttpRequest};
use crate::url::{enc, join, AppriseUrl};
use crate::{Message, Notifier, Outcome, ParseError, ServiceInfo, Transport};

pub(crate) static INFO: ServiceInfo = ServiceInfo {
    id: "supabird",
    name: "SupaBird",
    schemas: &["supabird"],
    docs_url: "https://appriseit.com/services/supabird/",
    tier: 2,
    supports_markdown: false,
    supports_html: false,
    max_body_len: Some(25000),
    example: "supabird://{apikey}/{social_set}",
};

const API: &str = "https://api.supabird.io/v1/";
const HOST: &str = "api.supabird.io";
const POLL_ATTEMPTS: usize = 15;

fn set_ok(s: &str) -> bool {
    !s.is_empty() && s.chars().count() <= 128 && s.chars().all(|c| !c.is_control() && !c.is_whitespace() && c != '/')
}

pub(crate) struct SupaBird {
    apikey: SecretString,
    targets: Vec<String>,
    networks: Vec<String>,
    next_slot: bool,
    pub(crate) poll_interval: Duration,
    pub(crate) base: Url,
}

impl SupaBird {
    pub(crate) fn from_url(url: &str) -> Result<Self, ParseError> {
        let u = AppriseUrl::parse(url)?;
        let mut entries: Vec<String> = std::iter::once(u.host.clone()).chain(u.path.iter().cloned()).collect();
        let key = match u.get_any(&["key", "apikey"]) {
            Some(k) => k.to_string(),
            None => entries.remove(0),
        };
        let apikey = token(Some(&key), "apikey", 16..=128, alnum_dash)?;
        let mut targets: Vec<String> = Vec::new();
        for t in entries.into_iter().chain(u.get_list("set")).chain(u.get_list("to")) {
            let t = t.trim().to_string();
            if t.is_empty() {
                continue;
            }
            if !set_ok(&t) {
                return Err(invalid("targets", format!("`{t}` is not a valid social set name")));
            }
            if !targets.contains(&t) {
                targets.push(t);
            }
        }
        let mut networks: Vec<String> = Vec::new();
        for n in u.get_list("networks") {
            let n = n.trim().to_ascii_lowercase();
            if n.is_empty() || n.len() > 32 || !n.chars().all(alnum_dash) {
                return Err(invalid("networks", format!("`{n}` is not a valid network name")));
            }
            if !networks.contains(&n) {
                networks.push(n);
            }
        }
        let next_slot = match u.get("schedule").map(|s| s.trim().to_ascii_lowercase()) {
            None => false,
            Some(s) if matches!(s.as_str(), "off" | "no" | "false" | "0") => false,
            Some(s) if s == "next_slot" => true,
            Some(_) => return Err(invalid("schedule", "expected off or next_slot")),
        };
        Ok(Self {
            apikey: secret(apikey),
            targets,
            networks,
            next_slot,
            poll_interval: Duration::from_secs(2),
            base: fixed_base(API),
        })
    }

    fn request(&self, method: reqwest::Method, url: Url) -> HttpRequest {
        HttpRequest::new(method, url)
            .header("Accept", "application/json")
            .bearer(expose(&self.apikey))
            .fixed(is_host(&self.base, HOST))
    }

    async fn wait_for_job(&self, transport: &Transport, job_id: &str) -> Outcome {
        let url = join(&self.base, &["jobs", job_id]);
        for _ in 0..POLL_ATTEMPTS {
            tokio::time::sleep(self.poll_interval).await;
            let resp = match transport.execute(self.request(reqwest::Method::GET, url.clone())).await {
                Ok(r) => r,
                Err(o) => return o,
            };
            if resp.status != 200 {
                return if resp.ok() {
                    rejected("unexpected SupaBird job status response")
                } else {
                    resp.outcome(None)
                };
            }
            let v = resp.json().unwrap_or(Value::Null);
            let status = v.get("status").and_then(Value::as_str);
            if status == Some("running") {
                continue;
            }
            let completed = status == Some("completed");
            let http_status = match v.get("http_status") {
                None if completed => 200,
                Some(n) => n.as_i64().unwrap_or(0),
                None => 0,
            };
            if completed && (200..300).contains(&http_status) {
                let id = v.get("result").and_then(|r| crate::services::json_str(r, "id"));
                return Outcome::Accepted { provider_id: id };
            }
            return rejected(&format!("SupaBird job {job_id} failed (HTTP {http_status})"));
        }
        Outcome::Unknown { reason: format!("SupaBird has not confirmed job {job_id}; check before resending") }
    }

    async fn send_one(&self, transport: &Transport, body: &str, target: Option<&str>) -> Outcome {
        let mut payload = json!({ "text": body });
        if let Some(t) = target {
            payload["social_set"] = json!(t);
        }
        if !self.networks.is_empty() {
            payload["networks"] = json!(self.networks);
        }
        let url = if self.next_slot {
            payload["next_slot"] = json!(true);
            join(&self.base, &["posts"])
        } else {
            join(&self.base, &["drafts"])
        };
        let resp = match transport.execute(self.request(reqwest::Method::POST, url).json(payload)).await {
            Ok(r) => r,
            Err(o) => return o,
        };
        match resp.status {
            200 | 201 => resp.outcome(resp.json().and_then(|v| crate::services::json_str(&v, "id"))),
            202 => {
                let job = resp.json().and_then(|v| v.get("job_id").and_then(Value::as_str).map(str::to_string));
                match job.filter(|j| !j.is_empty() && j.len() <= 128 && j.chars().all(alnum_dash)) {
                    Some(j) => self.wait_for_job(transport, &j).await,
                    None => Outcome::Unknown {
                        reason: "SupaBird accepted the request but returned no job id; check before resending".into(),
                    },
                }
            }
            s if (200..300).contains(&s) => rejected(&format!("unexpected HTTP {s}: {}", resp.snippet())),
            _ => resp.outcome(None),
        }
    }
}

pub(crate) fn parse(url: &str) -> Result<Box<dyn Notifier>, ParseError> {
    Ok(Box::new(SupaBird::from_url(url)?))
}

#[async_trait]
impl Notifier for SupaBird {
    fn service(&self) -> &'static ServiceInfo {
        &INFO
    }

    fn redacted_url(&self) -> String {
        let mut q = vec![format!("schedule={}", if self.next_slot { "next_slot" } else { "off" })];
        if !self.networks.is_empty() {
            q.push(format!("networks={}", self.networks.join(",")));
        }
        let targets: Vec<String> = self.targets.iter().map(|t| enc(t)).collect();
        format!("supabird://{MASK}/{}?{}", targets.join("/"), q.join("&"))
    }

    fn target_hosts(&self) -> Vec<String> {
        vec![display_host(&self.base)]
    }

    async fn send(&self, transport: &Transport, message: &Message) -> Outcome {
        let body = sms_body(message, INFO.max_body_len);
        if self.targets.is_empty() {
            return self.send_one(transport, &body, None).await;
        }
        let mut outcomes = Vec::new();
        for t in &self.targets {
            outcomes.push(self.send_one(transport, &body, Some(t)).await);
        }
        combine(outcomes)
    }
}
