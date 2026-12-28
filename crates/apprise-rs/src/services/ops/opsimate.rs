//! OpsiMate (self-hosted). Ported from Apprise `opsimate.py`.

use async_trait::async_trait;
use secrecy::SecretString;
use serde_json::json;
use url::Url;

use super::super::*;
use super::common::{choice_arg, pairs_json, pairs_query, plus_args, secret_token, sha256_hex, text};
use crate::format::{body_as, title_text, truncate};
use crate::transport::HttpRequest;
use crate::url::{enc, AppriseUrl};
use crate::{BodyFormat, Message, NotifyType, Transport};

pub(crate) static INFO: ServiceInfo = ServiceInfo {
    id: "opsimate",
    name: "OpsiMate",
    schemas: &["opsimate", "opsimates"],
    docs_url: "https://appriseit.com/services/opsimate/",
    tier: 2,
    supports_markdown: false,
    supports_html: false,
    max_body_len: None,
    example: "opsimates://{apikey}@{host}",
};

const ACTIONS: &[&str] = &["map", "trigger", "resolve"];
const SEVERITIES: &[&str] = &["info", "warning", "critical"];

pub(crate) struct OpsiMate {
    apikey: SecretString,
    secure: bool,
    action: &'static str,
    dedup: Option<String>,
    click: Option<String>,
    severity: Option<&'static str>,
    tags: Vec<(String, String)>,
    pub(crate) base: Url,
}

impl OpsiMate {
    pub(crate) fn from_url(url: &str) -> Result<Self, ParseError> {
        let u = AppriseUrl::parse(url)?;
        let secure = u.schema == "opsimates";
        let key = secret_token(u.get_any(&["apikey", "token"]).or(u.user.as_deref()), "apikey", 1..=512)?;
        let severity = match u.get("severity").map(str::trim).filter(|s| !s.is_empty()) {
            None => None,
            Some(_) => Some(choice_arg(&u, &["severity"], "severity", SEVERITIES, "info")?),
        };
        let mut prefix = u.path.clone();
        prefix.extend(["api", "v1", "alerts", "custom"].map(String::from));
        let mut all = vec![("source".to_string(), "apprise".to_string())];
        for (k, v) in plus_args(&u, "tags")? {
            all.retain(|(x, _)| *x != k);
            all.push((k, v));
        }
        Ok(Self {
            apikey: secret(key),
            secure,
            action: choice_arg(&u, &["action"], "action", ACTIONS, "map")?,
            dedup: text(&u, &["dedup"], "dedup", 256)?,
            click: text(&u, &["click"], "click", 2048)?,
            severity,
            tags: all,
            base: u.base_url(secure, &prefix)?,
        })
    }
}

pub(crate) fn parse(url: &str) -> Result<Box<dyn Notifier>, ParseError> {
    Ok(Box::new(OpsiMate::from_url(url)?))
}

#[async_trait]
impl Notifier for OpsiMate {
    fn service(&self) -> &'static ServiceInfo {
        &INFO
    }

    fn redacted_url(&self) -> String {
        let schema = if self.secure { "opsimates" } else { "opsimate" };
        let path = display_path(&self.base);
        let path = path.strip_suffix("api/v1/alerts/custom").unwrap_or(&path);
        let mut q = format!("action={}", self.action);
        for (k, v) in [("dedup", &self.dedup), ("click", &self.click)] {
            if let Some(v) = v {
                q.push_str(&format!("&{k}={}", enc(v)));
            }
        }
        if let Some(s) = self.severity {
            q.push_str(&format!("&severity={s}"));
        }
        q.push_str(&pairs_query(&self.tags));
        format!("{schema}://{MASK}@{}{path}?{q}", display_host(&self.base))
    }

    fn target_hosts(&self) -> Vec<String> {
        vec![display_host(&self.base)]
    }

    async fn send(&self, transport: &Transport, message: &Message) -> Outcome {
        let body = body_as(message, BodyFormat::Text, None);
        let mut name = title_text(message).trim().to_string();
        if name.is_empty() {
            name = truncate(body.trim().split('\n').next().unwrap_or("").trim(), 250);
        }
        let id = match &self.dedup {
            Some(d) => d.clone(),
            None => format!("apprise-{}", &sha256_hex(&name.to_lowercase())[..16]),
        };
        let resolved = self.action == "resolve" || (self.action == "map" && message.notify_type == NotifyType::Success);
        let mut payload = json!({
            "id": id,
            "alertName": name,
            "summary": body,
            "status": if resolved { "resolved" } else { "firing" },
            "tags": pairs_json(&self.tags),
        });
        if !resolved {
            let sev = self.severity.unwrap_or(match message.notify_type {
                NotifyType::Warning => "warning",
                NotifyType::Failure => "critical",
                _ => "info",
            });
            payload["severity"] = json!(sev);
        }
        if let Some(c) = &self.click {
            payload["links"] = json!([{ "label": "Source", "url": c }]);
        }
        let k = expose(&self.apikey);
        let req = HttpRequest::post(self.base.clone())
            .header("Accept", "application/json")
            .header("x-api-token", k)
            .secret(k)
            .json(payload);
        transport.send(req, |_| None).await
    }
}
