//! Nextcloud admin notifications. Ported from Apprise `nextcloud.py`
//! (group membership is resolved per send; no persistent cache).

use std::collections::BTreeSet;

use async_trait::async_trait;
use secrecy::SecretString;
use serde_json::Value;
use url::Url;

use super::common::{custom_headers, url_prefix};
use crate::format::{body_as, title_text, truncate};
use crate::services::*;
use crate::transport::{rejected, HttpRequest};
use crate::url::{enc, join, AppriseUrl};
use crate::{BodyFormat, Message, Transport};

pub(crate) static INFO: ServiceInfo = ServiceInfo {
    id: "nextcloud",
    name: "Nextcloud",
    schemas: &["ncloud", "nclouds"],
    docs_url: "https://appriseit.com/services/nextcloud/",
    tier: 2,
    supports_markdown: false,
    supports_html: false,
    max_body_len: Some(4000),
    example: "nclouds://{user}:{password}@{host}/{target_user}",
};

pub(crate) struct Nextcloud {
    user: Option<String>,
    password: Option<SecretString>,
    users: Vec<String>,
    groups: Vec<String>,
    version: u32,
    headers: Vec<(String, String)>,
    secure: bool,
    pub(crate) base: Url,
}

fn ident(s: &str) -> bool {
    !s.is_empty() && s.len() <= 64 && s.chars().all(alnum_dash)
}

impl Nextcloud {
    pub(crate) fn from_url(url: &str) -> Result<Self, ParseError> {
        let u = AppriseUrl::parse(url)?;
        let secure = u.schema == "nclouds";
        let (mut users, mut groups) = (Vec::new(), Vec::new());
        for t in u.path.iter().cloned().chain(u.get_list("to")) {
            let t = t.trim();
            if let Some(g) = t.strip_prefix('#') {
                let g = if matches!(g.to_ascii_lowercase().as_str(), "all" | "everyone" | "*") { "all" } else { g };
                if !ident(g) {
                    return Err(invalid("target", "invalid group"));
                }
                if !groups.iter().any(|x| x == g) {
                    groups.push(g.to_string());
                }
            } else if matches!(t.to_ascii_lowercase().as_str(), "all" | "everyone" | "*") {
                if !groups.iter().any(|x| x == "all") {
                    groups.push("all".into());
                }
            } else {
                let user = t.strip_prefix('@').unwrap_or(t);
                if !ident(user) {
                    return Err(invalid("target", "invalid user"));
                }
                users.push(user.to_string());
            }
        }
        if users.is_empty() && groups.is_empty() {
            return Err(ParseError::Missing("targets"));
        }
        let version = match u.get("version") {
            None => 21,
            Some(v) => v.parse::<u32>().ok().filter(|v| *v >= 1).ok_or_else(|| invalid("version", "must be >= 1"))?,
        };
        let prefix = url_prefix(u.get("url_prefix"))?;
        Ok(Self {
            user: u.user.clone(),
            password: u.password.clone().map(secret),
            users,
            groups,
            version,
            headers: custom_headers(&u.headers)?,
            secure,
            base: u.base_url(secure, &prefix)?,
        })
    }

    fn request(&self, req: HttpRequest) -> HttpRequest {
        let mut req = req.header("OCS-APIREQUEST", "true").header("Accept", "application/json");
        for (k, v) in &self.headers {
            req = req.header(k, v.clone()).secret(v);
        }
        if let Some(u) = &self.user {
            req = req.basic(u, self.password.as_ref().map(expose));
        }
        req
    }

    async fn group_users(&self, transport: &Transport, group: &str) -> Result<Vec<String>, Outcome> {
        let mut url = if group == "all" {
            join(&self.base, &["ocs", "v1.php", "cloud", "users"])
        } else {
            join(&self.base, &["ocs", "v1.php", "cloud", "groups", group])
        };
        url.query_pairs_mut().append_pair("format", "json");
        let resp = transport.execute(self.request(HttpRequest::new(reqwest::Method::GET, url))).await?;
        if !resp.ok() {
            return Err(resp.outcome(None));
        }
        let users = resp.json().and_then(|v| v.pointer("/ocs/data/users").cloned());
        match users {
            Some(Value::Array(list)) => Ok(list
                .iter()
                .filter_map(|u| match u {
                    Value::String(s) => Some(s.trim().to_string()),
                    Value::Number(n) => Some(n.to_string()),
                    _ => None,
                })
                .filter(|s| !s.is_empty())
                .collect()),
            _ => Err(rejected("failed to retrieve Nextcloud group members")),
        }
    }
}

pub(crate) fn parse(url: &str) -> Result<Box<dyn Notifier>, ParseError> {
    Ok(Box::new(Nextcloud::from_url(url)?))
}

#[async_trait]
impl Notifier for Nextcloud {
    fn service(&self) -> &'static ServiceInfo {
        &INFO
    }

    fn redacted_url(&self) -> String {
        let schema = if self.secure { "nclouds" } else { "ncloud" };
        let auth = match (&self.user, &self.password) {
            (Some(u), Some(_)) => format!("{}:{MASK}@", enc(u)),
            (Some(u), None) => format!("{}@", enc(u)),
            _ => String::new(),
        };
        let targets: Vec<String> =
            self.groups.iter().map(|g| format!("%23{g}")).chain(self.users.iter().map(|u| format!("@{u}"))).collect();
        let mut q = vec![format!("version={}", self.version)];
        let prefix = display_path(&self.base);
        if !prefix.is_empty() {
            q.push(format!("url_prefix={}", enc(&prefix)));
        }
        q.extend(self.headers.iter().map(|(k, _)| format!("+{}={MASK}", enc(k))));
        format!("{schema}://{auth}{}/{}?{}", display_host(&self.base), targets.join("/"), q.join("&"))
    }

    fn target_hosts(&self) -> Vec<String> {
        vec![display_host(&self.base)]
    }

    async fn send(&self, transport: &Transport, message: &Message) -> Outcome {
        let mut targets: BTreeSet<String> = self.users.iter().cloned().collect();
        for g in &self.groups {
            match self.group_users(transport, g).await {
                Ok(list) => targets.extend(list),
                Err(o) => return o,
            }
        }
        if targets.is_empty() {
            return rejected("no Nextcloud users to notify");
        }
        let title = truncate(&title_text(message), 255);
        let body = body_as(message, BodyFormat::Text, INFO.max_body_len);
        let mut form = vec![("shortMessage".to_string(), if title.is_empty() { APP_ID.to_string() } else { title })];
        if !body.is_empty() {
            form.push(("longMessage".into(), body));
        }
        let mut outcomes = Vec::new();
        for target in &targets {
            let url = if self.version < 21 {
                join(
                    &self.base,
                    &["ocs", "v2.php", "apps", "admin_notifications", "api", "v1", "notifications", target],
                )
            } else {
                join(
                    &self.base,
                    &["ocs", "v2.php", "apps", "notifications", "api", "v2", "admin_notifications", target],
                )
            };
            let req = self.request(HttpRequest::post(url).form(form.clone()));
            outcomes.push(transport.send(req, |_| None).await);
        }
        combine(outcomes)
    }
}
