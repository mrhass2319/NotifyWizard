//! BulkSMS. Ported from Apprise `bulksms.py`.

use async_trait::async_trait;
use secrecy::SecretString;
use serde_json::{json, Value};
use url::Url;

use super::common::{choice, host_entry, key, path_and_to, phone, sms_body};
use crate::services::*;
use crate::transport::HttpRequest;
use crate::url::AppriseUrl;
use crate::{Message, Transport};

pub(crate) static INFO: ServiceInfo = ServiceInfo {
    id: "bulksms",
    name: "BulkSMS",
    schemas: &["bulksms"],
    docs_url: "https://appriseit.com/services/bulksms/",
    tier: 2,
    supports_markdown: false,
    supports_html: false,
    max_body_len: Some(160),
    example: "bulksms://{token_id}:{token_secret}@{phone}",
};

const API: &str = "https://api.bulksms.com/v1/messages";
const ROUTES: &[&str] = &["ECONOMY", "STANDARD", "PREMIUM"];
const BATCH: usize = 4000;

pub(crate) struct BulkSms {
    user: String,
    password: SecretString,
    source: Option<String>,
    route: &'static str,
    unicode: bool,
    batch: bool,
    targets: Vec<String>,
    groups: Vec<String>,
    pub(crate) base: Url,
}

impl BulkSms {
    pub(crate) fn from_url(url: &str) -> Result<Self, ParseError> {
        let u = AppriseUrl::parse(url)?;
        let user = key(u.user.as_deref(), "token_id")?;
        let password = key(u.password.as_deref(), "token_secret")?;
        let (mut targets, mut groups) = (Vec::new(), Vec::new());
        for t in host_entry(&u).into_iter().chain(path_and_to(&u)) {
            if let Ok(p) = phone(&t) {
                targets.push(format!("+{p}"));
                continue;
            }
            let g = t.strip_prefix('@').unwrap_or(&t);
            if g.is_empty() || g.len() > 64 || !g.chars().all(alnum_dash) || g.chars().all(|c| c.is_ascii_digit()) {
                return Err(invalid("targets", format!("`{t}` is neither a phone number nor a group")));
            }
            groups.push(g.to_string());
        }
        if targets.is_empty() && groups.is_empty() {
            return Err(ParseError::Missing("targets"));
        }
        let source = u.get("from").map(phone).transpose()?.map(|p| format!("+{p}"));
        Ok(Self {
            user,
            password: secret(password),
            source,
            route: choice(u.get("route"), "route", ROUTES, "STANDARD")?,
            unicode: u.get_bool("unicode", true),
            batch: u.get_bool("batch", false),
            targets,
            groups,
            base: fixed_base(API),
        })
    }
}

pub(crate) fn parse(url: &str) -> Result<Box<dyn Notifier>, ParseError> {
    Ok(Box::new(BulkSms::from_url(url)?))
}

#[async_trait]
impl Notifier for BulkSms {
    fn service(&self) -> &'static ServiceInfo {
        &INFO
    }

    fn redacted_url(&self) -> String {
        let mut t: Vec<String> = self.targets.clone();
        t.extend(self.groups.iter().map(|g| format!("%40{g}")));
        format!(
            "bulksms://{}:{MASK}@{}?route={}&unicode={}&batch={}{}",
            self.user,
            t.join("/"),
            self.route,
            if self.unicode { "yes" } else { "no" },
            if self.batch { "yes" } else { "no" },
            self.source.as_ref().map(|s| format!("&from=%2B{}", &s[1..])).unwrap_or_default()
        )
    }

    fn target_hosts(&self) -> Vec<String> {
        vec![display_host(&self.base)]
    }

    async fn send(&self, transport: &Transport, message: &Message) -> Outcome {
        let mut payload = json!({
            "to": null,
            "body": sms_body(message, INFO.max_body_len),
            "routingGroup": self.route,
            "encoding": if self.unicode { "UNICODE" } else { "TEXT" },
            "deliveryReports": "ERRORS",
        });
        if let Some(s) = &self.source {
            payload["from"] = json!(s);
        }
        let mut tos: Vec<Value> = if self.batch {
            self.targets.chunks(BATCH).map(|c| json!(c)).collect()
        } else {
            self.targets.iter().map(|t| json!(t)).collect()
        };
        tos.extend(self.groups.iter().map(|g| json!({ "type": "GROUP", "name": g })));
        let fixed = is_host(&self.base, "api.bulksms.com");
        let mut outcomes = Vec::new();
        for to in tos {
            let mut p = payload.clone();
            p["to"] = to;
            let req = HttpRequest::post(self.base.clone())
                .basic(&self.user, Some(expose(&self.password)))
                .fixed(fixed)
                .json(p);
            outcomes.push(transport.send(req, |_| None).await);
        }
        combine(outcomes)
    }
}
