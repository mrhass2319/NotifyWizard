//! TeamPager. Ported from Apprise `teampager.py`.

use async_trait::async_trait;
use secrecy::SecretString;
use serde_json::json;
use url::Url;

use super::super::*;
use super::common::{choice_arg, sha256_hex, text, uuid_str};
use crate::format::{body_as, title_text, truncate};
use crate::transport::HttpRequest;
use crate::url::{enc, join, AppriseUrl};
use crate::{BodyFormat, Message, NotifyType, Transport};

pub(crate) static INFO: ServiceInfo = ServiceInfo {
    id: "teampager",
    name: "TeamPager",
    schemas: &["teampager"],
    docs_url: "https://appriseit.com/services/teampager/",
    tier: 2,
    supports_markdown: false,
    supports_html: false,
    max_body_len: Some(600),
    example: "teampager://{org_id}/{secret}",
};

const API: &str = "https://hooks.teampager.io/webhooks/";
const HOST: &str = "hooks.teampager.io";
const ACTIONS: &[&str] = &["map", "trigger", "resolve"];

pub(crate) struct TeamPager {
    org_id: String,
    secret: SecretString,
    board: Option<String>,
    action: &'static str,
    dedup: Option<String>,
    /// Stable dedup key for `trigger` without `dedup=` (Apprise `remember`).
    trigger_key: String,
    pub(crate) base: Url,
}

fn org_id(v: Option<&str>) -> Result<String, ParseError> {
    let v = v.map(str::trim).filter(|v| !v.is_empty()).ok_or(ParseError::Missing("org_id"))?;
    let digits = (10..=32).contains(&v.len()) && v.chars().all(|c| c.is_ascii_digit());
    let ulid = v.len() == 26
        && v.chars().all(|c| c.is_ascii_alphanumeric() && !matches!(c.to_ascii_uppercase(), 'I' | 'L' | 'O' | 'U'));
    if digits || ulid {
        Ok(v.to_ascii_uppercase())
    } else {
        Err(invalid("org_id", "unexpected format"))
    }
}

impl TeamPager {
    pub(crate) fn from_url(url: &str) -> Result<Self, ParseError> {
        let u = AppriseUrl::parse(url)?;
        let org = org_id(Some(&u.host))?;
        let mut entries = u.path.iter();
        let path_secret = entries.next();
        let path_board = entries.next();
        let s = token(u.get("secret").or(path_secret.map(String::as_str)), "secret", 6..=133, |c| {
            c.is_ascii_alphanumeric() || c == '_'
        })?;
        if !s.to_ascii_lowercase().starts_with("tpwh_") || s[5..].contains('_') {
            return Err(invalid("secret", "expected a `tpwh_` secret"));
        }
        let board = match u.get("board").or(path_board.map(String::as_str)) {
            None => None,
            Some(b) => Some(uuid_str(b).ok_or_else(|| invalid("board", "expected a UUID"))?),
        };
        Ok(Self {
            org_id: org,
            secret: secret(s),
            board,
            action: choice_arg(&u, &["action"], "action", ACTIONS, "map")?,
            dedup: text(&u, &["dedup"], "dedup", 256)?,
            trigger_key: uuid::Uuid::new_v4().to_string(),
            base: fixed_base(API),
        })
    }
}

pub(crate) fn parse(url: &str) -> Result<Box<dyn Notifier>, ParseError> {
    Ok(Box::new(TeamPager::from_url(url)?))
}

#[async_trait]
impl Notifier for TeamPager {
    fn service(&self) -> &'static ServiceInfo {
        &INFO
    }

    fn redacted_url(&self) -> String {
        let board = self.board.as_ref().map(|b| format!("/{b}")).unwrap_or_default();
        let dedup = self.dedup.as_ref().map(|d| format!("&dedup={}", enc(d))).unwrap_or_default();
        format!("teampager://{}/{MASK}{board}/?action={}{dedup}", self.org_id, self.action)
    }

    fn target_hosts(&self) -> Vec<String> {
        vec![display_host(&self.base)]
    }

    async fn send(&self, transport: &Transport, message: &Message) -> Outcome {
        let resolve = self.action == "resolve" || (self.action == "map" && message.notify_type == NotifyType::Success);
        let title = truncate(&title_text(message), 200);
        let body = body_as(message, BodyFormat::Text, INFO.max_body_len);
        let dedup = match (&self.dedup, self.action) {
            (Some(d), _) => d.clone(),
            (None, "trigger") => self.trigger_key.clone(),
            (None, _) => {
                let seed = if title.is_empty() { body.split('\n').next().unwrap_or_default().trim() } else { &title };
                sha256_hex(seed)
            }
        };
        let summary = if title.is_empty() { truncate(&body, 200) } else { title };
        let mut payload = json!({
            "summary": summary,
            "dedupKey": dedup,
            "status": if resolve { "resolved" } else { "firing" },
        });
        if body != summary {
            payload["description"] = json!(body);
        }
        let mut url = join(&self.base, &[&self.org_id]);
        if let Some(b) = &self.board {
            url.query_pairs_mut().append_pair("scheduleId", b);
        }
        let s = expose(&self.secret);
        let req =
            HttpRequest::post(url).header("X-Webhook-Key", s).secret(s).json(payload).fixed(is_host(&self.base, HOST));
        transport.send(req, |_| None).await
    }
}
