//! Emby / Jellyfin on-screen session messages. Ported from Apprise `emby.py`
//! and `jellyfin.py` (Jellyfin keeps Emby-compatible endpoints).

use async_trait::async_trait;
use md5::{Digest, Md5};
use secrecy::SecretString;
use serde_json::json;
use sha1::Sha1;
use url::Url;

use crate::format::{body_as, title_text};
use crate::services::*;
use crate::transport::HttpRequest;
use crate::url::{base_url, enc, join, AppriseUrl};
use crate::{BodyFormat, Message, Transport};

pub(crate) static INFO: ServiceInfo = ServiceInfo {
    id: "emby",
    name: "Emby",
    schemas: &["emby", "embys"],
    docs_url: "https://appriseit.com/services/emby/",
    tier: 2,
    supports_markdown: false,
    supports_html: false,
    max_body_len: None,
    example: "embys://{user}:{password}@{host}",
};

const DEVICE_ID: &str = "48df9504-6843-49be-9f2d-a685e25a0bc8";
const DEFAULT_PORT: u16 = 8096;
const MESSAGE_TIMEOUT_MS: u64 = 60000;

pub(crate) struct Emby {
    info: &'static ServiceInfo,
    user: String,
    password: Option<SecretString>,
    modal: bool,
    secure: bool,
    pub(crate) base: Url,
}

impl Emby {
    pub(crate) fn from_url(url: &str) -> Result<Self, ParseError> {
        let u = AppriseUrl::parse(url)?;
        let (info, secure) = match u.schema.as_str() {
            "emby" => (&INFO, false),
            "embys" => (&INFO, true),
            "jellyfin" => (&super::jellyfin::INFO, false),
            _ => (&super::jellyfin::INFO, true),
        };
        let user = u.user.clone().filter(|s| !s.is_empty()).ok_or(ParseError::Missing("user"))?;
        if user.chars().any(char::is_control) || user.chars().count() > 128 {
            return Err(invalid("user", "unexpected format"));
        }
        let base = base_url(secure, &u.hostname()?, Some(u.port.unwrap_or(DEFAULT_PORT)), &[])?;
        Ok(Self {
            info,
            user,
            password: u.password.clone().map(secret),
            modal: u.get_bool("modal", false),
            secure,
            base,
        })
    }

    fn auth_header(&self, with_user: bool) -> String {
        let mut h = format!(
            "MediaBrowser Client=\"{APP_ID}\", Device=\"{APP_ID}\", DeviceId=\"{DEVICE_ID}\", Version=\"{}\"",
            env!("CARGO_PKG_VERSION")
        );
        if with_user {
            h.push_str(&format!(", UserId=\"{}\"", self.user.replace('"', "")));
        }
        h
    }

    fn req(&self, url: Url, token: Option<&str>) -> HttpRequest {
        let mut r = HttpRequest::post(url).header("X-Emby-Authorization", self.auth_header(token.is_some()));
        if let Some(t) = token {
            r = r.header("X-MediaBrowser-Token", t).secret(t);
        }
        if let Some(p) = &self.password {
            r = r.secret(expose(p));
        }
        r
    }

    async fn login(&self, transport: &Transport) -> Result<(String, String), Outcome> {
        let pw = self.password.as_ref().map(expose).unwrap_or_default();
        let (sha, md) = if pw.is_empty() {
            (String::new(), String::new())
        } else {
            (hex::encode(Sha1::digest(pw.as_bytes())), hex::encode(Md5::digest(pw.as_bytes())))
        };
        let payload = json!({ "Username": self.user, "pw": pw, "password": sha, "passwordMd5": md });
        let req = self.req(join(&self.base, &["Users", "AuthenticateByName"]), None).json(payload);
        let resp = transport.execute(req).await?;
        if !resp.ok() {
            return Err(resp.outcome(None));
        }
        let v = resp.json().unwrap_or_default();
        let token = v.get("AccessToken").and_then(|t| t.as_str()).map(str::to_string);
        let uid = json_str(&v, "Id").or_else(|| v.get("User").and_then(|u| json_str(u, "Id")));
        match (token, uid) {
            (Some(t), Some(u)) if !t.is_empty() && !u.is_empty() => Ok((t, u)),
            _ => Err(Outcome::Rejected { reason: "authentication returned no access token".into() }),
        }
    }

    async fn deliver(&self, transport: &Transport, message: &Message, token: &str, uid: &str) -> Outcome {
        let mut url = join(&self.base, &["Sessions"]);
        url.query_pairs_mut().append_pair("ControllableByUserId", uid);
        let mut req = self.req(url, Some(token));
        req.method = reqwest::Method::GET;
        let resp = match transport.execute(req).await {
            Ok(r) if r.ok() => r,
            Ok(r) => return r.outcome(None),
            Err(o) => return o,
        };
        let sessions: Vec<String> = resp
            .json()
            .and_then(|v| v.as_array().cloned())
            .unwrap_or_default()
            .iter()
            .filter_map(|e| json_str(e, "Id"))
            .filter(|s| !s.is_empty() && s.chars().all(alnum_dash))
            .collect();
        if sessions.is_empty() {
            return Outcome::Accepted { provider_id: None };
        }
        let mut payload = json!({ "Header": title_text(message), "Text": body_as(message, BodyFormat::Text, None) });
        if !self.modal {
            payload["TimeoutMs"] = json!(MESSAGE_TIMEOUT_MS);
        }
        let mut out = Vec::new();
        for s in &sessions {
            let req = self.req(join(&self.base, &["Sessions", s, "Message"]), Some(token)).json(payload.clone());
            out.push(transport.send(req, |_| None).await);
        }
        combine(out)
    }
}

pub(crate) fn parse(url: &str) -> Result<Box<dyn Notifier>, ParseError> {
    Ok(Box::new(Emby::from_url(url)?))
}

#[async_trait]
impl Notifier for Emby {
    fn service(&self) -> &'static ServiceInfo {
        self.info
    }

    fn redacted_url(&self) -> String {
        let schema = self.info.schemas[usize::from(self.secure)];
        let pw = if self.password.is_some() { format!(":{MASK}") } else { String::new() };
        format!("{schema}://{}{pw}@{}/?modal={}", enc(&self.user), display_host(&self.base), self.modal)
    }

    fn target_hosts(&self) -> Vec<String> {
        vec![display_host(&self.base)]
    }

    async fn send(&self, transport: &Transport, message: &Message) -> Outcome {
        let (token, uid) = match self.login(transport).await {
            Ok(v) => v,
            Err(o) => return o,
        };
        let out = self.deliver(transport, message, &token, &uid).await;
        // Best-effort logout so access tokens do not accumulate server-side.
        let _ = transport.execute(self.req(join(&self.base, &["Sessions", "Logout"]), Some(&token))).await;
        out
    }
}
