//! Matrix client-server API. Ported from Apprise `matrix` plugin
//! (password login or access token; `/rooms/{room}/send/m.room.message/{txn}`).

use std::sync::atomic::{AtomicU64, Ordering};

use async_trait::async_trait;
use reqwest::Method;
use secrecy::SecretString;
use serde_json::json;
use url::Url;

use super::*;
use crate::format::{body_as, escape_html, merged, sanitize_html, title_text};
use crate::transport::{rejected, HttpRequest};
use crate::url::{join, AppriseUrl};
use crate::{BodyFormat, Message, Transport};

pub(crate) static INFO: ServiceInfo = ServiceInfo {
    id: "matrix",
    name: "Matrix",
    schemas: &["matrix", "matrixs"],
    docs_url: "https://appriseit.com/services/matrix/",
    tier: 1,
    supports_markdown: true,
    supports_html: true,
    max_body_len: Some(65000),
    example: "matrixs://{access_token}@{host}/#{room}",
};

enum Auth {
    Token(SecretString),
    Login { user: String, password: SecretString },
}

pub(crate) struct Matrix {
    auth: Auth,
    rooms: Vec<String>,
    msgtype: &'static str,
    secure: bool,
    pub(crate) base: Url,
}

static TXN: AtomicU64 = AtomicU64::new(0);

fn normalize_room(r: &str, host: &str) -> Result<String, ParseError> {
    let r = r.trim();
    if r.is_empty() || r.len() > 255 || r.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(invalid("room", "invalid room"));
    }
    let r = match r.chars().next() {
        Some('#' | '!') => r.to_string(),
        Some('@') => return Err(invalid("room", "direct user targets are not supported; use a room")),
        _ => format!("#{r}"),
    };
    Ok(if r.contains(':') { r } else { format!("{r}:{host}") })
}

impl Matrix {
    pub(crate) fn from_url(url: &str) -> Result<Self, ParseError> {
        let u = AppriseUrl::parse(url)?;
        let host = u.hostname()?;
        let secure = u.schema == "matrixs";
        let auth = if let Some(t) = u.get_any(&["token", "access_token"]) {
            Auth::Token(secret(token(Some(t), "access_token", 1..=512, token_char)?))
        } else {
            match (&u.user, &u.password) {
                (Some(user), Some(pw)) => Auth::Login { user: user.clone(), password: secret(pw.clone()) },
                (Some(t), None) => Auth::Token(secret(token(Some(t), "access_token", 1..=512, token_char)?)),
                _ => return Err(ParseError::Missing("access_token or user:password")),
            }
        };
        let mut rooms = Vec::new();
        for r in u.path.iter().cloned().chain(u.get_list("to")) {
            rooms.push(normalize_room(&r, &host)?);
        }
        if rooms.is_empty() {
            return Err(ParseError::Missing("room"));
        }
        let msgtype = match u.get("msgtype") {
            Some("notice") => "m.notice",
            Some("text") | None => "m.text",
            Some(_) => return Err(invalid("msgtype", "expected text or notice")),
        };
        Ok(Self { auth, rooms, msgtype, secure, base: u.base_url(secure, &[])? })
    }

    fn api(&self, segs: &[&str]) -> Url {
        let mut all = vec!["_matrix", "client", "v3"];
        all.extend_from_slice(segs);
        join(&self.base, &all)
    }

    async fn login(&self, transport: &Transport, user: &str, password: &str) -> Result<String, Outcome> {
        let req = HttpRequest::post(self.api(&["login"]))
            .json(json!({
                "type": "m.login.password",
                "identifier": { "type": "m.id.user", "user": user },
                "password": password,
                "initial_device_display_name": APP_ID,
            }))
            .secret(password);
        let resp = transport.execute(req).await?;
        if !resp.ok() {
            return Err(resp.outcome(None));
        }
        resp.json()
            .and_then(|v| json_str(&v, "access_token"))
            .ok_or_else(|| rejected("Matrix login returned no access token"))
    }

    async fn room_id(&self, transport: &Transport, token: &str, room: &str) -> Result<String, Outcome> {
        if room.starts_with('!') {
            return Ok(room.to_string());
        }
        let req = HttpRequest::post(self.api(&["join", room])).json(json!({})).bearer(token);
        let resp = transport.execute(req).await?;
        if !resp.ok() {
            return Err(resp.outcome(None));
        }
        resp.json().and_then(|v| json_str(&v, "room_id")).ok_or_else(|| rejected("Matrix join returned no room_id"))
    }
}

pub(crate) fn parse(url: &str) -> Result<Box<dyn Notifier>, ParseError> {
    Ok(Box::new(Matrix::from_url(url)?))
}

#[async_trait]
impl Notifier for Matrix {
    fn service(&self) -> &'static ServiceInfo {
        &INFO
    }

    fn redacted_url(&self) -> String {
        let auth = match &self.auth {
            Auth::Token(_) => MASK.to_string(),
            Auth::Login { user, .. } => format!("{}:{MASK}", crate::url::enc(user)),
        };
        let rooms: Vec<String> = self.rooms.iter().map(|r| crate::url::enc(r)).collect();
        let schema = if self.secure { "matrixs" } else { "matrix" };
        format!("{schema}://{auth}@{}/{}", display_host(&self.base), rooms.join("/"))
    }

    fn target_hosts(&self) -> Vec<String> {
        vec![display_host(&self.base)]
    }

    async fn send(&self, transport: &Transport, message: &Message) -> Outcome {
        let (token, logged_in) = match &self.auth {
            Auth::Token(t) => (expose(t).to_string(), false),
            Auth::Login { user, password } => match self.login(transport, user, expose(password)).await {
                Ok(t) => (t, true),
                Err(o) => return o,
            },
        };
        let max = INFO.max_body_len;
        let text = merged(message, BodyFormat::Text, max);
        let title = title_text(message);
        let mut html = sanitize_html(&body_as(message, BodyFormat::Html, max));
        if !title.is_empty() {
            html = format!("<h4>{}</h4>{html}", escape_html(&title));
        }
        let payload = json!({
            "msgtype": self.msgtype,
            "body": text,
            "format": "org.matrix.custom.html",
            "formatted_body": html,
        });
        let mut outcomes = Vec::new();
        for room in &self.rooms {
            let room_id = match self.room_id(transport, &token, room).await {
                Ok(r) => r,
                Err(o) => {
                    outcomes.push(o);
                    continue;
                }
            };
            let txn =
                format!("notifywizard{}{}", chrono::Utc::now().timestamp_millis(), TXN.fetch_add(1, Ordering::Relaxed));
            let url = self.api(&["rooms", &room_id, "send", "m.room.message", &txn]);
            let req = HttpRequest::new(Method::PUT, url).json(payload.clone()).bearer(&token);
            outcomes.push(transport.send(req, |v| json_str(v, "event_id")).await);
        }
        if logged_in {
            let req = HttpRequest::post(self.api(&["logout"])).json(json!({})).bearer(&token);
            let _ = transport.execute(req).await;
        }
        combine(outcomes)
    }
}
