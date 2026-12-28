//! Reddit submissions. Ported from Apprise `reddit.py`.

use std::time::Duration;

use async_trait::async_trait;
use secrecy::SecretString;
use serde_json::Value;
use url::Url;

use super::common::{choice, targets, TokenCache};
use crate::format::{body_as, title_text, truncate};
use crate::services::*;
use crate::transport::HttpRequest;
use crate::url::{enc, join, AppriseUrl};
use crate::{BodyFormat, Message, Transport};

pub(crate) static INFO: ServiceInfo = ServiceInfo {
    id: "reddit",
    name: "Reddit",
    schemas: &["reddit"],
    docs_url: "https://appriseit.com/services/reddit/",
    tier: 2,
    supports_markdown: true,
    supports_html: false,
    max_body_len: Some(6000),
    example: "reddit://{user}:{password}@{app_id}/{app_secret}/{subreddit}",
};

const KINDS: &[&str] = &["auto", "self", "link"];

pub(crate) struct Reddit {
    user: String,
    password: SecretString,
    app_id: SecretString,
    app_secret: SecretString,
    subreddits: Vec<String>,
    kind: &'static str,
    flags: [(&'static str, bool); 5],
    flair_id: Option<String>,
    flair_text: Option<String>,
    pub(crate) auth_base: Url,
    pub(crate) base: Url,
    access: TokenCache,
}

fn app_token(v: Option<&str>, field: &'static str) -> Result<String, ParseError> {
    token(v, field, 1..=128, |c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
}

impl Reddit {
    pub(crate) fn from_url(url: &str) -> Result<Self, ParseError> {
        let u = AppriseUrl::parse(url)?;
        let user = u.user.clone().filter(|s| !s.is_empty()).ok_or(ParseError::Missing("user"))?;
        if user.len() > 64 || user.chars().any(|c| c.is_control()) {
            return Err(invalid("user", "unexpected format"));
        }
        let password = u.password.clone().filter(|s| !s.is_empty()).ok_or(ParseError::Missing("password"))?;
        let app_id = app_token(u.get("app_id").or(Some(u.host.as_str())), "app_id")?;
        let mut path = u.path.clone();
        let app_secret = match u.get("app_secret") {
            Some(s) => s.to_string(),
            None if !path.is_empty() => path.remove(0),
            None => return Err(ParseError::Missing("app_secret")),
        };
        let app_secret = app_token(Some(&app_secret), "app_secret")?;
        let mut subreddits = Vec::new();
        for t in targets(&u, &path) {
            let s = t.trim_start_matches('#');
            if s.is_empty() || s.len() > 64 || !s.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
                return Err(invalid("subreddit", format!("`{t}` is not a valid subreddit")));
            }
            subreddits.push(s.to_string());
        }
        if subreddits.is_empty() {
            return Err(ParseError::Missing("subreddit"));
        }
        let kind = match u.get("kind") {
            Some(k) => choice(k, KINDS).ok_or_else(|| invalid("kind", "expected auto|self|link"))?,
            None => "auto",
        };
        let text = |k: &'static str| match u.get(k) {
            Some(v) if v.len() > 256 || v.chars().any(char::is_control) => Err(invalid(k, "unexpected format")),
            v => Ok(v.map(str::to_string)),
        };
        Ok(Self {
            user,
            password: secret(password),
            app_id: secret(app_id),
            app_secret: secret(app_secret),
            subreddits,
            kind,
            flags: [
                ("ad", u.get_bool("ad", false)),
                ("nsfw", u.get_bool("nsfw", false)),
                ("resubmit", u.get_bool("resubmit", false)),
                ("sendreplies", u.get_bool("replies", true)),
                ("spoiler", u.get_bool("spoiler", false)),
            ],
            flair_id: text("flair_id")?,
            flair_text: text("flair_text")?,
            auth_base: fixed_base("https://www.reddit.com"),
            base: fixed_base("https://oauth.reddit.com"),
            access: TokenCache::default(),
        })
    }

    async fn login(&self, transport: &Transport) -> Result<String, Outcome> {
        if let Some(t) = self.access.get() {
            return Ok(t);
        }
        let req = HttpRequest::post(join(&self.auth_base, &["api", "v1", "access_token"]))
            .fixed(true)
            .secret(expose(&self.app_id))
            .basic(expose(&self.app_id), Some(expose(&self.app_secret)))
            .secret(expose(&self.password))
            .form(vec![
                ("grant_type".into(), "password".into()),
                ("username".into(), self.user.clone()),
                ("password".into(), expose(&self.password).to_string()),
            ]);
        let resp = transport.execute(req).await?;
        if !resp.ok() {
            return Err(resp.outcome(None));
        }
        let v = resp.json().unwrap_or(Value::Null);
        let tok = v
            .get("access_token")
            .and_then(Value::as_str)
            .filter(|t| !t.is_empty())
            .ok_or_else(|| Outcome::Rejected { reason: "Reddit login returned no access token".into() })?;
        let ttl = v.get("expires_in").and_then(Value::as_u64).unwrap_or(3600).clamp(20, 86_400);
        self.access.set(tok, Duration::from_secs(ttl - 10));
        Ok(tok.to_string())
    }

    async fn submit(&self, transport: &Transport, sr: &str, title: &str, body: &str, kind: &str) -> Outcome {
        let tok = match self.login(transport).await {
            Ok(t) => t,
            Err(o) => return o,
        };
        let b = |v: bool| if v { "true" } else { "false" }.to_string();
        let mut form: Vec<(String, String)> = vec![
            ("api_type".into(), "json".into()),
            ("extension".into(), "json".into()),
            ("sr".into(), sr.into()),
            ("title".into(), title.into()),
            ("kind".into(), kind.into()),
            (if kind == "link" { "url" } else { "text" }.into(), body.into()),
        ];
        form.extend(self.flags.iter().map(|(k, v)| ((*k).to_string(), b(*v))));
        if let Some(f) = &self.flair_id {
            form.push(("flair_id".into(), f.clone()));
        }
        if let Some(f) = &self.flair_text {
            form.push(("flair_text".into(), f.clone()));
        }
        let req = HttpRequest::post(join(&self.base, &["api", "submit"])).fixed(true).bearer(&tok).form(form);
        match transport.execute(req).await {
            Ok(r) if r.ok() => {
                let v = r.json().unwrap_or(Value::Null);
                let errors = v.pointer("/json/errors").and_then(Value::as_array).is_some_and(|e| !e.is_empty());
                if errors {
                    Outcome::Rejected { reason: format!("Reddit rejected submission: {}", r.snippet()) }
                } else {
                    Outcome::Accepted {
                        provider_id: v.pointer("/json/data/id").and_then(Value::as_str).map(str::to_string),
                    }
                }
            }
            Ok(r) => {
                if r.status == 401 {
                    self.access.clear();
                }
                r.outcome(None)
            }
            Err(o) => o,
        }
    }
}

pub(crate) fn parse(url: &str) -> Result<Box<dyn Notifier>, ParseError> {
    Ok(Box::new(Reddit::from_url(url)?))
}

fn is_link(s: &str) -> bool {
    !s.chars().any(char::is_whitespace)
        && Url::parse(s).is_ok_and(|u| matches!(u.scheme(), "http" | "https") && u.host_str().is_some())
}

#[async_trait]
impl Notifier for Reddit {
    fn service(&self) -> &'static ServiceInfo {
        &INFO
    }

    fn redacted_url(&self) -> String {
        let subs: Vec<String> = self.subreddits.iter().map(|s| enc(s)).collect();
        format!("reddit://{}:{MASK}@{MASK}/{MASK}/{}/?kind={}", enc(&self.user), subs.join("/"), self.kind)
    }

    fn target_hosts(&self) -> Vec<String> {
        vec![display_host(&self.auth_base), display_host(&self.base)]
    }

    async fn send(&self, transport: &Transport, message: &Message) -> Outcome {
        let title = title_text(message);
        let title = if title.is_empty() { APP_ID.to_string() } else { truncate(&title, 300) };
        let body = body_as(message, BodyFormat::Markdown, INFO.max_body_len);
        let kind = match self.kind {
            "auto" if is_link(body.trim()) => "link",
            "auto" => "self",
            k => k,
        };
        let body = if kind == "link" { body.trim().to_string() } else { body };
        let mut out = Vec::with_capacity(self.subreddits.len());
        for sr in &self.subreddits {
            out.push(self.submit(transport, sr, &title, &body, kind).await);
        }
        combine(out)
    }
}
