//! KakaoTalk (memo / friends message API). Ported from Apprise `kakaotalk.py`.
//!
//! The access token is obtained from the configured refresh token and cached
//! in memory; a rotated refresh token returned by Kakao is kept in memory too.

use std::sync::Mutex;
use std::time::Duration;

use async_trait::async_trait;
use secrecy::SecretString;
use serde_json::json;
use url::Url;

use super::common::{each, TokenCache};
use crate::format::merged;
use crate::services::*;
use crate::transport::HttpRequest;
use crate::url::{enc, join, AppriseUrl};
use crate::{BodyFormat, Message, Transport};

pub(crate) static INFO: ServiceInfo = ServiceInfo {
    id: "kakaotalk",
    name: "KakaoTalk",
    schemas: &["kakaotalk", "kakao"],
    docs_url: "https://appriseit.com/services/kakaotalk/",
    tier: 2,
    supports_markdown: false,
    supports_html: false,
    max_body_len: Some(200),
    example: "kakaotalk://{client_id}/{refresh_token}",
};

const AUTH: &str = "https://kauth.kakao.com/";
const API: &str = "https://kapi.kakao.com/";
const DEFAULT_LINK: &str = "https://developers.kakao.com";
const ME: &str = "me";

pub(crate) struct KakaoTalk {
    client_id: SecretString,
    client_secret: Option<SecretString>,
    refresh_token: Mutex<SecretString>,
    link: Option<String>,
    targets: Vec<String>,
    access: TokenCache,
    pub(crate) auth_base: Url,
    pub(crate) base: Url,
}

impl KakaoTalk {
    pub(crate) fn from_url(url: &str) -> Result<Self, ParseError> {
        let u = AppriseUrl::parse(url)?;
        let client_id = token(Some(&u.host), "client_id", 1..=128, |c| c.is_ascii_alphanumeric())?;
        let client_secret = u
            .get("secret")
            .or(u.user.as_deref())
            .map(|s| token(Some(s), "client_secret", 1..=128, |c| c.is_ascii_alphanumeric()))
            .transpose()?;
        let mut path = u.path.clone();
        if path.is_empty() {
            return Err(ParseError::Missing("refresh_token"));
        }
        let refresh = token(Some(&path.remove(0)), "refresh_token", 1..=512, alnum_dash)?;
        let mut targets = Vec::new();
        for t in path.into_iter().chain(u.get_list("to")) {
            if t.eq_ignore_ascii_case(ME) {
                targets.push(ME.to_string());
            } else {
                targets.push(token(Some(&t), "target", 1..=128, alnum_dash)?);
            }
        }
        let link = u.get("link").map(str::trim).map(str::to_string);
        if let Some(l) = &link {
            Url::parse(l).map_err(|_| invalid("link", "must be a URL"))?;
        }
        Ok(Self {
            client_id: secret(client_id),
            client_secret: client_secret.map(secret),
            refresh_token: Mutex::new(secret(refresh)),
            link,
            targets,
            access: TokenCache::default(),
            auth_base: fixed_base(AUTH),
            base: fixed_base(API),
        })
    }

    fn refresh(&self) -> String {
        self.refresh_token.lock().map(|r| expose(&r).to_string()).unwrap_or_default()
    }

    async fn login(&self, transport: &Transport) -> Result<String, Outcome> {
        let refresh = self.refresh();
        let mut form = vec![
            ("grant_type".to_string(), "refresh_token".to_string()),
            ("client_id".to_string(), expose(&self.client_id).to_string()),
            ("refresh_token".to_string(), refresh.clone()),
        ];
        let mut req = HttpRequest::post(join(&self.auth_base, &["oauth", "token"]))
            .header("Accept", "application/json")
            .fixed(is_host(&self.auth_base, "kauth.kakao.com"))
            .secret(expose(&self.client_id))
            .secret(&refresh);
        if let Some(s) = &self.client_secret {
            form.push(("client_secret".into(), expose(s).to_string()));
            req = req.secret(expose(s));
        }
        let resp = transport.execute(req.form(form)).await?;
        if !resp.ok() {
            return Err(match resp.outcome(None) {
                Outcome::Rejected { reason } => Outcome::Rejected { reason: format!("token refresh failed: {reason}") },
                o => o,
            });
        }
        let v = resp.json().unwrap_or_default();
        let tok = v
            .get("access_token")
            .and_then(|t| t.as_str())
            .ok_or_else(|| Outcome::Rejected { reason: "token refresh returned no access_token".into() })?;
        let ttl = v.get("expires_in").and_then(serde_json::Value::as_u64).unwrap_or(43200).saturating_sub(60).max(60);
        self.access.set(tok, Duration::from_secs(ttl));
        if let Some(r) = v.get("refresh_token").and_then(|t| t.as_str()).filter(|r| r.chars().all(alnum_dash)) {
            if let Ok(mut g) = self.refresh_token.lock() {
                *g = secret(r);
            }
        }
        Ok(tok.to_string())
    }
}

pub(crate) fn parse(url: &str) -> Result<Box<dyn Notifier>, ParseError> {
    Ok(Box::new(KakaoTalk::from_url(url)?))
}

#[async_trait]
impl Notifier for KakaoTalk {
    fn service(&self) -> &'static ServiceInfo {
        &INFO
    }

    fn redacted_url(&self) -> String {
        let sec = if self.client_secret.is_some() { format!("{MASK}@") } else { String::new() };
        let t: Vec<String> = self.targets.iter().map(|t| enc(t)).collect();
        format!("kakaotalk://{sec}{MASK}/{MASK}/{}", t.join("/"))
    }

    fn target_hosts(&self) -> Vec<String> {
        vec![display_host(&self.auth_base), display_host(&self.base)]
    }

    async fn send(&self, transport: &Transport, message: &Message) -> Outcome {
        let access = match self.access.get() {
            Some(t) => t,
            None => match self.login(transport).await {
                Ok(t) => t,
                Err(o) => return o,
            },
        };
        let link = self.link.as_deref().unwrap_or(DEFAULT_LINK);
        let template = json!({
            "object_type": "text",
            "text": merged(message, BodyFormat::Text, INFO.max_body_len),
            "link": { "web_url": link, "mobile_web_url": link },
        })
        .to_string();
        let me = vec![ME.to_string()];
        let targets = if self.targets.is_empty() { &me } else { &self.targets };
        let out = each(targets, |t| {
            let mut form = vec![("template_object".to_string(), template.clone())];
            let url = if t == ME {
                join(&self.base, &["v2", "api", "talk", "memo", "default", "send"])
            } else {
                form.push(("receiver_uuids".into(), json!([t]).to_string()));
                join(&self.base, &["v1", "api", "talk", "friends", "message", "default", "send"])
            };
            let req = HttpRequest::post(url)
                .header("Accept", "application/json")
                .bearer(&access)
                .fixed(is_host(&self.base, "kapi.kakao.com"))
                .form(form);
            async move { transport.send(req, |_| None).await }
        })
        .await;
        if matches!(&out, Outcome::Rejected { reason } if reason.contains("401")) {
            self.access.clear();
        }
        out
    }
}
