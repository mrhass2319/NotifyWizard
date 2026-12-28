//! Apprise API server (self-hosted). Ported from Apprise `apprise_api.py`.

use async_trait::async_trait;
use secrecy::SecretString;
use serde_json::json;
use url::Url;

use super::common::*;
use crate::format::title_text;
use crate::services::*;
use crate::transport::HttpRequest;
use crate::url::{enc, join, AppriseUrl};
use crate::{BodyFormat, Message, Transport};

pub(crate) static INFO: ServiceInfo = ServiceInfo {
    id: "apprise_api",
    name: "Apprise API",
    schemas: &["apprise", "apprises"],
    docs_url: "https://github.com/caronc/apprise/wiki/Notify_apprise_api",
    tier: 2,
    supports_markdown: true,
    supports_html: true,
    max_body_len: None,
    example: "apprises://{host}/{token}",
};

pub(crate) struct AppriseApi {
    token: SecretString,
    json: bool,
    v1: bool,
    tags: Vec<String>,
    headers: Vec<(String, String)>,
    user: Option<String>,
    password: Option<SecretString>,
    secure: bool,
    pub(crate) base: Url,
}

impl AppriseApi {
    pub(crate) fn from_url(url: &str) -> Result<Self, ParseError> {
        let mut u = AppriseUrl::parse(url)?;
        let secure = u.schema == "apprises";
        let tok = match u.get_any(&["token", "to"]).map(str::to_string) {
            Some(t) => t,
            None => u.path.pop().ok_or(ParseError::Missing("token"))?,
        };
        let tok = token(Some(&tok), "token", 1..=128, alnum_dash)?;
        let json = match u.get("method").map(str::to_ascii_lowercase).as_deref() {
            None | Some("form") => false,
            Some("json") => true,
            Some(_) => return Err(invalid("method", "expected form|json")),
        };
        let v1 = match u.get_any(&["version", "v"]) {
            None | Some("2") => false,
            Some("1") => true,
            Some(_) => return Err(invalid("version", "expected 1|2")),
        };
        let tags = u.get("tags").map(crate::url::split_list).unwrap_or_default();
        if tags.iter().any(|t| t.chars().any(|c| c.is_control())) {
            return Err(invalid("tags", "invalid tag"));
        }
        Ok(Self {
            token: secret(tok),
            json,
            v1,
            tags,
            headers: headers(&u.headers)?,
            user: u.user.clone(),
            password: u.password.as_deref().map(secret),
            secure,
            base: u.base_url(secure, &u.path)?,
        })
    }
}

pub(crate) fn parse(url: &str) -> Result<Box<dyn Notifier>, ParseError> {
    Ok(Box::new(AppriseApi::from_url(url)?))
}

#[async_trait]
impl Notifier for AppriseApi {
    fn service(&self) -> &'static ServiceInfo {
        &INFO
    }

    fn redacted_url(&self) -> String {
        let schema = if self.secure { "apprises" } else { "apprise" };
        let auth = match (&self.user, &self.password) {
            (Some(u), Some(_)) => format!("{}:{MASK}@", enc(u)),
            (Some(u), None) => format!("{}@", enc(u)),
            (None, Some(_)) => format!(":{MASK}@"),
            (None, None) => String::new(),
        };
        let mut q = vec![
            format!("method={}", if self.json { "json" } else { "form" }),
            format!("version={}", if self.v1 { "1" } else { "2" }),
        ];
        if !self.tags.is_empty() {
            q.push(format!("tags={}", enc(&self.tags.join(","))));
        }
        q.extend(self.headers.iter().map(|(k, _)| format!("+{}={MASK}", enc(k))));
        let path = display_path(&self.base);
        format!("{schema}://{auth}{}{path}/{MASK}/?{}", display_host(&self.base), q.join("&"))
    }

    fn target_hosts(&self) -> Vec<String> {
        vec![display_host(&self.base)]
    }

    async fn send(&self, transport: &Transport, message: &Message) -> Outcome {
        let tok = expose(&self.token);
        let url = if self.v1 { join(&self.base, &["notify", tok]) } else { join(&self.base, &["notify"]) };
        let format = match message.format {
            BodyFormat::Text => "text",
            BodyFormat::Markdown => "markdown",
            BodyFormat::Html => "html",
        };
        let mut req = HttpRequest::post(url).secret(tok);
        for (k, v) in &self.headers {
            req = req.header(k, v.clone()).secret(v);
        }
        if !self.v1 {
            req = req.header("X-Apprise-Config-ID", tok);
        }
        req = req
            .header("Accept", "application/json")
            .header("X-Apprise-ID", uuid::Uuid::new_v4().simple().to_string())
            .header("X-Apprise-Recursion-Count", "1");
        req = if self.json {
            let mut p = json!({
                "title": title_text(message),
                "body": message.body,
                "type": type_str(message.notify_type),
                "format": format,
            });
            if !self.tags.is_empty() {
                p["tag"] = json!(self.tags);
            }
            req.json(p)
        } else {
            let mut f = vec![
                ("title".to_string(), title_text(message)),
                ("body".into(), message.body.clone()),
                ("type".into(), type_str(message.notify_type).into()),
                ("format".into(), format.into()),
            ];
            f.extend(self.tags.iter().map(|t| ("tag".to_string(), t.clone())));
            req.form(f)
        };
        if let Some(user) = &self.user {
            req = req.basic(user, self.password.as_ref().map(expose));
        } else if let Some(p) = &self.password {
            req = req.basic("", Some(expose(p)));
        }
        transport.send(req, |_| None).await
    }
}
