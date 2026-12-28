//! Synology Chat incoming webhook. Ported from Apprise `synology.py`.

use async_trait::async_trait;
use secrecy::SecretString;
use serde_json::json;
use url::Url;

use super::common::{custom_headers, opaque, send_checked};
use crate::format::merged;
use crate::services::*;
use crate::transport::HttpRequest;
use crate::url::{enc, join, AppriseUrl};
use crate::{BodyFormat, Message, Transport};

pub(crate) static INFO: ServiceInfo = ServiceInfo {
    id: "synology",
    name: "Synology Chat",
    schemas: &["synology", "synologys"],
    docs_url: "https://appriseit.com/services/synology_chat/",
    tier: 2,
    supports_markdown: false,
    supports_html: false,
    max_body_len: None,
    example: "synologys://{host}/{token}",
};

pub(crate) struct Synology {
    secure: bool,
    user: Option<String>,
    password: Option<SecretString>,
    token: SecretString,
    file_url: Option<String>,
    headers: Vec<(String, SecretString)>,
    pub(crate) base: Url,
}

impl Synology {
    pub(crate) fn from_url(url: &str) -> Result<Self, ParseError> {
        let u = AppriseUrl::parse(url)?;
        let secure = u.schema == "synologys";
        let mut path = u.path.clone();
        let tok = match u.get("token") {
            Some(t) => t.to_string(),
            None if !path.is_empty() => path.remove(0),
            None => return Err(ParseError::Missing("token")),
        };
        let tok = opaque(Some(&tok), "token", 512)?;
        let file_url = u.get("file_url").map(str::to_string);
        if let Some(f) = &file_url {
            Url::parse(f).map_err(|_| invalid("file_url", "must be a URL"))?;
        }
        Ok(Self {
            secure,
            user: u.user.clone(),
            password: u.password.clone().map(secret),
            token: secret(tok),
            file_url,
            headers: custom_headers(&u)?,
            base: u.base_url(secure, &path)?,
        })
    }
}

pub(crate) fn parse(url: &str) -> Result<Box<dyn Notifier>, ParseError> {
    Ok(Box::new(Synology::from_url(url)?))
}

#[async_trait]
impl Notifier for Synology {
    fn service(&self) -> &'static ServiceInfo {
        &INFO
    }

    fn redacted_url(&self) -> String {
        let schema = if self.secure { "synologys" } else { "synology" };
        let auth = match (&self.user, &self.password) {
            (Some(u), Some(_)) => format!("{}:{MASK}@", enc(u)),
            (Some(u), None) => format!("{}@", enc(u)),
            _ => String::new(),
        };
        let q: Vec<String> = self.headers.iter().map(|(k, _)| format!("+{}={MASK}", enc(k))).collect();
        format!("{schema}://{auth}{}/{MASK}{}/?{}", display_host(&self.base), display_path(&self.base), q.join("&"))
    }

    fn target_hosts(&self) -> Vec<String> {
        vec![display_host(&self.base)]
    }

    async fn send(&self, transport: &Transport, message: &Message) -> Outcome {
        let mut payload = json!({ "text": merged(message, BodyFormat::Text, None) });
        if let Some(f) = &self.file_url {
            payload["file_url"] = json!(f);
        }
        let tok = expose(&self.token);
        let mut url = join(&self.base, &["webapi", "entry.cgi"]);
        url.query_pairs_mut()
            .append_pair("api", "SYNO.Chat.External")
            .append_pair("method", "incoming")
            .append_pair("version", "2")
            .append_pair("token", tok);
        let mut req = HttpRequest::post(url)
            .header("Accept", "*/*")
            .secret(tok)
            .form(vec![("payload".into(), payload.to_string())]);
        for (k, v) in &self.headers {
            req = req.header(k, expose(v)).secret(expose(v));
        }
        if let Some(u) = &self.user {
            req = req.basic(u, self.password.as_ref().map(expose));
        }
        send_checked(transport, req, |r| match r.json() {
            Some(v) if v.get("success") == Some(&json!(false)) => Err(()),
            _ => Ok(None),
        })
        .await
    }
}
