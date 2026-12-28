//! HumHub REST API posts. Ported from Apprise `humhub.py` (text path; file
//! attachments are not supported by this engine).

use async_trait::async_trait;
use secrecy::SecretString;
use serde_json::json;
use url::Url;

use super::common::opaque;
use crate::format::merged;
use crate::services::*;
use crate::transport::HttpRequest;
use crate::url::{enc, join, AppriseUrl};
use crate::{BodyFormat, Message, Transport};

pub(crate) static INFO: ServiceInfo = ServiceInfo {
    id: "humhub",
    name: "HumHub",
    schemas: &["humhub", "humhubs"],
    docs_url: "https://appriseit.com/services/humhub/",
    tier: 2,
    supports_markdown: false,
    supports_html: false,
    max_body_len: Some(4000),
    example: "humhubs://{token}@{host}/{container_id}",
};

pub(crate) struct HumHub {
    user: SecretString,
    password: Option<SecretString>,
    targets: Vec<String>,
    secure: bool,
    pub(crate) base: Url,
}

impl HumHub {
    pub(crate) fn from_url(url: &str) -> Result<Self, ParseError> {
        let u = AppriseUrl::parse(url)?;
        let secure = u.schema == "humhubs";
        let user = opaque(u.user.as_deref(), "user")?;
        let password = u.password.as_deref().map(|p| opaque(Some(p), "password")).transpose()?;
        let mut targets = Vec::new();
        for t in u.path.iter().cloned().chain(u.get_list("to")) {
            match t.trim().parse::<u64>() {
                Ok(n) if n > 0 => targets.push(n.to_string()),
                _ => return Err(invalid("target", "expected a positive container id")),
            }
        }
        if targets.is_empty() {
            return Err(ParseError::Missing("targets"));
        }
        Ok(Self { user: secret(user), password: password.map(secret), targets, secure, base: u.base_url(secure, &[])? })
    }
}

pub(crate) fn parse(url: &str) -> Result<Box<dyn Notifier>, ParseError> {
    Ok(Box::new(HumHub::from_url(url)?))
}

#[async_trait]
impl Notifier for HumHub {
    fn service(&self) -> &'static ServiceInfo {
        &INFO
    }

    fn redacted_url(&self) -> String {
        let schema = if self.secure { "humhubs" } else { "humhub" };
        let auth = match &self.password {
            Some(_) => format!("{}:{MASK}@", enc(expose(&self.user))),
            None => format!("{MASK}@"),
        };
        format!("{schema}://{auth}{}/{}/", display_host(&self.base), self.targets.join("/"))
    }

    fn target_hosts(&self) -> Vec<String> {
        vec![display_host(&self.base)]
    }

    async fn send(&self, transport: &Transport, message: &Message) -> Outcome {
        let payload = json!({ "data": { "message": merged(message, BodyFormat::Text, INFO.max_body_len) } });
        let mut outcomes = Vec::new();
        for id in &self.targets {
            let req =
                HttpRequest::post(join(&self.base, &["api", "v1", "post", "container", id])).json(payload.clone());
            let req = match &self.password {
                Some(p) => req.basic(expose(&self.user), Some(expose(p))),
                None => req.bearer(expose(&self.user)),
            };
            outcomes.push(transport.send(req, |v| json_str(v, "id")).await);
        }
        combine(outcomes)
    }
}
