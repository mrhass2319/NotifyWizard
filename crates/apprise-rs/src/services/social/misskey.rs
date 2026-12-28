//! Misskey notes. Ported from Apprise `misskey.py`.

use async_trait::async_trait;
use secrecy::SecretString;
use serde_json::json;
use url::Url;

use super::common::{choice, opaque};
use crate::format::merged;
use crate::services::*;
use crate::transport::HttpRequest;
use crate::url::{join, AppriseUrl};
use crate::{BodyFormat, Message, Transport};

pub(crate) static INFO: ServiceInfo = ServiceInfo {
    id: "misskey",
    name: "Misskey",
    schemas: &["misskey", "misskeys"],
    docs_url: "https://appriseit.com/services/misskey/",
    tier: 2,
    supports_markdown: false,
    supports_html: false,
    max_body_len: Some(512),
    example: "misskeys://{token}@{host}",
};

const VISIBILITIES: &[&str] = &["public", "home", "followers", "specified"];

pub(crate) struct Misskey {
    token: SecretString,
    visibility: &'static str,
    secure: bool,
    pub(crate) base: Url,
}

impl Misskey {
    pub(crate) fn from_url(url: &str) -> Result<Self, ParseError> {
        let u = AppriseUrl::parse(url)?;
        let secure = u.schema == "misskeys";
        let tok = u.get("token").or(if u.password.is_none() { u.user.as_deref() } else { None });
        let tok = opaque(tok, "token", 256)?;
        let visibility = match u.get("visibility") {
            Some(v) => choice(v, VISIBILITIES)
                .ok_or_else(|| invalid("visibility", "expected public|home|followers|specified"))?,
            None => "public",
        };
        Ok(Self { token: secret(tok), visibility, secure, base: u.base_url(secure, &[])? })
    }
}

pub(crate) fn parse(url: &str) -> Result<Box<dyn Notifier>, ParseError> {
    Ok(Box::new(Misskey::from_url(url)?))
}

#[async_trait]
impl Notifier for Misskey {
    fn service(&self) -> &'static ServiceInfo {
        &INFO
    }

    fn redacted_url(&self) -> String {
        let schema = if self.secure { "misskeys" } else { "misskey" };
        format!("{schema}://{MASK}@{}/?visibility={}", display_host(&self.base), self.visibility)
    }

    fn target_hosts(&self) -> Vec<String> {
        vec![display_host(&self.base)]
    }

    async fn send(&self, transport: &Transport, message: &Message) -> Outcome {
        let payload = json!({
            "i": expose(&self.token),
            "text": merged(message, BodyFormat::Text, INFO.max_body_len),
            "visibility": self.visibility,
        });
        let req =
            HttpRequest::post(join(&self.base, &["api", "notes", "create"])).secret(expose(&self.token)).json(payload);
        transport.send(req, |v| v.get("createdNote").and_then(|n| json_str(n, "id"))).await
    }
}
