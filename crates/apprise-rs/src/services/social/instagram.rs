//! Instagram Messaging API. Ported from Apprise `instagram.py`.

use async_trait::async_trait;
use secrecy::SecretString;
use serde_json::json;
use url::Url;

use super::common::{each, targets};
use crate::format::merged;
use crate::services::*;
use crate::transport::HttpRequest;
use crate::url::{join, AppriseUrl};
use crate::{BodyFormat, Message, Transport};

pub(crate) static INFO: ServiceInfo = ServiceInfo {
    id: "instagram",
    name: "Instagram",
    schemas: &["instagram"],
    docs_url: "https://appriseit.com/services/instagram/",
    tier: 2,
    supports_markdown: false,
    supports_html: false,
    max_body_len: Some(1000),
    example: "instagram://{token}/{igsid}",
};

pub(crate) struct Instagram {
    token: SecretString,
    targets: Vec<String>,
    pub(crate) base: Url,
}

impl Instagram {
    pub(crate) fn from_url(url: &str) -> Result<Self, ParseError> {
        let u = AppriseUrl::parse(url)?;
        let mut path = u.path.clone();
        let tok = match u.get("token") {
            Some(t) => {
                if !u.host.is_empty() {
                    path.insert(0, u.host.clone());
                }
                t.to_string()
            }
            None => u.host.clone(),
        };
        let tok = token(Some(&tok), "token", 1..=1024, |c| c.is_ascii_alphanumeric() || c == '_' || c == '-')?;
        let mut ids = Vec::new();
        for t in targets(&u, &path) {
            if t.is_empty() || t.len() > 32 || !t.chars().all(|c| c.is_ascii_digit()) {
                return Err(invalid("target", format!("`{t}` is not a numeric Instagram-scoped ID")));
            }
            ids.push(t);
        }
        if ids.is_empty() {
            return Err(ParseError::Missing("target"));
        }
        let host = if tok.starts_with("EAA") { "https://graph.facebook.com" } else { "https://graph.instagram.com" };
        Ok(Self { token: secret(tok), targets: ids, base: join(&fixed_base(host), &["v26.0"]) })
    }
}

pub(crate) fn parse(url: &str) -> Result<Box<dyn Notifier>, ParseError> {
    Ok(Box::new(Instagram::from_url(url)?))
}

#[async_trait]
impl Notifier for Instagram {
    fn service(&self) -> &'static ServiceInfo {
        &INFO
    }

    fn redacted_url(&self) -> String {
        format!("instagram://{MASK}/{}/", self.targets.join("/"))
    }

    fn target_hosts(&self) -> Vec<String> {
        vec![display_host(&self.base)]
    }

    async fn send(&self, transport: &Transport, message: &Message) -> Outcome {
        let text = merged(message, BodyFormat::Text, INFO.max_body_len);
        let url = join(&self.base, &["me", "messages"]);
        each(&self.targets, |t| {
            let req = HttpRequest::post(url.clone())
                .fixed(true)
                .header("Accept", "application/json")
                .bearer(expose(&self.token))
                .json(json!({ "recipient": { "id": t }, "message": { "text": text } }));
            async move { transport.send(req, |v| json_str(v, "message_id")).await }
        })
        .await
    }
}
