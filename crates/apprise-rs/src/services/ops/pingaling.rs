//! pingaling. Ported from Apprise `pingaling.py`.

use async_trait::async_trait;
use secrecy::SecretString;
use serde_json::json;
use url::Url;

use super::super::*;
use crate::format::{body_as, title_text, truncate};
use crate::transport::HttpRequest;
use crate::url::{join, AppriseUrl};
use crate::{BodyFormat, Message, NotifyType, Transport};

pub(crate) static INFO: ServiceInfo = ServiceInfo {
    id: "pingaling",
    name: "pingaling",
    schemas: &["pingaling"],
    docs_url: "https://appriseit.com/services/pingaling/",
    tier: 2,
    supports_markdown: false,
    supports_html: false,
    max_body_len: Some(400),
    example: "pingaling://{host}/{token}",
};

pub(crate) struct Pingaling {
    token: SecretString,
    pub(crate) base: Url,
}

impl Pingaling {
    pub(crate) fn from_url(url: &str) -> Result<Self, ParseError> {
        let u = AppriseUrl::parse(url)?;
        let tok = match u.get("token") {
            Some(t) => Some(t.to_string()),
            None => {
                let mut entries = u.path.clone();
                if entries.len() == 2 && entries[0] == "in" {
                    entries.remove(0);
                }
                if entries.len() == 1 {
                    entries.pop()
                } else {
                    None
                }
            }
        };
        let tok = token(tok.as_deref(), "token", 24..=24, |c| c.is_ascii_alphanumeric())?;
        Ok(Self { token: secret(tok), base: u.base_url(true, &[])? })
    }
}

pub(crate) fn parse(url: &str) -> Result<Box<dyn Notifier>, ParseError> {
    Ok(Box::new(Pingaling::from_url(url)?))
}

#[async_trait]
impl Notifier for Pingaling {
    fn service(&self) -> &'static ServiceInfo {
        &INFO
    }

    fn redacted_url(&self) -> String {
        format!("pingaling://{}/{MASK}", display_host(&self.base))
    }

    fn target_hosts(&self) -> Vec<String> {
        vec![display_host(&self.base)]
    }

    async fn send(&self, transport: &Transport, message: &Message) -> Outcome {
        let mut payload = json!({ "message": body_as(message, BodyFormat::Text, INFO.max_body_len) });
        let title = truncate(&title_text(message), 80);
        if !title.is_empty() {
            payload["title"] = json!(title);
        }
        if message.notify_type != NotifyType::Info {
            payload["type"] = json!(type_str(message.notify_type));
        }
        let tok = expose(&self.token);
        let req = HttpRequest::post(join(&self.base, &["in", tok])).json(payload).secret(tok);
        transport.send(req, |_| None).await
    }
}
