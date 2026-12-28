//! Threema Gateway. Ported from Apprise `threema.py`.

use async_trait::async_trait;
use secrecy::SecretString;
use url::Url;

use super::common::{each, is_email, opaque, phone, targets};
use crate::format::merged;
use crate::services::*;
use crate::transport::HttpRequest;
use crate::url::{enc, AppriseUrl};
use crate::{BodyFormat, Message, Transport};

pub(crate) static INFO: ServiceInfo = ServiceInfo {
    id: "threema",
    name: "Threema Gateway",
    schemas: &["threema"],
    docs_url: "https://appriseit.com/services/threema/",
    tier: 2,
    supports_markdown: false,
    supports_html: false,
    max_body_len: Some(3500),
    example: "threema://{gateway_id}@{secret}/{target}",
};

const API: &str = "https://msgapi.threema.ch/send_simple";

pub(crate) struct Threema {
    gateway_id: String,
    secret: SecretString,
    /// (recipient key, value): `to` (Threema ID), `email` or `phone`.
    targets: Vec<(&'static str, String)>,
    pub(crate) base: Url,
}

impl Threema {
    pub(crate) fn from_url(url: &str) -> Result<Self, ParseError> {
        let u = AppriseUrl::parse(url)?;
        let gw = u.get_any(&["from", "gwid"]).or(u.user.as_deref());
        let gateway_id = token(gw, "gateway_id", 8..=8, |c| c.is_ascii_alphanumeric() || c == '*')?;
        let sec = opaque(u.get("secret").or(Some(&u.host)), "secret", 128)?;
        let mut list = Vec::new();
        for t in targets(&u, &u.path) {
            if t.chars().count() == 8 && t.chars().all(|c| c.is_ascii_alphanumeric() || c == '*') {
                list.push(("to", t.to_ascii_uppercase()));
            } else if is_email(&t) {
                list.push(("email", t));
            } else if let Some(p) = phone(&t) {
                list.push(("phone", p));
            } else {
                return Err(invalid("target", format!("`{t}` is not a Threema ID, email or phone number")));
            }
        }
        if list.is_empty() {
            return Err(ParseError::Missing("targets"));
        }
        Ok(Self { gateway_id, secret: secret(sec), targets: list, base: fixed_base(API) })
    }
}

pub(crate) fn parse(url: &str) -> Result<Box<dyn Notifier>, ParseError> {
    Ok(Box::new(Threema::from_url(url)?))
}

#[async_trait]
impl Notifier for Threema {
    fn service(&self) -> &'static ServiceInfo {
        &INFO
    }

    fn redacted_url(&self) -> String {
        let t: Vec<String> = self.targets.iter().map(|(_, v)| enc(v)).collect();
        format!("threema://{}@{MASK}/{}", enc(&self.gateway_id), t.join("/"))
    }

    fn target_hosts(&self) -> Vec<String> {
        vec![display_host(&self.base)]
    }

    async fn send(&self, transport: &Transport, message: &Message) -> Outcome {
        let text = merged(message, BodyFormat::Text, INFO.max_body_len);
        each(&self.targets, |(key, value)| {
            let form = vec![
                ("secret".to_string(), expose(&self.secret).to_string()),
                ("from".to_string(), self.gateway_id.clone()),
                ("text".to_string(), text.clone()),
                ((*key).to_string(), value.clone()),
            ];
            let req = HttpRequest::post(self.base.clone())
                .form(form)
                .fixed(is_host(&self.base, "msgapi.threema.ch"))
                .secret(expose(&self.secret));
            async move { transport.send(req, |_| None).await }
        })
        .await
    }
}
