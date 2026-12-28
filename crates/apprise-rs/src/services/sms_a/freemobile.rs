//! Free Mobile (France). Ported from Apprise `freemobile.py`.

use async_trait::async_trait;
use secrecy::SecretString;
use serde_json::json;
use url::Url;

use super::common::{key, sms_body};
use crate::services::*;
use crate::transport::HttpRequest;
use crate::url::{enc, AppriseUrl};
use crate::{Message, Transport};

pub(crate) static INFO: ServiceInfo = ServiceInfo {
    id: "freemobile",
    name: "Free-Mobile",
    schemas: &["freemobile"],
    docs_url: "https://appriseit.com/services/freemobile/",
    tier: 2,
    supports_markdown: false,
    supports_html: false,
    max_body_len: Some(160),
    example: "freemobile://{user}@{password}",
};

const API: &str = "https://smsapi.free-mobile.fr/sendmsg";

pub(crate) struct FreeMobile {
    user: String,
    password: SecretString,
    pub(crate) base: Url,
}

impl FreeMobile {
    pub(crate) fn from_url(url: &str) -> Result<Self, ParseError> {
        let u = AppriseUrl::parse(url)?;
        let user = key(u.user.as_deref(), "user")?;
        let password = key(u.password.as_deref().or(Some(&u.host)), "password")?;
        Ok(Self { user, password: secret(password), base: fixed_base(API) })
    }
}

pub(crate) fn parse(url: &str) -> Result<Box<dyn Notifier>, ParseError> {
    Ok(Box::new(FreeMobile::from_url(url)?))
}

#[async_trait]
impl Notifier for FreeMobile {
    fn service(&self) -> &'static ServiceInfo {
        &INFO
    }

    fn redacted_url(&self) -> String {
        format!("freemobile://{}@{MASK}", enc(&self.user))
    }

    fn target_hosts(&self) -> Vec<String> {
        vec![display_host(&self.base)]
    }

    async fn send(&self, transport: &Transport, message: &Message) -> Outcome {
        let payload =
            json!({ "user": self.user, "pass": expose(&self.password), "msg": sms_body(message, INFO.max_body_len) });
        let req = HttpRequest::post(self.base.clone())
            .secret(expose(&self.password))
            .fixed(is_host(&self.base, "smsapi.free-mobile.fr"))
            .json(payload);
        transport.send(req, |_| None).await
    }
}
