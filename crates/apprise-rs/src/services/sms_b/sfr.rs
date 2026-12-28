//! SFR (DMC SMS/voice). Ported from Apprise `sfr.py`.

use async_trait::async_trait;
use secrecy::SecretString;
use serde_json::json;
use url::Url;

use super::common::{form_encoded, send_checked, sms_body, text_arg};
use super::phone;
use crate::services::{combine, display_host, expose, fixed_base, invalid, is_host, secret, token, token_char, MASK};
use crate::transport::HttpRequest;
use crate::url::{enc, AppriseUrl};
use crate::{Message, Notifier, Outcome, ParseError, ServiceInfo, Transport};

pub(crate) static INFO: ServiceInfo = ServiceInfo {
    id: "sfr",
    name: "SFR",
    schemas: &["sfr"],
    docs_url: "https://appriseit.com/services/sfr/",
    tier: 2,
    supports_markdown: false,
    supports_html: false,
    max_body_len: Some(160),
    example: "sfr://{user}:{password}@{space_id}/{phone}",
};

const API: &str = "https://www.dmc.sfr-sh.fr/DmcWS/1.5.8/JsonService/MessagesUnitairesWS/addSingleCall";
const HOST: &str = "www.dmc.sfr-sh.fr";

pub(crate) struct Sfr {
    user: String,
    password: SecretString,
    space_id: String,
    targets: Vec<String>,
    lang: String,
    sender: String,
    media: String,
    timeout: u32,
    voice: String,
    pub(crate) base: Url,
}

impl Sfr {
    pub(crate) fn from_url(url: &str) -> Result<Self, ParseError> {
        let u = AppriseUrl::parse(url)?;
        let user = token(u.user.as_deref(), "user", 1..=128, token_char)?;
        let password = u.password.clone().filter(|p| !p.is_empty()).ok_or(ParseError::Missing("password"))?;
        if password.chars().any(char::is_control) {
            return Err(invalid("password", "contains control characters"));
        }
        let space_id = token(Some(&u.host), "space_id", 1..=128, token_char)?;
        let targets: Vec<String> =
            phone::list(u.path.iter().cloned().chain(u.get_list("to")), 10)?.iter().map(|p| p.full.clone()).collect();
        if targets.is_empty() {
            return Err(ParseError::Missing("targets"));
        }
        let timeout = match u.get("timeout") {
            None => 2880,
            Some(t) => t.trim().parse().map_err(|_| invalid("timeout", "expected a whole number of minutes"))?,
        };
        Ok(Self {
            user,
            password: secret(password),
            space_id,
            targets,
            lang: text_arg(u.get("lang"), "lang", 16)?.unwrap_or_else(|| "fr_FR".into()),
            sender: text_arg(u.get_any(&["sender", "from"]), "sender", 32)?.unwrap_or_default(),
            media: text_arg(u.get("media"), "media", 32)?.unwrap_or_else(|| "SMSUnicode".into()),
            timeout,
            voice: text_arg(u.get("voice"), "voice", 32)?.unwrap_or_else(|| "claire08s".into()),
            base: fixed_base(API),
        })
    }
}

pub(crate) fn parse(url: &str) -> Result<Box<dyn Notifier>, ParseError> {
    Ok(Box::new(Sfr::from_url(url)?))
}

#[async_trait]
impl Notifier for Sfr {
    fn service(&self) -> &'static ServiceInfo {
        &INFO
    }

    fn redacted_url(&self) -> String {
        format!(
            "sfr://{}:{MASK}@{}/{}?lang={}&media={}&timeout={}&voice={}",
            enc(&self.user),
            enc(&self.space_id),
            self.targets.join("/"),
            enc(&self.lang),
            enc(&self.media),
            self.timeout,
            enc(&self.voice)
        )
    }

    fn target_hosts(&self) -> Vec<String> {
        vec![display_host(&self.base)]
    }

    async fn send(&self, transport: &Transport, message: &Message) -> Outcome {
        let body = sms_body(message, INFO.max_body_len);
        let pw = expose(&self.password);
        let auth = json!({
            "serviceId": self.user,
            "servicePassword": pw,
            "spaceId": self.space_id,
            "lang": self.lang,
        })
        .to_string();
        let json_pw = serde_json::to_string(pw).unwrap_or_default();
        let json_pw = json_pw.trim_matches('"').to_string();
        let mut outcomes = Vec::new();
        for target in &self.targets {
            let unit = json!({
                "media": self.media,
                "textMsg": body,
                "to": target,
                "from": self.sender,
                "timeout": self.timeout,
                "ttsVoice": self.voice,
            })
            .to_string();
            let mut url = self.base.clone();
            // The DMC API only accepts credentials as query parameters.
            url.query_pairs_mut().append_pair("authenticate", &auth).append_pair("messageUnitaire", &unit);
            let req = HttpRequest::post(url)
                .secret(pw)
                .secret(&json_pw)
                .secret(&form_encoded(pw))
                .secret(&form_encoded(&json_pw))
                .fixed(is_host(&self.base, HOST));
            outcomes.push(
                send_checked(transport, req, &[200, 204], |v| {
                    if v.get("success").and_then(|s| s.as_bool()) == Some(true) {
                        Ok(None)
                    } else {
                        Err("SFR reported failure".into())
                    }
                })
                .await,
            );
        }
        combine(outcomes)
    }
}
