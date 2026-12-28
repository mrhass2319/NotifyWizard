//! Kudosity / Burst SMS. Ported from Apprise `burstsms.py`.

use async_trait::async_trait;
use secrecy::SecretString;
use url::Url;

use super::common::{choice, chunks, label, num, path_and_to, phones, sms_body};
use crate::services::*;
use crate::transport::HttpRequest;
use crate::url::{enc, AppriseUrl};
use crate::{Message, Transport};

pub(crate) static INFO: ServiceInfo = ServiceInfo {
    id: "burstsms",
    name: "Kudosity",
    schemas: &["burstsms", "kudosity"],
    docs_url: "https://appriseit.com/services/burstsms/",
    tier: 2,
    supports_markdown: false,
    supports_html: false,
    max_body_len: Some(160),
    example: "burstsms://{apikey}:{secret}@{sender_id}/{phone}",
};

const API: &str = "https://api.transmitsms.com/send-sms.json";
const COUNTRIES: &[&str] = &["au", "nz", "gb", "us"];
const BATCH: usize = 500;

pub(crate) struct BurstSms {
    apikey: String,
    secret: SecretString,
    source: String,
    country: &'static str,
    validity: u32,
    batch: bool,
    targets: Vec<String>,
    pub(crate) base: Url,
}

fn alnum(v: Option<&str>, field: &'static str) -> Result<String, ParseError> {
    token(v, field, 1..=128, |c| c.is_ascii_alphanumeric())
}

impl BurstSms {
    pub(crate) fn from_url(url: &str) -> Result<Self, ParseError> {
        let u = AppriseUrl::parse(url)?;
        let apikey = alnum(u.get("key").or(u.user.as_deref()), "apikey")?;
        let secret_ = alnum(u.get("secret").or(u.password.as_deref()), "secret")?;
        let source = u.get_any(&["source", "from"]).map(str::to_string).unwrap_or_else(|| u.host.clone());
        let source = label(&source, "sender_id", 32)?;
        let targets = phones(path_and_to(&u))?;
        if targets.is_empty() {
            return Err(ParseError::Missing("targets"));
        }
        Ok(Self {
            apikey,
            secret: secret(secret_),
            source,
            country: choice(u.get("country"), "country", COUNTRIES, "us")?,
            validity: num(&u, &["validity"], "validity")?.unwrap_or(0),
            batch: u.get_bool("batch", false),
            targets,
            base: fixed_base(API),
        })
    }
}

pub(crate) fn parse(url: &str) -> Result<Box<dyn Notifier>, ParseError> {
    Ok(Box::new(BurstSms::from_url(url)?))
}

#[async_trait]
impl Notifier for BurstSms {
    fn service(&self) -> &'static ServiceInfo {
        &INFO
    }

    fn redacted_url(&self) -> String {
        format!(
            "burstsms://{}:{MASK}@{}/{}?country={}&validity={}&batch={}",
            self.apikey,
            enc(&self.source),
            self.targets.join("/"),
            self.country,
            self.validity,
            if self.batch { "yes" } else { "no" }
        )
    }

    fn target_hosts(&self) -> Vec<String> {
        vec![display_host(&self.base)]
    }

    async fn send(&self, transport: &Transport, message: &Message) -> Outcome {
        let body = sms_body(message, INFO.max_body_len);
        let fixed = is_host(&self.base, "api.transmitsms.com");
        let mut outcomes = Vec::new();
        for batch in chunks(&self.targets, self.batch, BATCH) {
            let mut form = vec![
                ("countrycode".to_string(), self.country.to_string()),
                ("message".to_string(), body.clone()),
                ("from".to_string(), self.source.clone()),
                ("to".to_string(), batch.join(",")),
            ];
            if self.validity > 0 {
                form.push(("validity".into(), self.validity.to_string()));
            }
            let req = HttpRequest::post(self.base.clone())
                .header("Accept", "application/json")
                .basic(&self.apikey, Some(expose(&self.secret)))
                .fixed(fixed)
                .form(form);
            outcomes.push(transport.send(req, |v| json_str(v, "message_id")).await);
        }
        combine(outcomes)
    }
}
