//! Exotel. Ported from Apprise `exotel.py`.

use async_trait::async_trait;
use secrecy::SecretString;
use url::Url;

use super::common::{choice, chunks, key, path_and_to, phone_min, sms_body};
use crate::services::*;
use crate::transport::HttpRequest;
use crate::url::{enc, join, AppriseUrl};
use crate::{Message, Transport};

pub(crate) static INFO: ServiceInfo = ServiceInfo {
    id: "exotel",
    name: "Exotel",
    schemas: &["exotel"],
    docs_url: "https://appriseit.com/services/exotel/",
    tier: 2,
    supports_markdown: false,
    supports_html: false,
    max_body_len: Some(2000),
    example: "exotel://{sid}:{token}@{from_phone}/{phone}",
};

const REGIONS: &[&str] = &["us", "in"];
const BATCH: usize = 100;

pub(crate) struct Exotel {
    sid: String,
    token: SecretString,
    apikey: String,
    source: String,
    region: &'static str,
    unicode: bool,
    batch: bool,
    priority: &'static str,
    targets: Vec<String>,
    pub(crate) base: Url,
}

/// Phone number (9+ digits), 6-digit short code or alphanumeric sender id.
fn source(v: &str) -> Result<String, ParseError> {
    if let Ok(p) = phone_min(v, 9) {
        return Ok(p);
    }
    let ok = (3..=16).contains(&v.len())
        && v.chars().next().is_some_and(|c| c.is_ascii_alphanumeric())
        && v.chars().all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-')
        && (!v.chars().all(|c| c.is_ascii_digit()) || v.len() == 6);
    if ok {
        Ok(v.to_string())
    } else {
        Err(invalid("from", "expected a phone number or sender id"))
    }
}

fn region_host(region: &str) -> &'static str {
    if region == "in" {
        "api.in.exotel.com"
    } else {
        "api.exotel.com"
    }
}

impl Exotel {
    pub(crate) fn from_url(url: &str) -> Result<Self, ParseError> {
        let u = AppriseUrl::parse(url)?;
        let sid = token(u.get("sid").or(u.user.as_deref()), "sid", 1..=128, alnum_dash)?;
        let tok = key(u.get("token").or(u.password.as_deref()), "token")?;
        let apikey = key(u.get_any(&["apikey", "key"]).or(Some(&sid)), "apikey")?;
        let src = u.get_any(&["source", "from"]).map(str::to_string).unwrap_or_else(|| u.host.clone());
        let source = source(src.trim())?;
        let priority = match u.get("priority").map(|p| p.trim().to_ascii_lowercase()) {
            None => "normal",
            Some(p) if p == "+" || (!p.is_empty() && "high".starts_with(&p)) => "high",
            Some(p) if !p.is_empty() && "normal".starts_with(&p) => "normal",
            Some(_) => return Err(invalid("priority", "expected normal|high")),
        };
        let region = choice(u.get("region"), "region", REGIONS, "us")?;
        let mut targets = path_and_to(&u).iter().map(|t| phone_min(t, 9)).collect::<Result<Vec<_>, _>>()?;
        if targets.is_empty() {
            targets.push(source.clone());
        }
        let base = fixed_base(&format!("https://{}/v1/Accounts", region_host(region)));
        Ok(Self {
            sid,
            token: secret(tok),
            apikey,
            source,
            region,
            unicode: u.get_bool("unicode", true),
            batch: u.get_bool("batch", false),
            priority,
            targets,
            base,
        })
    }
}

pub(crate) fn parse(url: &str) -> Result<Box<dyn Notifier>, ParseError> {
    Ok(Box::new(Exotel::from_url(url)?))
}

#[async_trait]
impl Notifier for Exotel {
    fn service(&self) -> &'static ServiceInfo {
        &INFO
    }

    fn redacted_url(&self) -> String {
        format!(
            "exotel://{}:{MASK}@{}/{}?region={}&priority={}&unicode={}&batch={}",
            self.sid,
            enc(&self.source),
            self.targets.join("/"),
            self.region,
            self.priority,
            if self.unicode { "yes" } else { "no" },
            if self.batch { "yes" } else { "no" }
        )
    }

    fn target_hosts(&self) -> Vec<String> {
        vec![display_host(&self.base)]
    }

    async fn send(&self, transport: &Transport, message: &Message) -> Outcome {
        let body = sms_body(message, INFO.max_body_len);
        let url = join(&self.base, &[&self.sid, "Sms", "send"]);
        let fixed = is_host(&self.base, region_host(self.region));
        let mut outcomes = Vec::new();
        for batch in chunks(&self.targets, self.batch, BATCH) {
            let mut form = vec![
                ("From".to_string(), self.source.clone()),
                ("Body".to_string(), body.clone()),
                ("EncodingType".to_string(), if self.unicode { "unicode" } else { "plain" }.to_string()),
                ("Priority".to_string(), self.priority.to_string()),
            ];
            form.extend(batch.iter().map(|t| ("To".to_string(), t.clone())));
            let req = HttpRequest::post(url.clone())
                .basic(&self.apikey, Some(expose(&self.token)))
                .secret(&self.apikey)
                .fixed(fixed)
                .form(form);
            outcomes.push(transport.send(req, |_| None).await);
        }
        combine(outcomes)
    }
}
