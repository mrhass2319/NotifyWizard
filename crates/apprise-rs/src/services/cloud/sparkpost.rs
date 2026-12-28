//! SparkPost transmissions API. Ported from Apprise `sparkpost.py`.

use async_trait::async_trait;
use secrecy::SecretString;
use serde_json::{json, Map, Value};
use url::Url;

use super::common::*;
use crate::format::title_text;
use crate::services::*;
use crate::transport::HttpRequest;
use crate::url::AppriseUrl;
use crate::{Message, Transport};

pub(crate) static INFO: ServiceInfo = ServiceInfo {
    id: "sparkpost",
    name: "SparkPost",
    schemas: &["sparkpost"],
    docs_url: "https://appriseit.com/services/sparkpost/",
    tier: 2,
    supports_markdown: true,
    supports_html: true,
    max_body_len: None,
    example: "sparkpost://{user}@{domain}/{apikey}/{to_email}",
};

const BATCH: usize = 2000;

pub(crate) struct SparkPost {
    apikey: SecretString,
    p: DomainKeyUrl,
    eu: bool,
    html: bool,
    pub(crate) base: Url,
}

pub(crate) fn parse(url: &str) -> Result<Box<dyn Notifier>, ParseError> {
    from_url(url).map(|n| Box::new(n) as Box<dyn Notifier>)
}

pub(crate) fn from_url(url: &str) -> Result<SparkPost, ParseError> {
    let u = AppriseUrl::parse(url)?;
    let mut p = parse_domain_key(&u, false)?;
    let eu = region_eu(&u)?;
    let api = if eu {
        "https://api.eu.sparkpost.com/api/v1/transmissions/"
    } else {
        "https://api.sparkpost.com/api/v1/transmissions/"
    };
    let apikey = secret(std::mem::take(&mut p.apikey));
    Ok(SparkPost { apikey, p, eu, html: wants_html(&u)?, base: fixed_base(api) })
}

fn address(a: &Addr, header_to: Option<&str>) -> Value {
    let mut addr = json!({"email": a.email});
    if let Some(n) = &a.name {
        addr["name"] = json!(n);
    }
    if let Some(h) = header_to {
        addr["header_to"] = json!(h);
    }
    json!({"address": addr})
}

#[async_trait]
impl Notifier for SparkPost {
    fn service(&self) -> &'static ServiceInfo {
        &INFO
    }

    fn redacted_url(&self) -> String {
        let mut extra = vec![("region", if self.eu { "eu" } else { "us" }.to_string())];
        if !self.html {
            extra.push(("format", "text".into()));
        }
        redacted_domain_key("sparkpost", &self.p, &extra)
    }

    fn target_hosts(&self) -> Vec<String> {
        vec![display_host(&self.base)]
    }

    async fn send(&self, transport: &Transport, message: &Message) -> Outcome {
        let c = Content::new(message, self.html, ".");
        let mut subs: Map<String, Value> = self.p.tokens.iter().map(|(k, v)| (k.clone(), json!(v))).collect();
        for (k, v) in [
            ("app_body", c.body().to_string()),
            ("app_title", title_text(message)),
            ("app_type", type_str(message.notify_type).to_string()),
            ("app_id", APP_ID.to_string()),
            ("app_desc", APP_ID.to_string()),
            ("app_color", color(message.notify_type).to_string()),
            ("app_color_hex", color(message.notify_type).to_string()),
            ("app_url", String::new()),
        ] {
            subs.insert(k.into(), json!(v));
        }
        let from_name = self.p.from.name.clone().unwrap_or_else(|| APP_ID.to_string());
        let fixed = is_host(&self.base, "api.sparkpost.com") || is_host(&self.base, "api.eu.sparkpost.com");
        let mut outs = Vec::new();
        for chunk in batches(&self.p.rcpt.to, self.p.batch, BATCH) {
            let t: Vec<&str> = chunk.iter().map(|a| a.email.as_str()).collect();
            let first = t.first().copied();
            let mut content = json!({
                "from": {"name": from_name, "email": self.p.from.email},
                "subject": c.subject,
                "reply_to": self.p.from.formatted(),
            });
            content[if c.is_html { "html" } else { "text" }] = json!(c.body());
            let mut recipients: Vec<Value> = chunk.iter().map(|a| address(a, None)).collect();
            let mut headers: Map<String, Value> = self.p.headers.iter().map(|(k, v)| (k.clone(), json!(v))).collect();
            let cc = self.p.rcpt.cc_for(&t);
            if !cc.is_empty() {
                recipients.extend(cc.iter().map(|a| address(a, first)));
                headers.insert("CC".into(), json!(cc.iter().map(|a| a.email.as_str()).collect::<Vec<_>>().join(",")));
            }
            for a in self.p.rcpt.bcc_for(&t) {
                recipients.push(address(&Addr { name: None, email: a.email.clone() }, first));
            }
            if !headers.is_empty() {
                content["headers"] = Value::Object(headers);
            }
            let p = json!({
                "options": {"open_tracking": false, "click_tracking": false},
                "content": content,
                "recipients": recipients,
                "substitution_data": subs,
            });
            let req = HttpRequest::post(self.base.clone())
                .fixed(fixed)
                .header("Authorization", expose(&self.apikey))
                .header("Accept", "application/json")
                .secret(expose(&self.apikey))
                .json(p);
            outs.push(
                send_ok(transport, req, &[200], |v| {
                    v.pointer("/results/id").and_then(|x| x.as_str()).map(str::to_string)
                })
                .await,
            );
        }
        combine(outs)
    }
}
