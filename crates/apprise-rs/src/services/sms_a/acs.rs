//! Azure Communication Services (Email). Ported from Apprise `acs.py`.

use async_trait::async_trait;
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use hmac::{Hmac, KeyInit as _, Mac};
use secrecy::SecretString;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use url::Url;

use super::common::{email, emails};
use crate::format::{body_as, title_text};
use crate::services::*;
use crate::transport::HttpRequest;
use crate::url::{base_url, enc, validate_hostname, AppriseUrl};
use crate::{BodyFormat, Message, Transport};

pub(crate) static INFO: ServiceInfo = ServiceInfo {
    id: "acs",
    name: "Azure Communication Services",
    schemas: &["acs"],
    docs_url: "https://appriseit.com/services/acs/",
    tier: 2,
    supports_markdown: false,
    supports_html: true,
    max_body_len: None,
    example: "acs://{user}@{domain}/{access_key}/{endpoint}/{to_email}",
};

const NOTIFY_PATH: &str = "/emails:send?api-version=2023-03-31";

pub(crate) struct Acs {
    from: String,
    key: SecretString,
    endpoint: String,
    targets: Vec<String>,
    cc: Vec<String>,
    bcc: Vec<String>,
    reply_to: Vec<String>,
    pub(crate) base: Url,
}

fn endpoint(v: &str) -> Result<String, ParseError> {
    let v = v.trim();
    let v = v.strip_prefix("https://").or_else(|| v.strip_prefix("http://")).unwrap_or(v).trim_end_matches('/');
    let host = validate_hostname(v).map_err(|_| invalid("endpoint", "not a valid hostname"))?;
    let tld_ok = host.rsplit('.').next().is_some_and(|t| t.len() >= 2 && t.chars().all(|c| c.is_ascii_alphabetic()));
    if !host.contains('.') || !tld_ok {
        return Err(invalid("endpoint", "not a valid hostname"));
    }
    Ok(host)
}

impl Acs {
    pub(crate) fn from_url(url: &str) -> Result<Self, ParseError> {
        let u = AppriseUrl::parse(url)?;
        let from = match (u.get("from"), u.user.as_deref()) {
            (Some(f), _) => email(f)?,
            (None, Some(user)) if !u.host.is_empty() => email(&format!("{user}@{}", u.host))?,
            _ => return Err(ParseError::Missing("from_email")),
        };
        let mut access_key = u.get("key").map(str::to_string);
        let mut ep = u.get("endpoint").map(str::to_string);
        let mut entries: std::collections::VecDeque<String> = u.path.iter().cloned().collect();
        let mut key_parts = Vec::new();
        while access_key.is_none() || ep.is_none() {
            let Some(entry) = entries.pop_front() else { break };
            if entry.contains('.') {
                if ep.is_none() {
                    ep = Some(entry);
                } else {
                    entries.push_front(entry);
                }
                break;
            }
            key_parts.push(entry);
        }
        if access_key.is_none() && !key_parts.is_empty() {
            access_key = Some(key_parts.join("/"));
        }
        let access_key = token(access_key.as_deref(), "access_key", 4..=512, |c| {
            c.is_ascii_alphanumeric() || matches!(c, '+' | '/' | '=')
        })?;
        if B64.decode(&access_key).is_err() {
            return Err(invalid("access_key", "not valid base64"));
        }
        let endpoint = endpoint(ep.as_deref().ok_or(ParseError::Missing("endpoint"))?)?;
        let mut targets = entries.iter().map(|e| email(e)).collect::<Result<Vec<_>, _>>()?;
        targets.extend(emails(u.get("to"))?);
        if targets.is_empty() {
            targets.push(from.clone());
        }
        Ok(Self {
            from,
            key: secret(access_key),
            base: base_url(true, &endpoint, None, &[])?,
            endpoint,
            targets,
            cc: emails(u.get("cc"))?,
            bcc: emails(u.get("bcc"))?,
            reply_to: emails(u.get("reply"))?,
        })
    }

    fn sign(&self, url: &Url, body: &[u8]) -> Option<Vec<(String, String)>> {
        let secret = B64.decode(expose(&self.key)).ok()?;
        let date = chrono::Utc::now().format("%a, %d %b %Y %H:%M:%S GMT").to_string();
        let hash = B64.encode(Sha256::digest(body));
        let path = match url.query() {
            Some(q) => format!("{}?{q}", url.path()),
            None => url.path().to_string(),
        };
        let to_sign = format!("POST\n{path}\n{date};{};{hash}", display_host(url));
        let mut mac = Hmac::<Sha256>::new_from_slice(&secret).ok()?;
        mac.update(to_sign.as_bytes());
        let sig = B64.encode(mac.finalize().into_bytes());
        Some(vec![
            ("x-ms-date".into(), date),
            ("x-ms-content-sha256".into(), hash),
            (
                "Authorization".into(),
                format!("HMAC-SHA256 SignedHeaders=x-ms-date;host;x-ms-content-sha256&Signature={sig}"),
            ),
        ])
    }
}

pub(crate) fn parse(url: &str) -> Result<Box<dyn Notifier>, ParseError> {
    Ok(Box::new(Acs::from_url(url)?))
}

fn addrs(list: &[String], exclude: &[&String]) -> Vec<Value> {
    let mut v: Vec<&String> = list.iter().filter(|e| !exclude.contains(e)).collect();
    v.sort();
    v.dedup();
    v.into_iter().map(|e| json!({ "address": e })).collect()
}

#[async_trait]
impl Notifier for Acs {
    fn service(&self) -> &'static ServiceInfo {
        &INFO
    }

    fn redacted_url(&self) -> String {
        let targets: Vec<String> = self.targets.iter().map(|t| enc(t)).collect();
        format!("acs://{}/{MASK}/{}/{}", enc(&self.from), self.endpoint, targets.join("/"))
    }

    fn target_hosts(&self) -> Vec<String> {
        vec![display_host(&self.base)]
    }

    async fn send(&self, transport: &Transport, message: &Message) -> Outcome {
        let title = title_text(message);
        let (content_key, body) = match message.format {
            BodyFormat::Text => ("plainText", body_as(message, BodyFormat::Text, None)),
            _ => ("html", body_as(message, BodyFormat::Html, None)),
        };
        let subject = if title.is_empty() { "<no subject>".to_string() } else { title };
        let mut url = self.base.clone();
        url.set_path("/emails:send");
        url.set_query(NOTIFY_PATH.split_once('?').map(|(_, q)| q));
        let fixed = self.base.host_str().is_some_and(|h| h.ends_with(".communication.azure.com"));
        let mut outcomes = Vec::new();
        for target in &self.targets {
            let mut recipients = json!({ "to": [{ "address": target }] });
            let bcc_refs: Vec<&String> = self.bcc.iter().chain(std::iter::once(target)).collect();
            let cc = addrs(&self.cc, &bcc_refs);
            if !cc.is_empty() {
                recipients["cc"] = Value::Array(cc);
            }
            let bcc = addrs(&self.bcc, &[target]);
            if !bcc.is_empty() {
                recipients["bcc"] = Value::Array(bcc);
            }
            let mut payload = json!({
                "senderAddress": self.from,
                "content": { "subject": subject, content_key: body },
                "userEngagementTrackingDisabled": true,
                "recipients": recipients,
            });
            let reply = addrs(&self.reply_to, &[target]);
            if !reply.is_empty() {
                payload["replyTo"] = Value::Array(reply);
            }
            let data = payload.to_string().into_bytes();
            let Some(headers) = self.sign(&url, &data) else {
                outcomes.push(Outcome::Rejected { reason: "invalid access key".into() });
                continue;
            };
            let mut req = HttpRequest::post(url.clone()).fixed(fixed).secret(expose(&self.key));
            for (k, v) in headers {
                req = req.header(&k, v);
            }
            let req = req.raw("application/json", data);
            outcomes.push(transport.send(req, |v| json_str(v, "id")).await);
        }
        combine(outcomes)
    }
}
