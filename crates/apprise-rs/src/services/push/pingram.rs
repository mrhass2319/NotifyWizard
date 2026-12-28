//! Pingram (pingram.io). Ported from Apprise `pingram.py`.

use std::collections::BTreeSet;

use async_trait::async_trait;
use secrecy::SecretString;
use serde_json::{json, Map, Value};
use url::Url;

use super::common::*;
use crate::format::{body_as, title_text};
use crate::services::*;
use crate::transport::HttpRequest;
use crate::url::{enc, join, split_list, AppriseUrl};
use crate::{BodyFormat, Message, Transport};

pub(crate) static INFO: ServiceInfo = ServiceInfo {
    id: "pingram",
    name: "Pingram",
    schemas: &["pingram"],
    docs_url: "https://github.com/caronc/apprise/wiki/Notify_pingram",
    tier: 2,
    supports_markdown: false,
    supports_html: true,
    max_body_len: None,
    example: "pingram://{apikey}/{targets}",
};

const REGIONS: &[(&str, &str)] =
    &[("us", "https://api.pingram.io/"), ("ca", "https://api.ca.pingram.io/"), ("eu", "https://api.eu.pingram.io/")];
const CHANNELS: &[&str] = &["email", "sms", "inapp", "web_push", "mobile_push", "slack", "call"];
const DEFAULT_TYPE: &str = "apprise";

pub(crate) struct Pingram {
    apikey: SecretString,
    message_type: String,
    template: bool,
    region: &'static str,
    channels: BTreeSet<&'static str>,
    targets: Vec<Map<String, Value>>,
    cc: BTreeSet<String>,
    bcc: BTreeSet<String>,
    reply_to: Option<String>,
    from: Option<(String, String)>,
    tokens: Vec<(String, String)>,
    pub(crate) base: Url,
}

pub(crate) fn email(v: &str) -> Option<(Option<String>, String)> {
    let v = v.trim();
    let (name, addr) = match (v.find('<'), v.strip_suffix('>')) {
        (Some(i), Some(_)) => {
            (Some(v[..i].trim().trim_matches('"').to_string()).filter(|n| !n.is_empty()), &v[i + 1..v.len() - 1])
        }
        _ => (None, v),
    };
    let (local, domain) = addr.split_once('@')?;
    let ok_local = !local.is_empty()
        && local.len() <= 64
        && local.chars().all(|c| c.is_ascii_alphanumeric() || "._%+-'".contains(c));
    let ok_domain = domain.contains('.')
        && domain.len() <= 253
        && domain.split('.').all(|l| !l.is_empty() && l.chars().all(|c| c.is_ascii_alphanumeric() || c == '-'));
    (ok_local && ok_domain).then(|| (name, addr.to_ascii_lowercase()))
}

fn phone(v: &str) -> Option<String> {
    let v = v.trim();
    if !v.chars().all(|c| c.is_ascii_digit() || " +-().".contains(c)) {
        return None;
    }
    let digits: String = v.chars().filter(char::is_ascii_digit).collect();
    (10..=14).contains(&digits.len()).then(|| if v.starts_with('+') { format!("+{digits}") } else { digits })
}

impl Pingram {
    pub(crate) fn from_url(url: &str) -> Result<Self, ParseError> {
        let u = AppriseUrl::parse(url)?;
        let mut raw: Vec<String> =
            Some(u.host.clone()).filter(|h| !h.is_empty()).into_iter().chain(u.path.iter().cloned()).collect();
        let key = match u.get("apikey") {
            Some(k) => k.to_string(),
            None if !raw.is_empty() => raw.remove(0),
            None => return Err(ParseError::Missing("apikey")),
        };
        let lower = key.to_ascii_lowercase();
        if !(lower.starts_with("pingram_sk_") || lower.starts_with("pingram_pk_")) || key.len() <= 11 {
            return Err(invalid("apikey", "Pingram keys look like `pingram_sk_...`"));
        }
        let key = token(Some(&key), "apikey", 12..=512, |c| c.is_alphanumeric() || "_.-".contains(c))?;
        let mtype = u.get("type").or(u.user.as_deref()).filter(|t| !t.is_empty());
        let mtype = mtype.map(|t| token(Some(t), "type", 1..=128, alnum_dash)).transpose()?;
        let template = match u.get("mode").map(|m| m.trim().to_ascii_lowercase()).filter(|m| !m.is_empty()) {
            Some(m) if "template".starts_with(&m) => true,
            Some(m) if "message".starts_with(&m) => false,
            Some(_) => return Err(invalid("mode", "must be template or message")),
            None => mtype.is_some(),
        };
        let region_v = u.get("region").unwrap_or("us").trim().to_ascii_lowercase();
        let (region, region_url) = REGIONS
            .iter()
            .copied()
            .find(|(r, _)| *r == region_v)
            .ok_or_else(|| invalid("region", "must be us, ca or eu"))?;
        let mut channels = BTreeSet::new();
        for c in u.get("channels").map(split_list).unwrap_or_default() {
            let c = c.to_ascii_lowercase();
            let found = CHANNELS
                .iter()
                .find(|x| **x == c)
                .ok_or_else(|| invalid("channels", format!("unsupported channel `{c}`")))?;
            channels.insert(*found);
        }
        let explicit = !channels.is_empty();
        raw.extend(u.get("to").map(str::to_string));
        let mut targets = Vec::new();
        let mut cur = Map::new();
        for entry in raw.iter().flat_map(|r| split_list(r)) {
            let (k, v) = if let Some((_, e)) = email(&entry) {
                if !explicit {
                    channels.insert("email");
                }
                ("email", e)
            } else if let Some(p) = phone(&entry) {
                if !explicit {
                    channels.insert("sms");
                }
                ("number", p)
            } else {
                let id = entry.trim().trim_start_matches("%40").trim_start_matches('@');
                ("id", token(Some(id), "target", 1..=256, alnum_dash)?)
            };
            if cur.contains_key(k) {
                targets.push(std::mem::take(&mut cur));
            }
            cur.insert(k.into(), json!(v));
        }
        if !cur.is_empty() {
            targets.push(cur);
        }
        if targets.is_empty() {
            return Err(ParseError::Missing("targets"));
        }
        let emails = |k: &str| -> Result<BTreeSet<String>, ParseError> {
            u.get(k)
                .map(split_list)
                .unwrap_or_default()
                .iter()
                .map(|e| email(e).map(|(_, a)| a).ok_or_else(|| invalid("cc", format!("`{e}` is not a valid email"))))
                .collect()
        };
        let from = match u.get("from").filter(|f| !f.is_empty()) {
            Some(f) => match email(f) {
                Some((name, addr)) => Some((name.unwrap_or_else(|| APP_ID.to_string()), addr)),
                None => return Err(invalid("from", "must be an email address")),
            },
            None => None,
        };
        let reply_to = match u.get("reply").filter(|f| !f.is_empty()) {
            Some(r) => Some(email(r).map(|(_, a)| a).ok_or_else(|| invalid("reply", "must be an email address"))?),
            None => None,
        };
        if u.payload_map.iter().any(|(k, _)| k.is_empty() || k.chars().any(char::is_control)) {
            return Err(invalid("tokens", "invalid template token name"));
        }
        Ok(Self {
            apikey: secret(key),
            message_type: mtype.unwrap_or_else(|| DEFAULT_TYPE.into()),
            template,
            region,
            channels,
            targets,
            cc: emails("cc")?,
            bcc: emails("bcc")?,
            reply_to,
            from,
            tokens: u.payload_map.clone(),
            base: fixed_base(region_url),
        })
    }

    fn payloads(&self, message: &Message) -> Vec<(bool, Value)> {
        let t = title_text(message);
        let mut base = json!({ "type": self.message_type });
        if self.template {
            let mut p: Map<String, Value> = self.tokens.iter().map(|(k, v)| (k.clone(), json!(v))).collect();
            p.insert("appBody".into(), json!(message.body));
            p.insert("appTitle".into(), json!(t));
            p.insert("appType".into(), json!(type_str(message.notify_type)));
            p.insert("appId".into(), json!(APP_ID));
            p.insert("appDescription".into(), json!("Apprise Notifications"));
            p.insert("appColor".into(), json!(color(message.notify_type)));
            p.insert("appImageUrl".into(), json!(image_url(message.notify_type, "72x72")));
            p.insert("appUrl".into(), json!("https://github.com/caronc/apprise"));
            base["parameters"] = Value::Object(p);
        } else {
            let text_body = body_as(message, BodyFormat::Text, None);
            let joined = if t.is_empty() { text_body.clone() } else { format!("{t}\n{text_body}") };
            let tt = if t.is_empty() { APP_ID.to_string() } else { t.clone() };
            let icon = image_url(message.notify_type, "72x72");
            for ch in &self.channels {
                base[*ch] = match *ch {
                    "sms" | "call" => json!({ "message": joined }),
                    "email" => {
                        let mut e = json!({ "subject": tt, "html": body_as(message, BodyFormat::Html, None) });
                        if let Some((n, a)) = &self.from {
                            e["senderEmail"] = json!(a);
                            e["senderName"] = json!(n);
                        }
                        e
                    }
                    "inapp" => json!({ "title": tt, "image": icon }),
                    "web_push" => json!({ "title": tt, "message": text_body, "icon": icon }),
                    "mobile_push" => json!({ "title": tt, "message": text_body }),
                    _ => json!({ "text": joined }),
                };
            }
        }
        let mut opts = Map::new();
        if let Some((n, a)) = &self.from {
            opts.insert("fromAddress".into(), json!(a));
            opts.insert("fromName".into(), json!(n));
        }
        if let Some(r) = &self.reply_to {
            opts.insert("replyToAddresses".into(), json!([r]));
        }
        let email_only = !self.template && self.channels.len() == 1 && self.channels.contains("email");
        self.targets
            .iter()
            .map(|target| {
                let mut o = opts.clone();
                let me = target.get("email").and_then(Value::as_str).unwrap_or_default();
                let (cc, bcc): (Vec<&String>, Vec<&String>) = if me.is_empty() {
                    (self.cc.iter().collect(), self.bcc.iter().collect())
                } else {
                    (
                        self.cc.iter().filter(|c| !self.bcc.contains(*c) && *c != me).collect(),
                        self.bcc.iter().filter(|c| *c != me).collect(),
                    )
                };
                if !cc.is_empty() {
                    o.insert("ccAddresses".into(), json!(cc));
                }
                if !bcc.is_empty() {
                    o.insert("bccAddresses".into(), json!(bcc));
                }
                if email_only && target.len() == 1 && !me.is_empty() {
                    let mut p = json!({
                        "type": self.message_type,
                        "to": me,
                        "subject": base["email"]["subject"],
                        "html": base["email"]["html"],
                    });
                    if let Value::Object(m) = &mut p {
                        m.extend(o);
                    }
                    return (true, p);
                }
                let mut p = base.clone();
                p["to"] = Value::Object(target.clone());
                if !o.is_empty() || !self.cc.is_empty() || !self.bcc.is_empty() {
                    p["options"] = json!({ "email": o });
                }
                (false, p)
            })
            .collect()
    }
}

pub(crate) fn parse(url: &str) -> Result<Box<dyn Notifier>, ParseError> {
    Ok(Box::new(Pingram::from_url(url)?))
}

#[async_trait]
impl Notifier for Pingram {
    fn service(&self) -> &'static ServiceInfo {
        &INFO
    }

    fn redacted_url(&self) -> String {
        let mut parts = vec![MASK.to_string()];
        for t in &self.targets {
            for (k, v) in t {
                let v = v.as_str().unwrap_or_default();
                parts.push(if k == "id" { format!("@{}", enc(v)) } else { enc(v) });
            }
        }
        let parts: Vec<&str> = parts.iter().map(String::as_str).collect();
        let join_set = |s: &BTreeSet<String>| s.iter().cloned().collect::<Vec<_>>().join(",");
        let mut params = vec![
            ("mode", if self.template { "template" } else { "message" }.to_string()),
            ("type", if self.message_type == DEFAULT_TYPE { String::new() } else { self.message_type.clone() }),
            ("region", if self.region == "us" { String::new() } else { self.region.into() }),
            ("channels", self.channels.iter().copied().collect::<Vec<_>>().join(",")),
            ("cc", join_set(&self.cc)),
            ("bcc", join_set(&self.bcc)),
            ("reply", self.reply_to.clone().unwrap_or_default()),
            ("from", self.from.as_ref().map(|(_, a)| a.clone()).unwrap_or_default()),
        ];
        let toks: Vec<(String, String)> =
            self.tokens.iter().map(|(k, v)| (format!(":{}", enc(k)), v.clone())).collect();
        params.extend(toks.iter().map(|(k, v)| (k.as_str(), v.clone())));
        redacted("pingram", &parts, &params)
    }

    fn target_hosts(&self) -> Vec<String> {
        vec![display_host(&self.base)]
    }

    async fn send(&self, transport: &Transport, message: &Message) -> Outcome {
        let mut outcomes = Vec::new();
        for (email_ep, p) in self.payloads(message) {
            let req = HttpRequest::post(join(&self.base, &[if email_ep { "email" } else { "send" }]))
                .bearer(expose(&self.apikey))
                .json(p)
                .fixed(REGIONS.iter().any(|(_, b)| fixed_base(b).host_str() == self.base.host_str()));
            outcomes.push(
                send_check(transport, req, |r| match r.json() {
                    Some(v)
                        if v.get("error").is_some_and(|e| !e.is_null() && e != &json!(false) && e != &json!("")) =>
                    {
                        Err(format!("Pingram refused the notification: {}", r.snippet()))
                    }
                    Some(v) => Ok(json_str(&v, "trackingId")),
                    None => Err(format!("unexpected response: {}", r.snippet())),
                })
                .await,
            );
        }
        combine(outcomes)
    }
}
