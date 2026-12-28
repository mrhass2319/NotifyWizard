//! SendPulse SMTP API (OAuth client credentials). Ported from Apprise
//! `sendpulse.py`.

use async_trait::async_trait;
use secrecy::SecretString;
use serde_json::{json, Map, Value};
use url::Url;

use super::common::*;
use crate::format::{convert, title_text};
use crate::services::*;
use crate::transport::{rejected, HttpRequest};
use crate::url::AppriseUrl;
use crate::{BodyFormat, Message, Transport};

pub(crate) static INFO: ServiceInfo = ServiceInfo {
    id: "sendpulse",
    name: "SendPulse",
    schemas: &["sendpulse"],
    docs_url: "https://appriseit.com/services/sendpulse/",
    tier: 2,
    supports_markdown: true,
    supports_html: true,
    max_body_len: None,
    example: "sendpulse://{user}@{domain}/{client_id}/{client_secret}/{to_email}",
};

const API: &str = "https://api.sendpulse.com/";
const TOKEN_TTL: u64 = 3600;

pub(crate) struct SendPulse {
    client_id: String,
    client_secret: SecretString,
    from: Addr,
    rcpt: Recipients,
    template: Option<u64>,
    template_data: Map<String, Value>,
    html: bool,
    token: TokenCache,
    pub(crate) base: Url,
}

fn cred(v: Option<&str>, field: &'static str) -> Result<String, ParseError> {
    token(v, field, 1..=256, |c| alnum_dash(c) || c == '.')
}

pub(crate) fn parse(url: &str) -> Result<Box<dyn Notifier>, ParseError> {
    from_url(url).map(|n| Box::new(n) as Box<dyn Notifier>)
}

pub(crate) fn from_url(url: &str) -> Result<SendPulse, ParseError> {
    let u = AppriseUrl::parse(url)?;
    let mut targets: Vec<String> = Vec::new();
    let user = u.user.as_deref().ok_or(ParseError::Missing("user"))?;
    let from = match u.get("from") {
        Some(f) => {
            targets.push(format!("{user}@{}", u.host));
            addr(f, "from")?
        }
        None => addr(&format!("{user}@{}", u.host), "from")?,
    };
    let mut from = from.with_name(u.get("name"));
    if from.name.is_none() {
        from.name = Some(APP_ID.to_string());
    }
    let mut path = u.path.clone().into_iter();
    let client_id = match u.get("id") {
        Some(v) => v.to_string(),
        None => path.next().ok_or(ParseError::Missing("client_id"))?,
    };
    let client_secret = match u.get("secret") {
        Some(v) => v.to_string(),
        None => path.next().ok_or(ParseError::Missing("client_secret"))?,
    };
    targets.extend(path);
    targets.extend(query_emails(&u, "to"));
    let mut rcpt = Recipients::from_query(&u, "reply")?;
    rcpt.to = addrs(targets, "to")?;
    if rcpt.to.is_empty() {
        rcpt.to.push(Addr { name: None, email: from.email.clone() });
    }
    let template = u
        .get("template")
        .map(|t| t.parse::<u64>().map_err(|_| invalid("template", "expected a numeric template id")))
        .transpose()?;
    Ok(SendPulse {
        client_id: cred(Some(&client_id), "client_id")?,
        client_secret: secret(cred(Some(&client_secret), "client_secret")?),
        from,
        rcpt,
        template,
        template_data: u.headers.iter().map(|(k, v)| (k.clone(), json!(v))).collect(),
        html: wants_html(&u)?,
        token: TokenCache::default(),
        base: fixed_base(API),
    })
}

impl SendPulse {
    fn fixed(&self) -> bool {
        is_host(&self.base, "api.sendpulse.com")
    }

    async fn login(&self, transport: &Transport) -> Result<SecretString, Outcome> {
        self.token.clear();
        let req = HttpRequest::post(crate::url::join(&self.base, &["oauth", "access_token"]))
            .fixed(self.fixed())
            .secret(expose(&self.client_secret))
            .json(json!({
                "grant_type": "client_credentials",
                "client_id": self.client_id,
                "client_secret": expose(&self.client_secret),
            }));
        let resp = transport.execute(req).await?;
        if !resp.ok() {
            return Err(resp.outcome(None));
        }
        let (tok, ttl) = resp
            .json()
            .and_then(|v| token_response(&v, TOKEN_TTL))
            .ok_or_else(|| rejected("SendPulse login returned no access token"))?;
        let tok = secret(tok);
        self.token.set(tok.clone(), ttl.min(TOKEN_TTL));
        Ok(tok)
    }

    fn payload(&self, to: &Addr, message: &Message) -> Value {
        let title = title_text(message);
        let mut email = json!({
            "from": {"name": self.from.name.as_deref().unwrap_or(APP_ID), "email": self.from.email},
            "to": email_objs(&[to]),
            "subject": if title.is_empty() { EMPTY_SUBJECT.to_string() } else { title },
        });
        if self.html && message.format != BodyFormat::Text {
            let c = Content::new(message, true, "");
            email["text"] = json!(c.text);
            email["html"] = json!(b64(c.html.as_bytes()));
        } else {
            email["text"] = json!(convert(&message.body, message.format, BodyFormat::Text));
        }
        if let Some(id) = self.template {
            email["template"] = json!({"id": id, "variables": self.template_data});
        }
        let t = [to.email.as_str()];
        let cc = self.rcpt.cc_for(&t);
        if !cc.is_empty() {
            email["cc"] = email_objs(&cc);
        }
        let bcc = self.rcpt.bcc_for(&t);
        if !bcc.is_empty() {
            email["bcc"] = email_objs(&bcc);
        }
        json!({"email": email})
    }

    async fn send_one(&self, transport: &Transport, payload: Value) -> Outcome {
        let url = crate::url::join(&self.base, &["smtp", "emails"]);
        for attempt in 0..2 {
            let tok = match self.token.get() {
                Some(t) if attempt == 0 => t,
                _ => match self.login(transport).await {
                    Ok(t) => t,
                    Err(o) => return o,
                },
            };
            let req = HttpRequest::post(url.clone()).fixed(self.fixed()).bearer(expose(&tok)).json(payload.clone());
            match transport.execute(req).await {
                Ok(r) if r.status == 401 && attempt == 0 => self.token.clear(),
                Ok(r) if r.ok() && !matches!(r.status, 200 | 202) => {
                    return rejected(&format!("unexpected HTTP {}", r.status))
                }
                Ok(r) => return r.outcome(r.json().and_then(|v| json_str(&v, "id"))),
                Err(o) => return o,
            }
        }
        rejected("SendPulse authentication failed")
    }
}

#[async_trait]
impl Notifier for SendPulse {
    fn service(&self) -> &'static ServiceInfo {
        &INFO
    }

    fn redacted_url(&self) -> String {
        let mut q = vec![("from", self.from.email.clone())];
        if let Some(t) = self.template {
            q.push(("template", t.to_string()));
        }
        if !self.html {
            q.push(("format", "text".into()));
        }
        let base = redacted("sendpulse", &[&crate::url::enc(&self.client_id), MASK, &self.rcpt.display_to()], &q);
        let extra = self.rcpt.display_query("reply");
        if extra.is_empty() {
            base
        } else {
            format!("{base}&{extra}")
        }
    }

    fn target_hosts(&self) -> Vec<String> {
        vec![display_host(&self.base)]
    }

    async fn send(&self, transport: &Transport, message: &Message) -> Outcome {
        let mut outs = Vec::new();
        for to in &self.rcpt.to {
            outs.push(self.send_one(transport, self.payload(to, message)).await);
        }
        combine(outs)
    }
}
