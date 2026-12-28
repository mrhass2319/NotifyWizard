//! Microsoft 365 / Outlook via Microsoft Graph `sendMail`. Ported from
//! Apprise `office365.py` (org client-credentials and personal refresh-token
//! modes; attachments unsupported).

use std::sync::Mutex;

use async_trait::async_trait;
use reqwest::Method;
use secrecy::SecretString;
use serde_json::{json, Value};
use url::Url;

use super::common::*;
use crate::services::*;
use crate::transport::{rejected, HttpRequest};
use crate::url::AppriseUrl;
use crate::{Message, Transport};

pub(crate) static INFO: ServiceInfo = ServiceInfo {
    id: "office365",
    name: "Microsoft 365 (Office 365 / Outlook)",
    schemas: &["azure", "o365"],
    docs_url: "https://appriseit.com/services/office365/",
    tier: 2,
    supports_markdown: true,
    supports_html: true,
    max_body_len: None,
    example: "o365://{user}@{domain}/{tenant}/{client_id}/{client_secret}/{to_email}",
};

const GRAPH: &str = "https://graph.microsoft.com/";
const LOGIN: &str = "https://login.microsoftonline.com/";
const GRAPH_HOST: &str = "graph.microsoft.com";
const LOGIN_HOST: &str = "login.microsoftonline.com";
const ORG_SCOPE: &str = "https://graph.microsoft.com/.default";
const PERSONAL_SCOPE: &str = "https://graph.microsoft.com/Mail.Send offline_access";
const PERSONAL_LABELS: &[&str] = &["outlook", "hotmail", "live", "msn", "windowslive", "passport"];

pub(crate) struct Office365 {
    source: String,
    personal: bool,
    tenant: Option<String>,
    client_id: String,
    secret: SecretString,
    /// Rotated refresh token (personal mode).
    refresh: Mutex<Option<SecretString>>,
    from: Mutex<Option<Addr>>,
    rcpt: Recipients,
    html: bool,
    save_sent: bool,
    token: TokenCache,
    pub(crate) base: Url,
    pub(crate) auth_base: Url,
}

fn ident(v: Option<&str>, field: &'static str) -> Result<String, ParseError> {
    token(v, field, 1..=128, alnum_dash)
}

fn is_personal_domain(email: &str) -> bool {
    email.rsplit_once('@').is_some_and(|(_, d)| {
        let d = d.to_ascii_lowercase();
        d.split('.').next().is_some_and(|l| PERSONAL_LABELS.contains(&l))
    })
}

pub(crate) fn parse(url: &str) -> Result<Box<dyn Notifier>, ParseError> {
    from_url(url).map(|n| Box::new(n) as Box<dyn Notifier>)
}

pub(crate) fn from_url(url: &str) -> Result<Office365, ParseError> {
    let u = AppriseUrl::parse(url)?;
    let mut entries = u.path.clone();
    let source = match (u.get("from"), &u.user) {
        (Some(f), _) => f.to_string(),
        (None, Some(user)) => format!("{user}@{}", u.host),
        (None, None) => u.host.clone(),
    };
    let source_addr = parse_addr(&source);
    if source_addr.is_none() && (source.is_empty() || !source.chars().all(|c| alnum_dash(c) || c == '.')) {
        return Err(invalid("from", "expected an email address or object id"));
    }
    let personal = match u.get("mode").map(str::to_ascii_lowercase).as_deref() {
        Some("personal") => true,
        Some("org") => false,
        Some(_) => return Err(invalid("mode", "expected org or personal")),
        None => source_addr.as_ref().is_some_and(|a| is_personal_domain(&a.email)),
    };
    if personal && source_addr.is_none() {
        return Err(invalid("from", "personal mode requires an email source"));
    }
    let tenant = if personal {
        None
    } else {
        let t = match u.get("tenant") {
            Some(t) => Some(t.to_string()),
            None if !entries.is_empty() => Some(entries.remove(0)),
            None => None,
        };
        Some(ident(t.as_deref(), "tenant")?)
    };
    let client_id = match u.get("oauth_id") {
        Some(c) => Some(c.to_string()),
        None if !entries.is_empty() => Some(entries.remove(0)),
        None => None,
    };
    let client_id = ident(client_id.as_deref(), "client_id")?;
    let mut targets = Vec::new();
    while let Some(last) = entries.last() {
        if parse_addr(last).is_none() {
            break;
        }
        targets.push(entries.pop().unwrap_or_default());
    }
    targets.reverse();
    let secret_val = match u.get("oauth_secret") {
        Some(s) => s.to_string(),
        None => entries.join("/"),
    };
    if secret_val.is_empty() {
        return Err(ParseError::Missing("client_secret"));
    }
    if secret_val.len() > 4096 || secret_val.chars().any(char::is_control) {
        return Err(invalid("client_secret", "invalid secret"));
    }
    targets.extend(query_emails(&u, "to"));
    let mut rcpt = Recipients::from_query(&u, "reply_to")?;
    rcpt.to = addrs(targets, "to")?;
    if rcpt.to.is_empty() {
        match &source_addr {
            Some(a) => rcpt.to.push(Addr { name: None, email: a.email.clone() }),
            None => return Err(ParseError::Missing("targets")),
        }
    }
    Ok(Office365 {
        source: source_addr.as_ref().map(|a| a.email.clone()).unwrap_or(source),
        personal,
        tenant,
        client_id,
        secret: secret(secret_val),
        refresh: Mutex::new(None),
        from: Mutex::new(source_addr),
        rcpt,
        html: wants_html(&u)?,
        save_sent: u.get_bool("savesent", true),
        token: TokenCache::default(),
        base: fixed_base(GRAPH),
        auth_base: fixed_base(LOGIN),
    })
}

impl Office365 {
    fn secrets(&self) -> Vec<String> {
        let mut v = vec![expose(&self.secret).to_string()];
        if let Some(r) = self.refresh.lock().ok().and_then(|g| g.clone()) {
            v.push(expose(&r).to_string());
        }
        v
    }

    async fn authenticate(&self, transport: &Transport) -> Result<SecretString, Outcome> {
        if let Some(t) = self.token.get() {
            return Ok(t);
        }
        let (url, form) = if self.personal {
            let refresh = self
                .refresh
                .lock()
                .ok()
                .and_then(|g| g.as_ref().map(|r| expose(r).to_string()))
                .unwrap_or_else(|| expose(&self.secret).to_string());
            let url = crate::url::join(&self.auth_base, &["consumers", "oauth2", "v2.0", "token"]);
            (
                url,
                vec![
                    ("grant_type".to_string(), "refresh_token".to_string()),
                    ("client_id".into(), self.client_id.clone()),
                    ("refresh_token".into(), refresh),
                    ("scope".into(), PERSONAL_SCOPE.into()),
                ],
            )
        } else {
            let tenant = self.tenant.as_deref().unwrap_or_default();
            let url = crate::url::join(&self.auth_base, &[tenant, "oauth2", "v2.0", "token"]);
            (
                url,
                vec![
                    ("grant_type".to_string(), "client_credentials".to_string()),
                    ("client_id".into(), self.client_id.clone()),
                    ("client_secret".into(), expose(&self.secret).to_string()),
                    ("scope".into(), ORG_SCOPE.into()),
                ],
            )
        };
        let mut req = HttpRequest::post(url).fixed(is_host(&self.auth_base, LOGIN_HOST)).form(form);
        for s in self.secrets() {
            req = req.secret(&s);
        }
        let resp = transport.execute(req).await?;
        if !resp.ok() {
            return Err(resp.outcome(None));
        }
        let v = resp.json().unwrap_or(Value::Null);
        let (tok, ttl) =
            token_response(&v, 3600).ok_or_else(|| rejected("Microsoft login returned no access token"))?;
        if let Some(r) = v.get("refresh_token").and_then(Value::as_str).filter(|r| !r.is_empty()) {
            if let Ok(mut g) = self.refresh.lock() {
                *g = Some(secret(r));
            }
        }
        let tok = secret(tok);
        self.token.set(tok.clone(), ttl);
        Ok(tok)
    }

    fn graph(&self, tail: &[&str]) -> Url {
        let mut segs = vec!["v1.0"];
        if self.personal {
            segs.push("me");
        } else {
            segs.extend(["users", self.source.as_str()]);
        }
        segs.extend(tail);
        crate::url::join(&self.base, &segs)
    }

    /// Resolve the sender for object-id sources (best effort).
    async fn lookup_from(&self, transport: &Transport, tok: &SecretString) -> Option<Addr> {
        if let Some(a) = self.from.lock().ok().and_then(|g| g.clone()) {
            return Some(a);
        }
        let req =
            HttpRequest::new(Method::GET, self.graph(&[])).fixed(is_host(&self.base, GRAPH_HOST)).bearer(expose(tok));
        let v = transport.execute(req).await.ok().filter(|r| r.ok())?.json()?;
        let email =
            v.get("mail").and_then(Value::as_str).or_else(|| v.get("userPrincipalName").and_then(Value::as_str))?;
        let a = parse_addr(email)?.with_name(v.get("displayName").and_then(Value::as_str));
        if let Ok(mut g) = self.from.lock() {
            *g = Some(a.clone());
        }
        Some(a)
    }
}

fn recipients(list: &[&Addr]) -> Value {
    list.iter()
        .map(|a| {
            let mut e = json!({"address": a.email});
            if let Some(n) = &a.name {
                e["name"] = json!(n);
            }
            json!({"emailAddress": e})
        })
        .collect()
}

#[async_trait]
impl Notifier for Office365 {
    fn service(&self) -> &'static ServiceInfo {
        &INFO
    }

    fn redacted_url(&self) -> String {
        let mut q =
            vec![("mode", if self.personal { "personal" } else { "org" }.to_string()), ("from", self.source.clone())];
        if !self.save_sent {
            q.push(("savesent", "no".into()));
        }
        if !self.html {
            q.push(("format", "text".into()));
        }
        let tenant = self.tenant.as_deref().map(crate::url::enc).unwrap_or_default();
        let base = redacted("o365", &[&tenant, &crate::url::enc(&self.client_id), MASK, &self.rcpt.display_to()], &q);
        let extra = self.rcpt.display_query("reply_to");
        if extra.is_empty() {
            base
        } else {
            format!("{base}&{extra}")
        }
    }

    fn target_hosts(&self) -> Vec<String> {
        vec![display_host(&self.auth_base), display_host(&self.base)]
    }

    async fn send(&self, transport: &Transport, message: &Message) -> Outcome {
        let c = Content::new(message, self.html, "");
        let mut outs = Vec::new();
        for to in &self.rcpt.to {
            let tok = match self.authenticate(transport).await {
                Ok(t) => t,
                Err(o) => return o,
            };
            let from = if self.personal { None } else { self.lookup_from(transport, &tok).await };
            let t = [to.email.as_str()];
            let mut msg = json!({
                "subject": c.subject,
                "body": {"contentType": if c.is_html { "HTML" } else { "Text" }, "content": c.body()},
                "toRecipients": recipients(&[to]),
            });
            if let Some(f) = from {
                msg["from"] =
                    json!({"emailAddress": {"address": f.email, "name": f.name.as_deref().unwrap_or(APP_ID)}});
            }
            let cc = self.rcpt.cc_for(&t);
            if !cc.is_empty() {
                msg["ccRecipients"] = recipients(&cc);
            }
            let bcc = self.rcpt.bcc_for(&t);
            if !bcc.is_empty() {
                msg["bccRecipients"] = recipients(&bcc);
            }
            let reply = self.rcpt.reply_for(&[]);
            if !reply.is_empty() {
                msg["replyTo"] = recipients(&reply);
            }
            let payload = json!({"message": msg, "saveToSentItems": if self.save_sent { "true" } else { "false" }});
            let mut req = HttpRequest::post(self.graph(&["sendMail"]))
                .fixed(is_host(&self.base, GRAPH_HOST))
                .bearer(expose(&tok))
                .json(payload);
            for s in self.secrets() {
                req = req.secret(&s);
            }
            let out = send_ok(transport, req, &[200, 201, 202], |_| None).await;
            if matches!(&out, Outcome::Rejected { reason } if reason.starts_with("HTTP 401")) {
                self.token.clear();
            }
            outs.push(out);
        }
        combine(outs)
    }
}
