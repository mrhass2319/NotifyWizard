//! Email via SMTP (lettre). Ported from Apprise `email` plugin.
//!
//! TLS is mandatory: `mode=ssl` (implicit TLS) or `mode=starttls` (required
//! STARTTLS). Plain `mailto://` is upgraded to required STARTTLS.

use std::str::FromStr;

use async_trait::async_trait;
use lettre::message::{Mailbox, MultiPart, SinglePart};
use lettre::transport::smtp::authentication::Credentials;
use lettre::transport::smtp::client::{Tls, TlsParameters};
use lettre::{AsyncSmtpTransport, AsyncTransport, Tokio1Executor};
use secrecy::SecretString;

use super::*;
use crate::format::{convert, sanitize_html, title_text};
use crate::transport::{redact, rejected};
use crate::url::{validate_hostname, AppriseUrl};
use crate::{BodyFormat, Message, Transport};

pub(crate) static INFO: ServiceInfo = ServiceInfo {
    id: "email",
    name: "Email (SMTP)",
    schemas: &["mailto", "mailtos"],
    docs_url: "https://appriseit.com/services/email/",
    tier: 1,
    supports_markdown: true,
    supports_html: true,
    max_body_len: None,
    example: "mailtos://{user}:{password}@{domain}?to={email}",
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Mode {
    Ssl,
    StartTls,
}

struct WellKnown {
    domains: &'static [&'static str],
    host: &'static str,
    port: u16,
    mode: Mode,
}

const WELL_KNOWN: &[WellKnown] = &[
    WellKnown { domains: &["gmail.com", "googlemail.com"], host: "smtp.gmail.com", port: 587, mode: Mode::StartTls },
    WellKnown {
        domains: &["outlook.com", "hotmail.com", "live.com", "msn.com"],
        host: "smtp-mail.outlook.com",
        port: 587,
        mode: Mode::StartTls,
    },
    WellKnown {
        domains: &["yahoo.com", "ymail.com", "rocketmail.com"],
        host: "smtp.mail.yahoo.com",
        port: 465,
        mode: Mode::Ssl,
    },
    WellKnown {
        domains: &["fastmail.com", "fastmail.fm", "fastmail.net", "fastmail.org", "messagingengine.com"],
        host: "smtp.fastmail.com",
        port: 465,
        mode: Mode::Ssl,
    },
    WellKnown {
        domains: &["icloud.com", "me.com", "mac.com"],
        host: "smtp.mail.me.com",
        port: 587,
        mode: Mode::StartTls,
    },
    WellKnown { domains: &["zoho.com", "zohomail.com"], host: "smtp.zoho.com", port: 465, mode: Mode::Ssl },
    WellKnown { domains: &["yandex.com", "yandex.ru"], host: "smtp.yandex.ru", port: 465, mode: Mode::Ssl },
    WellKnown { domains: &["gmx.com", "gmx.net", "gmx.de"], host: "mail.gmx.net", port: 465, mode: Mode::Ssl },
];

pub(crate) struct Email {
    smtp_host: String,
    port: u16,
    mode: Mode,
    login: Option<String>,
    password: Option<SecretString>,
    from: Mailbox,
    to: Vec<Mailbox>,
    cc: Vec<Mailbox>,
    bcc: Vec<Mailbox>,
    reply_to: Option<Mailbox>,
    well_known: bool,
    secure: bool,
}

fn mailbox(s: &str, field: &'static str) -> Result<Mailbox, ParseError> {
    Mailbox::from_str(s.trim()).map_err(|_| invalid(field, "invalid email address"))
}

fn mailboxes(list: Vec<String>, field: &'static str) -> Result<Vec<Mailbox>, ParseError> {
    list.iter().map(|s| mailbox(s, field)).collect()
}

impl Email {
    pub(crate) fn from_url(url: &str) -> Result<Self, ParseError> {
        let u = AppriseUrl::parse(url)?;
        let secure = u.schema == "mailtos";
        let domain = u.hostname()?;
        let user = u.get("user").map(str::to_string).or_else(|| u.user.clone());
        let password = u.get("pass").map(str::to_string).or_else(|| u.password.clone());
        let user_domain = user.as_deref().and_then(|x| x.split_once('@').map(|(_, d)| d.to_ascii_lowercase()));
        let wk = WELL_KNOWN.iter().find(|w| {
            w.domains.contains(&domain.as_str()) || user_domain.as_deref().is_some_and(|d| w.domains.contains(&d))
        });
        let custom_smtp = u.get("smtp").map(validate_hostname).transpose()?;
        let well_known = custom_smtp.is_none() && wk.is_some();
        let smtp_host =
            custom_smtp.clone().or_else(|| wk.map(|w| w.host.to_string())).unwrap_or_else(|| domain.clone());
        let mode = match u.get("mode").map(str::to_ascii_lowercase).as_deref() {
            Some("ssl" | "tls" | "smtps") => Mode::Ssl,
            Some("starttls") => Mode::StartTls,
            Some("insecure" | "plain" | "none" | "off") => {
                return Err(invalid("mode", "plaintext SMTP is not permitted; use ssl or starttls"))
            }
            Some(_) => return Err(invalid("mode", "expected ssl or starttls")),
            None => match (u.port, wk.filter(|_| well_known)) {
                (Some(465), _) => Mode::Ssl,
                (None, Some(w)) => w.mode,
                _ => Mode::StartTls,
            },
        };
        let port = u.port.unwrap_or(match (mode, wk.filter(|_| well_known)) {
            (_, Some(w)) if w.mode == mode => w.port,
            (Mode::Ssl, _) => 465,
            (Mode::StartTls, _) if secure => 587,
            (Mode::StartTls, _) => 25,
        });
        let from_addr = match (&user, u.get("from")) {
            (_, Some(f)) => f.to_string(),
            (Some(user), None) if user.contains('@') => user.clone(),
            (Some(user), None) => format!("{user}@{domain}"),
            (None, None) => return Err(ParseError::Missing("from")),
        };
        let mut from = mailbox(&from_addr, "from")?;
        if from.name.is_none() {
            from.name = Some(u.get("name").unwrap_or(APP_ID).to_string());
        }
        let login = match &user {
            Some(user) if well_known && !user.contains('@') => Some(format!("{user}@{domain}")),
            Some(user) => Some(user.clone()),
            None => None,
        };
        let mut to = mailboxes(u.path.clone(), "to")?;
        to.extend(mailboxes(u.get_list("to"), "to")?);
        if to.is_empty() {
            to.push(Mailbox::new(None, from.email.clone()));
        }
        Ok(Self {
            smtp_host,
            port,
            mode,
            login,
            password: password.map(secret),
            from,
            to,
            cc: mailboxes(u.get_list("cc"), "cc")?,
            bcc: mailboxes(u.get_list("bcc"), "bcc")?,
            reply_to: u.get("reply").map(|r| mailbox(r, "reply")).transpose()?,
            well_known,
            secure,
        })
    }

    fn build(&self, to: &Mailbox, message: &Message) -> Result<lettre::Message, Outcome> {
        let title = title_text(message);
        let subject = if title.is_empty() { format!("{APP_ID} Notification") } else { title };
        let mut b = lettre::Message::builder().from(self.from.clone()).to(to.clone()).subject(subject);
        for c in &self.cc {
            b = b.cc(c.clone());
        }
        for c in &self.bcc {
            b = b.bcc(c.clone());
        }
        if let Some(r) = &self.reply_to {
            b = b.reply_to(r.clone());
        }
        let built = match message.format {
            BodyFormat::Text => b.singlepart(SinglePart::plain(message.body.clone())),
            fmt => {
                let html = sanitize_html(&convert(&message.body, fmt, BodyFormat::Html));
                let text = convert(&message.body, fmt, BodyFormat::Text);
                b.multipart(MultiPart::alternative_plain_html(text, html))
            }
        };
        built.map_err(|e| rejected(&format!("cannot build email: {e}")))
    }
}

pub(crate) fn parse(url: &str) -> Result<Box<dyn Notifier>, ParseError> {
    Ok(Box::new(Email::from_url(url)?))
}

fn map_smtp_error(e: &lettre::transport::smtp::Error, secrets: &[String]) -> Outcome {
    let reason = redact(&format!("SMTP error: {e}"), secrets);
    if e.is_permanent() || e.is_tls() || e.is_client() {
        Outcome::Rejected { reason }
    } else if e.is_timeout() {
        Outcome::Unknown { reason }
    } else {
        Outcome::Transient { reason, retry_after: None }
    }
}

#[async_trait]
impl Notifier for Email {
    fn service(&self) -> &'static ServiceInfo {
        &INFO
    }

    fn redacted_url(&self) -> String {
        let schema = if self.secure { "mailtos" } else { "mailto" };
        let auth = match (&self.login, &self.password) {
            (Some(l), Some(_)) => format!("{}:{MASK}@", crate::url::enc(l)),
            (Some(l), None) => format!("{}@", crate::url::enc(l)),
            _ => String::new(),
        };
        let mode = match self.mode {
            Mode::Ssl => "ssl",
            Mode::StartTls => "starttls",
        };
        let to: Vec<String> = self.to.iter().map(|m| m.email.to_string()).collect();
        format!(
            "{schema}://{auth}{}:{}/?mode={mode}&from={}&to={}",
            self.smtp_host,
            self.port,
            crate::url::enc(self.from.email.as_ref()),
            crate::url::enc(&to.join(","))
        )
    }

    fn target_hosts(&self) -> Vec<String> {
        vec![format!("{}:{}", self.smtp_host, self.port)]
    }

    async fn send(&self, transport: &Transport, message: &Message) -> Outcome {
        let ips = match transport.vet(&self.smtp_host, self.port, false, self.well_known).await {
            Ok(ips) => ips,
            Err(o) => return o,
        };
        let Some(ip) = ips.first() else {
            return rejected("no SMTP address");
        };
        let params = match TlsParameters::new(self.smtp_host.clone()) {
            Ok(p) => p,
            Err(e) => return rejected(&format!("TLS setup failed: {e}")),
        };
        let tls = match self.mode {
            Mode::Ssl => Tls::Wrapper(params),
            Mode::StartTls => Tls::Required(params),
        };
        // Connect to the vetted IP (pinned) while verifying TLS against the hostname.
        let mut builder = AsyncSmtpTransport::<Tokio1Executor>::builder_dangerous(ip.to_string())
            .port(self.port)
            .tls(tls)
            .timeout(Some(transport.policy().timeout));
        let mut secrets = Vec::new();
        if let (Some(login), Some(pw)) = (&self.login, &self.password) {
            builder = builder.credentials(Credentials::new(login.clone(), expose(pw).to_string()));
            secrets.push(expose(pw).to_string());
        }
        let mailer = builder.build();
        let mut outcomes = Vec::new();
        for to in &self.to {
            let msg = match self.build(to, message) {
                Ok(m) => m,
                Err(o) => {
                    outcomes.push(o);
                    continue;
                }
            };
            let o = match mailer.send(msg).await {
                Ok(resp) => {
                    Outcome::Accepted { provider_id: resp.message().next().map(|s| s.chars().take(128).collect()) }
                }
                Err(e) => map_smtp_error(&e, &secrets),
            };
            outcomes.push(o);
        }
        combine(outcomes)
    }
}
