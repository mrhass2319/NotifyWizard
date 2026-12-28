//! AWS Simple Notification Service (SMS publish and topics, SigV4). Ported
//! from Apprise `sns.py`.

use async_trait::async_trait;
use url::Url;

use super::common::*;
use super::sigv4::*;
use crate::format::{body_as, merged, title_text, truncate};
use crate::services::*;
use crate::transport::rejected;
use crate::url::AppriseUrl;
use crate::{BodyFormat, Message, Transport};

pub(crate) static INFO: ServiceInfo = ServiceInfo {
    id: "sns",
    name: "AWS Simple Notification Service (SNS)",
    schemas: &["sns"],
    docs_url: "https://appriseit.com/services/sns/",
    tier: 2,
    supports_markdown: false,
    supports_html: false,
    max_body_len: Some(SMS_MAX),
    example: "sns://{access_key}/{secret_key}/{region}/{phone_or_topic}",
};

const SMS_MAX: usize = 160;
const TOPIC_MAX: usize = 256_000;
const SUBJECT_MAX: usize = 99;
const VERSION: &str = "2010-03-31";

pub(crate) struct Sns {
    creds: AwsCreds,
    phones: Vec<String>,
    topics: Vec<String>,
    topic_mode: bool,
    pub(crate) base: Url,
}

fn topic(s: &str) -> Option<String> {
    let n = s.trim().strip_prefix('#').unwrap_or(s.trim());
    (!n.is_empty() && n.len() <= 256 && n.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-'))
        .then(|| n.to_string())
}

pub(crate) fn parse(url: &str) -> Result<Box<dyn Notifier>, ParseError> {
    from_url(url).map(|n| Box::new(n) as Box<dyn Notifier>)
}

pub(crate) fn from_url(url: &str) -> Result<Sns, ParseError> {
    let u = AppriseUrl::parse(url)?;
    let (secret_key, region_name, idx) = split_secret(&u.path, |_| false);
    let creds = creds(&u, Some(u.host.clone()), secret_key, region_name, u.user.clone())?;
    let mut targets: Vec<String> = u.path[idx..].to_vec();
    targets.extend(u.get_list("to"));
    let (mut phones, mut topics) = (Vec::new(), Vec::new());
    for t in targets {
        if let Some(p) = phone(&t) {
            phones.push(p);
        } else if let Some(n) = topic(&t) {
            topics.push(n);
        } else {
            return Err(invalid("targets", format!("invalid phone number or topic `{t}`")));
        }
    }
    if phones.is_empty() && topics.is_empty() {
        return Err(ParseError::Missing("targets"));
    }
    let topic_mode = match u.get("mode").map(str::to_ascii_lowercase) {
        Some(m) if !m.is_empty() && "topic".starts_with(&m) => true,
        Some(m) if !m.is_empty() && "sms".starts_with(&m) => false,
        Some(_) => return Err(invalid("mode", "expected sms or topic")),
        None => phones.is_empty(),
    };
    let base = endpoint("sns", &creds.region, "/")?;
    Ok(Sns { creds, phones, topics, topic_mode, base })
}

impl Sns {
    async fn post(&self, transport: &Transport, form: Vec<(String, String)>) -> Result<Vec<u8>, Outcome> {
        let fixed = self.base.host_str().is_some_and(|h| h.ends_with(".amazonaws.com"));
        let req = signed_post(&self.creds, "sns", self.base.clone(), FORM, form_body(&form), fixed);
        let r = transport.execute(req).await?;
        match r.status {
            200 => Ok(r.body),
            s if r.ok() => Err(rejected(&format!("unexpected HTTP {s}"))),
            _ => Err(r.outcome(None)),
        }
    }

    async fn publish(&self, transport: &Transport, mut form: Vec<(String, String)>) -> Outcome {
        form.splice(0..0, [("Action".to_string(), "Publish".to_string()), ("Version".into(), VERSION.into())]);
        match self.post(transport, form).await {
            Ok(body) => Outcome::Accepted { provider_id: xml_tag(&body, "MessageId") },
            Err(o) => o,
        }
    }
}

#[async_trait]
impl Notifier for Sns {
    fn service(&self) -> &'static ServiceInfo {
        &INFO
    }

    fn redacted_url(&self) -> String {
        let targets: Vec<String> =
            self.phones.iter().cloned().chain(self.topics.iter().map(|t| format!("#{t}"))).collect();
        let targets: Vec<String> = targets.iter().map(|t| crate::url::enc(t)).collect();
        let key = crate::url::enc(&self.creds.access_key);
        let mode = if self.topic_mode { "topic" } else { "sms" };
        redacted("sns", &[&key, MASK, &self.creds.region, &targets.join("/")], &[("mode", mode.into())])
    }

    fn target_hosts(&self) -> Vec<String> {
        vec![display_host(&self.base)]
    }

    async fn send(&self, transport: &Transport, message: &Message) -> Outcome {
        let (body, subject) = if self.topic_mode {
            let title = title_text(message);
            let subject: String = title.chars().map(|c| if c.is_control() { ' ' } else { c }).collect();
            let subject = subject.split_whitespace().collect::<Vec<_>>().join(" ");
            (body_as(message, BodyFormat::Text, Some(TOPIC_MAX)), truncate(&subject, SUBJECT_MAX))
        } else {
            (merged(message, BodyFormat::Text, Some(SMS_MAX)), String::new())
        };
        let mut outs = Vec::new();
        for p in &self.phones {
            let msg = if self.topic_mode { merged(message, BodyFormat::Text, Some(TOPIC_MAX)) } else { body.clone() };
            outs.push(self.publish(transport, vec![("Message".into(), msg), ("PhoneNumber".into(), p.clone())]).await);
        }
        for t in &self.topics {
            let create = vec![
                ("Action".to_string(), "CreateTopic".to_string()),
                ("Version".into(), VERSION.into()),
                ("Name".into(), t.clone()),
            ];
            let arn = match self.post(transport, create).await {
                Ok(b) => match xml_tag(&b, "TopicArn") {
                    Some(a) => a,
                    None => {
                        outs.push(rejected("SNS CreateTopic returned no TopicArn"));
                        continue;
                    }
                },
                Err(o) => {
                    outs.push(o);
                    continue;
                }
            };
            let mut form = vec![("TopicArn".to_string(), arn), ("Message".into(), body.clone())];
            if !subject.is_empty() {
                form.push(("Subject".into(), subject.clone()));
            }
            outs.push(self.publish(transport, form).await);
        }
        combine(outs)
    }
}
