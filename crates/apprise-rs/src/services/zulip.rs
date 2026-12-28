//! Zulip. Ported from Apprise `zulip.py`.

use async_trait::async_trait;
use secrecy::SecretString;
use url::Url;

use super::*;
use crate::format::{merged, title_text, truncate};
use crate::transport::HttpRequest;
use crate::url::{base_url, join, validate_hostname, AppriseUrl};
use crate::{BodyFormat, Message, Transport};

pub(crate) static INFO: ServiceInfo = ServiceInfo {
    id: "zulip",
    name: "Zulip",
    schemas: &["zulip"],
    docs_url: "https://appriseit.com/services/zulip/",
    tier: 1,
    supports_markdown: true,
    supports_html: false,
    max_body_len: Some(10000),
    example: "zulip://{botname}@{organization}/{token}/{stream}",
};

pub(crate) struct Zulip {
    botname: String,
    domain: String,
    token: SecretString,
    targets: Vec<String>,
    pub(crate) base: Url,
}

impl Zulip {
    pub(crate) fn from_url(url: &str) -> Result<Self, ParseError> {
        let u = AppriseUrl::parse(url)?;
        let bot = u.user.as_deref().ok_or(ParseError::Missing("botname"))?;
        let bot = bot.split('@').next().unwrap_or(bot);
        let bot = bot.strip_suffix("-bot").unwrap_or(bot);
        let botname = token(Some(bot), "botname", 1..=32, alnum_dash)?;
        let host = u.host.to_ascii_lowercase();
        let (org, rest) = host.split_once('.').map_or((host.as_str(), None), |(o, r)| (o, Some(r)));
        token(Some(org), "organization", 1..=32, alnum_dash)?;
        let domain = validate_hostname(&format!("{org}.{}", rest.unwrap_or("zulipchat.com")))?;
        let mut path = u.path.clone();
        let tok = match u.get("token") {
            Some(t) => t.to_string(),
            None if !path.is_empty() => path.remove(0),
            None => return Err(ParseError::Missing("token")),
        };
        let tok = token(Some(&tok), "token", 32..=32, |c| c.is_ascii_alphanumeric())?;
        let mut targets = Vec::new();
        for t in path.into_iter().chain(u.get_list("to")) {
            let t = t.trim_start_matches('#').to_string();
            let ok = if t.contains('@') {
                t.len() <= 254 && !t.chars().any(char::is_whitespace)
            } else {
                (1..=60).contains(&t.chars().count()) && t.chars().all(|c| c.is_alphanumeric() || "_-. ".contains(c))
            };
            if !ok {
                return Err(invalid("target", "invalid stream or email"));
            }
            targets.push(t);
        }
        if targets.is_empty() {
            targets.push("general".into());
        }
        Ok(Self { botname, base: base_url(true, &domain, u.port, &[])?, domain, token: secret(tok), targets })
    }
}

pub(crate) fn parse(url: &str) -> Result<Box<dyn Notifier>, ParseError> {
    Ok(Box::new(Zulip::from_url(url)?))
}

#[async_trait]
impl Notifier for Zulip {
    fn service(&self) -> &'static ServiceInfo {
        &INFO
    }

    fn redacted_url(&self) -> String {
        let t: Vec<String> = self.targets.iter().map(|t| crate::url::enc(t)).collect();
        format!("zulip://{}@{}/{MASK}/{}", self.botname, self.domain, t.join("/"))
    }

    fn target_hosts(&self) -> Vec<String> {
        vec![display_host(&self.base)]
    }

    async fn send(&self, transport: &Transport, message: &Message) -> Outcome {
        let url = join(&self.base, &["api", "v1", "messages"]);
        let title = title_text(message);
        let topic = if title.is_empty() { APP_ID.to_string() } else { truncate(&title, 60) };
        let content =
            merged(&Message { title: String::new(), ..message.clone() }, BodyFormat::Markdown, INFO.max_body_len);
        let email = format!("{}-bot@{}", self.botname, self.domain);
        let fixed = self.domain.ends_with(".zulipchat.com") && is_host(&self.base, &self.domain);
        let mut outcomes = Vec::new();
        for t in &self.targets {
            let kind = if t.contains('@') { "private" } else { "stream" };
            let form = vec![
                ("type".to_string(), kind.to_string()),
                ("to".to_string(), t.clone()),
                ("topic".to_string(), topic.clone()),
                ("content".to_string(), content.clone()),
            ];
            let req = HttpRequest::post(url.clone()).form(form).basic(&email, Some(expose(&self.token))).fixed(fixed);
            outcomes.push(transport.send(req, |v| json_str(v, "id")).await);
        }
        combine(outcomes)
    }
}
