//! Notifiarr. Ported from Apprise `notifiarr.py`.

use async_trait::async_trait;
use secrecy::SecretString;
use serde_json::json;
use url::Url;

use super::common::*;
use crate::format::title_text;
use crate::services::*;
use crate::transport::HttpRequest;
use crate::url::AppriseUrl;
use crate::{Message, Transport};

pub(crate) static INFO: ServiceInfo = ServiceInfo {
    id: "notifiarr",
    name: "Notifiarr",
    schemas: &["notifiarr"],
    docs_url: "https://github.com/caronc/apprise/wiki/Notify_notifiarr",
    tier: 2,
    supports_markdown: false,
    supports_html: false,
    max_body_len: Some(4096),
    example: "notifiarr://{apikey}/{channel_id}",
};

const API: &str = "https://notifiarr.com/api/v1/notification/apprise";

pub(crate) struct Notifiarr {
    apikey: SecretString,
    channels: Vec<u64>,
    event: u64,
    include_image: bool,
    source: Option<String>,
    pub(crate) base: Url,
}

fn channel(t: &str) -> Result<u64, ParseError> {
    let t = t.trim();
    let t = t.strip_prefix('#').or_else(|| t.strip_prefix("%35")).unwrap_or(t);
    t.parse::<u64>().map_err(|_| invalid("channel", format!("`{t}` is not a Discord channel id")))
}

/// Discord-style mentions (`<@id>`, `<@&id>`, `@name`) found in the body.
fn mentions(body: &str) -> (Vec<String>, Vec<String>, Vec<String>) {
    let (mut users, mut roles, mut content) = (Vec::new(), Vec::new(), Vec::new());
    let chars: Vec<char> = body.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        let start = i;
        let open = chars[i] == '<';
        if open {
            i += 1;
        }
        if chars.get(i) != Some(&'@') {
            i = start + 1;
            continue;
        }
        i += 1;
        let role = chars.get(i) == Some(&'&');
        if role {
            i += 1;
        }
        let digits: String = chars[i..].iter().take_while(|c| c.is_ascii_digit()).collect();
        if !digits.is_empty() {
            i += digits.len();
            if chars.get(i) == Some(&'>') {
                i += 1;
            }
            if role {
                content.push(format!("<@&{digits}>"));
                roles.push(digits);
            } else {
                content.push(format!("<@{digits}>"));
                users.push(digits);
            }
            continue;
        }
        if !open && !role {
            let name: String = chars[i..].iter().take_while(|c| c.is_ascii_alphanumeric()).collect();
            if !name.is_empty() {
                i += name.len();
                content.push(format!("@{name}"));
                continue;
            }
        }
        i = start + 1;
    }
    (users, roles, content)
}

impl Notifiarr {
    pub(crate) fn from_url(url: &str) -> Result<Self, ParseError> {
        let u = AppriseUrl::parse(url)?;
        let mut targets = u.path.clone();
        let key = match u.get_any(&["apikey", "key"]) {
            Some(k) => {
                if !u.host.is_empty() {
                    targets.push(u.host.clone());
                }
                k.to_string()
            }
            None => u.host.clone(),
        };
        let key = token(Some(&key), "apikey", 1..=256, token_char)?;
        for t in u.get_list("to") {
            targets.extend(t.split(['#', '/', '\\']).filter(|s| !s.is_empty()).map(str::to_string));
        }
        let channels = targets.iter().map(|t| channel(t)).collect::<Result<Vec<_>, _>>()?;
        if channels.is_empty() {
            return Err(ParseError::Missing("channel"));
        }
        let event = u.get("event").map(|e| e.parse::<u64>().map_err(|_| invalid("event", "must be a number")));
        let source = u
            .get_any(&["source", "from"])
            .map(|s| token(Some(s), "source", 1..=128, |c| !c.is_control()))
            .transpose()?;
        Ok(Self {
            apikey: secret(key),
            channels,
            event: event.transpose()?.unwrap_or(0),
            include_image: u.get_bool("image", false),
            source,
            base: fixed_base(API),
        })
    }
}

pub(crate) fn parse(url: &str) -> Result<Box<dyn Notifier>, ParseError> {
    Ok(Box::new(Notifiarr::from_url(url)?))
}

#[async_trait]
impl Notifier for Notifiarr {
    fn service(&self) -> &'static ServiceInfo {
        &INFO
    }

    fn redacted_url(&self) -> String {
        let chans: Vec<String> = self.channels.iter().map(|c| format!("%23{c}")).collect();
        let mut parts = vec![MASK.to_string()];
        parts.extend(chans);
        let parts: Vec<&str> = parts.iter().map(String::as_str).collect();
        redacted(
            "notifiarr",
            &parts,
            &[
                ("image", if self.include_image { "yes" } else { "no" }.into()),
                ("source", self.source.clone().unwrap_or_default()),
                ("event", if self.event > 0 { self.event.to_string() } else { String::new() }),
            ],
        )
    }

    fn target_hosts(&self) -> Vec<String> {
        vec![display_host(&self.base)]
    }

    async fn send(&self, transport: &Transport, message: &Message) -> Outcome {
        let body = text(message, INFO.max_body_len);
        let (users, roles, content) = mentions(&body);
        let first = |v: &Vec<String>| v.first().and_then(|s| s.parse::<u64>().ok()).unwrap_or(0);
        let image = image_url(message.notify_type, "256x256");
        let mut outcomes = Vec::new();
        for ch in &self.channels {
            let mut payload = json!({
                "source": self.source.as_deref().unwrap_or(APP_ID),
                "type": type_str(message.notify_type),
                "notification": {
                    "update": self.event > 0,
                    "name": APP_ID,
                    "event": if self.event > 0 { self.event.to_string() } else { String::new() },
                },
                "discord": {
                    "color": color(message.notify_type),
                    "ping": { "pingUser": first(&users), "pingRole": first(&roles) },
                    "text": {
                        "title": title_text(message),
                        "content": if content.is_empty() { String::new() } else { format!("👉 {}", content.join(" ")) },
                        "description": body,
                        "footer": APP_ID,
                    },
                    "ids": { "channel": ch },
                },
            });
            if self.include_image {
                payload["discord"]["text"]["icon"] = json!(image);
                payload["discord"]["images"] = json!({ "thumbnail": image });
            }
            let req = HttpRequest::post(self.base.clone())
                .header("Accept", "text/plain")
                .header("X-api-Key", expose(&self.apikey))
                .json(payload)
                .fixed(is_host(&self.base, "notifiarr.com"))
                .secret(expose(&self.apikey));
            outcomes.push(transport.send(req, |_| None).await);
        }
        combine(outcomes)
    }
}

#[cfg(test)]
mod unit {
    #[test]
    fn detects_mentions() {
        let (u, r, c) = super::mentions("hi <@123> and <@&456> @here x@ <@>");
        assert_eq!(u, vec!["123"]);
        assert_eq!(r, vec!["456"]);
        assert_eq!(c, vec!["<@123>", "<@&456>", "@here"]);
    }
}
