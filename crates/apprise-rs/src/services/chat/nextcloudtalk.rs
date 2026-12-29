//! Nextcloud Talk chat messages (user auth or bot secret). Ported from
//! Apprise `nextcloudtalk.py`.

use async_trait::async_trait;
use hmac::{Hmac, KeyInit as _, Mac};
use secrecy::SecretString;
use serde_json::json;
use sha2::Sha256;
use url::Url;

use super::common::{custom_headers, opaque, url_prefix};
use crate::format::{body_as, title_text, truncate};
use crate::services::*;
use crate::transport::{rejected, HttpRequest};
use crate::url::{enc, join, AppriseUrl};
use crate::{BodyFormat, Message, Transport};

pub(crate) static INFO: ServiceInfo = ServiceInfo {
    id: "nextcloudtalk",
    name: "Nextcloud Talk",
    schemas: &["nctalk", "nctalks"],
    docs_url: "https://appriseit.com/services/nextcloudtalk/",
    tier: 2,
    supports_markdown: false,
    supports_html: false,
    max_body_len: Some(32000),
    example: "nctalks://{user}:{password}@{host}/{room_id}",
};

enum Auth {
    User { user: String, password: SecretString },
    Bot { secret: SecretString },
}

pub(crate) struct NextcloudTalk {
    auth: Auth,
    targets: Vec<String>,
    silent: bool,
    headers: Vec<(String, String)>,
    secure: bool,
    pub(crate) base: Url,
}

impl NextcloudTalk {
    pub(crate) fn from_url(url: &str) -> Result<Self, ParseError> {
        let u = AppriseUrl::parse(url)?;
        let secure = u.schema == "nctalks";
        let auth = match (u.get("secret"), &u.user, &u.password) {
            (Some(s), _, _) => Auth::Bot { secret: secret(opaque(Some(s), "secret")?) },
            (None, Some(user), Some(pw)) => Auth::User { user: user.clone(), password: secret(pw.clone()) },
            _ => return Err(ParseError::Missing("user and password, or secret")),
        };
        let mut targets = Vec::new();
        for t in &u.path {
            targets.push(token(Some(t), "room_id", 1..=64, alnum_dash)?);
        }
        if targets.is_empty() {
            return Err(ParseError::Missing("targets"));
        }
        let prefix = url_prefix(u.get("url_prefix"))?;
        Ok(Self {
            auth,
            targets,
            silent: u.get_bool("silent", false),
            headers: custom_headers(&u.headers)?,
            secure,
            base: u.base_url(secure, &prefix)?,
        })
    }
}

pub(crate) fn parse(url: &str) -> Result<Box<dyn Notifier>, ParseError> {
    Ok(Box::new(NextcloudTalk::from_url(url)?))
}

pub(super) fn signature(secret: &str, random: &str, message: &str) -> Option<String> {
    let mut mac = Hmac::<Sha256>::new_from_slice(secret.as_bytes()).ok()?;
    mac.update(random.as_bytes());
    mac.update(message.as_bytes());
    Some(hex::encode(mac.finalize().into_bytes()))
}

#[async_trait]
impl Notifier for NextcloudTalk {
    fn service(&self) -> &'static ServiceInfo {
        &INFO
    }

    fn redacted_url(&self) -> String {
        let schema = if self.secure { "nctalks" } else { "nctalk" };
        let (auth, mut q) = match &self.auth {
            Auth::User { user, .. } => (format!("{}:{MASK}@", enc(user)), Vec::new()),
            Auth::Bot { .. } => (String::new(), vec![format!("secret={MASK}")]),
        };
        q.push(format!("silent={}", if self.silent { "yes" } else { "no" }));
        let prefix = display_path(&self.base);
        if !prefix.is_empty() {
            q.push(format!("url_prefix={}", enc(&prefix)));
        }
        q.extend(self.headers.iter().map(|(k, _)| format!("+{}={MASK}", enc(k))));
        format!("{schema}://{auth}{}/{}?{}", display_host(&self.base), self.targets.join("/"), q.join("&"))
    }

    fn target_hosts(&self) -> Vec<String> {
        vec![display_host(&self.base)]
    }

    async fn send(&self, transport: &Transport, message: &Message) -> Outcome {
        let title = truncate(&title_text(message), 255);
        let body = body_as(message, BodyFormat::Text, None);
        let head = if title.is_empty() { APP_ID.to_string() } else { title };
        let text = if body.is_empty() { head } else { format!("{head}\r\n{body}") };
        let text = truncate(&text, INFO.max_body_len.unwrap_or(32000));
        let mut payload = json!({ "message": text });
        if self.silent {
            payload["silent"] = json!(true);
        }
        let mut outcomes = Vec::new();
        for room in &self.targets {
            let mut segs = vec!["ocs", "v2.php", "apps", "spreed", "api", "v1"];
            match self.auth {
                Auth::User { .. } => segs.extend(["chat", room.as_str()]),
                Auth::Bot { .. } => segs.extend(["bot", room.as_str(), "message"]),
            }
            let mut req = HttpRequest::post(join(&self.base, &segs))
                .json(payload.clone())
                .header("OCS-APIRequest", "true")
                .header("Accept", "application/json");
            for (k, v) in &self.headers {
                req = req.header(k, v.clone()).secret(v);
            }
            req = match &self.auth {
                Auth::User { user, password } => req.basic(user, Some(expose(password))),
                Auth::Bot { secret } => {
                    let random = hex::encode(rand::random::<[u8; 32]>());
                    let Some(sig) = signature(expose(secret), &random, &text) else {
                        outcomes.push(rejected("cannot compute signature"));
                        continue;
                    };
                    req.header("X-Nextcloud-Talk-Bot-Random", random)
                        .header("X-Nextcloud-Talk-Bot-Signature", sig)
                        .secret(expose(secret))
                }
            };
            outcomes.push(transport.send(req, |_| None).await);
        }
        combine(outcomes)
    }
}
