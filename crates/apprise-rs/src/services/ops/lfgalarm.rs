//! LFG Alarm. Ported from Apprise `lfgalarm.py`.

use async_trait::async_trait;
use secrecy::SecretString;
use url::Url;

use super::super::*;
use super::common::send_check;
use crate::transport::HttpRequest;
use crate::url::{join, AppriseUrl};
use crate::{Message, Transport};

pub(crate) static INFO: ServiceInfo = ServiceInfo {
    id: "lfgalarm",
    name: "LFG Alarm",
    schemas: &["lfg"],
    docs_url: "https://appriseit.com/services/lfgalarm/",
    tier: 2,
    supports_markdown: false,
    supports_html: false,
    max_body_len: None,
    example: "lfg://{token}",
};

const API: &str = "https://api.lfg.gm/horn/";
const HOST: &str = "api.lfg.gm";

pub(crate) struct LfgAlarm {
    token: SecretString,
    pub(crate) base: Url,
}

fn valid(t: Option<&str>) -> Result<String, ParseError> {
    token(t, "token", 32..=32, |c| c.is_ascii_alphanumeric())
}

impl LfgAlarm {
    pub(crate) fn from_url(url: &str) -> Result<Self, ParseError> {
        let u = AppriseUrl::parse(url)?;
        let tok = valid(u.get("token").or(Some(&u.host)))?;
        Ok(Self { token: secret(tok), base: fixed_base(API) })
    }
}

pub(crate) fn parse(url: &str) -> Result<Box<dyn Notifier>, ParseError> {
    Ok(Box::new(LfgAlarm::from_url(url)?))
}

pub(crate) fn parse_native(url: &str) -> Option<Result<Box<dyn Notifier>, ParseError>> {
    let (scheme, rest) = url.split_once("://")?;
    if !scheme.eq_ignore_ascii_case("https") && !scheme.eq_ignore_ascii_case("http") {
        return None;
    }
    let (host, rest) = rest.split_once('/')?;
    if !host.eq_ignore_ascii_case(HOST) {
        return None;
    }
    let rest = rest.strip_prefix("horn/")?;
    let (tok, query) = rest.split_once('?').map_or((rest, None), |(t, q)| (t, Some(q)));
    let tok = tok.strip_suffix('/').unwrap_or(tok);
    valid(Some(tok)).ok()?;
    let q = query.map(|q| format!("/?{q}")).unwrap_or_default();
    Some(parse(&format!("lfg://{tok}{q}")))
}

#[async_trait]
impl Notifier for LfgAlarm {
    fn service(&self) -> &'static ServiceInfo {
        &INFO
    }

    fn redacted_url(&self) -> String {
        format!("lfg://{MASK}/")
    }

    fn target_hosts(&self) -> Vec<String> {
        vec![display_host(&self.base)]
    }

    async fn send(&self, transport: &Transport, _message: &Message) -> Outcome {
        let tok = expose(&self.token);
        let req = HttpRequest::post(join(&self.base, &[tok])).fixed(is_host(&self.base, HOST)).secret(tok);
        send_check(transport, req, |v| {
            if v.get("fired").and_then(|f| f.as_bool()) == Some(true) {
                Ok(None)
            } else {
                Err("alarm did not fire".into())
            }
        })
        .await
    }
}
