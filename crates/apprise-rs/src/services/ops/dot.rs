//! Dot. (MindReset e-ink display). Ported from Apprise `dot.py`.

use async_trait::async_trait;
use secrecy::SecretString;
use serde_json::json;
use url::Url;

use super::super::*;
use super::common::{choice, secret_token, text};
use crate::format::{body_as, title_text};
use crate::transport::HttpRequest;
use crate::url::{enc, join, AppriseUrl};
use crate::{BodyFormat, Message, Transport};

pub(crate) static INFO: ServiceInfo = ServiceInfo {
    id: "dot",
    name: "Dot.",
    schemas: &["dot"],
    docs_url: "https://appriseit.com/services/dot/",
    tier: 2,
    supports_markdown: false,
    supports_html: false,
    max_body_len: None,
    example: "dot://{apikey}@{device_id}/",
};

const API: &str = "https://dot.mindreset.tech/api/authV2/open/device/";
const HOST: &str = "dot.mindreset.tech";
const DITHER_TYPES: &[&str] = &["DIFFUSION", "ORDERED", "NONE"];
const DITHER_KERNELS: &[&str] = &[
    "THRESHOLD",
    "ATKINSON",
    "BURKES",
    "FLOYD_STEINBERG",
    "SIERRA2",
    "STUCKI",
    "JARVIS_JUDICE_NINKE",
    "DIFFUSION_ROW",
    "DIFFUSION_COLUMN",
    "DIFFUSION_2D",
];

pub(crate) struct Dot {
    apikey: SecretString,
    device_id: String,
    image_mode: bool,
    refresh: bool,
    signature: Option<String>,
    icon: Option<String>,
    image: Option<String>,
    link: Option<String>,
    border: Option<u8>,
    dither_type: Option<&'static str>,
    dither_kernel: Option<&'static str>,
    task_key: Option<String>,
    pub(crate) base: Url,
}

fn b64(u: &AppriseUrl, key: &'static str) -> Result<Option<String>, ParseError> {
    match u.get(key).map(str::trim).filter(|v| !v.is_empty()) {
        None => Ok(None),
        Some(v) if v.len() <= 4_000_000 && v.chars().all(|c| c.is_ascii_alphanumeric() || "+/=".contains(c)) => {
            Ok(Some(v.to_string()))
        }
        Some(_) => Err(invalid(key, "expected base64 data")),
    }
}

fn upper_choice(
    u: &AppriseUrl,
    key: &'static str,
    values: &[&'static str],
) -> Result<Option<&'static str>, ParseError> {
    match u.get(key).map(str::trim).filter(|v| !v.is_empty()) {
        None => Ok(None),
        Some(v) => values
            .iter()
            .copied()
            .find(|x| x.eq_ignore_ascii_case(v))
            .map(Some)
            .ok_or_else(|| invalid(key, format!("unsupported value `{v}`"))),
    }
}

impl Dot {
    pub(crate) fn from_url(url: &str) -> Result<Self, ParseError> {
        let u = AppriseUrl::parse(url)?;
        let apikey = secret_token(u.user.as_deref(), "apikey", 1..=512)?;
        let device_id = token(Some(&u.host), "device_id", 1..=128, alnum_dash)?;
        let mode = u.get("mode").or(u.path.first().map(String::as_str)).and_then(|m| choice(m, &["text", "image"]));
        let border = match u.get("border").map(str::trim).filter(|v| !v.is_empty()) {
            None => None,
            Some("0") => Some(0),
            Some("1") => Some(1),
            Some(_) => return Err(invalid("border", "expected 0 or 1")),
        };
        let image = b64(&u, "image")?;
        let image_mode = mode == Some("image");
        if image_mode && image.is_none() {
            return Err(invalid("image", "image mode requires `image` base64 data"));
        }
        Ok(Self {
            apikey: secret(apikey),
            device_id,
            image_mode,
            refresh: u.get_bool("refresh", true),
            signature: text(&u, &["signature"], "signature", 256)?,
            icon: b64(&u, "icon")?,
            image,
            link: text(&u, &["link"], "link", 2048)?,
            border,
            dither_type: upper_choice(&u, "dither_type", DITHER_TYPES)?,
            dither_kernel: upper_choice(&u, "dither_kernel", DITHER_KERNELS)?,
            task_key: text(&u, &["task_key"], "task_key", 256)?,
            base: fixed_base(API),
        })
    }

    fn request(&self, kind: &str, payload: serde_json::Value) -> HttpRequest {
        HttpRequest::post(join(&self.base, &[&self.device_id, kind]))
            .bearer(expose(&self.apikey))
            .json(payload)
            .fixed(is_host(&self.base, HOST))
    }
}

pub(crate) fn parse(url: &str) -> Result<Box<dyn Notifier>, ParseError> {
    Ok(Box::new(Dot::from_url(url)?))
}

#[async_trait]
impl Notifier for Dot {
    fn service(&self) -> &'static ServiceInfo {
        &INFO
    }

    fn redacted_url(&self) -> String {
        let mut q = format!(
            "mode={}&refresh={}",
            if self.image_mode { "image" } else { "text" },
            if self.refresh { "yes" } else { "no" }
        );
        for (k, v) in [("signature", &self.signature), ("link", &self.link), ("task_key", &self.task_key)] {
            if let Some(v) = v {
                q.push_str(&format!("&{k}={}", enc(v)));
            }
        }
        for (k, v) in [("icon", &self.icon), ("image", &self.image)] {
            if v.is_some() {
                q.push_str(&format!("&{k}=..."));
            }
        }
        if let Some(b) = self.border {
            q.push_str(&format!("&border={b}"));
        }
        for (k, v) in [("dither_type", self.dither_type), ("dither_kernel", self.dither_kernel)] {
            if let Some(v) = v {
                q.push_str(&format!("&{k}={v}"));
            }
        }
        format!("dot://{MASK}@{}/?{q}", enc(&self.device_id))
    }

    fn target_hosts(&self) -> Vec<String> {
        vec![display_host(&self.base)]
    }

    async fn send(&self, transport: &Transport, message: &Message) -> Outcome {
        let mut outcomes = Vec::new();
        if !self.image_mode {
            let title = title_text(message);
            let body = body_as(message, BodyFormat::Text, None);
            let mut p = json!({ "refreshNow": self.refresh });
            if !title.is_empty() {
                p["title"] = json!(title);
            }
            if !body.is_empty() {
                p["message"] = json!(body);
            }
            for (k, v) in [
                ("signature", &self.signature),
                ("icon", &self.icon),
                ("link", &self.link),
                ("taskKey", &self.task_key),
            ] {
                if let Some(v) = v {
                    p[k] = json!(v);
                }
            }
            outcomes.push(transport.send(self.request("text", p), |_| None).await);
        }
        if let Some(img) = &self.image {
            let mut p = json!({ "image": img, "refreshNow": self.refresh });
            if let Some(l) = &self.link {
                p["link"] = json!(l);
            }
            if let Some(b) = self.border {
                p["border"] = json!(b);
            }
            if let Some(d) = self.dither_type {
                p["ditherType"] = json!(d);
            }
            if let Some(d) = self.dither_kernel {
                p["ditherKernel"] = json!(d);
            }
            if let Some(t) = &self.task_key {
                p["taskKey"] = json!(t);
            }
            outcomes.push(transport.send(self.request("image", p), |_| None).await);
        }
        combine(outcomes)
    }
}
