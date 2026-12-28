//! Feishu bot webhooks. Ported from Apprise `feishu.py` (same payload as Lark).

use super::lark::{Lark, Variant};
use crate::services::*;

pub(crate) static INFO: ServiceInfo = ServiceInfo {
    id: "feishu",
    name: "Feishu",
    schemas: &["feishu"],
    docs_url: "https://appriseit.com/services/feishu/",
    tier: 2,
    supports_markdown: true,
    supports_html: false,
    max_body_len: Some(19985),
    example: "feishu://{token}",
};

static FEISHU: Variant = Variant {
    info: &INFO,
    api: "https://open.feishu.cn/open-apis/bot/v2/hook/",
    host: "open.feishu.cn",
    trailing_slash: true,
    separator: "\r\n",
    token_ok: alnum_dash,
};

pub(crate) fn from_url(url: &str) -> Result<Lark, ParseError> {
    Lark::with_variant(url, &FEISHU)
}

pub(crate) fn parse(url: &str) -> Result<Box<dyn Notifier>, ParseError> {
    Ok(Box::new(from_url(url)?))
}
