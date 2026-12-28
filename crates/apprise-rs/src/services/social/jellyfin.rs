//! Jellyfin (Emby-compatible endpoints). Ported from Apprise `jellyfin.py`;
//! the implementation is shared with [`super::emby`].

use crate::ServiceInfo;

pub(crate) static INFO: ServiceInfo = ServiceInfo {
    id: "jellyfin",
    name: "Jellyfin",
    schemas: &["jellyfin", "jellyfins"],
    docs_url: "https://appriseit.com/services/jellyfin/",
    tier: 2,
    supports_markdown: false,
    supports_html: false,
    max_body_len: None,
    example: "jellyfins://{user}:{password}@{host}",
};

pub(crate) use super::emby::parse;
