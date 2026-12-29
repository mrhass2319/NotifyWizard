//! Static assets: stylesheet (plus generated brand colour classes) and app icons.

use std::sync::LazyLock;

use axum::extract::Path;
use axum::http::{header, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use shared_types::AppKind;

/// CSP for served SVG files (inline `style` attributes only, nothing else).
pub const SVG_CSP: &str = "default-src 'none'; style-src 'unsafe-inline'; sandbox";

fn is_hex_color(c: &str) -> bool {
    c.len() == 7 && c.starts_with('#') && c[1..].chars().all(|ch| ch.is_ascii_hexdigit())
}

/// `app.css` followed by `.tile-<slug> { --tile: <brand colour> }` rules.
pub static APP_CSS: LazyLock<String> = LazyLock::new(|| {
    let mut css = String::from(crate::ui::APP_CSS);
    css.push_str("\n/* Generated brand colours */\n");
    for app in AppKind::ALL {
        let b = templates::brand(app);
        if is_hex_color(b.color) {
            css.push_str(&format!(".tile-{} {{ --tile: {}; }}\n", app.slug(), b.color));
        }
    }
    css
});

pub async fn app_css() -> Response {
    let mut res = APP_CSS.as_str().into_response();
    let h = res.headers_mut();
    h.insert(header::CONTENT_TYPE, HeaderValue::from_static("text/css; charset=utf-8"));
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("public, max-age=86400"));
    res
}

/// Embedded SVG for an app slug (fixed allowlist; compile-time embedded).
pub fn icon_svg(app: AppKind) -> &'static str {
    match app {
        AppKind::Sonarr => include_str!("../../ui/icons/sonarr.svg"),
        AppKind::Radarr => include_str!("../../ui/icons/radarr.svg"),
        AppKind::Lidarr => include_str!("../../ui/icons/lidarr.svg"),
        AppKind::Prowlarr => include_str!("../../ui/icons/prowlarr.svg"),
        AppKind::WhisparrV2 => include_str!("../../ui/icons/whisparr_v2.svg"),
        AppKind::WhisparrEros => include_str!("../../ui/icons/whisparr_eros.svg"),
        AppKind::BookOrbit => include_str!("../../ui/icons/book_orbit.svg"),
        AppKind::Audiobookshelf => include_str!("../../ui/icons/audiobookshelf.svg"),
        AppKind::Shelfmark => include_str!("../../ui/icons/shelfmark.svg"),
        AppKind::Seerr => include_str!("../../ui/icons/seerr.svg"),
        AppKind::Ombi => include_str!("../../ui/icons/ombi.svg"),
        AppKind::Bazarr => include_str!("../../ui/icons/bazarr.svg"),
        AppKind::Unpackerr => include_str!("../../ui/icons/unpackerr.svg"),
        AppKind::Recyclarr => include_str!("../../ui/icons/recyclarr.svg"),
        AppKind::Qbittorrent => include_str!("../../ui/icons/qbittorrent.svg"),
        AppKind::Slskd => include_str!("../../ui/icons/slskd.svg"),
        AppKind::Jdownloader => include_str!("../../ui/icons/jdownloader.svg"),
        AppKind::Questarr => include_str!("../../ui/icons/questarr.svg"),
        AppKind::Custom => include_str!("../../ui/icons/custom.svg"),
    }
}

/// `GET /static/icons/{file}` — only `<known app slug>.svg`.
pub async fn icon(Path(file): Path<String>) -> Response {
    let Some(app) = file.strip_suffix(".svg").and_then(AppKind::from_slug) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let mut res = icon_svg(app).into_response();
    let h = res.headers_mut();
    h.insert(header::CONTENT_TYPE, HeaderValue::from_static("image/svg+xml"));
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("public, max-age=604800, immutable"));
    h.insert(header::X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    h.insert(header::CONTENT_SECURITY_POLICY, HeaderValue::from_static(SVG_CSP));
    res
}
