//! Application brands: official colours (taken from each project's logo /
//! UI theme) and icons.
//!
//! SVG icons live in `crates/hub/ui/icons/<slug>.svg` (served by the hub at
//! `/static/icons/<slug>.svg`); most come from homarr-labs/dashboard-icons
//! (Apache-2.0), the rest are simple original glyphs. Email icons are the
//! https PNG renditions from the same project's jsDelivr CDN.

use shared_types::AppKind;

use crate::Brand;

macro_rules! icons {
    ($slug:literal, $png:literal) => {
        (
            concat!("https://cdn.jsdelivr.net/gh/homarr-labs/dashboard-icons/png/", $png, ".png"),
            concat!("/static/icons/", $slug, ".svg"),
        )
    };
    ($slug:literal) => {
        ("", concat!("/static/icons/", $slug, ".svg"))
    };
}

/// `(color, on_color, (icon_url, icon_path), monogram)`.
type Row = (&'static str, &'static str, (&'static str, &'static str), &'static str);

fn row(app: AppKind) -> Row {
    const DARK: &str = "#111827";
    const WHITE: &str = "#ffffff";
    match app {
        AppKind::Sonarr => ("#35c5f4", DARK, icons!("sonarr", "sonarr"), "S"),
        AppKind::Radarr => ("#ffc230", DARK, icons!("radarr", "radarr"), "R"),
        AppKind::Lidarr => ("#00a65b", WHITE, icons!("lidarr", "lidarr"), "L"),
        AppKind::Prowlarr => ("#e66000", WHITE, icons!("prowlarr", "prowlarr"), "P"),
        AppKind::WhisparrV2 => ("#ff69b4", DARK, icons!("whisparr_v2", "whisparr"), "W"),
        AppKind::WhisparrEros => ("#ff69b4", DARK, icons!("whisparr_eros", "whisparr"), "WE"),
        AppKind::BookOrbit => ("#262624", WHITE, icons!("book_orbit", "bookorbit"), "BO"),
        AppKind::Audiobookshelf => ("#cd9d49", DARK, icons!("audiobookshelf", "audiobookshelf"), "A"),
        AppKind::Shelfmark => ("#3f7f7a", WHITE, icons!("shelfmark", "shelfmark"), "SM"),
        AppKind::Seerr => ("#4f65f5", WHITE, icons!("seerr", "seerr"), "Se"),
        AppKind::Ombi => ("#e37200", WHITE, icons!("ombi", "ombi"), "O"),
        AppKind::Bazarr => ("#2d2d2d", WHITE, icons!("bazarr", "bazarr"), "B"),
        AppKind::Unpackerr => ("#3d9a4f", WHITE, icons!("unpackerr", "unpackerr"), "U"),
        AppKind::Recyclarr => ("#6db653", DARK, icons!("recyclarr", "recyclarr"), "Rc"),
        AppKind::Qbittorrent => ("#356ebf", WHITE, icons!("qbittorrent", "qbittorrent"), "qB"),
        AppKind::Slskd => ("#0072ff", WHITE, icons!("slskd", "slskd"), "Sk"),
        AppKind::Jdownloader => ("#f7b500", DARK, icons!("jdownloader", "jdownloader"), "JD"),
        AppKind::Questarr => ("#1f3b5c", WHITE, icons!("questarr", "questarr"), "Q"),
        AppKind::Custom => ("#64748b", WHITE, icons!("custom"), "•"),
    }
}

pub(crate) fn of(app: AppKind) -> Brand {
    let (color, on_color, (icon_url, icon_path), monogram) = row(app);
    Brand { name: app.display_name(), color, on_color, icon_url, icon_path, monogram }
}

/// Neutral NotifyWizard accent used for newsletters and unknown apps.
pub(crate) const NEUTRAL: &str = "#6366f1";

/// `#rrggbb` check for colours coming from callers.
pub(crate) fn is_hex_color(s: &str) -> bool {
    s.len() == 7 && s.starts_with('#') && s.bytes().skip(1).all(|b| b.is_ascii_hexdigit())
}

/// Https-only URL (no credentials-looking `@`, quotes, whitespace or controls), <= 2048 bytes.
pub(crate) fn safe_https(url: &str) -> Option<&str> {
    let u = url.trim();
    let ok = u.len() <= 2048
        && u.get(..8).is_some_and(|p| p.eq_ignore_ascii_case("https://"))
        && u.len() > 8
        && !u.chars().any(|c| c.is_whitespace() || c.is_control() || matches!(c, '"' | '\'' | '<' | '>' | '\\'))
        && !u[8..].split(['/', '?', '#']).next().unwrap_or_default().contains('@');
    ok.then_some(u)
}
