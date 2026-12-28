//! Servarr family adapters.

pub(crate) mod common;
mod lidarr;
mod prowlarr;
mod radarr;
mod sonarr;
mod whisparr;

use shared_types::AppKind;

pub(crate) use common::Profile;

pub(crate) fn profile(app: AppKind) -> Option<Profile> {
    Some(match app {
        AppKind::Sonarr => sonarr::PROFILE,
        AppKind::Radarr => radarr::PROFILE,
        AppKind::Lidarr => lidarr::PROFILE,
        AppKind::Prowlarr => prowlarr::PROFILE,
        AppKind::WhisparrV2 => whisparr::PROFILE_V2,
        AppKind::WhisparrEros => whisparr::PROFILE_EROS,
        _ => return None,
    })
}
