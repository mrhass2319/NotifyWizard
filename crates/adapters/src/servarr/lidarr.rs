//! Lidarr: artist/album payloads, API v1.

use shared_types::AppKind;

use super::common::{Flavor, Profile};

pub(crate) const PROFILE: Profile = Profile { app: AppKind::Lidarr, flavor: Flavor::Music, api: "/api/v1" };
