//! Radarr: movie payloads, API v3.

use shared_types::AppKind;

use super::common::{Flavor, Profile};

pub(crate) const PROFILE: Profile = Profile { app: AppKind::Radarr, flavor: Flavor::Movie, api: "/api/v3" };
