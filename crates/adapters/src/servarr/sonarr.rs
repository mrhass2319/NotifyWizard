//! Sonarr: series/episode payloads, API v3.

use shared_types::AppKind;

use super::common::{Flavor, Profile};

pub(crate) const PROFILE: Profile = Profile { app: AppKind::Sonarr, flavor: Flavor::Episode, api: "/api/v3" };
