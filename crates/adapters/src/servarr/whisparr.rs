//! Whisparr: v2 is Sonarr-shaped (sites/scenes), Eros is Radarr-shaped. Both API v3.
//! Events are always marked sensitive via `AppKind::sensitive_by_default`.

use shared_types::AppKind;

use super::common::{Flavor, Profile};

pub(crate) const PROFILE_V2: Profile = Profile { app: AppKind::WhisparrV2, flavor: Flavor::Episode, api: "/api/v3" };
pub(crate) const PROFILE_EROS: Profile = Profile { app: AppKind::WhisparrEros, flavor: Flavor::Movie, api: "/api/v3" };
