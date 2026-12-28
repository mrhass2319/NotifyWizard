//! Prowlarr: indexer manager; grabs, health and indexer status, API v1.

use shared_types::AppKind;

use super::common::{Flavor, Profile};

pub(crate) const PROFILE: Profile = Profile { app: AppKind::Prowlarr, flavor: Flavor::Indexer, api: "/api/v1" };
