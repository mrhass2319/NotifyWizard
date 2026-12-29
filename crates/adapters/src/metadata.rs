//! Cached lookup metadata (tags, profiles, indexers, categories, genres,
//! libraries) used by the hub's pickers and to resolve ids in events.
//!
//! Read-only GETs only. Every optional endpoint falls back to "empty" on
//! 404/403/odd payloads so older app versions keep working; the connector
//! refreshes this rarely (see `connector::poller::METADATA_INTERVAL`).

use chrono::Utc;
use serde_json::Value;
use shared_types::{AppKind, NormalizedEvent, SourceMetadata};

use crate::event::{as_list, id_str, s};
use crate::health::soft;
use crate::http::Api;
use crate::AdapterError;

/// At most this many Audiobookshelf libraries are asked for filter data.
const ABS_MAX_LIBRARIES: usize = 10;

fn names(v: Option<Value>, key: &str) -> Vec<String> {
    v.as_ref()
        .map(|v| as_list(v).into_iter().filter_map(|x| s(x, key)).map(str::to_owned).collect())
        .unwrap_or_default()
}

fn id_map(v: &Option<Value>, label: &str) -> std::collections::BTreeMap<String, String> {
    v.as_ref()
        .map(|v| as_list(v).into_iter().filter_map(|x| Some((id_str(x, "id")?, s(x, label)?.to_owned()))).collect())
        .unwrap_or_default()
}

fn str_list(v: Option<&Value>) -> Vec<String> {
    v.and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .filter_map(|x| x.as_str().or_else(|| s(x, "name")).or_else(|| s(x, "value")))
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default()
}

pub(crate) async fn collect(api: &Api<'_>) -> Result<SourceMetadata, AdapterError> {
    let app = api.spec.app;
    let mut m = SourceMetadata {
        app_name: Some(app.display_name().to_owned()),
        refreshed_at: Some(Utc::now()),
        ..Default::default()
    };
    if let Some(p) = crate::servarr::profile(app) {
        let status = api.get(&format!("{}/system/status", p.api), &[]).await?;
        m.app_name = s(&status, "appName").map(str::to_owned).or(m.app_name);
        m.version = s(&status, "version").map(str::to_owned);
        m.instance_name = s(&status, "instanceName").map(str::to_owned);
        let get = |path: &'static str| {
            let url = format!("{}{path}", p.api);
            async move { soft(api.get(&url, &[]).await) }
        };
        let tags = get("/tag").await?;
        m.tag_ids = id_map(&tags, "label");
        m.tags = names(tags, "label");
        m.indexers = names(get("/indexer").await?, "name");
        if app == AppKind::Prowlarr {
            m.applications = names(get("/applications").await?, "name");
        } else {
            let profiles = get("/qualityprofile").await?;
            m.quality_profile_ids = id_map(&profiles, "name");
            m.quality_profiles = names(profiles, "name");
            m.download_clients = names(get("/downloadclient").await?, "name");
        }
        return Ok(m.bounded());
    }
    match app {
        AppKind::Qbittorrent => {
            m.version = crate::qbittorrent::version(api).await?;
            let (cats, tags) = crate::qbittorrent::categories_and_tags(api).await?;
            m.categories = cats;
            m.tags = tags;
        }
        AppKind::Audiobookshelf => {
            m.version = soft(api.get("/status", &[]).await)?.and_then(|v| s(&v, "serverVersion").map(str::to_owned));
            let libs = api.get("/api/libraries", &[]).await?;
            let list = libs.get("libraries").map(as_list).unwrap_or_else(|| as_list(&libs));
            for lib in list {
                if let Some(n) = s(lib, "name") {
                    m.libraries.push(n.to_owned());
                }
            }
            for lib in libs.get("libraries").map(as_list).unwrap_or_default().into_iter().take(ABS_MAX_LIBRARIES) {
                let Some(id) =
                    id_str(lib, "id").filter(|i| i.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_'))
                else {
                    continue;
                };
                if let Some(f) = soft(api.get(&format!("/api/libraries/{id}/filterdata"), &[]).await)? {
                    m.genres.extend(str_list(f.get("genres")));
                    m.tags.extend(str_list(f.get("tags")));
                }
            }
        }
        AppKind::Seerr => {
            let status = api.get("/api/v1/status", &[]).await?;
            m.version = s(&status, "version").map(str::to_owned);
            for kind in ["movie", "tv"] {
                if let Some(g) = soft(api.get(&format!("/api/v1/genres/{kind}"), &[]).await)? {
                    m.genres.extend(names(Some(g), "name"));
                }
            }
        }
        AppKind::Bazarr => {
            let status = api.get("/api/system/status", &[]).await?;
            m.version = s(&status, "data.bazarr_version").map(str::to_owned);
        }
        AppKind::Slskd => {
            let app = api.get("/api/v0/application", &[]).await?;
            m.version = crate::slskd::version_of(&app);
        }
        AppKind::Questarr => {
            if let Some(lib) = soft(api.get("/api/integration/library", &[]).await)? {
                for g in crate::questarr::games(&lib) {
                    m.genres.extend(str_list(g.get("genres")));
                }
            }
        }
        _ => {}
    }
    Ok(m.bounded())
}

/// Resolve Servarr numeric tag / quality profile ids in event fields to labels.
pub fn enrich(event: &mut NormalizedEvent, meta: &SourceMetadata) {
    if let Some(Value::Array(tags)) = event.fields.get_mut("tags") {
        for t in tags.iter_mut() {
            let id = match t {
                Value::Number(n) => n.to_string(),
                _ => continue,
            };
            *t = match meta.tag_ids.get(&id) {
                Some(label) => Value::String(label.clone()),
                None => Value::String(format!("#{id}")),
            };
        }
    }
    if let Some(id) = event.fields.remove("quality_profile_id") {
        let id = match &id {
            Value::Number(n) => n.to_string(),
            Value::String(s) => s.clone(),
            _ => String::new(),
        };
        if let Some(name) = meta.quality_profile_ids.get(&id) {
            event.fields.insert("quality_profile".into(), Value::String(name.clone()));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use shared_types::{EventKind, Origin, Severity};

    #[test]
    fn enrich_resolves_ids() {
        let mut meta = SourceMetadata::default();
        meta.tag_ids.insert("1".into(), "4k".into());
        meta.quality_profile_ids.insert("7".into(), "HD-1080p".into());
        let mut ev = NormalizedEvent {
            dedup_key: "k".into(),
            source_id: "s".into(),
            app: AppKind::Sonarr,
            kind: EventKind::Grab,
            severity: Severity::Info,
            origin: Origin::Poll,
            occurred_at: Utc::now(),
            title: "t".into(),
            summary: String::new(),
            fields: Default::default(),
            sensitive: false,
        };
        ev.fields.insert("tags".into(), json!([1, 2, "anime"]));
        ev.fields.insert("quality_profile_id".into(), json!(7));
        enrich(&mut ev, &meta);
        assert_eq!(ev.fields.get("tags"), Some(&json!(["4k", "#2", "anime"])));
        assert_eq!(ev.fields.get("quality_profile"), Some(&json!("HD-1080p")));
        assert!(!ev.fields.contains_key("quality_profile_id"));
    }
}
