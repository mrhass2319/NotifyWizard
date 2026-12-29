//! Typed repository over the encrypted object store.
//!
//! All workspace-scoped functions take a [`WorkspaceId`], which is only
//! constructed after authorization (session membership, connector token,
//! verified webhook signature or an internal outbox entry). Collections are
//! namespaced by workspace id, so a handler cannot reach another tenant's
//! records without first holding that tenant's `WorkspaceId`.

use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;

use objstore::{Store, StoreError};
use serde::{de::DeserializeOwned, Serialize};
use serde_json::Value;
use tokio::sync::Mutex;

use crate::models::*;
use crate::util::{self, sha256_hex};

pub type Result<T> = std::result::Result<T, StoreError>;

/// Workspace id proven to be accessible by the current principal.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct WorkspaceId(String);

impl WorkspaceId {
    /// Only call after verifying the principal may access this workspace.
    pub(crate) fn authorized(id: impl Into<String>) -> Self {
        Self(id.into())
    }
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Display for WorkspaceId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

pub const USERS: &str = "global/users";
pub const USER_EMAIL: &str = "global/user_email";
pub const USER_OIDC: &str = "global/user_oidc";
pub const WORKSPACES: &str = "global/workspaces";
pub const MEMBERSHIPS: &str = "global/memberships";
pub const SESSIONS: &str = "global/sessions";
pub const INVITES: &str = "global/invites";
pub const ENROLLMENTS: &str = "global/enrollments";
pub const CONNECTOR_TOKENS: &str = "global/connector_tokens";
pub const OUTBOX: &str = "global/outbox";
pub const SVIX_SEEN: &str = "global/svix_seen";

/// Records stored in a fixed per-workspace collection.
pub trait WsEntity: Serialize + DeserializeOwned + Send + Sync {
    const COLL: &'static str;
}
impl WsEntity for Connector {
    const COLL: &'static str = "connectors";
}
impl WsEntity for Source {
    const COLL: &'static str = "sources";
}
impl WsEntity for Destination {
    const COLL: &'static str = "destinations";
}
impl WsEntity for Rule {
    const COLL: &'static str = "rules";
}
impl WsEntity for CustomTemplate {
    const COLL: &'static str = "templates";
}
impl WsEntity for RecipientList {
    const COLL: &'static str = "recipient_lists";
}

pub fn ws_coll(ws: &WorkspaceId, name: &str) -> String {
    format!("ws/{}/{}", ws.as_str(), name)
}

pub fn membership_id(user_id: &str, ws_id: &str) -> String {
    format!("{user_id}_{ws_id}")
}

pub fn email_key(email: &str) -> String {
    sha256_hex(email.trim().to_lowercase())
}

pub fn oidc_key(issuer: &str, sub: &str) -> String {
    sha256_hex(format!("{issuer}|{sub}"))
}

/// Event id: hash of source + dedup key (first 40 hex chars).
pub fn event_id(source_id: &str, dedup_key: &str) -> String {
    let mut h = sha256_hex(format!("{source_id}\n{dedup_key}"));
    h.truncate(40);
    h
}

// ---- backends -------------------------------------------------------------

/// collection -> id -> (version, value)
type MemCollections = HashMap<String, BTreeMap<String, (u64, Value)>>;

#[derive(Clone)]
enum Backend {
    Obj(Store),
    Mem(Arc<Mutex<MemCollections>>),
}

fn check_names(collection: &str, id: Option<&str>) -> Result<()> {
    let coll_ok = !collection.is_empty()
        && collection.len() <= 200
        && collection.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"_./-".contains(&b));
    if !coll_ok {
        return Err(StoreError::InvalidName(collection.to_owned()));
    }
    if let Some(id) = id {
        let id_ok =
            !id.is_empty() && id.len() <= 200 && id.bytes().all(|b| b.is_ascii_alphanumeric() || b"_.:-".contains(&b));
        if !id_ok {
            return Err(StoreError::InvalidName(id.to_owned()));
        }
    }
    Ok(())
}

#[derive(Clone)]
pub struct Repo {
    backend: Backend,
}

impl Repo {
    pub fn new(store: Store) -> Self {
        Self { backend: Backend::Obj(store) }
    }

    /// Volatile in-memory backend with the same semantics (tests, previews).
    pub fn in_memory() -> Self {
        Self { backend: Backend::Mem(Arc::new(Mutex::new(HashMap::new()))) }
    }

    // -- raw JSON operations

    async fn raw_get(&self, coll: &str, id: &str) -> Result<Option<(u64, Value)>> {
        check_names(coll, Some(id))?;
        match &self.backend {
            Backend::Obj(s) => Ok(s.get::<Value>(coll, id).await?.map(|v| (v.version, v.value))),
            Backend::Mem(m) => Ok(m.lock().await.get(coll).and_then(|c| c.get(id)).cloned()),
        }
    }

    async fn raw_put_if(&self, coll: &str, id: &str, expected: Option<u64>, value: &Value) -> Result<u64> {
        check_names(coll, Some(id))?;
        match &self.backend {
            Backend::Obj(s) => s.put_if(coll, id, expected, value).await,
            Backend::Mem(m) => {
                let mut g = m.lock().await;
                let c = g.entry(coll.to_owned()).or_default();
                let found = c.get(id).map(|(v, _)| *v);
                if found != expected {
                    return Err(StoreError::Conflict { expected, found });
                }
                let next = found.unwrap_or(0) + 1;
                c.insert(id.to_owned(), (next, value.clone()));
                Ok(next)
            }
        }
    }

    async fn raw_put(&self, coll: &str, id: &str, value: &Value) -> Result<u64> {
        check_names(coll, Some(id))?;
        match &self.backend {
            Backend::Obj(s) => s.put(coll, id, value).await,
            Backend::Mem(m) => {
                let mut g = m.lock().await;
                let c = g.entry(coll.to_owned()).or_default();
                let next = c.get(id).map(|(v, _)| *v).unwrap_or(0) + 1;
                c.insert(id.to_owned(), (next, value.clone()));
                Ok(next)
            }
        }
    }

    async fn raw_list(&self, coll: &str) -> Result<Vec<(String, u64, Value)>> {
        check_names(coll, None)?;
        match &self.backend {
            Backend::Obj(s) => {
                Ok(s.list::<Value>(coll).await?.into_iter().map(|v| (v.id, v.version, v.value)).collect())
            }
            Backend::Mem(m) => Ok(m
                .lock()
                .await
                .get(coll)
                .map(|c| c.iter().map(|(k, (ver, v))| (k.clone(), *ver, v.clone())).collect())
                .unwrap_or_default()),
        }
    }

    pub async fn list_ids(&self, coll: &str) -> Result<Vec<String>> {
        check_names(coll, None)?;
        match &self.backend {
            Backend::Obj(s) => s.list_ids(coll).await,
            Backend::Mem(m) => Ok(m.lock().await.get(coll).map(|c| c.keys().cloned().collect()).unwrap_or_default()),
        }
    }

    pub async fn delete(&self, coll: &str, id: &str) -> Result<bool> {
        check_names(coll, Some(id))?;
        match &self.backend {
            Backend::Obj(s) => s.delete(coll, id).await,
            Backend::Mem(m) => Ok(m.lock().await.get_mut(coll).and_then(|c| c.remove(id)).is_some()),
        }
    }

    // -- typed generic operations

    pub async fn get<T: DeserializeOwned>(&self, coll: &str, id: &str) -> Result<Option<(u64, T)>> {
        match self.raw_get(coll, id).await? {
            Some((ver, v)) => Ok(Some((ver, serde_json::from_value(v)?))),
            None => Ok(None),
        }
    }

    pub async fn get_value<T: DeserializeOwned>(&self, coll: &str, id: &str) -> Result<Option<T>> {
        Ok(self.get(coll, id).await?.map(|(_, v)| v))
    }

    pub async fn put<T: Serialize>(&self, coll: &str, id: &str, value: &T) -> Result<u64> {
        self.raw_put(coll, id, &serde_json::to_value(value)?).await
    }

    /// Compare-and-swap (`None` = must not exist).
    pub async fn put_if<T: Serialize>(&self, coll: &str, id: &str, expected: Option<u64>, value: &T) -> Result<u64> {
        self.raw_put_if(coll, id, expected, &serde_json::to_value(value)?).await
    }

    /// Read-modify-write with CAS retry. `f` returns `None` to abort.
    pub async fn update<T, F>(&self, coll: &str, id: &str, mut f: F) -> Result<Option<T>>
    where
        T: Serialize + DeserializeOwned,
        F: FnMut(Option<T>) -> Option<T>,
    {
        for _ in 0..16 {
            let cur = self.get::<T>(coll, id).await?;
            let (ver, val) = match cur {
                Some((v, t)) => (Some(v), Some(t)),
                None => (None, None),
            };
            let Some(new) = f(val) else { return Ok(None) };
            match self.put_if(coll, id, ver, &new).await {
                Ok(_) => return Ok(Some(new)),
                Err(StoreError::Conflict { .. }) => continue,
                Err(e) => return Err(e),
            }
        }
        Err(StoreError::Conflict { expected: None, found: None })
    }

    pub async fn list<T: DeserializeOwned>(&self, coll: &str) -> Result<Vec<(String, u64, T)>> {
        let mut out = Vec::new();
        for (id, ver, v) in self.raw_list(coll).await? {
            match serde_json::from_value(v) {
                Ok(t) => out.push((id, ver, t)),
                Err(e) => tracing::warn!(collection = coll, id = %id, error = %e, "skipping undecodable record"),
            }
        }
        Ok(out)
    }

    pub async fn list_values<T: DeserializeOwned>(&self, coll: &str) -> Result<Vec<T>> {
        Ok(self.list(coll).await?.into_iter().map(|(_, _, v)| v).collect())
    }

    // -- workspace entities

    pub async fn ws_get<T: WsEntity>(&self, ws: &WorkspaceId, id: &str) -> Result<Option<T>> {
        if !valid_id(id) {
            return Ok(None);
        }
        self.get_value(&ws_coll(ws, T::COLL), id).await
    }

    pub async fn ws_list<T: WsEntity>(&self, ws: &WorkspaceId) -> Result<Vec<T>> {
        self.list_values(&ws_coll(ws, T::COLL)).await
    }

    pub async fn ws_put<T: WsEntity>(&self, ws: &WorkspaceId, id: &str, value: &T) -> Result<u64> {
        self.put(&ws_coll(ws, T::COLL), id, value).await
    }

    pub async fn ws_update<T, F>(&self, ws: &WorkspaceId, id: &str, f: F) -> Result<Option<T>>
    where
        T: WsEntity,
        F: FnMut(Option<T>) -> Option<T>,
    {
        if !valid_id(id) {
            return Ok(None);
        }
        self.update(&ws_coll(ws, T::COLL), id, f).await
    }

    pub async fn ws_delete<T: WsEntity>(&self, ws: &WorkspaceId, id: &str) -> Result<bool> {
        if !valid_id(id) {
            return Ok(false);
        }
        self.delete(&ws_coll(ws, T::COLL), id).await
    }

    // -- settings

    pub async fn settings(&self, ws: &WorkspaceId) -> Result<Settings> {
        Ok(self.get_value(&ws_coll(ws, "settings"), "main").await?.unwrap_or_default())
    }

    pub async fn put_settings(&self, ws: &WorkspaceId, s: &Settings) -> Result<u64> {
        self.put(&ws_coll(ws, "settings"), "main", s).await
    }

    // -- users, workspaces, memberships

    pub async fn any_users(&self) -> Result<bool> {
        Ok(!self.list_ids(USERS).await?.is_empty())
    }

    pub async fn user(&self, id: &str) -> Result<Option<User>> {
        if !valid_id(id) {
            return Ok(None);
        }
        self.get_value(USERS, id).await
    }

    pub async fn user_by_email(&self, email: &str) -> Result<Option<User>> {
        match self.get_value::<String>(USER_EMAIL, &email_key(email)).await? {
            Some(uid) => self.user(&uid).await,
            None => Ok(None),
        }
    }

    pub async fn user_by_oidc(&self, issuer: &str, sub: &str) -> Result<Option<User>> {
        match self.get_value::<String>(USER_OIDC, &oidc_key(issuer, sub)).await? {
            Some(uid) => self.user(&uid).await,
            None => Ok(None),
        }
    }

    /// Create a user; fails with `Conflict` if the email is taken.
    pub async fn create_user(&self, user: &User) -> Result<()> {
        self.put_if(USER_EMAIL, &email_key(&user.email), None, &user.id).await?;
        self.put(USERS, &user.id, user).await?;
        Ok(())
    }

    pub async fn link_oidc(&self, issuer: &str, sub: &str, user_id: &str) -> Result<()> {
        self.put_if(USER_OIDC, &oidc_key(issuer, sub), None, &user_id.to_owned()).await?;
        Ok(())
    }

    pub async fn workspace(&self, id: &str) -> Result<Option<Workspace>> {
        if !valid_id(id) {
            return Ok(None);
        }
        self.get_value(WORKSPACES, id).await
    }

    pub async fn membership(&self, user_id: &str, ws_id: &str) -> Result<Option<Membership>> {
        if !valid_id(user_id) || !valid_id(ws_id) {
            return Ok(None);
        }
        self.get_value(MEMBERSHIPS, &membership_id(user_id, ws_id)).await
    }

    pub async fn put_membership(&self, m: &Membership) -> Result<u64> {
        self.put(MEMBERSHIPS, &membership_id(&m.user_id, &m.workspace_id), m).await
    }

    pub async fn memberships_for_user(&self, user_id: &str) -> Result<Vec<Membership>> {
        let prefix = format!("{user_id}_");
        let mut out = Vec::new();
        for id in self.list_ids(MEMBERSHIPS).await? {
            if id.starts_with(&prefix) {
                if let Some(m) = self.get_value::<Membership>(MEMBERSHIPS, &id).await? {
                    out.push(m);
                }
            }
        }
        Ok(out)
    }

    pub async fn memberships_for_ws(&self, ws: &WorkspaceId) -> Result<Vec<Membership>> {
        let suffix = format!("_{}", ws.as_str());
        let mut out = Vec::new();
        for id in self.list_ids(MEMBERSHIPS).await? {
            if id.ends_with(&suffix) {
                if let Some(m) = self.get_value::<Membership>(MEMBERSHIPS, &id).await? {
                    out.push(m);
                }
            }
        }
        Ok(out)
    }

    pub async fn delete_membership(&self, ws: &WorkspaceId, user_id: &str) -> Result<bool> {
        if !valid_id(user_id) {
            return Ok(false);
        }
        self.delete(MEMBERSHIPS, &membership_id(user_id, ws.as_str())).await
    }

    // -- sessions

    pub async fn session(&self, token: &str) -> Result<Option<(u64, Session)>> {
        self.get(SESSIONS, &sha256_hex(token)).await
    }

    pub async fn put_session(&self, token: &str, s: &Session) -> Result<u64> {
        self.put(SESSIONS, &sha256_hex(token), s).await
    }

    pub async fn delete_session(&self, token: &str) -> Result<bool> {
        self.delete(SESSIONS, &sha256_hex(token)).await
    }

    // -- events

    /// Store an event unless already present (today or yesterday).
    /// Returns the event ref if it was new.
    pub async fn insert_event(&self, ws: &WorkspaceId, stored: &StoredEvent) -> Result<Option<EventRef>> {
        let id = event_id(&stored.event.source_id, &stored.event.dedup_key);
        let day = util::day_of(stored.received_at);
        let yesterday = util::day_of(stored.received_at - chrono::Duration::days(1));
        if self.raw_get(&ws_coll(ws, &format!("events/{yesterday}")), &id).await?.is_some() {
            return Ok(None);
        }
        match self.put_if(&ws_coll(ws, &format!("events/{day}")), &id, None, stored).await {
            Ok(_) => Ok(Some(EventRef { day, id })),
            Err(StoreError::Conflict { .. }) => Ok(None),
            Err(e) => Err(e),
        }
    }

    pub async fn event(&self, ws: &WorkspaceId, r: &EventRef) -> Result<Option<StoredEvent>> {
        if !util::is_day(&r.day) || !valid_id(&r.id) {
            return Ok(None);
        }
        self.get_value(&ws_coll(ws, &format!("events/{}", r.day)), &r.id).await
    }

    pub async fn events_for_day(&self, ws: &WorkspaceId, day: &str) -> Result<Vec<(String, StoredEvent)>> {
        if !util::is_day(day) {
            return Ok(Vec::new());
        }
        Ok(self.list(&ws_coll(ws, &format!("events/{day}"))).await?.into_iter().map(|(id, _, v)| (id, v)).collect())
    }

    // -- deliveries

    fn delivery_coll(ws: &WorkspaceId, day: &str) -> String {
        ws_coll(ws, &format!("deliveries/{day}"))
    }

    pub async fn delivery(&self, ws: &WorkspaceId, day: &str, id: &str) -> Result<Option<(u64, Delivery)>> {
        if !util::is_day(day) || !valid_id(id) {
            return Ok(None);
        }
        self.get(&Self::delivery_coll(ws, day), id).await
    }

    pub async fn put_delivery_if(&self, ws: &WorkspaceId, d: &Delivery, expected: Option<u64>) -> Result<u64> {
        self.put_if(&Self::delivery_coll(ws, &d.day()), &d.id, expected, d).await
    }

    pub async fn update_delivery<F>(&self, ws: &WorkspaceId, day: &str, id: &str, f: F) -> Result<Option<Delivery>>
    where
        F: FnMut(Option<Delivery>) -> Option<Delivery>,
    {
        if !util::is_day(day) || !valid_id(id) {
            return Ok(None);
        }
        self.update(&Self::delivery_coll(ws, day), id, f).await
    }

    pub async fn deliveries_for_day(&self, ws: &WorkspaceId, day: &str) -> Result<Vec<Delivery>> {
        if !util::is_day(day) {
            return Ok(Vec::new());
        }
        self.list_values(&Self::delivery_coll(ws, day)).await
    }

    /// Insert a new pending delivery plus its outbox entry.
    pub async fn enqueue_delivery(&self, ws: &WorkspaceId, d: &Delivery) -> Result<()> {
        self.put_delivery_if(ws, d, None).await?;
        self.put_outbox(ws, d).await
    }

    pub async fn put_outbox(&self, ws: &WorkspaceId, d: &Delivery) -> Result<()> {
        let entry =
            OutboxEntry { workspace_id: ws.as_str().to_owned(), day: d.day(), next_attempt_at: d.next_attempt_at };
        self.put(OUTBOX, &d.id, &entry).await?;
        Ok(())
    }

    pub async fn outbox(&self) -> Result<Vec<(String, OutboxEntry)>> {
        Ok(self.list(OUTBOX).await?.into_iter().map(|(id, _, v)| (id, v)).collect())
    }

    pub async fn remove_outbox(&self, delivery_id: &str) -> Result<bool> {
        self.delete(OUTBOX, delivery_id).await
    }

    pub async fn put_provider_index(&self, ws: &WorkspaceId, provider_id: &str, idx: &ProviderIndex) -> Result<u64> {
        self.put(&ws_coll(ws, "provider_index"), &sha256_hex(provider_id), idx).await
    }

    pub async fn provider_index(&self, ws: &WorkspaceId, provider_id: &str) -> Result<Option<ProviderIndex>> {
        self.get_value(&ws_coll(ws, "provider_index"), &sha256_hex(provider_id)).await
    }

    // -- audit

    pub async fn audit(&self, ws: &WorkspaceId, actor: Option<&str>, action: &str, target: &str, detail: &str) {
        let entry = AuditEntry {
            at: util::now(),
            actor_user_id: actor.map(str::to_owned),
            action: action.to_owned(),
            target: util::truncate(target, 200),
            detail: util::truncate(detail, 1000),
        };
        let coll = ws_coll(ws, &format!("audit/{}", util::day_of(entry.at)));
        if let Err(e) = self.put(&coll, &util::new_id(), &entry).await {
            tracing::error!(error = %e, action, "failed to write audit entry");
        }
    }

    pub async fn audit_for_day(&self, ws: &WorkspaceId, day: &str) -> Result<Vec<AuditEntry>> {
        if !util::is_day(day) {
            return Ok(Vec::new());
        }
        self.list_values(&ws_coll(ws, &format!("audit/{day}"))).await
    }
}

/// Ids accepted from user input (path segments, form values).
pub fn valid_id(id: &str) -> bool {
    !id.is_empty() && id.len() <= 200 && id.bytes().all(|b| b.is_ascii_alphanumeric() || b"_.:-".contains(&b))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn mem_backend_cas() {
        let r = Repo::in_memory();
        assert_eq!(r.put_if("global/x", "a", None, &1u32).await.ok(), Some(1));
        assert!(matches!(r.put_if("global/x", "a", None, &2u32).await, Err(StoreError::Conflict { .. })));
        assert_eq!(r.put_if("global/x", "a", Some(1), &3u32).await.ok(), Some(2));
        let v = r.update::<u32, _>("global/x", "a", |v| v.map(|x| x + 1)).await.ok().flatten();
        assert_eq!(v, Some(4));
        assert!(r.put("Bad Name", "a", &1u32).await.is_err());
        assert!(r.put("global/x", "a/b", &1u32).await.is_err());
    }

    #[test]
    fn event_ids_are_scoped() {
        assert_ne!(event_id("s1", "k"), event_id("s2", "k"));
        assert_eq!(event_id("s1", "k").len(), 40);
    }
}
