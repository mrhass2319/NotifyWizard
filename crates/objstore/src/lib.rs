//! Encrypted local object store used as the application database.
//!
//! * Every object is encrypted with a fresh 256-bit data key (AES-256-GCM);
//!   the data key is wrapped with the active master key (AES-256-GCM, envelope
//!   encryption). The object header records the master key id for rotation.
//! * File and directory names are HMAC-SHA256 of the logical collection / id
//!   (keyed by a subkey derived from the primary master key), so the on-disk
//!   layout reveals neither tenants nor record types.
//! * AAD binds ciphertext to its logical `(collection, id)` so files cannot be
//!   swapped or replayed under another name.
//! * Writes are atomic (temp file + fsync + rename) and versioned; `put_if`
//!   provides compare-and-swap. A process lock file prevents two processes
//!   from opening the same store.

//!
//! # On-disk layout
//!
//! ```text
//! <root>/LOCK                      exclusive process lock (fs2)
//! <root>/store.meta                name key, wrapped by a master key
//! <root>/objects/<hex hmac(collection)>/<hex hmac(collection||0x00||id)>.obj
//! ```
//!
//! The HMAC key for names is derived from a random *name key* generated when
//! the store is created. It is stored wrapped by the primary master key in
//! `store.meta`, so key rotation only re-wraps it and never renames files.
//!
//! Object file format (all integers big-endian):
//!
//! ```text
//! "AAOS1" | kid_len u8 | kid | dek_nonce[12] | wrapped_dek[48]
//!         | names_nonce[12] | names_len u16 | names_ct
//!         | body_nonce[12] | body_ct
//! ```
//!
//! * `wrapped_dek` = AES-256-GCM(wrap subkey of master `kid`, DEK), AAD `"dek" || header`.
//! * `names_ct` = AES-256-GCM(DEK, collection || 0x00 || id), AAD `"names" || header`.
//!   This lets `list`, `list_ids` and `rotate` recover logical names without
//!   storing them in plaintext.
//! * `body_ct` = AES-256-GCM(DEK, JSON `{collection,id,version,value}`),
//!   AAD `header || collection || 0x00 || id`.
//!
//! where `header = "AAOS1" || kid_len || kid`. On every read the decrypted
//! names are checked against the requested names and the file path.

use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use base64::Engine;
use hmac::{Hmac, Mac};
use rand::rngs::OsRng;
use rand::RngCore;
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use sha2::Sha256;
use zeroize::Zeroizing;

#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    #[error("object not found")]
    NotFound,
    #[error("version conflict (expected {expected:?}, found {found:?})")]
    Conflict { expected: Option<u64>, found: Option<u64> },
    #[error("decryption or integrity failure")]
    Integrity,
    #[error("unknown master key id {0}")]
    UnknownKey(String),
    #[error("invalid key material: {0}")]
    InvalidKey(String),
    #[error("store is locked by another process")]
    Locked,
    #[error("invalid name: {0}")]
    InvalidName(String),
    #[error("serialization: {0}")]
    Serde(#[from] serde_json::Error),
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
}

pub type Result<T> = std::result::Result<T, StoreError>;

type HmacSha256 = Hmac<Sha256>;
type Key32 = Zeroizing<[u8; KEY_LEN]>;

const MAGIC: &[u8; 5] = b"AAOS1";
const META_MAGIC: &[u8; 7] = b"AAMETA1";
const KEY_LEN: usize = 32;
const NONCE_LEN: usize = 12;
const TAG_LEN: usize = 16;
const WRAPPED_DEK_LEN: usize = KEY_LEN + TAG_LEN;
const LOCK_SHARDS: usize = 64;
const OBJ_EXT: &str = ".obj";
const TMP_PREFIX: &str = ".tmp-";

const LABEL_WRAP: &str = "notifywizard/objstore/dek-wrap/v1";
const LABEL_META: &str = "notifywizard/objstore/meta-wrap/v1";
const LABEL_NAMES: &str = "notifywizard/names/v1";

const ENV_KEYS: &str = "NOTIFYWIZARD_MASTER_KEYS";
const ENV_KEYS_FILE: &str = "NOTIFYWIZARD_MASTER_KEYS_FILE";

struct MasterKey {
    kid: String,
    key: Key32,
}

/// Master keys. The first key is primary (used for new writes); others are
/// accepted for reads during rotation.
///
/// Key bytes are zeroized on drop and never printed by `Debug`.
pub struct Keyring {
    keys: Vec<MasterKey>,
}

impl fmt::Debug for Keyring {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let kids: Vec<&str> = self.keys.iter().map(|k| k.kid.as_str()).collect();
        f.debug_struct("Keyring").field("kids", &kids).finish()
    }
}

fn valid_kid(kid: &str) -> bool {
    (1..=32).contains(&kid.len()) && kid.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

/// Permission bits a master key file must not have. systemd `LoadCredential=`
/// files are `root:root 0440` plus an ACL for the service user, inside a
/// systemd-managed directory, so group-read is tolerated only there.
#[cfg(unix)]
fn forbidden_key_file_bits(path: &std::path::Path) -> u32 {
    let in_cred_dir = std::env::var_os("CREDENTIALS_DIRECTORY")
        .and_then(|d| fs::canonicalize(d).ok())
        .zip(fs::canonicalize(path).ok())
        .is_some_and(|(dir, file)| file.parent() == Some(dir.as_path()));
    if in_cred_dir {
        0o037
    } else {
        0o077
    }
}

/// True if a secret file (key material) is not accessible by group/others.
/// Files in systemd's `$CREDENTIALS_DIRECTORY` may be group-readable.
pub fn is_private_file(path: &std::path::Path) -> std::io::Result<bool> {
    let meta = fs::metadata(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        Ok(meta.permissions().mode() & forbidden_key_file_bits(path) == 0)
    }
    #[cfg(not(unix))]
    {
        let _ = meta;
        Ok(true)
    }
}

impl Keyring {
    /// Parse `kid:base64key[,kid:base64key...]`. Each key must decode to 32 bytes;
    /// key ids are `[A-Za-z0-9_-]{1,32}`.
    pub fn parse(spec: &str) -> Result<Self> {
        let mut keys: Vec<MasterKey> = Vec::new();
        for part in spec.split(',') {
            let part = part.trim();
            if part.is_empty() {
                continue;
            }
            let (kid, b64) =
                part.split_once(':').ok_or_else(|| StoreError::InvalidKey("expected kid:base64key".into()))?;
            let kid = kid.trim();
            if !valid_kid(kid) {
                return Err(StoreError::InvalidKey("key id must match [A-Za-z0-9_-]{1,32}".into()));
            }
            if keys.iter().any(|k| k.kid == kid) {
                return Err(StoreError::InvalidKey(format!("duplicate key id {kid}")));
            }
            let raw = Zeroizing::new(
                base64::engine::general_purpose::STANDARD
                    .decode(b64.trim())
                    .map_err(|_| StoreError::InvalidKey(format!("key {kid} is not valid base64")))?,
            );
            if raw.len() != KEY_LEN {
                return Err(StoreError::InvalidKey(format!("key {kid} must decode to 32 bytes")));
            }
            let mut key = Zeroizing::new([0u8; KEY_LEN]);
            key.copy_from_slice(&raw);
            keys.push(MasterKey { kid: kid.to_owned(), key });
        }
        if keys.is_empty() {
            return Err(StoreError::InvalidKey("no master keys configured".into()));
        }
        Ok(Self { keys })
    }

    /// Load from env var `NOTIFYWIZARD_MASTER_KEYS`, or from the file named by
    /// `NOTIFYWIZARD_MASTER_KEYS_FILE` (file must not be group/world readable on unix).
    pub fn from_env() -> Result<Self> {
        if let Ok(spec) = std::env::var(ENV_KEYS) {
            let spec = Zeroizing::new(spec);
            if !spec.trim().is_empty() {
                return Self::parse(&spec);
            }
        }
        if let Some(path) = std::env::var_os(ENV_KEYS_FILE) {
            if !is_private_file(std::path::Path::new(&path))? {
                return Err(StoreError::InvalidKey(
                    "master key file must not be accessible by group/others (chmod 600)".into(),
                ));
            }
            let content = Zeroizing::new(fs::read_to_string(&path)?);
            return Self::parse(content.trim());
        }
        Err(StoreError::InvalidKey(format!("set {ENV_KEYS} or {ENV_KEYS_FILE}")))
    }

    /// Generate a fresh `kid:base64key` spec string (for first-run setup / tests).
    pub fn generate_spec(kid: &str) -> String {
        let key = random_key();
        format!("{kid}:{}", base64::engine::general_purpose::STANDARD.encode(&key[..]))
    }

    pub fn primary_kid(&self) -> &str {
        self.keys.first().map(|k| k.kid.as_str()).unwrap_or("")
    }

    fn primary(&self) -> Result<&MasterKey> {
        self.keys.first().ok_or_else(|| StoreError::InvalidKey("no master keys configured".into()))
    }

    fn find(&self, kid: &str) -> Result<&MasterKey> {
        self.keys.iter().find(|k| k.kid == kid).ok_or_else(|| StoreError::UnknownKey(kid.to_owned()))
    }
}

// ---- crypto helpers ---------------------------------------------------------

fn random_key() -> Key32 {
    let mut k = Zeroizing::new([0u8; KEY_LEN]);
    OsRng.fill_bytes(&mut k[..]);
    k
}

fn random_nonce() -> [u8; NONCE_LEN] {
    let mut n = [0u8; NONCE_LEN];
    OsRng.fill_bytes(&mut n);
    n
}

fn hmac(key: &[u8], parts: &[&[u8]]) -> Result<[u8; 32]> {
    let mut mac =
        <HmacSha256 as hmac::KeyInit>::new_from_slice(key).map_err(|_| StoreError::InvalidKey("hmac key".into()))?;
    for p in parts {
        mac.update(p);
    }
    Ok(mac.finalize().into_bytes().into())
}

fn derive(key: &[u8; KEY_LEN], label: &str) -> Result<Key32> {
    Ok(Zeroizing::new(hmac(key, &[label.as_bytes()])?))
}

fn seal(key: &[u8; KEY_LEN], aad: &[u8], msg: &[u8]) -> Result<([u8; NONCE_LEN], Vec<u8>)> {
    let cipher = Aes256Gcm::new_from_slice(key).map_err(|_| StoreError::InvalidKey("aes key".into()))?;
    let nonce = random_nonce();
    let ct = cipher.encrypt(Nonce::from_slice(&nonce), Payload { msg, aad }).map_err(|_| StoreError::Integrity)?;
    Ok((nonce, ct))
}

fn unseal(key: &[u8; KEY_LEN], nonce: &[u8], aad: &[u8], ct: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    if nonce.len() != NONCE_LEN {
        return Err(StoreError::Integrity);
    }
    let cipher = Aes256Gcm::new_from_slice(key).map_err(|_| StoreError::InvalidKey("aes key".into()))?;
    cipher
        .decrypt(Nonce::from_slice(nonce), Payload { msg: ct, aad })
        .map(Zeroizing::new)
        .map_err(|_| StoreError::Integrity)
}

fn to_key32(bytes: &[u8]) -> Result<Key32> {
    if bytes.len() != KEY_LEN {
        return Err(StoreError::Integrity);
    }
    let mut k = Zeroizing::new([0u8; KEY_LEN]);
    k.copy_from_slice(bytes);
    Ok(k)
}

fn header(magic: &[u8], kid: &str) -> Vec<u8> {
    let mut h = Vec::with_capacity(magic.len() + 1 + kid.len());
    h.extend_from_slice(magic);
    // kid length is bounded to 32 by `valid_kid`.
    h.push(kid.len() as u8);
    h.extend_from_slice(kid.as_bytes());
    h
}

fn concat(parts: &[&[u8]]) -> Vec<u8> {
    let mut v = Vec::with_capacity(parts.iter().map(|p| p.len()).sum());
    for p in parts {
        v.extend_from_slice(p);
    }
    v
}

/// Bounds-checked reader over an untrusted byte buffer.
struct Cursor<'a> {
    buf: &'a [u8],
}

impl<'a> Cursor<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        if self.buf.len() < n {
            return Err(StoreError::Integrity);
        }
        let (a, b) = self.buf.split_at(n);
        self.buf = b;
        Ok(a)
    }
    fn u8(&mut self) -> Result<u8> {
        Ok(self.take(1)?[0])
    }
    fn u16(&mut self) -> Result<u16> {
        let b = self.take(2)?;
        Ok(u16::from_be_bytes([b[0], b[1]]))
    }
}

struct ParsedObject<'a> {
    kid: &'a str,
    header: Vec<u8>,
    dek_nonce: &'a [u8],
    wrapped_dek: &'a [u8],
    names_nonce: &'a [u8],
    names_ct: &'a [u8],
    body_nonce: &'a [u8],
    body_ct: &'a [u8],
}

fn parse_object(bytes: &[u8]) -> Result<ParsedObject<'_>> {
    let mut c = Cursor { buf: bytes };
    if c.take(MAGIC.len())? != MAGIC {
        return Err(StoreError::Integrity);
    }
    let kid_len = c.u8()? as usize;
    let kid = std::str::from_utf8(c.take(kid_len)?).map_err(|_| StoreError::Integrity)?;
    if !valid_kid(kid) {
        return Err(StoreError::Integrity);
    }
    let dek_nonce = c.take(NONCE_LEN)?;
    let wrapped_dek = c.take(WRAPPED_DEK_LEN)?;
    let names_nonce = c.take(NONCE_LEN)?;
    let names_len = c.u16()? as usize;
    let names_ct = c.take(names_len)?;
    let body_nonce = c.take(NONCE_LEN)?;
    let body_ct = c.buf;
    Ok(ParsedObject {
        kid,
        header: header(MAGIC, kid),
        dek_nonce,
        wrapped_dek,
        names_nonce,
        names_ct,
        body_nonce,
        body_ct,
    })
}

#[derive(Serialize, Deserialize)]
struct Envelope {
    collection: String,
    id: String,
    version: u64,
    value: serde_json::Value,
}

// ---- names -----------------------------------------------------------------

fn validate_collection(c: &str) -> Result<()> {
    let ok = (1..=200).contains(&c.len())
        && c.bytes().all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'_' | b'.' | b'/' | b'-'));
    if ok {
        Ok(())
    } else {
        Err(StoreError::InvalidName("collection must match [a-z0-9_./-]{1,200}".into()))
    }
}

fn validate_id(id: &str) -> Result<()> {
    let ok = (1..=200).contains(&id.len())
        && id.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b':' | b'-'));
    if ok {
        Ok(())
    } else {
        Err(StoreError::InvalidName("id must match [A-Za-z0-9_.:-]{1,200}".into()))
    }
}

// ---- filesystem helpers ------------------------------------------------------

fn create_private_dir(path: &Path) -> std::io::Result<()> {
    let mut b = fs::DirBuilder::new();
    b.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        b.mode(0o700);
    }
    b.create(path)
}

fn private_open_options() -> OpenOptions {
    let mut o = OpenOptions::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        o.mode(0o600);
    }
    o
}

fn sync_dir(dir: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        File::open(dir)?.sync_all()?;
    }
    #[cfg(not(unix))]
    let _ = dir;
    Ok(())
}

/// Write `bytes` to `path` atomically: temp file in the same dir, fsync, rename, fsync dir.
fn atomic_write(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let dir = path.parent().ok_or_else(|| std::io::Error::other("object path has no parent"))?;
    let tmp = dir.join(format!("{TMP_PREFIX}{}", hex::encode(random_nonce())));
    let result = (|| {
        let mut f = private_open_options().write(true).create_new(true).open(&tmp)?;
        f.write_all(bytes)?;
        f.sync_all()?;
        drop(f);
        fs::rename(&tmp, path)?;
        sync_dir(dir)
    })();
    if result.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    result
}

fn read_optional(path: &Path) -> Result<Option<Vec<u8>>> {
    match fs::read(path) {
        Ok(b) => Ok(Some(b)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e.into()),
    }
}

fn remove_temp_files(dir: &Path) -> std::io::Result<()> {
    let entries = match fs::read_dir(dir) {
        Ok(e) => e,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e),
    };
    for entry in entries {
        let entry = entry?;
        let name = entry.file_name();
        if name.to_string_lossy().starts_with(TMP_PREFIX) && entry.file_type()?.is_file() {
            fs::remove_file(entry.path())?;
        }
    }
    Ok(())
}

fn join_err(e: tokio::task::JoinError) -> StoreError {
    StoreError::Io(std::io::Error::other(format!("blocking task failed: {e}")))
}

// ---- store -------------------------------------------------------------------

struct Inner {
    root: PathBuf,
    objects: PathBuf,
    keys: Keyring,
    /// Random name key (wrapped in `store.meta`).
    name_key: Key32,
    /// HMAC key for file/dir names, derived from `name_key`.
    names_mac_key: Key32,
    locks: Vec<tokio::sync::Mutex<()>>,
    _lock_file: File,
}

/// A decrypted object with its version.
#[derive(Debug, Clone)]
pub struct Versioned<T> {
    pub id: String,
    pub version: u64,
    pub value: T,
}

/// Collection names: `[a-z0-9_./-]{1,200}` (e.g. `ws/<uuid>/destinations`).
/// Ids: `[A-Za-z0-9_.:-]{1,200}`.
#[derive(Clone)]
pub struct Store {
    inner: Arc<Inner>,
}

impl fmt::Debug for Store {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Store").field("root", &self.inner.root).finish_non_exhaustive()
    }
}

enum Expect {
    Any,
    Version(Option<u64>),
}

impl Inner {
    fn collection_dir(&self, collection: &str) -> Result<PathBuf> {
        let mac = hmac(&self.names_mac_key[..], &[collection.as_bytes()])?;
        Ok(self.objects.join(hex::encode(mac)))
    }

    fn object_mac(&self, collection: &str, id: &str) -> Result<[u8; 32]> {
        hmac(&self.names_mac_key[..], &[collection.as_bytes(), &[0], id.as_bytes()])
    }

    fn object_path(&self, collection: &str, id: &str) -> Result<PathBuf> {
        let file = format!("{}{OBJ_EXT}", hex::encode(self.object_mac(collection, id)?));
        Ok(self.collection_dir(collection)?.join(file))
    }

    fn shard(&self, collection: &str, id: &str) -> Result<&tokio::sync::Mutex<()>> {
        let mac = self.object_mac(collection, id)?;
        let idx = usize::from(mac[0]) % LOCK_SHARDS;
        self.locks.get(idx).ok_or(StoreError::Integrity)
    }

    fn encrypt(&self, collection: &str, id: &str, version: u64, value: serde_json::Value) -> Result<Vec<u8>> {
        let master = self.keys.primary()?;
        self.encrypt_with(master, collection, id, version, value)
    }

    fn encrypt_with(
        &self,
        master: &MasterKey,
        collection: &str,
        id: &str,
        version: u64,
        value: serde_json::Value,
    ) -> Result<Vec<u8>> {
        let hdr = header(MAGIC, &master.kid);
        let wrap_key = derive(&master.key, LABEL_WRAP)?;
        let dek = random_key();
        let (dek_nonce, wrapped) = seal(&wrap_key, &concat(&[b"dek", &hdr]), &dek[..])?;
        let names = Zeroizing::new(concat(&[collection.as_bytes(), &[0], id.as_bytes()]));
        let (names_nonce, names_ct) = seal(&dek, &concat(&[b"names", &hdr]), &names)?;
        let env = Envelope { collection: collection.to_owned(), id: id.to_owned(), version, value };
        let body = Zeroizing::new(serde_json::to_vec(&env)?);
        let body_aad = concat(&[&hdr, collection.as_bytes(), &[0], id.as_bytes()]);
        let (body_nonce, body_ct) = seal(&dek, &body_aad, &body)?;
        let names_len = u16::try_from(names_ct.len()).map_err(|_| StoreError::InvalidName("name too long".into()))?;

        let mut out =
            Vec::with_capacity(hdr.len() + 2 * NONCE_LEN + wrapped.len() + names_ct.len() + body_ct.len() + 16);
        out.extend_from_slice(&hdr);
        out.extend_from_slice(&dek_nonce);
        out.extend_from_slice(&wrapped);
        out.extend_from_slice(&names_nonce);
        out.extend_from_slice(&names_len.to_be_bytes());
        out.extend_from_slice(&names_ct);
        out.extend_from_slice(&body_nonce);
        out.extend_from_slice(&body_ct);
        Ok(out)
    }

    /// Recover DEK and logical names from an object file.
    fn open_names(&self, obj: &ParsedObject<'_>) -> Result<(Key32, String, String)> {
        let master = self.keys.find(obj.kid)?;
        let wrap_key = derive(&master.key, LABEL_WRAP)?;
        let dek = unseal(&wrap_key, obj.dek_nonce, &concat(&[b"dek", &obj.header]), obj.wrapped_dek)?;
        let dek = to_key32(&dek)?;
        let names = unseal(&dek, obj.names_nonce, &concat(&[b"names", &obj.header]), obj.names_ct)?;
        let sep = names.iter().position(|b| *b == 0).ok_or(StoreError::Integrity)?;
        let collection = std::str::from_utf8(&names[..sep]).map_err(|_| StoreError::Integrity)?.to_owned();
        let id = std::str::from_utf8(&names[sep + 1..]).map_err(|_| StoreError::Integrity)?.to_owned();
        Ok((dek, collection, id))
    }

    /// Fully decrypt and verify an object. `expect` = requested (collection, id).
    fn decrypt(&self, bytes: &[u8], collection: &str, id: Option<&str>, path: &Path) -> Result<(Envelope, String)> {
        let obj = parse_object(bytes)?;
        let (dek, c, i) = self.open_names(&obj)?;
        if c != collection || id.is_some_and(|want| want != i) {
            return Err(StoreError::Integrity);
        }
        if self.object_path(&c, &i)? != path {
            return Err(StoreError::Integrity);
        }
        let body_aad = concat(&[&obj.header, c.as_bytes(), &[0], i.as_bytes()]);
        let body = unseal(&dek, obj.body_nonce, &body_aad, obj.body_ct)?;
        let env: Envelope = serde_json::from_slice(&body).map_err(|_| StoreError::Integrity)?;
        if env.collection != c || env.id != i {
            return Err(StoreError::Integrity);
        }
        Ok((env, obj.kid.to_owned()))
    }

    fn read_envelope(&self, collection: &str, id: &str) -> Result<Option<Envelope>> {
        let path = self.object_path(collection, id)?;
        match read_optional(&path)? {
            None => Ok(None),
            Some(bytes) => Ok(Some(self.decrypt(&bytes, collection, Some(id), &path)?.0)),
        }
    }

    /// Caller must hold the object's shard lock.
    fn write_locked(&self, collection: &str, id: &str, expect: Expect, value: serde_json::Value) -> Result<u64> {
        let current = self.read_envelope(collection, id)?.map(|e| e.version);
        if let Expect::Version(expected) = expect {
            if expected != current {
                return Err(StoreError::Conflict { expected, found: current });
            }
        }
        let version = current.map_or(1, |v| v.saturating_add(1));
        let bytes = self.encrypt(collection, id, version, value)?;
        let path = self.object_path(collection, id)?;
        create_private_dir(&self.collection_dir(collection)?)?;
        atomic_write(&path, &bytes)?;
        Ok(version)
    }

    fn object_files(&self, dir: &Path) -> Result<Vec<PathBuf>> {
        let entries = match fs::read_dir(dir) {
            Ok(e) => e,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(e) => return Err(e.into()),
        };
        let mut out = Vec::new();
        for entry in entries {
            let entry = entry?;
            let name = entry.file_name();
            let name = name.to_string_lossy();
            if name.starts_with('.') || !name.ends_with(OBJ_EXT) || !entry.file_type()?.is_file() {
                continue;
            }
            out.push(entry.path());
        }
        Ok(out)
    }

    fn write_meta(&self) -> Result<()> {
        let master = self.keys.primary()?;
        let bytes = encode_meta(master, &self.name_key)?;
        atomic_write(&self.root.join("store.meta"), &bytes)?;
        Ok(())
    }
}

fn encode_meta(master: &MasterKey, name_key: &[u8; KEY_LEN]) -> Result<Vec<u8>> {
    let hdr = header(META_MAGIC, &master.kid);
    let k = derive(&master.key, LABEL_META)?;
    let (nonce, ct) = seal(&k, &hdr, &name_key[..])?;
    Ok(concat(&[&hdr, &nonce, &ct]))
}

fn decode_meta(keys: &Keyring, bytes: &[u8]) -> Result<(Key32, String)> {
    let mut c = Cursor { buf: bytes };
    if c.take(META_MAGIC.len())? != META_MAGIC {
        return Err(StoreError::Integrity);
    }
    let kid_len = c.u8()? as usize;
    let kid = std::str::from_utf8(c.take(kid_len)?).map_err(|_| StoreError::Integrity)?;
    let master = keys.find(kid)?;
    let nonce = c.take(NONCE_LEN)?;
    let k = derive(&master.key, LABEL_META)?;
    let pt = unseal(&k, nonce, &header(META_MAGIC, kid), c.buf)?;
    Ok((to_key32(&pt)?, kid.to_owned()))
}

fn open_blocking(root: PathBuf, keys: Keyring) -> Result<Inner> {
    create_private_dir(&root)?;
    let lock_file =
        private_open_options().read(true).write(true).create(true).truncate(false).open(root.join("LOCK"))?;
    if let Err(e) = fs2::FileExt::try_lock_exclusive(&lock_file) {
        let contended = fs2::lock_contended_error();
        if e.kind() == std::io::ErrorKind::WouldBlock || e.raw_os_error() == contended.raw_os_error() {
            return Err(StoreError::Locked);
        }
        return Err(e.into());
    }
    let objects = root.join("objects");
    create_private_dir(&objects)?;
    remove_temp_files(&root)?;

    let meta_path = root.join("store.meta");
    let (name_key, meta_kid) = match read_optional(&meta_path)? {
        Some(bytes) => decode_meta(&keys, &bytes)?,
        None => {
            let nk = random_key();
            let master = keys.primary()?;
            atomic_write(&meta_path, &encode_meta(master, &nk)?)?;
            (nk, master.kid.clone())
        }
    };
    tracing::debug!(meta_kid = %meta_kid, primary = %keys.primary_kid(), "object store opened");

    for entry in fs::read_dir(&objects)? {
        let entry = entry?;
        if entry.file_type()?.is_dir() {
            remove_temp_files(&entry.path())?;
        }
    }

    let names_mac_key = derive(&name_key, LABEL_NAMES)?;
    Ok(Inner {
        root,
        objects,
        keys,
        name_key,
        names_mac_key,
        locks: (0..LOCK_SHARDS).map(|_| tokio::sync::Mutex::new(())).collect(),
        _lock_file: lock_file,
    })
}

impl Store {
    /// Open (creating if needed) the store rooted at `root`.
    pub async fn open(root: impl AsRef<std::path::Path>, keys: Keyring) -> Result<Self> {
        let root = root.as_ref().to_path_buf();
        let inner = tokio::task::spawn_blocking(move || open_blocking(root, keys)).await.map_err(join_err)??;
        Ok(Self { inner: Arc::new(inner) })
    }

    async fn blocking<R, F>(&self, f: F) -> Result<R>
    where
        R: Send + 'static,
        F: FnOnce(&Inner) -> Result<R> + Send + 'static,
    {
        let inner = Arc::clone(&self.inner);
        tokio::task::spawn_blocking(move || f(&inner)).await.map_err(join_err)?
    }

    pub async fn get<T: DeserializeOwned>(&self, collection: &str, id: &str) -> Result<Option<Versioned<T>>> {
        validate_collection(collection)?;
        validate_id(id)?;
        let (c, i) = (collection.to_owned(), id.to_owned());
        let env = self.blocking(move |inner| inner.read_envelope(&c, &i)).await?;
        env.map(|e| Ok(Versioned { id: e.id, version: e.version, value: serde_json::from_value(e.value)? })).transpose()
    }

    async fn write(&self, collection: &str, id: &str, expect: Expect, value: serde_json::Value) -> Result<u64> {
        validate_collection(collection)?;
        validate_id(id)?;
        let _guard = self.inner.shard(collection, id)?.lock().await;
        let (c, i) = (collection.to_owned(), id.to_owned());
        self.blocking(move |inner| inner.write_locked(&c, &i, expect, value)).await
    }

    /// Unconditional write. Returns the new version.
    pub async fn put<T: Serialize + Sync>(&self, collection: &str, id: &str, value: &T) -> Result<u64> {
        let value = serde_json::to_value(value)?;
        self.write(collection, id, Expect::Any, value).await
    }

    /// Compare-and-swap: `expected = None` means "must not exist".
    pub async fn put_if<T: Serialize + Sync>(
        &self,
        collection: &str,
        id: &str,
        expected: Option<u64>,
        value: &T,
    ) -> Result<u64> {
        let value = serde_json::to_value(value)?;
        self.write(collection, id, Expect::Version(expected), value).await
    }

    /// Read-modify-write with automatic retry on conflict. `f` gets the current
    /// value (if any) and returns the new value, or `None` to abort without writing
    /// (in which case `Ok(None)` is returned).
    ///
    /// The read and the write happen under the object's lock and the store is
    /// process-exclusive, so conflicts cannot occur and `f` runs exactly once.
    pub async fn update<T, F>(&self, collection: &str, id: &str, mut f: F) -> Result<Option<Versioned<T>>>
    where
        T: Serialize + DeserializeOwned + Send + Sync,
        F: FnMut(Option<T>) -> Option<T> + Send,
    {
        validate_collection(collection)?;
        validate_id(id)?;
        let _guard = self.inner.shard(collection, id)?.lock().await;
        let (c, i) = (collection.to_owned(), id.to_owned());
        let current = self.blocking(move |inner| inner.read_envelope(&c, &i)).await?;
        let expected = current.as_ref().map(|e| e.version);
        let current_value = current.map(|e| serde_json::from_value::<T>(e.value)).transpose()?;
        let Some(new_value) = f(current_value) else {
            return Ok(None);
        };
        let json = serde_json::to_value(&new_value)?;
        let (c, i) = (collection.to_owned(), id.to_owned());
        let version = self.blocking(move |inner| inner.write_locked(&c, &i, Expect::Version(expected), json)).await?;
        Ok(Some(Versioned { id: id.to_owned(), version, value: new_value }))
    }

    pub async fn delete(&self, collection: &str, id: &str) -> Result<bool> {
        validate_collection(collection)?;
        validate_id(id)?;
        let _guard = self.inner.shard(collection, id)?.lock().await;
        let (c, i) = (collection.to_owned(), id.to_owned());
        self.blocking(move |inner| {
            let path = inner.object_path(&c, &i)?;
            match fs::remove_file(&path) {
                Ok(()) => {
                    sync_dir(&inner.collection_dir(&c)?)?;
                    Ok(true)
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
                Err(e) => Err(e.into()),
            }
        })
        .await
    }

    /// All objects in a collection (decrypted). Order unspecified.
    ///
    /// Any object failing authentication makes the whole call fail with
    /// [`StoreError::Integrity`].
    pub async fn list<T: DeserializeOwned>(&self, collection: &str) -> Result<Vec<Versioned<T>>> {
        validate_collection(collection)?;
        let c = collection.to_owned();
        let envs = self
            .blocking(move |inner| {
                let mut out = Vec::new();
                for path in inner.object_files(&inner.collection_dir(&c)?)? {
                    if let Some(bytes) = read_optional(&path)? {
                        out.push(inner.decrypt(&bytes, &c, None, &path)?.0);
                    }
                }
                Ok(out)
            })
            .await?;
        envs.into_iter()
            .map(|e| Ok(Versioned { id: e.id, version: e.version, value: serde_json::from_value(e.value)? }))
            .collect()
    }

    /// Ids in a collection without decrypting values.
    ///
    /// Ids are hashed on disk, so this unwraps each object's data key and
    /// decrypts its small (authenticated) name block — one file read and two
    /// AES-GCM operations per object, but the value body is never decrypted.
    pub async fn list_ids(&self, collection: &str) -> Result<Vec<String>> {
        validate_collection(collection)?;
        let c = collection.to_owned();
        self.blocking(move |inner| {
            let mut out = Vec::new();
            for path in inner.object_files(&inner.collection_dir(&c)?)? {
                let Some(bytes) = read_optional(&path)? else { continue };
                let obj = parse_object(&bytes)?;
                let (_, oc, oid) = inner.open_names(&obj)?;
                if oc != c || inner.object_path(&oc, &oid)? != path {
                    return Err(StoreError::Integrity);
                }
                out.push(oid);
            }
            Ok(out)
        })
        .await
    }

    /// Re-encrypt every object under the current primary key. Returns count
    /// of objects that were re-encrypted (objects already under the primary key
    /// are left untouched). Also re-wraps the name key in `store.meta`.
    pub async fn rotate(&self) -> Result<usize> {
        let paths = self
            .blocking(|inner| {
                let mut all = Vec::new();
                for entry in fs::read_dir(&inner.objects)? {
                    let entry = entry?;
                    if entry.file_type()?.is_dir() {
                        all.extend(inner.object_files(&entry.path())?);
                    }
                }
                Ok(all)
            })
            .await?;

        let mut count = 0usize;
        for path in paths {
            // Learn the logical names first so we can take the right lock.
            let p = path.clone();
            let names = self
                .blocking(move |inner| {
                    let Some(bytes) = read_optional(&p)? else { return Ok(None) };
                    let obj = parse_object(&bytes)?;
                    let (_, c, i) = inner.open_names(&obj)?;
                    Ok(Some((c, i)))
                })
                .await?;
            let Some((c, i)) = names else { continue };
            let _guard = self.inner.shard(&c, &i)?.lock().await;
            let p = path.clone();
            let rotated = self
                .blocking(move |inner| {
                    let Some(bytes) = read_optional(&p)? else { return Ok(false) };
                    let (env, kid) = inner.decrypt(&bytes, &c, Some(&i), &p)?;
                    let primary = inner.keys.primary()?;
                    if kid == primary.kid {
                        return Ok(false);
                    }
                    let out = inner.encrypt_with(primary, &c, &i, env.version, env.value)?;
                    atomic_write(&p, &out)?;
                    Ok(true)
                })
                .await?;
            if rotated {
                count += 1;
            }
        }
        self.blocking(|inner| inner.write_meta()).await?;
        tracing::info!(count, primary = %self.inner.keys.primary_kid(), "object store rotated");
        Ok(count)
    }
}

#[cfg(test)]
mod tests;
