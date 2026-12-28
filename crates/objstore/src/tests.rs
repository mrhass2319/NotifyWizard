#![allow(clippy::unwrap_used)]

use super::*;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
struct Rec {
    name: String,
    n: u64,
}

fn rec(name: &str, n: u64) -> Rec {
    Rec { name: name.into(), n }
}

async fn open(dir: &Path, spec: &str) -> Result<Store> {
    Store::open(dir, Keyring::parse(spec)?).await
}

fn all_files(dir: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    for e in fs::read_dir(dir).unwrap() {
        let p = e.unwrap().path();
        if p.is_dir() {
            out.push(p.clone());
            out.extend(all_files(&p));
        } else {
            out.push(p);
        }
    }
    out
}

fn obj_files(root: &Path) -> Vec<PathBuf> {
    all_files(&root.join("objects")).into_iter().filter(|p| p.extension().is_some_and(|e| e == "obj")).collect()
}

#[test]
fn keyring_parse() {
    let a = Keyring::generate_spec("k1");
    let b = Keyring::generate_spec("k2");
    let kr = Keyring::parse(&format!("{a}, {b}")).unwrap();
    assert_eq!(kr.primary_kid(), "k1");
    assert!(!format!("{kr:?}").contains(a.split(':').nth(1).unwrap()));
    assert!(matches!(Keyring::parse(""), Err(StoreError::InvalidKey(_))));
    assert!(matches!(Keyring::parse("k1:AAAA"), Err(StoreError::InvalidKey(_))));
    assert!(matches!(Keyring::parse("bad kid:AAAA"), Err(StoreError::InvalidKey(_))));
    assert!(matches!(Keyring::parse(&format!("{a},{a}")), Err(StoreError::InvalidKey(_))));
}

#[tokio::test]
async fn round_trip_and_delete() {
    let dir = tempfile::tempdir().unwrap();
    let s = open(dir.path(), &Keyring::generate_spec("k1")).await.unwrap();
    assert!(s.get::<Rec>("ws/a/things", "x").await.unwrap().is_none());
    assert_eq!(s.put("ws/a/things", "x", &rec("hello", 1)).await.unwrap(), 1);
    assert_eq!(s.put("ws/a/things", "x", &rec("hello", 2)).await.unwrap(), 2);
    s.put("ws/a/things", "y", &rec("other", 3)).await.unwrap();
    let got = s.get::<Rec>("ws/a/things", "x").await.unwrap().unwrap();
    assert_eq!((got.id.as_str(), got.version, got.value), ("x", 2, rec("hello", 2)));

    let mut ids = s.list_ids("ws/a/things").await.unwrap();
    ids.sort();
    assert_eq!(ids, vec!["x", "y"]);
    assert_eq!(s.list::<Rec>("ws/a/things").await.unwrap().len(), 2);
    assert!(s.list::<Rec>("ws/b/things").await.unwrap().is_empty());

    assert!(s.delete("ws/a/things", "x").await.unwrap());
    assert!(!s.delete("ws/a/things", "x").await.unwrap());
    assert!(s.get::<Rec>("ws/a/things", "x").await.unwrap().is_none());

    assert!(matches!(s.put("Bad", "x", &1).await, Err(StoreError::InvalidName(_))));
    assert!(matches!(s.put("ok", "a b", &1).await, Err(StoreError::InvalidName(_))));
    assert!(matches!(s.get::<u8>("ok", "").await, Err(StoreError::InvalidName(_))));
}

#[tokio::test]
async fn reopen_reads_existing_data() {
    let dir = tempfile::tempdir().unwrap();
    let spec = Keyring::generate_spec("k1");
    {
        let s = open(dir.path(), &spec).await.unwrap();
        s.put("c", "i", &rec("a", 1)).await.unwrap();
    }
    let s = open(dir.path(), &spec).await.unwrap();
    assert_eq!(s.get::<Rec>("c", "i").await.unwrap().unwrap().value, rec("a", 1));
}

#[tokio::test]
async fn cas_conflict() {
    let dir = tempfile::tempdir().unwrap();
    let s = open(dir.path(), &Keyring::generate_spec("k1")).await.unwrap();
    assert_eq!(s.put_if("c", "i", None, &1u32).await.unwrap(), 1);
    match s.put_if("c", "i", None, &2u32).await {
        Err(StoreError::Conflict { expected: None, found: Some(1) }) => {}
        other => panic!("unexpected {other:?}"),
    }
    assert!(matches!(s.put_if("c", "i", Some(7), &2u32).await, Err(StoreError::Conflict { .. })));
    assert_eq!(s.put_if("c", "i", Some(1), &2u32).await.unwrap(), 2);
    assert!(matches!(s.put_if("c", "missing", Some(1), &2u32).await, Err(StoreError::Conflict { found: None, .. })));
}

#[tokio::test]
async fn update_reads_latest_and_can_abort() {
    let dir = tempfile::tempdir().unwrap();
    let s = open(dir.path(), &Keyring::generate_spec("k1")).await.unwrap();
    let v = s.update::<u64, _>("c", "n", |cur| Some(cur.unwrap_or(0) + 1)).await.unwrap().unwrap();
    assert_eq!((v.version, v.value), (1, 1));
    // A concurrent writer changes the object; update must see the new value.
    s.put("c", "n", &10u64).await.unwrap();
    let v = s.update::<u64, _>("c", "n", |cur| Some(cur.unwrap() + 1)).await.unwrap().unwrap();
    assert_eq!((v.version, v.value), (3, 11));
    assert!(s.update::<u64, _>("c", "n", |_| None).await.unwrap().is_none());
    assert_eq!(s.get::<u64>("c", "n").await.unwrap().unwrap().version, 3);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_updates() {
    let dir = tempfile::tempdir().unwrap();
    let s = open(dir.path(), &Keyring::generate_spec("k1")).await.unwrap();
    let mut handles = Vec::new();
    for _ in 0..20 {
        let s = s.clone();
        handles.push(tokio::spawn(async move {
            s.update::<u64, _>("c", "counter", |cur| Some(cur.unwrap_or(0) + 1)).await.unwrap();
        }));
    }
    for h in handles {
        h.await.unwrap();
    }
    let v = s.get::<u64>("c", "counter").await.unwrap().unwrap();
    assert_eq!((v.value, v.version), (20, 20));
}

#[tokio::test]
async fn tamper_detected() {
    let dir = tempfile::tempdir().unwrap();
    let s = open(dir.path(), &Keyring::generate_spec("k1")).await.unwrap();
    s.put("c", "i", &rec("secret", 1)).await.unwrap();
    let files = obj_files(dir.path());
    assert_eq!(files.len(), 1);
    let mut bytes = fs::read(&files[0]).unwrap();
    let last = bytes.len() - 5;
    bytes[last] ^= 0x01;
    fs::write(&files[0], &bytes).unwrap();
    assert!(matches!(s.get::<Rec>("c", "i").await, Err(StoreError::Integrity)));
    assert!(matches!(s.list::<Rec>("c").await, Err(StoreError::Integrity)));
}

#[tokio::test]
async fn swapped_files_detected() {
    let dir = tempfile::tempdir().unwrap();
    let s = open(dir.path(), &Keyring::generate_spec("k1")).await.unwrap();
    s.put("c", "a", &rec("a", 1)).await.unwrap();
    s.put("c", "b", &rec("b", 2)).await.unwrap();
    let files = obj_files(dir.path());
    assert_eq!(files.len(), 2);
    fs::copy(&files[0], &files[1]).unwrap();
    let a = s.get::<Rec>("c", "a").await;
    let b = s.get::<Rec>("c", "b").await;
    assert!(
        matches!(a, Err(StoreError::Integrity)) || matches!(b, Err(StoreError::Integrity)),
        "one of the swapped objects must fail"
    );
    assert!(matches!(s.list_ids("c").await, Err(StoreError::Integrity)));
}

#[tokio::test]
async fn wrong_key_rejected() {
    let dir = tempfile::tempdir().unwrap();
    {
        let s = open(dir.path(), &Keyring::generate_spec("k1")).await.unwrap();
        s.put("c", "i", &1u8).await.unwrap();
    }
    assert!(
        matches!(open(dir.path(), &Keyring::generate_spec("k2")).await, Err(StoreError::UnknownKey(k)) if k == "k1")
    );
    assert!(matches!(open(dir.path(), &Keyring::generate_spec("k1")).await, Err(StoreError::Integrity)));
}

#[tokio::test]
async fn rotation_keeps_data_readable() {
    let dir = tempfile::tempdir().unwrap();
    let old = Keyring::generate_spec("old");
    let new = Keyring::generate_spec("new");
    {
        let s = open(dir.path(), &old).await.unwrap();
        for i in 0..5 {
            s.put("ws/x/items", &format!("id{i}"), &rec("v", i)).await.unwrap();
        }
        s.put("other", "z", &rec("z", 9)).await.unwrap();
    }
    {
        let s = open(dir.path(), &format!("{new},{old}")).await.unwrap();
        s.put("ws/x/items", "id0", &rec("v", 100)).await.unwrap();
        assert_eq!(s.rotate().await.unwrap(), 5);
        assert_eq!(s.rotate().await.unwrap(), 0);
    }
    let s = open(dir.path(), &new).await.unwrap();
    let mut items = s.list::<Rec>("ws/x/items").await.unwrap();
    items.sort_by_key(|v| v.id.clone());
    assert_eq!(items.len(), 5);
    assert_eq!(items[0].value, rec("v", 100));
    assert_eq!(items[0].version, 2);
    assert_eq!(items[3].value, rec("v", 3));
    assert_eq!(s.get::<Rec>("other", "z").await.unwrap().unwrap().value, rec("z", 9));
}

#[tokio::test]
async fn second_open_is_locked() {
    let dir = tempfile::tempdir().unwrap();
    let spec = Keyring::generate_spec("k1");
    let s = open(dir.path(), &spec).await.unwrap();
    assert!(matches!(open(dir.path(), &spec).await, Err(StoreError::Locked)));
    drop(s);
    assert!(open(dir.path(), &spec).await.is_ok());
}

#[tokio::test]
async fn names_and_contents_not_plaintext() {
    let dir = tempfile::tempdir().unwrap();
    let s = open(dir.path(), &Keyring::generate_spec("k1")).await.unwrap();
    s.put("ws/tenantalpha/destinations", "destinationzulu", &rec("payloadmarker", 1)).await.unwrap();
    for p in all_files(dir.path()) {
        let name = p.to_string_lossy();
        assert!(!name.contains("tenantalpha") && !name.contains("destinations") && !name.contains("destinationzulu"));
        if p.is_file() {
            let content = String::from_utf8_lossy(&fs::read(&p).unwrap()).into_owned();
            assert!(!content.contains("payloadmarker") && !content.contains("tenantalpha"));
        }
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        for p in all_files(dir.path()) {
            let mode = fs::metadata(&p).unwrap().permissions().mode() & 0o777;
            if p.is_dir() {
                assert_eq!(mode, 0o700, "{p:?}");
            } else {
                assert_eq!(mode, 0o600, "{p:?}");
            }
        }
    }
}

#[cfg(unix)]
#[test]
fn key_file_permissions_enforced() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("keys");
    fs::write(&path, Keyring::generate_spec("k1")).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
    // Env mutation is process-global; this is the only test touching these vars.
    std::env::remove_var(ENV_KEYS);
    std::env::set_var(ENV_KEYS_FILE, &path);
    assert!(matches!(Keyring::from_env(), Err(StoreError::InvalidKey(_))));
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
    assert_eq!(Keyring::from_env().unwrap().primary_kid(), "k1");
    std::env::remove_var(ENV_KEYS_FILE);
}

#[cfg(unix)]
#[test]
fn key_file_group_read_only_tolerated_in_systemd_credentials_dir() {
    let creds = tempfile::tempdir().unwrap();
    let other = tempfile::tempdir().unwrap();
    let in_creds = creds.path().join("master_keys");
    let outside = other.path().join("master_keys");
    fs::write(&in_creds, "x").unwrap();
    fs::write(&outside, "x").unwrap();
    std::env::set_var("CREDENTIALS_DIRECTORY", creds.path());
    assert_eq!(0o440 & forbidden_key_file_bits(&in_creds), 0);
    assert_ne!(0o444 & forbidden_key_file_bits(&in_creds), 0);
    assert_ne!(0o440 & forbidden_key_file_bits(&outside), 0);
    std::env::remove_var("CREDENTIALS_DIRECTORY");
    assert_ne!(0o440 & forbidden_key_file_bits(&in_creds), 0);
}
