//! Connector identity (X25519 key pair + hub credentials) and decryption of
//! hub-sealed source secrets.

use anyhow::{anyhow, bail, Context};
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use crypto_box::SecretKey;
use rand::rngs::OsRng;
use secrecy::{ExposeSecret, SecretString};
use serde::{Deserialize, Serialize};
use shared_types::protocol::EnrollRequest;
use shared_types::SourceSecrets;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::config::Config;
use crate::hub_client;

pub const IDENTITY_COLLECTION: &str = "connector/identity";
const IDENTITY_ID: &str = "self";

/// Persisted form (inside the encrypted object store).
#[derive(Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
struct StoredIdentity {
    secret_key: String,
    connector_id: Option<String>,
    connector_token: Option<String>,
}

pub struct Identity {
    pub secret: SecretKey,
    pub connector_id: String,
    pub token: SecretString,
}

pub fn public_key_b64(secret: &SecretKey) -> String {
    B64.encode(secret.public_key().as_bytes())
}

fn secret_from_b64(s: &str) -> anyhow::Result<SecretKey> {
    let mut raw = B64.decode(s).context("corrupt identity key")?;
    let res =
        <[u8; 32]>::try_from(raw.as_slice()).map(SecretKey::from).map_err(|_| anyhow!("corrupt identity key length"));
    raw.zeroize();
    res
}

/// Load the identity, generating a key pair and enrolling with the hub if needed.
pub async fn load_or_enroll(store: &objstore::Store, cfg: &Config) -> anyhow::Result<Identity> {
    let existing = store.get::<StoredIdentity>(IDENTITY_COLLECTION, IDENTITY_ID).await?;
    let mut stored = match existing {
        Some(v) => v.value,
        None => {
            let sk = SecretKey::generate(&mut OsRng);
            let mut bytes = sk.to_bytes();
            let fresh = StoredIdentity { secret_key: B64.encode(bytes), connector_id: None, connector_token: None };
            bytes.zeroize();
            // Persist the key before enrolling so a crash never orphans an enrollment.
            store.put(IDENTITY_COLLECTION, IDENTITY_ID, &fresh).await?;
            tracing::info!("generated new connector key pair");
            fresh
        }
    };
    let secret = secret_from_b64(&stored.secret_key)?;
    if let (Some(id), Some(token)) = (stored.connector_id.clone(), stored.connector_token.clone()) {
        return Ok(Identity { secret, connector_id: id, token: SecretString::from(token) });
    }
    let Some(enroll_token) = cfg.enrollment_token.as_ref() else {
        bail!("connector is not enrolled: set `enrollment_token` in the config file (generate one in the hub UI)");
    };
    let req = EnrollRequest {
        enrollment_token: enroll_token.expose_secret().to_owned(),
        public_key: public_key_b64(&secret),
        hostname: std::env::var("HOSTNAME").ok().filter(|h| !h.is_empty() && h.len() < 256),
        version: env!("CARGO_PKG_VERSION").to_owned(),
    };
    let resp = hub_client::enroll(&cfg.hub_url, cfg.hub_ca_pem()?.as_deref(), &req).await?;
    stored.connector_id = Some(resp.connector_id.clone());
    stored.connector_token = Some(resp.connector_token.clone());
    store.put(IDENTITY_COLLECTION, IDENTITY_ID, &stored).await?;
    tracing::info!(connector_id = %resp.connector_id, "enrolled with hub; the enrollment token can now be removed from the config");
    Ok(Identity { secret, connector_id: resp.connector_id.clone(), token: SecretString::from(resp.connector_token) })
}

/// Decrypted source secrets, held only in memory and zeroized on drop.
#[derive(Default)]
pub struct LocalSecrets {
    pub api_key: Option<SecretString>,
    pub webhook_username: Option<SecretString>,
    pub webhook_password: Option<SecretString>,
    pub ingest_key: Option<SecretString>,
    /// Login for apps without API keys (qBittorrent, JDownloader).
    pub username: Option<String>,
    pub password: Option<SecretString>,
    /// Optional HMAC-SHA256 key for signed webhooks.
    pub webhook_hmac_secret: Option<SecretString>,
}

fn take(v: &mut Option<String>) -> Option<SecretString> {
    v.take().filter(|s| !s.is_empty()).map(SecretString::from)
}

/// Open a base64 sealed box addressed to this connector and parse `SourceSecrets`.
pub fn unseal_secrets(secret: &SecretKey, sealed_b64: &str) -> anyhow::Result<LocalSecrets> {
    let ct = B64.decode(sealed_b64.trim()).context("sealed secrets are not valid base64")?;
    let mut plain =
        secret.unseal(&ct).map_err(|_| anyhow!("sealed secrets could not be decrypted with this connector's key"))?;
    let parsed: Result<SourceSecrets, _> = serde_json::from_slice(&plain);
    plain.zeroize();
    let mut s = parsed.map_err(|_| anyhow!("sealed secrets have an invalid format"))?;
    Ok(LocalSecrets {
        api_key: take(&mut s.api_key),
        webhook_username: take(&mut s.webhook_username),
        webhook_password: take(&mut s.webhook_password),
        ingest_key: take(&mut s.ingest_key),
        username: s.username.take().map(|u| u.trim().to_owned()).filter(|u| !u.is_empty()),
        password: take(&mut s.password),
        webhook_hmac_secret: take(&mut s.webhook_hmac_secret),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unseal_round_trip() {
        let sk = SecretKey::generate(&mut OsRng);
        let secrets = SourceSecrets {
            api_key: Some("k".repeat(32)),
            webhook_username: Some("sonarr".into()),
            webhook_password: Some("pw".into()),
            ingest_key: None,
            username: Some("admin".into()),
            password: Some("hunter2".into()),
            webhook_hmac_secret: Some("hmac-key".into()),
        };
        let json = serde_json::to_vec(&secrets).unwrap_or_default();
        let sealed = sk.public_key().seal(&mut OsRng, &json).unwrap_or_default();
        let opened = unseal_secrets(&sk, &B64.encode(&sealed)).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(opened.api_key.as_ref().map(|s| s.expose_secret().to_owned()), secrets.api_key);
        assert_eq!(opened.username.as_deref(), Some("admin"));
        assert_eq!(opened.password.as_ref().map(|s| s.expose_secret().to_owned()).as_deref(), Some("hunter2"));
        assert_eq!(opened.webhook_username.as_ref().map(|s| s.expose_secret().to_owned()).as_deref(), Some("sonarr"));
        assert!(opened.ingest_key.is_none());
        assert_eq!(
            opened.webhook_hmac_secret.as_ref().map(|s| s.expose_secret().to_owned()).as_deref(),
            Some("hmac-key")
        );

        // Wrong key and tampered ciphertext are rejected.
        let other = SecretKey::generate(&mut OsRng);
        assert!(unseal_secrets(&other, &B64.encode(&sealed)).is_err());
        let mut bad = sealed.clone();
        if let Some(b) = bad.last_mut() {
            *b ^= 1;
        }
        assert!(unseal_secrets(&sk, &B64.encode(&bad)).is_err());
        assert!(unseal_secrets(&sk, "%%%").is_err());
    }

    #[tokio::test]
    async fn enrolls_once_and_persists() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path(shared_types::protocol::ENROLL_PATH))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(serde_json::json!({"connector_id": "c1", "connector_token": "tok"})),
            )
            .expect(1)
            .mount(&server)
            .await;
        let dir = tempfile::tempdir().unwrap_or_else(|e| panic!("{e}"));
        let toml = format!(
            "hub_url = \"{}\"\ndata_dir = \"{}\"\nenrollment_token = \"enr\"\n",
            server.uri(),
            dir.path().display()
        );
        let cfg = Config::parse(&toml).unwrap_or_else(|e| panic!("{e}"));
        let keys = objstore::Keyring::parse(&objstore::Keyring::generate_spec("k1")).unwrap_or_else(|e| panic!("{e}"));
        std::fs::create_dir_all(cfg.store_dir()).unwrap_or_else(|e| panic!("{e}"));
        let spec_store = objstore::Store::open(cfg.store_dir(), keys).await.unwrap_or_else(|e| panic!("{e}"));
        let first = load_or_enroll(&spec_store, &cfg).await.unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(first.connector_id, "c1");
        let again = load_or_enroll(&spec_store, &cfg).await.unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(again.token.expose_secret(), "tok");
        assert_eq!(public_key_b64(&first.secret), public_key_b64(&again.secret));
        let body = server.received_requests().await.unwrap_or_default();
        let req: serde_json::Value = serde_json::from_slice(&body[0].body).unwrap_or_default();
        assert_eq!(req["public_key"], serde_json::json!(public_key_b64(&first.secret)));
    }

    #[test]
    fn key_b64_round_trip() {
        let sk = SecretKey::generate(&mut OsRng);
        let restored = secret_from_b64(&B64.encode(sk.to_bytes())).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(public_key_b64(&sk), public_key_b64(&restored));
        assert!(secret_from_b64("AAAA").is_err());
    }
}
