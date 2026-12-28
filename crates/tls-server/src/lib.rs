//! Built-in HTTPS server for the hub and connector.
//!
//! - rustls with the aws-lc-rs provider, **TLS 1.3 only**, AEAD suites only,
//!   post-quantum hybrid key exchange (`X25519MLKEM768`) preferred, no 0-RTT.
//! - Certificates from PEM files (hot-reloaded), a self-managed internal CA
//!   (name-constrained, keys kept in the encrypted object store), or ACME
//!   (Let's Encrypt via TLS-ALPN-01, account + keys in the encrypted store).
//! - Accept loop with a connection cap, handshake and header timeouts, and
//!   graceful shutdown; optional plain-HTTP listener that only redirects.

mod acme;
mod files;
mod internal;
mod redirect;
mod resolver;
mod serve;

use std::path::PathBuf;
use std::sync::Arc;

use rustls::crypto::aws_lc_rs::{cipher_suite, kx_group};
use rustls::crypto::CryptoProvider;
use rustls::server::ServerConfig;

pub use redirect::serve_redirect;
pub use serve::serve_tls;

use resolver::Resolver;

/// ALPN protocol id for ACME TLS-ALPN-01 validation (RFC 8737).
pub(crate) const ACME_TLS_ALPN: &[u8] = b"acme-tls/1";

/// Let's Encrypt production directory.
pub const LETS_ENCRYPT: &str = "https://acme-v02.api.letsencrypt.org/directory";
/// Let's Encrypt staging directory (untrusted certificates, generous limits).
pub const LETS_ENCRYPT_STAGING: &str = "https://acme-staging-v02.api.letsencrypt.org/directory";

/// Where the server certificate comes from.
#[derive(Clone, Debug)]
pub enum TlsMode {
    /// PEM certificate chain + private key files (reloaded when they change).
    Files { cert: PathBuf, key: PathBuf },
    /// Self-managed CA restricted to `names`; the leaf is renewed automatically.
    Internal { names: Vec<String> },
    /// ACME (TLS-ALPN-01). The listener must be reachable on port 443 for `domains`.
    Acme(AcmeConfig),
}

#[derive(Clone, Debug)]
pub struct AcmeConfig {
    pub domains: Vec<String>,
    pub contact_email: Option<String>,
    pub directory_url: String,
}

/// The process-wide crypto provider: aws-lc-rs restricted to TLS 1.3 AEAD
/// suites and modern key exchange groups (post-quantum hybrid first).
pub fn crypto_provider() -> CryptoProvider {
    let mut p = rustls::crypto::aws_lc_rs::default_provider();
    p.cipher_suites = vec![
        cipher_suite::TLS13_AES_256_GCM_SHA384,
        cipher_suite::TLS13_CHACHA20_POLY1305_SHA256,
        cipher_suite::TLS13_AES_128_GCM_SHA256,
    ];
    p.kx_groups = vec![kx_group::X25519MLKEM768, kx_group::X25519, kx_group::SECP256R1, kx_group::SECP384R1];
    p
}

/// Install the default rustls provider for the process (aws-lc-rs with
/// post-quantum hybrid key exchange). Call once at startup, before any TLS
/// client is built. Outgoing clients keep TLS 1.2 support via their own
/// protocol-version settings; this only fixes the provider choice.
pub fn install_default_crypto_provider() {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
}

/// A configured TLS endpoint: the rustls config plus certificate management.
#[derive(Clone)]
pub struct Tls {
    pub(crate) config: Arc<ServerConfig>,
    ca_pem: Option<String>,
}

impl Tls {
    /// Prepare certificates for `mode` and start background renewal/reload.
    /// Secrets (CA key, ACME account, issued keys) are kept in `store`
    /// (collection `tls`), i.e. encrypted at rest with the master keys.
    pub async fn start(mode: TlsMode, store: objstore::Store) -> anyhow::Result<Self> {
        let resolver = Arc::new(Resolver::default());
        let mut ca_pem = None;
        let acme = matches!(mode, TlsMode::Acme(_));
        match mode {
            TlsMode::Files { cert, key } => files::start(resolver.clone(), cert, key).await?,
            TlsMode::Internal { names } => {
                ca_pem = Some(internal::start(resolver.clone(), store, names).await?);
            }
            TlsMode::Acme(cfg) => acme::start(resolver.clone(), store, cfg).await?,
        }
        Ok(Self { config: server_config(resolver, acme)?, ca_pem })
    }

    /// PEM of the internal CA certificate (internal mode only). Public data:
    /// import it into browsers / give it to connectors to trust this server.
    pub fn ca_pem(&self) -> Option<&str> {
        self.ca_pem.as_deref()
    }
}

/// SHA-256 fingerprint (colon-separated hex) of the first certificate in `pem`.
pub fn pem_fingerprint(pem: &str) -> Option<String> {
    use rustls::pki_types::{pem::PemObject, CertificateDer};
    use sha2::Digest;
    let der = CertificateDer::pem_slice_iter(pem.as_bytes()).next()?.ok()?;
    let digest = sha2::Sha256::digest(der.as_ref());
    Some(digest.iter().map(|b| format!("{b:02X}")).collect::<Vec<_>>().join(":"))
}

fn server_config(resolver: Arc<Resolver>, acme: bool) -> anyhow::Result<Arc<ServerConfig>> {
    let mut cfg = ServerConfig::builder_with_provider(Arc::new(crypto_provider()))
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_no_client_auth()
        .with_cert_resolver(resolver);
    cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    if acme {
        cfg.alpn_protocols.push(ACME_TLS_ALPN.to_vec());
    }
    cfg.ignore_client_order = true;
    cfg.max_early_data_size = 0;
    Ok(Arc::new(cfg))
}

/// Parse a PEM chain + key into a rustls `CertifiedKey` (checks they match).
pub(crate) fn certified_key(chain_pem: &[u8], key_pem: &[u8]) -> anyhow::Result<Arc<rustls::sign::CertifiedKey>> {
    use anyhow::Context;
    use rustls::pki_types::{pem::PemObject, CertificateDer, PrivateKeyDer};
    let certs =
        CertificateDer::pem_slice_iter(chain_pem).collect::<Result<Vec<_>, _>>().context("parsing certificate PEM")?;
    if certs.is_empty() {
        anyhow::bail!("no certificate found in PEM");
    }
    let key = PrivateKeyDer::from_pem_slice(key_pem).context("parsing private key PEM")?;
    let ck = rustls::sign::CertifiedKey::from_der(certs, key, &crypto_provider())
        .context("certificate does not match private key")?;
    Ok(Arc::new(ck))
}

/// Validity window (unix seconds) of the first certificate in `pem`.
pub(crate) fn validity(pem: &[u8]) -> anyhow::Result<(i64, i64)> {
    use anyhow::Context;
    use rustls::pki_types::{pem::PemObject, CertificateDer};
    let der = CertificateDer::pem_slice_iter(pem).next().context("no certificate")??;
    let (_, cert) = x509_parser::parse_x509_certificate(der.as_ref()).map_err(|e| anyhow::anyhow!("x509: {e}"))?;
    let v = cert.validity();
    Ok((v.not_before.timestamp(), v.not_after.timestamp()))
}

/// True once two thirds of the certificate lifetime have passed.
pub(crate) fn needs_renewal(not_before: i64, not_after: i64, now: i64) -> bool {
    let lifetime = (not_after - not_before).max(0);
    now >= not_before + lifetime * 2 / 3
}

pub(crate) fn now_unix() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
        .unwrap_or(0)
}

#[cfg(test)]
mod tests;
