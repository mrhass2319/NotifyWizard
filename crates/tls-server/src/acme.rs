//! ACME (RFC 8555) certificates via TLS-ALPN-01 (RFC 8737): only the HTTPS
//! port has to be reachable, no port 80 and no web root. The ACME account
//! key, issued private key and chain are stored in the encrypted object store.

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{bail, Context};
use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use instant_acme::{
    Account, AccountCredentials, AuthorizationStatus, BodyWrapper, BytesResponse, ChallengeType, Identifier,
    NewAccount, NewOrder, OrderStatus, RetryPolicy,
};
use rcgen::{CertificateParams, CustomExtension, KeyPair, PKCS_ECDSA_P256_SHA256};
use serde::{Deserialize, Serialize};

use crate::internal::COLL;
use crate::resolver::Resolver;
use crate::AcmeConfig;

const ACCOUNT_ID: &str = "acme_account";
const CERT_ID: &str = "acme_cert";
const CHECK_EVERY: Duration = Duration::from_secs(12 * 3600);
const FIRST_ATTEMPT_DELAY: Duration = Duration::from_secs(3);
const BACKOFF_MIN: Duration = Duration::from_secs(600);
const BACKOFF_MAX: Duration = Duration::from_secs(6 * 3600);
const MAX_RESPONSE: usize = 1 << 20;

#[derive(Serialize, Deserialize)]
struct StoredAccount {
    directory_url: String,
    credentials: AccountCredentials,
}

#[derive(Serialize, Deserialize)]
struct StoredCert {
    cert_pem: String,
    key_pem: String,
    names: Vec<String>,
    directory_url: String,
}

/// `instant_acme::HttpClient` on reqwest: https only, no redirects, built-in
/// WebPKI roots (no dependency on the host CA store), bounded responses.
struct ReqwestHttp(reqwest::Client);

fn other(e: impl std::error::Error + Send + Sync + 'static) -> instant_acme::Error {
    instant_acme::Error::Other(Box::new(e))
}

fn msg(m: &str) -> instant_acme::Error {
    instant_acme::Error::Other(m.to_owned().into())
}

impl instant_acme::HttpClient for ReqwestHttp {
    fn request(
        &self,
        req: http::Request<BodyWrapper<Bytes>>,
    ) -> Pin<Box<dyn Future<Output = Result<BytesResponse, instant_acme::Error>> + Send>> {
        let client = self.0.clone();
        Box::pin(async move {
            let (parts, body) = req.into_parts();
            let body = match body.collect().await {
                Ok(b) => b.to_bytes(),
                Err(never) => match never {},
            };
            let resp = client
                .request(parts.method, parts.uri.to_string())
                .headers(parts.headers)
                .body(body)
                .send()
                .await
                .map_err(other)?;
            if resp.content_length().is_some_and(|l| l > MAX_RESPONSE as u64) {
                return Err(msg("ACME response too large"));
            }
            let status = resp.status();
            let headers = resp.headers().clone();
            let bytes = resp.bytes().await.map_err(other)?;
            if bytes.len() > MAX_RESPONSE {
                return Err(msg("ACME response too large"));
            }
            let mut out = http::Response::new(Full::new(bytes));
            *out.status_mut() = status;
            *out.headers_mut() = headers;
            Ok(BytesResponse::from(out))
        })
    }
}

fn http_client() -> anyhow::Result<Box<dyn instant_acme::HttpClient>> {
    let c = reqwest::Client::builder()
        .use_rustls_tls()
        .https_only(true)
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(30))
        .connect_timeout(Duration::from_secs(10))
        .user_agent(concat!("notifywizard/", env!("CARGO_PKG_VERSION")))
        .build()?;
    Ok(Box::new(ReqwestHttp(c)))
}

pub(crate) fn validate_domains(domains: &[String]) -> anyhow::Result<Vec<String>> {
    let names = crate::internal::normalize_names(domains)?;
    for n in &names {
        if n.parse::<std::net::IpAddr>().is_ok() {
            bail!("ACME certificates need DNS names, not IP addresses ({n})");
        }
        if !n.contains('.') {
            bail!("ACME needs a public DNS name ({n} is not fully qualified)");
        }
    }
    Ok(names)
}

async fn account(store: &objstore::Store, cfg: &AcmeConfig) -> anyhow::Result<Account> {
    if let Some(v) = store.get::<StoredAccount>(COLL, ACCOUNT_ID).await? {
        if v.value.directory_url == cfg.directory_url {
            return Account::builder_with_http(http_client()?)
                .from_credentials(v.value.credentials)
                .await
                .context("restoring ACME account");
        }
    }
    let contact = cfg.contact_email.as_ref().map(|e| format!("mailto:{e}"));
    let contacts: Vec<&str> = contact.iter().map(String::as_str).collect();
    let (account, credentials) = Account::builder_with_http(http_client()?)
        .create(
            &NewAccount { contact: &contacts, terms_of_service_agreed: true, only_return_existing: false },
            cfg.directory_url.clone(),
            None,
        )
        .await
        .context("creating ACME account")?;
    store.put(COLL, ACCOUNT_ID, &StoredAccount { directory_url: cfg.directory_url.clone(), credentials }).await?;
    tracing::info!(directory = %cfg.directory_url, "ACME account registered");
    Ok(account)
}

fn challenge_cert(domain: &str, digest: &[u8]) -> anyhow::Result<Arc<rustls::sign::CertifiedKey>> {
    let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)?;
    let mut p = CertificateParams::new(vec![domain.to_owned()])?;
    p.custom_extensions = vec![CustomExtension::new_acme_identifier(digest)];
    let cert = p.self_signed(&key)?;
    crate::certified_key(cert.pem().as_bytes(), key.serialize_pem().as_bytes())
}

async fn issue(
    resolver: &Resolver,
    store: &objstore::Store,
    cfg: &AcmeConfig,
    names: &[String],
) -> anyhow::Result<StoredCert> {
    let account = account(store, cfg).await?;
    let idents: Vec<Identifier> = names.iter().map(|n| Identifier::Dns(n.clone())).collect();
    let mut order = account.new_order(&NewOrder::new(&idents)).await.context("creating ACME order")?;
    {
        let mut authzs = order.authorizations();
        while let Some(authz) = authzs.next().await {
            let mut authz = authz?;
            match authz.status {
                AuthorizationStatus::Pending => {}
                AuthorizationStatus::Valid => continue,
                s => bail!("ACME authorization is {s:?}"),
            }
            let mut ch = authz
                .challenge(ChallengeType::TlsAlpn01)
                .context("ACME server did not offer a tls-alpn-01 challenge")?;
            let domain = match &ch.identifier().identifier {
                Identifier::Dns(d) => d.clone(),
                other => bail!("unexpected ACME identifier {other:?}"),
            };
            let ck = challenge_cert(&domain, ch.key_authorization().digest().as_ref())?;
            resolver.set_challenge(&domain, ck);
            ch.set_ready().await?;
        }
    }
    let status = order.poll_ready(&RetryPolicy::new().timeout(Duration::from_secs(180))).await;
    resolver.clear_challenges();
    let status = status.context("waiting for ACME validation")?;
    if status != OrderStatus::Ready {
        bail!("ACME order is {status:?} (is port 443 for {names:?} reaching this server?)");
    }
    let key_pem = order.finalize().await.context("finalizing ACME order")?;
    let cert_pem = order
        .poll_certificate(&RetryPolicy::new().timeout(Duration::from_secs(120)))
        .await
        .context("downloading certificate")?;
    crate::certified_key(cert_pem.as_bytes(), key_pem.as_bytes())?;
    Ok(StoredCert { cert_pem, key_pem, names: names.to_vec(), directory_url: cfg.directory_url.clone() })
}

/// The stored certificate if it is for `names`/this directory and not expired.
async fn current(store: &objstore::Store, cfg: &AcmeConfig, names: &[String]) -> Option<(StoredCert, bool)> {
    let c = store.get::<StoredCert>(COLL, CERT_ID).await.ok()??.value;
    if c.names != names || c.directory_url != cfg.directory_url {
        return None;
    }
    let (nb, na) = crate::validity(c.cert_pem.as_bytes()).ok()?;
    let now = crate::now_unix();
    if na <= now {
        return None;
    }
    let renew = crate::needs_renewal(nb, na, now);
    Some((c, renew))
}

pub(crate) async fn start(resolver: Arc<Resolver>, store: objstore::Store, cfg: AcmeConfig) -> anyhow::Result<()> {
    if !cfg.directory_url.starts_with("https://") {
        bail!("ACME directory URL must be https");
    }
    let names = validate_domains(&cfg.domains)?;
    if let Some((c, _)) = current(&store, &cfg, &names).await {
        resolver.set(crate::certified_key(c.cert_pem.as_bytes(), c.key_pem.as_bytes())?);
        tracing::info!(names = ?names, "ACME certificate loaded from store");
    } else {
        tracing::warn!(names = ?names, "no ACME certificate yet: HTTPS handshakes fail until one is issued");
    }
    tokio::spawn(async move {
        tokio::time::sleep(FIRST_ATTEMPT_DELAY).await;
        let mut backoff = BACKOFF_MIN;
        loop {
            let need = match current(&store, &cfg, &names).await {
                Some((_, renew)) => renew,
                None => true,
            };
            if need {
                tracing::info!(names = ?names, "requesting ACME certificate");
                match issue(&resolver, &store, &cfg, &names).await {
                    Ok(c) => {
                        match crate::certified_key(c.cert_pem.as_bytes(), c.key_pem.as_bytes()) {
                            Ok(ck) => resolver.set(ck),
                            Err(e) => tracing::error!(error = %e, "issued certificate is unusable"),
                        }
                        if let Err(e) = store.put(COLL, CERT_ID, &c).await {
                            tracing::error!(error = %e, "could not store ACME certificate");
                        }
                        tracing::info!(names = ?names, "ACME certificate installed");
                        backoff = BACKOFF_MIN;
                    }
                    Err(e) => {
                        tracing::warn!(error = %format!("{e:#}"), retry_in_secs = backoff.as_secs(), "ACME issuance failed");
                        tokio::time::sleep(backoff).await;
                        backoff = (backoff * 2).min(BACKOFF_MAX);
                        continue;
                    }
                }
            }
            tokio::time::sleep(CHECK_EVERY).await;
        }
    });
    Ok(())
}
