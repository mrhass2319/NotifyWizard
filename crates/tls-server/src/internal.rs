//! Self-managed internal CA for LAN/self-hosted use without a public domain.
//!
//! - CA: ECDSA P-256, path length 0, **name-constrained** to the configured
//!   names, so even if a user imports it as a trust root it cannot vouch for
//!   any other site. Regenerated if the configured names change.
//! - Leaf: ECDSA P-256, serverAuth only, 90 days, renewed after 2/3 lifetime.
//! - All private keys live only in the encrypted object store.

use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{bail, Context};
use rcgen::{
    BasicConstraints, CertificateParams, CidrSubnet, DistinguishedName, DnType, ExtendedKeyUsagePurpose,
    GeneralSubtree, IsCa, Issuer, KeyPair, KeyUsagePurpose, NameConstraints, PKCS_ECDSA_P256_SHA256,
};
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;

use crate::resolver::Resolver;

pub(crate) const COLL: &str = "tls";
const CA_ID: &str = "internal_ca";
const LEAF_ID: &str = "internal_leaf";
const CA_DAYS: i64 = 3650;
const LEAF_DAYS: i64 = 90;
const CHECK_EVERY: Duration = Duration::from_secs(6 * 3600);

#[derive(Serialize, Deserialize)]
pub(crate) struct Stored {
    pub(crate) cert_pem: String,
    pub(crate) key_pem: String,
    pub(crate) names: Vec<String>,
}

/// Normalize and validate names: lowercase DNS names or IP literals.
pub(crate) fn normalize_names(names: &[String]) -> anyhow::Result<Vec<String>> {
    let mut out: Vec<String> = Vec::new();
    for raw in names {
        let n = raw.trim().trim_end_matches('.').to_ascii_lowercase();
        if n.is_empty() {
            continue;
        }
        if n.parse::<IpAddr>().is_err() {
            let ok = n.len() <= 253
                && n.split('.').all(|l| {
                    !l.is_empty()
                        && l.len() <= 63
                        && !l.starts_with('-')
                        && !l.ends_with('-')
                        && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
                });
            if !ok {
                bail!("invalid TLS name {n:?} (expected a DNS name or IP address; wildcards are not supported)");
            }
        }
        if !out.contains(&n) {
            out.push(n);
        }
    }
    if out.is_empty() {
        bail!("at least one TLS name is required");
    }
    out.sort();
    Ok(out)
}

fn name_constraints(names: &[String]) -> NameConstraints {
    let mut permitted = Vec::new();
    let mut has_dns = false;
    let mut has_ip = false;
    for n in names {
        match n.parse::<IpAddr>() {
            Ok(ip) => {
                has_ip = true;
                let prefix = if ip.is_ipv4() { 32 } else { 128 };
                permitted.push(GeneralSubtree::IpAddress(CidrSubnet::from_addr_prefix(ip, prefix)));
            }
            Err(_) => {
                has_dns = true;
                permitted.push(GeneralSubtree::DnsName(n.clone()));
            }
        }
    }
    // A name type absent from the permitted list would be unconstrained
    // (RFC 5280 §4.2.1.10), so pin each missing type to something unusable.
    if !has_dns {
        permitted.push(GeneralSubtree::DnsName("invalid".into()));
    }
    let mut excluded = Vec::new();
    if !has_ip {
        excluded.push(GeneralSubtree::IpAddress(CidrSubnet::from_addr_prefix(IpAddr::from([0u8; 4]), 0)));
        excluded.push(GeneralSubtree::IpAddress(CidrSubnet::from_addr_prefix(IpAddr::from([0u8; 16]), 0)));
    }
    NameConstraints { permitted_subtrees: permitted, excluded_subtrees: excluded }
}

fn days_from_now(days: i64) -> OffsetDateTime {
    OffsetDateTime::now_utc() + time::Duration::days(days)
}

fn short_id() -> String {
    use sha2::Digest;
    let seed = format!("{:?}{}", std::time::SystemTime::now(), std::process::id());
    hex::encode(&sha2::Sha256::digest(seed.as_bytes())[..4])
}

pub(crate) fn generate_ca(names: &[String]) -> anyhow::Result<Stored> {
    let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)?;
    let mut p = CertificateParams::default();
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, format!("NotifyWizard Local CA {}", short_id()));
    dn.push(DnType::OrganizationName, "NotifyWizard");
    p.distinguished_name = dn;
    p.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    p.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign, KeyUsagePurpose::DigitalSignature];
    p.name_constraints = Some(name_constraints(names));
    p.not_before = days_from_now(-1);
    p.not_after = days_from_now(CA_DAYS);
    let cert = p.self_signed(&key)?;
    Ok(Stored { cert_pem: cert.pem(), key_pem: key.serialize_pem(), names: names.to_vec() })
}

pub(crate) fn generate_leaf(ca: &Stored, names: &[String]) -> anyhow::Result<Stored> {
    let ca_key = KeyPair::from_pem(&ca.key_pem).context("internal CA key")?;
    let issuer = Issuer::from_ca_cert_pem(&ca.cert_pem, ca_key).context("internal CA certificate")?;
    let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)?;
    let mut p = CertificateParams::new(names.to_vec())?;
    // Empty subject (SAN becomes critical): a CN would be matched against DNS
    // name constraints by OpenSSL, which breaks IP-only certificates.
    p.distinguished_name = DistinguishedName::new();
    p.is_ca = IsCa::ExplicitNoCa;
    p.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    p.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    p.use_authority_key_identifier_extension = true;
    p.not_before = days_from_now(-1);
    p.not_after = days_from_now(LEAF_DAYS);
    let cert = p.signed_by(&key, &issuer)?;
    Ok(Stored { cert_pem: cert.pem(), key_pem: key.serialize_pem(), names: names.to_vec() })
}

async fn get(store: &objstore::Store, id: &str) -> anyhow::Result<Option<Stored>> {
    Ok(store.get::<Stored>(COLL, id).await?.map(|v| v.value))
}

/// Ensure a CA + valid leaf for `names` exist; returns (CA PEM, leaf).
async fn ensure(store: &objstore::Store, names: &[String]) -> anyhow::Result<(String, Stored)> {
    let ca = match get(store, CA_ID).await? {
        Some(ca) if ca.names == names => ca,
        existing => {
            if existing.is_some() {
                tracing::warn!("TLS names changed: generating a new internal CA (re-import it in browsers/connectors)");
            }
            let ca = generate_ca(names)?;
            store.put(COLL, CA_ID, &ca).await?;
            let _ = store.delete(COLL, LEAF_ID).await?;
            ca
        }
    };
    if let Some(leaf) = get(store, LEAF_ID).await? {
        let fresh = crate::validity(leaf.cert_pem.as_bytes())
            .map(|(nb, na)| !crate::needs_renewal(nb, na, crate::now_unix()))
            .unwrap_or(false);
        if leaf.names == names && fresh {
            return Ok((ca.cert_pem, leaf));
        }
    }
    let leaf = generate_leaf(&ca, names)?;
    store.put(COLL, LEAF_ID, &leaf).await?;
    tracing::info!(names = ?names, "issued internal TLS certificate");
    Ok((ca.cert_pem, leaf))
}

pub(crate) async fn start(
    resolver: Arc<Resolver>,
    store: objstore::Store,
    names: Vec<String>,
) -> anyhow::Result<String> {
    let names = normalize_names(&names)?;
    let (ca_pem, leaf) = ensure(&store, &names).await?;
    resolver.set(crate::certified_key(leaf.cert_pem.as_bytes(), leaf.key_pem.as_bytes())?);
    tracing::info!(
        fingerprint = %crate::pem_fingerprint(&ca_pem).unwrap_or_default(),
        "internal CA ready (import the CA certificate to trust this server)"
    );
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(CHECK_EVERY);
        tick.tick().await;
        loop {
            tick.tick().await;
            match ensure(&store, &names).await {
                Ok((_, leaf)) => match crate::certified_key(leaf.cert_pem.as_bytes(), leaf.key_pem.as_bytes()) {
                    Ok(ck) => resolver.set(ck),
                    Err(e) => tracing::warn!(error = %e, "internal TLS certificate invalid"),
                },
                Err(e) => tracing::warn!(error = %e, "internal TLS certificate renewal failed"),
            }
        }
    });
    Ok(ca_pem)
}
