#![allow(clippy::unwrap_used)]

use std::net::SocketAddr;

use axum::extract::ConnectInfo;
use axum::routing::get;
use rustls::client::danger::ServerCertVerifier;
use rustls::pki_types::{pem::PemObject, CertificateDer, ServerName, UnixTime};

use super::*;

fn names(v: &[&str]) -> Vec<String> {
    v.iter().map(|s| (*s).to_owned()).collect()
}

fn verify(ca_pem: &str, leaf_pem: &str, host: &str) -> Result<(), rustls::Error> {
    let mut roots = rustls::RootCertStore::empty();
    roots.add(CertificateDer::from_pem_slice(ca_pem.as_bytes()).unwrap()).unwrap();
    let verifier =
        rustls::client::WebPkiServerVerifier::builder_with_provider(Arc::new(roots), Arc::new(crypto_provider()))
            .build()
            .unwrap();
    let leaf = CertificateDer::from_pem_slice(leaf_pem.as_bytes()).unwrap();
    verifier
        .verify_server_cert(&leaf, &[], &ServerName::try_from(host.to_owned()).unwrap(), &[], UnixTime::now())
        .map(|_| ())
}

#[test]
fn internal_ca_is_name_constrained() {
    let n = internal::normalize_names(&names(&["Hub.LAN", "192.168.1.20"])).unwrap();
    let ca = internal::generate_ca(&n).unwrap();
    let leaf = internal::generate_leaf(&ca, &n).unwrap();
    assert!(verify(&ca.cert_pem, &leaf.cert_pem, "hub.lan").is_ok());
    assert!(verify(&ca.cert_pem, &leaf.cert_pem, "192.168.1.20").is_ok());
    assert!(verify(&ca.cert_pem, &leaf.cert_pem, "other.lan").is_err());

    // A leaf for a name outside the constraints is rejected even though the CA signed it.
    let rogue = internal::generate_leaf(&ca, &names(&["bank.example"])).unwrap();
    assert!(verify(&ca.cert_pem, &rogue.cert_pem, "bank.example").is_err());
    let rogue_ip = internal::generate_leaf(&ca, &names(&["10.0.0.1"])).unwrap();
    assert!(verify(&ca.cert_pem, &rogue_ip.cert_pem, "10.0.0.1").is_err());

    // DNS-only CA must not vouch for any IP address.
    let dns_only = internal::normalize_names(&names(&["hub.lan"])).unwrap();
    let ca2 = internal::generate_ca(&dns_only).unwrap();
    let rogue2 = internal::generate_leaf(&ca2, &names(&["10.0.0.1"])).unwrap();
    assert!(verify(&ca2.cert_pem, &rogue2.cert_pem, "10.0.0.1").is_err());
}

#[test]
fn name_validation() {
    assert!(internal::normalize_names(&names(&["*.example.com"])).is_err());
    assert!(internal::normalize_names(&names(&["bad_name"])).is_err());
    assert!(internal::normalize_names(&names(&[" "])).is_err());
    assert_eq!(internal::normalize_names(&names(&["B.lan.", "b.lan", "::1"])).unwrap(), names(&["::1", "b.lan"]));
    assert!(acme::validate_domains(&names(&["1.2.3.4"])).is_err());
    assert!(acme::validate_domains(&names(&["localhost"])).is_err());
    assert!(acme::validate_domains(&names(&["notify.example.com"])).is_ok());
}

#[test]
fn renewal_window() {
    assert!(!needs_renewal(0, 90, 59));
    assert!(needs_renewal(0, 90, 60));
    assert!(needs_renewal(0, 90, 200));
}

#[test]
fn redirect_target_never_leaves_origin() {
    let o = "https://hub.example.com";
    assert_eq!(redirect::target(o, Some("/login?x=1")), "https://hub.example.com/login?x=1");
    assert_eq!(redirect::target(o, Some("//evil.com/")), "https://hub.example.com/");
    assert_eq!(redirect::target(o, Some("/\\evil.com")), "https://hub.example.com/");
    assert_eq!(redirect::target(o, Some("http://evil.com/")), "https://hub.example.com/");
    assert_eq!(redirect::target(o, None), "https://hub.example.com/");
}

#[tokio::test]
async fn serves_tls13_only_with_internal_ca() {
    install_default_crypto_provider();
    let dir = tempfile::tempdir().unwrap();
    let keys = objstore::Keyring::parse(&objstore::Keyring::generate_spec("t")).unwrap();
    let store = objstore::Store::open(dir.path(), keys).await.unwrap();
    let tls = Tls::start(TlsMode::Internal { names: names(&["hub.test"]) }, store.clone()).await.unwrap();
    let ca = tls.ca_pem().unwrap().to_owned();
    assert!(pem_fingerprint(&ca).unwrap().len() == 95);

    // Restart reuses the stored CA.
    let again = Tls::start(TlsMode::Internal { names: names(&["hub.test"]) }, store.clone()).await.unwrap();
    assert_eq!(again.ca_pem().unwrap(), ca);
    // The CA private key is not written to disk in the clear.
    let leaked =
        walk(dir.path()).into_iter().any(|f| std::fs::read(f).unwrap().windows(11).any(|w| w == b"PRIVATE KEY"));
    assert!(!leaked);

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let app = axum::Router::new()
        .route("/", get(|ConnectInfo(p): ConnectInfo<SocketAddr>| async move { p.ip().to_string() }));
    let (tx, rx) = tokio::sync::oneshot::channel::<()>();
    let server = tokio::spawn(async move {
        serve_tls(listener, &tls, app, async {
            let _ = rx.await;
        })
        .await
    });

    let client = |max12: bool| {
        let mut b = reqwest::Client::builder()
            .use_rustls_tls()
            .tls_built_in_root_certs(false)
            .add_root_certificate(reqwest::Certificate::from_pem(ca.as_bytes()).unwrap())
            .resolve("hub.test", addr);
        if max12 {
            b = b.max_tls_version(reqwest::tls::Version::TLS_1_2);
        }
        b.build().unwrap()
    };
    let url = format!("https://hub.test:{}/", addr.port());
    let body = client(false).get(&url).send().await.unwrap().text().await.unwrap();
    assert_eq!(body, "127.0.0.1");
    assert!(client(true).get(&url).send().await.is_err(), "TLS 1.2 must be refused");

    let _ = tx.send(());
    server.await.unwrap().unwrap();
}

fn walk(p: &std::path::Path) -> Vec<std::path::PathBuf> {
    let mut out = Vec::new();
    for e in std::fs::read_dir(p).unwrap().flatten() {
        let path = e.path();
        if path.is_dir() {
            out.extend(walk(&path));
        } else {
            out.push(path);
        }
    }
    out
}
