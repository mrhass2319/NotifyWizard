//! Certificate selection, swappable at runtime (reload/renewal) and serving
//! ACME TLS-ALPN-01 challenge certificates only on the `acme-tls/1` ALPN.

use std::collections::HashMap;
use std::sync::{Arc, RwLock};

use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;

use crate::ACME_TLS_ALPN;

#[derive(Debug, Default)]
pub(crate) struct Resolver {
    current: RwLock<Option<Arc<CertifiedKey>>>,
    challenges: RwLock<HashMap<String, Arc<CertifiedKey>>>,
}

impl Resolver {
    pub(crate) fn set(&self, ck: Arc<CertifiedKey>) {
        if let Ok(mut g) = self.current.write() {
            *g = Some(ck);
        }
    }

    pub(crate) fn set_challenge(&self, domain: &str, ck: Arc<CertifiedKey>) {
        if let Ok(mut g) = self.challenges.write() {
            g.insert(domain.to_ascii_lowercase(), ck);
        }
    }

    pub(crate) fn clear_challenges(&self) {
        if let Ok(mut g) = self.challenges.write() {
            g.clear();
        }
    }
}

impl ResolvesServerCert for Resolver {
    fn resolve(&self, hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        let acme = hello.alpn().is_some_and(|mut protos| protos.any(|p| p == ACME_TLS_ALPN));
        if acme {
            let sni = hello.server_name()?.to_ascii_lowercase();
            return self.challenges.read().ok()?.get(&sni).cloned();
        }
        self.current.read().ok()?.clone()
    }
}
