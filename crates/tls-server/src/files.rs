//! Certificates from PEM files, reloaded when either file changes
//! (e.g. after certbot renewal + `systemctl reload`/restart is not needed).

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use anyhow::{bail, Context};

use crate::resolver::Resolver;

const RELOAD_CHECK: Duration = Duration::from_secs(60);

async fn load(cert: &Path, key: &Path) -> anyhow::Result<Arc<rustls::sign::CertifiedKey>> {
    if !objstore::is_private_file(key).with_context(|| format!("reading {}", key.display()))? {
        bail!("TLS private key {} must not be accessible by group/others (chmod 600)", key.display());
    }
    let chain = tokio::fs::read(cert).await.with_context(|| format!("reading {}", cert.display()))?;
    let key_pem = tokio::fs::read(key).await.with_context(|| format!("reading {}", key.display()))?;
    let ck = crate::certified_key(&chain, &key_pem)?;
    if let Ok((_, not_after)) = crate::validity(&chain) {
        if not_after <= crate::now_unix() {
            tracing::warn!(cert = %cert.display(), "TLS certificate has expired");
        }
    }
    Ok(ck)
}

fn mtimes(cert: &Path, key: &Path) -> (Option<SystemTime>, Option<SystemTime>) {
    let m = |p: &Path| std::fs::metadata(p).and_then(|m| m.modified()).ok();
    (m(cert), m(key))
}

pub(crate) async fn start(resolver: Arc<Resolver>, cert: PathBuf, key: PathBuf) -> anyhow::Result<()> {
    resolver.set(load(&cert, &key).await?);
    tracing::info!(cert = %cert.display(), "TLS certificate loaded from file");
    tokio::spawn(async move {
        let mut last = mtimes(&cert, &key);
        let mut tick = tokio::time::interval(RELOAD_CHECK);
        tick.tick().await;
        loop {
            tick.tick().await;
            let now = mtimes(&cert, &key);
            if now == last {
                continue;
            }
            match load(&cert, &key).await {
                Ok(ck) => {
                    resolver.set(ck);
                    last = now;
                    tracing::info!(cert = %cert.display(), "TLS certificate reloaded");
                }
                // Keep serving the previous certificate; retry next tick
                // (the pair may be mid-update).
                Err(e) => tracing::warn!(error = %e, "TLS certificate reload failed"),
            }
        }
    });
    Ok(())
}
