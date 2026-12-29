//! Connector configuration: the local TOML file plus the live source registry
//! delivered (and periodically refreshed) by the hub.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};

use anyhow::{bail, Context};
use chrono::Utc;
use secrecy::SecretString;
use serde::Deserialize;
use shared_types::{SourceConfig, SourceMetadata, SourceStatus};
use url::{Host, Url};

use crate::identity::LocalSecrets;

pub const CONFIG_ENV: &str = "NOTIFYWIZARD_CONNECTOR_CONFIG";

fn default_listen() -> SocketAddr {
    SocketAddr::from(([127, 0, 0, 1], 8090))
}

/// Listener TLS mode for the connector's webhook server.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ListenTls {
    #[default]
    Off,
    /// Self-managed, name-constrained CA stored in the encrypted local store.
    Internal,
    /// PEM certificate chain + private key files (reloaded on change).
    Files,
}

/// Contents of the connector's TOML config file.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    /// Hub base URL; must be https unless the host is loopback (development).
    pub hub_url: Url,
    /// Directory for the encrypted local store.
    pub data_dir: PathBuf,
    /// Address the webhook / ingest server listens on.
    #[serde(default = "default_listen")]
    pub listen: SocketAddr,
    /// One-time enrollment token (only needed until the first successful enrollment).
    #[serde(default)]
    pub enrollment_token: Option<SecretString>,
    /// How local apps reach this connector; used only for log hints.
    #[serde(default)]
    pub public_base_url: Option<Url>,
    /// PEM CA certificate to trust for the hub (e.g. the hub's internal CA).
    /// When set (inline or via `hub_ca_file`), the public web PKI is NOT trusted.
    #[serde(default)]
    pub hub_ca: Option<String>,
    #[serde(default)]
    pub hub_ca_file: Option<PathBuf>,
    /// Serve the webhook listener over HTTPS (TLS 1.3 only).
    #[serde(default)]
    pub tls: ListenTls,
    #[serde(default)]
    pub tls_cert_file: Option<PathBuf>,
    #[serde(default)]
    pub tls_key_file: Option<PathBuf>,
    /// Certificate names (DNS names / IPs) for `tls = "internal"`.
    #[serde(default)]
    pub tls_names: Vec<String>,
}

impl Config {
    pub fn parse(text: &str) -> anyhow::Result<Self> {
        let cfg: Config = toml::from_str(text).context("invalid connector config")?;
        validate_hub_url(&cfg.hub_url)?;
        if cfg.hub_ca.is_some() && cfg.hub_ca_file.is_some() {
            bail!("set only one of hub_ca and hub_ca_file");
        }
        match cfg.tls {
            ListenTls::Files if cfg.tls_cert_file.is_none() || cfg.tls_key_file.is_none() => {
                bail!("tls = \"files\" requires tls_cert_file and tls_key_file")
            }
            ListenTls::Internal if cfg.tls_names.is_empty() => {
                bail!("tls = \"internal\" requires tls_names (the names/IPs your apps use to reach this connector)")
            }
            _ => {}
        }
        if let Some(p) = &cfg.public_base_url {
            if !matches!(p.scheme(), "http" | "https") {
                bail!("public_base_url must be http(s)");
            }
        }
        Ok(cfg)
    }

    pub fn load(path: &Path) -> anyhow::Result<Self> {
        let text = std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
        Self::parse(&text)
    }

    /// PEM of the CA pinned for hub connections, if configured.
    pub fn hub_ca_pem(&self) -> anyhow::Result<Option<String>> {
        match (&self.hub_ca, &self.hub_ca_file) {
            (Some(p), _) => Ok(Some(p.clone())),
            (None, Some(f)) => {
                Ok(Some(std::fs::read_to_string(f).with_context(|| format!("reading hub_ca_file {}", f.display()))?))
            }
            (None, None) => Ok(None),
        }
    }

    /// Listener TLS as a `tls_server` mode, if enabled.
    pub fn listen_tls(&self) -> Option<tls_server::TlsMode> {
        match self.tls {
            ListenTls::Off => None,
            ListenTls::Internal => Some(tls_server::TlsMode::Internal { names: self.tls_names.clone() }),
            ListenTls::Files => Some(tls_server::TlsMode::Files {
                cert: self.tls_cert_file.clone().unwrap_or_default(),
                key: self.tls_key_file.clone().unwrap_or_default(),
            }),
        }
    }

    pub fn store_dir(&self) -> PathBuf {
        self.data_dir.join("store")
    }

    /// Webhook URL hint for logs.
    pub fn hook_hint(&self, source_id: &str) -> String {
        let base =
            self.public_base_url.as_ref().map(|u| u.as_str().trim_end_matches('/').to_owned()).unwrap_or_else(|| {
                let scheme = if self.tls == ListenTls::Off { "http" } else { "https" };
                format!("{scheme}://{}", self.listen)
            });
        format!("{base}/hooks/{source_id}")
    }
}

/// `--config <path>`, `--config=<path>`, else `$NOTIFYWIZARD_CONNECTOR_CONFIG`.
pub fn config_path(args: impl IntoIterator<Item = String>, env: Option<String>) -> Option<PathBuf> {
    let mut it = args.into_iter();
    while let Some(a) = it.next() {
        if a == "--config" {
            return it.next().map(PathBuf::from);
        }
        if let Some(v) = a.strip_prefix("--config=") {
            return Some(PathBuf::from(v));
        }
    }
    env.filter(|e| !e.is_empty()).map(PathBuf::from)
}

pub fn is_loopback(url: &Url) -> bool {
    match url.host() {
        Some(Host::Domain(d)) => d.eq_ignore_ascii_case("localhost"),
        Some(Host::Ipv4(ip)) => ip.is_loopback(),
        Some(Host::Ipv6(ip)) => ip.is_loopback(),
        None => false,
    }
}

/// The hub must be reached over https, except loopback during development.
pub fn validate_hub_url(url: &Url) -> anyhow::Result<()> {
    if !url.username().is_empty() || url.password().is_some() {
        bail!("hub_url must not contain credentials");
    }
    if url.query().is_some() || url.fragment().is_some() {
        bail!("hub_url must not contain a query or fragment");
    }
    match url.scheme() {
        "https" => Ok(()),
        "http" if is_loopback(url) => Ok(()),
        _ => bail!("hub_url must use https (plain http is only allowed for loopback hosts)"),
    }
}

// ---- live registry ---------------------------------------------------------

/// A hub-delivered source with its decrypted secrets (memory only).
pub struct ActiveSource {
    pub cfg: SourceConfig,
    pub secrets: LocalSecrets,
}

pub type SourceMap = HashMap<String, Arc<ActiveSource>>;

/// Shared view of the current sources and their observed status.
#[derive(Default)]
pub struct Registry {
    sources: RwLock<Arc<SourceMap>>,
    status: Mutex<HashMap<String, SourceStatus>>,
    /// Cached lookup metadata per source (refreshed by the poller).
    metadata: Mutex<HashMap<String, Arc<SourceMetadata>>>,
    /// Ingest/webhook attempts with an unknown key or bad credentials.
    unknown_key_rejections: AtomicU64,
}

impl Registry {
    pub fn replace(&self, map: SourceMap) {
        let mut guard = self.sources.write().unwrap_or_else(|e| e.into_inner());
        *guard = Arc::new(map);
    }

    pub fn snapshot(&self) -> Arc<SourceMap> {
        self.sources.read().unwrap_or_else(|e| e.into_inner()).clone()
    }

    pub fn get(&self, id: &str) -> Option<Arc<ActiveSource>> {
        self.snapshot().get(id).cloned()
    }

    fn with_status<R>(&self, id: &str, f: impl FnOnce(&mut SourceStatus) -> R) -> R {
        let mut map = self.status.lock().unwrap_or_else(|e| e.into_inner());
        let entry =
            map.entry(id.to_owned()).or_insert_with(|| SourceStatus { source_id: id.to_owned(), ..Default::default() });
        f(entry)
    }

    /// A webhook / ingest request for this source was accepted.
    pub fn record_accepted(&self, id: &str) {
        self.with_status(id, |s| {
            s.last_webhook_at = Some(Utc::now());
            s.ingest_accepted = s.ingest_accepted.saturating_add(1);
        });
    }

    /// A request matched this source but was refused. `reason` must be short and secret-free.
    pub fn record_rejected(&self, id: &str, reason: &'static str) {
        self.with_status(id, |s| {
            s.ingest_rejected = s.ingest_rejected.saturating_add(1);
            s.last_rejected_at = Some(Utc::now());
            s.last_rejected_reason = Some(reason.to_owned());
        });
    }

    /// A request carried an unknown key or bad credentials (not attributable to a source).
    pub fn record_unknown_key(&self) {
        self.unknown_key_rejections.fetch_add(1, Ordering::Relaxed);
    }

    pub fn unknown_key_rejections(&self) -> u64 {
        self.unknown_key_rejections.load(Ordering::Relaxed)
    }

    pub fn record_poll_ok(&self, mut status: SourceStatus) {
        let id = status.source_id.clone();
        self.with_status(&id, |s| {
            status.last_webhook_at = s.last_webhook_at;
            status.ingest_accepted = s.ingest_accepted;
            status.ingest_rejected = s.ingest_rejected;
            status.last_rejected_at = s.last_rejected_at;
            status.last_rejected_reason = s.last_rejected_reason.take();
            *s = status;
        });
    }

    pub fn set_metadata(&self, id: &str, meta: SourceMetadata) {
        self.metadata.lock().unwrap_or_else(|e| e.into_inner()).insert(id.to_owned(), Arc::new(meta));
    }

    pub fn metadata(&self, id: &str) -> Option<Arc<SourceMetadata>> {
        self.metadata.lock().unwrap_or_else(|e| e.into_inner()).get(id).cloned()
    }

    pub fn record_poll_error(&self, id: &str, error: String) {
        self.with_status(id, |s| {
            s.reachable = false;
            s.last_poll_at = Some(Utc::now());
            s.last_error = Some(error);
        });
    }

    /// Status for every current source (sources never polled get a default entry).
    pub fn statuses(&self) -> Vec<SourceStatus> {
        let sources = self.snapshot();
        let mut map = self.status.lock().unwrap_or_else(|e| e.into_inner());
        map.retain(|id, _| sources.contains_key(id));
        let mut meta = self.metadata.lock().unwrap_or_else(|e| e.into_inner());
        meta.retain(|id, _| sources.contains_key(id));
        let mut out: Vec<SourceStatus> = sources
            .values()
            .map(|src| {
                let mut st = map.get(&src.cfg.id).cloned().unwrap_or_default();
                st.source_id = src.cfg.id.clone();
                st.capabilities = adapters::capabilities(src.cfg.app);
                st.metadata = meta.get(&src.cfg.id).map(|m| m.for_hub()).filter(|m| !m.is_empty());
                st
            })
            .collect();
        out.sort_by(|a, b| a.source_id.cmp(&b.source_id));
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn url(s: &str) -> Url {
        Url::parse(s).unwrap_or_else(|e| panic!("{s}: {e}"))
    }

    #[test]
    fn tls_options() {
        let base = "hub_url = \"https://hub.lan:8443\"\ndata_dir = \"/tmp/x\"\n";
        let ok = Config::parse(&format!("{base}hub_ca = \"PEM\"\ntls = \"internal\"\ntls_names = [\"10.0.0.3\"]\n"))
            .unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(ok.hub_ca_pem().unwrap_or_else(|e| panic!("{e}")).as_deref(), Some("PEM"));
        assert!(ok.hook_hint("a").starts_with("https://"));
        assert!(matches!(ok.listen_tls(), Some(tls_server::TlsMode::Internal { .. })));
        assert!(Config::parse(&format!("{base}hub_ca = \"A\"\nhub_ca_file = \"/b\"\n")).is_err());
        assert!(Config::parse(&format!("{base}tls = \"internal\"\n")).is_err());
        assert!(Config::parse(&format!("{base}tls = \"files\"\ntls_cert_file = \"/c\"\n")).is_err());
        assert!(Config::parse(&format!("{base}tls = \"acme\"\n")).is_err());
    }

    #[test]
    fn hub_url_requires_https_except_loopback() {
        assert!(validate_hub_url(&url("https://hub.example.org")).is_ok());
        assert!(validate_hub_url(&url("http://127.0.0.1:8080")).is_ok());
        assert!(validate_hub_url(&url("http://localhost:8080")).is_ok());
        assert!(validate_hub_url(&url("http://[::1]:8080")).is_ok());
        assert!(validate_hub_url(&url("http://hub.example.org")).is_err());
        assert!(validate_hub_url(&url("http://192.168.1.10")).is_err());
        assert!(validate_hub_url(&url("http://localhost.evil.example")).is_err());
        assert!(validate_hub_url(&url("ftp://hub.example.org")).is_err());
        assert!(validate_hub_url(&url("https://u:p@hub.example.org")).is_err());
    }

    #[test]
    fn parses_config_with_defaults() {
        let cfg = Config::parse(
            "hub_url = \"https://hub.example.org\"\ndata_dir = \"/var/lib/notifywizard\"\nenrollment_token = \"tok\"\n",
        )
        .unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(cfg.listen, default_listen());
        assert!(cfg.enrollment_token.is_some());
        assert_eq!(cfg.store_dir(), PathBuf::from("/var/lib/notifywizard/store"));
        assert_eq!(cfg.hook_hint("abc"), "http://127.0.0.1:8090/hooks/abc");
        assert!(!format!("{cfg:?}").contains("tok\""), "token must not appear in Debug output");
        assert!(Config::parse("hub_url = \"http://hub.example.org\"\ndata_dir = \"/x\"\n").is_err());
        assert!(Config::parse("hub_url = \"https://hub\"\ndata_dir = \"/x\"\nunknown = 1\n").is_err());
    }

    #[test]
    fn ingest_counters_survive_polls() {
        let registry = Registry::default();
        let cfg = SourceConfig {
            id: "a".into(),
            name: "a".into(),
            app: shared_types::AppKind::Sonarr,
            base_url: "http://sonarr.lan".into(),
            enabled: true,
            webhook_enabled: true,
            poll_enabled: true,
            apprise_ingest_enabled: false,
            poll_interval_secs: 60,
            tls_insecure: false,
            ntfy_ingest_enabled: false,
            sealed_secrets: None,
            revision: 1,
        };
        let src = Arc::new(ActiveSource { cfg, secrets: LocalSecrets::default() });
        registry.replace([("a".to_owned(), src)].into_iter().collect());
        registry.record_accepted("a");
        registry.record_rejected("a", "invalid payload");
        registry.record_poll_ok(SourceStatus { source_id: "a".into(), reachable: true, ..Default::default() });
        registry.record_unknown_key();
        let st = registry.statuses();
        assert_eq!((st[0].ingest_accepted, st[0].ingest_rejected), (1, 1));
        assert!(st[0].reachable && st[0].last_webhook_at.is_some() && st[0].last_rejected_at.is_some());
        assert_eq!(st[0].last_rejected_reason.as_deref(), Some("invalid payload"));
        assert_eq!(registry.unknown_key_rejections(), 1);
    }

    #[test]
    fn config_path_sources() {
        let args = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        assert_eq!(config_path(args(&["bin", "--config", "a.toml"]), None), Some(PathBuf::from("a.toml")));
        assert_eq!(config_path(args(&["bin", "--config=b.toml"]), Some("c".into())), Some(PathBuf::from("b.toml")));
        assert_eq!(config_path(args(&["bin"]), Some("c.toml".into())), Some(PathBuf::from("c.toml")));
        assert_eq!(config_path(args(&["bin"]), None), None);
    }
}
