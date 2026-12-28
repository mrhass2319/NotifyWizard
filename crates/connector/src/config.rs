//! Connector configuration: the local TOML file plus the live source registry
//! delivered (and periodically refreshed) by the hub.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, RwLock};

use anyhow::{bail, Context};
use chrono::Utc;
use secrecy::SecretString;
use serde::Deserialize;
use shared_types::{SourceConfig, SourceStatus};
use url::{Host, Url};

use crate::identity::LocalSecrets;

pub const CONFIG_ENV: &str = "ARR_APPRISE_CONNECTOR_CONFIG";

fn default_listen() -> SocketAddr {
    SocketAddr::from(([127, 0, 0, 1], 8090))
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
}

impl Config {
    pub fn parse(text: &str) -> anyhow::Result<Self> {
        let cfg: Config = toml::from_str(text).context("invalid connector config")?;
        validate_hub_url(&cfg.hub_url)?;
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

    pub fn store_dir(&self) -> PathBuf {
        self.data_dir.join("store")
    }

    /// Webhook URL hint for logs.
    pub fn hook_hint(&self, source_id: &str) -> String {
        let base = self
            .public_base_url
            .as_ref()
            .map(|u| u.as_str().trim_end_matches('/').to_owned())
            .unwrap_or_else(|| format!("http://{}", self.listen));
        format!("{base}/hooks/{source_id}")
    }
}

/// `--config <path>`, `--config=<path>`, else `$ARR_APPRISE_CONNECTOR_CONFIG`.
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

    pub fn record_webhook(&self, id: &str) {
        self.with_status(id, |s| s.last_webhook_at = Some(Utc::now()));
    }

    pub fn record_poll_ok(&self, mut status: SourceStatus) {
        let id = status.source_id.clone();
        self.with_status(&id, |s| {
            status.last_webhook_at = s.last_webhook_at;
            *s = status;
        });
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
        let mut out: Vec<SourceStatus> = sources
            .values()
            .map(|src| {
                let mut st = map.get(&src.cfg.id).cloned().unwrap_or_default();
                st.source_id = src.cfg.id.clone();
                st.capabilities = adapters::capabilities(src.cfg.app);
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
            "hub_url = \"https://hub.example.org\"\ndata_dir = \"/var/lib/arr-apprise\"\nenrollment_token = \"tok\"\n",
        )
        .unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(cfg.listen, default_listen());
        assert!(cfg.enrollment_token.is_some());
        assert_eq!(cfg.store_dir(), PathBuf::from("/var/lib/arr-apprise/store"));
        assert_eq!(cfg.hook_hint("abc"), "http://127.0.0.1:8090/hooks/abc");
        assert!(!format!("{cfg:?}").contains("tok\""), "token must not appear in Debug output");
        assert!(Config::parse("hub_url = \"http://hub.example.org\"\ndata_dir = \"/x\"\n").is_err());
        assert!(Config::parse("hub_url = \"https://hub\"\ndata_dir = \"/x\"\nunknown = 1\n").is_err());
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
