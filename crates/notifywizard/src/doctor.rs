//! `notifywizard doctor`: read-only configuration diagnostics for the hub
//! (environment) and the connector (`--connector <connector.toml>`).
//!
//! Nothing is modified and secrets are never printed: only their presence,
//! key ids, file paths and permission bits are reported.

use std::fmt;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{anyhow, bail, Context};
use serde::de::IgnoredAny;
use serde::Deserialize;
use url::{Host, Url};

const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
/// Warn when a certificate expires within this many days.
const CERT_WARN_DAYS: i64 = 14;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Level {
    Ok,
    Warn,
    Fail,
}

impl Level {
    fn symbol(self) -> &'static str {
        match self {
            Level::Ok => "✔",
            Level::Warn => "⚠",
            Level::Fail => "✖",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Check {
    pub level: Level,
    pub name: String,
    pub detail: String,
}

impl Check {
    fn new(level: Level, name: impl Into<String>, detail: impl Into<String>) -> Self {
        Self { level, name: name.into(), detail: detail.into() }
    }
    fn ok(name: impl Into<String>, detail: impl Into<String>) -> Self {
        Self::new(Level::Ok, name, detail)
    }
    fn warn(name: impl Into<String>, detail: impl Into<String>) -> Self {
        Self::new(Level::Warn, name, detail)
    }
    fn fail(name: impl Into<String>, detail: impl Into<String>) -> Self {
        Self::new(Level::Fail, name, detail)
    }
}

#[derive(Debug, Default)]
pub struct Report {
    pub checks: Vec<Check>,
}

impl Report {
    fn push(&mut self, c: Check) {
        self.checks.push(c);
    }
    pub fn count(&self, level: Level) -> usize {
        self.checks.iter().filter(|c| c.level == level).count()
    }
}

impl fmt::Display for Report {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for c in &self.checks {
            writeln!(f, "{} {}: {}", c.level.symbol(), c.name, c.detail)?;
        }
        write!(
            f,
            "\n{} ok, {} warning(s), {} problem(s)",
            self.count(Level::Ok),
            self.count(Level::Warn),
            self.count(Level::Fail)
        )
    }
}

/// Entry point: `doctor [--connector <path>]` (after `--env-file` was applied).
pub fn run(args: Vec<String>) -> anyhow::Result<()> {
    let mut connector: Option<PathBuf> = None;
    let mut it = args.into_iter();
    while let Some(a) = it.next() {
        if a == "--connector" {
            connector = Some(it.next().context("--connector needs the path to connector.toml")?.into());
        } else if let Some(p) = a.strip_prefix("--connector=") {
            connector = Some(p.into());
        } else {
            bail!("unexpected argument for `doctor`: {a:?} (usage: notifywizard doctor [--connector <path>])");
        }
    }
    let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().context("starting async runtime")?;
    let report = match connector {
        Some(path) => {
            println!("NotifyWizard doctor — connector ({})\n", path.display());
            rt.block_on(connector_report(&path))
        }
        None => {
            println!("NotifyWizard doctor — hub (environment)\n");
            hub_report()
        }
    };
    println!("{report}");
    let failures = report.count(Level::Fail);
    if failures > 0 {
        bail!("doctor found {failures} problem(s)");
    }
    Ok(())
}

// ---- hub ---------------------------------------------------------------------

fn hub_report() -> Report {
    let mut r = Report::default();
    r.push(master_key_check());
    let cfg = match hub::config::Config::from_env() {
        Ok(cfg) => {
            r.push(Check::ok("configuration", "NOTIFYWIZARD_* environment is valid"));
            Some(cfg)
        }
        Err(e) => {
            r.push(Check::fail("configuration", format!("{e:#}")));
            None
        }
    };
    let data_dir = cfg.as_ref().map(|c| c.data_dir.clone()).unwrap_or_else(|| {
        std::env::var("NOTIFYWIZARD_DATA_DIR")
            .ok()
            .filter(|v| !v.trim().is_empty())
            .map_or_else(|| PathBuf::from("./data"), |v| PathBuf::from(v.trim()))
    });
    r.push(dir_check("data dir", &data_dir, false));
    let Some(cfg) = cfg else { return r };
    r.push(public_url_check(&cfg.public_url));
    r.push(bind_check(cfg.bind, cfg.tls.is_some()));
    match &cfg.tls {
        None if cfg.public_url.scheme() == "https" => {
            r.push(Check::ok("TLS", "built-in HTTPS off; a TLS reverse proxy must terminate https for the public URL"))
        }
        None => r.push(Check::warn("TLS", "off and public URL is http (local development only)")),
        Some(t) => match &t.mode {
            tls_server::TlsMode::Files { cert, key } => {
                r.push(cert_file_check("TLS certificate", cert, now_unix()));
                r.push(key_file_check("TLS private key", key));
            }
            tls_server::TlsMode::Internal { names } => {
                r.push(Check::ok("TLS", format!("internal CA for {}", names.join(", "))));
            }
            tls_server::TlsMode::Acme(a) => {
                r.push(Check::ok("TLS", format!("ACME ({}) for {}", a.directory_url, a.domains.join(", "))));
            }
        },
    }
    r
}

fn master_key_check() -> Check {
    match objstore::Keyring::from_env() {
        Ok(k) => Check::ok("master key", format!("loaded (primary key id `{}`)", k.primary_kid())),
        Err(e) => Check::fail("master key", format!("{e}")),
    }
}

/// `https` everywhere; plain `http` only for loopback development.
pub fn public_url_check(url: &Url) -> Check {
    match url.scheme() {
        "https" => Check::ok("public URL", format!("{} (https)", origin(url))),
        "http" if is_loopback(url) => {
            Check::warn("public URL", format!("{} uses http (loopback development only)", origin(url)))
        }
        s => Check::fail("public URL", format!("{} uses {s}; https is required", origin(url))),
    }
}

/// Plain HTTP on a non-loopback address must only be reachable by a TLS proxy.
pub fn bind_check(bind: SocketAddr, builtin_tls: bool) -> Check {
    let name = "bind address";
    if bind.ip().is_loopback() {
        Check::ok(name, format!("{bind} (loopback only)"))
    } else if builtin_tls {
        Check::ok(name, format!("{bind} (built-in HTTPS)"))
    } else {
        Check::warn(
            name,
            format!("{bind} serves plain HTTP on a non-loopback address; make sure only your TLS proxy can reach it"),
        )
    }
}

/// Certificate validity window check (`now`, `not_before`, `not_after` in unix seconds).
pub fn cert_validity_check(name: &str, not_before: i64, not_after: i64, now: i64) -> Check {
    let days_left = (not_after - now).div_euclid(86_400);
    if now < not_before {
        Check::fail(name, "certificate is not valid yet (check the system clock)")
    } else if now >= not_after {
        Check::fail(name, "certificate has expired")
    } else if days_left < CERT_WARN_DAYS {
        Check::warn(name, format!("certificate expires in {days_left} day(s)"))
    } else {
        Check::ok(name, format!("valid for {days_left} more day(s)"))
    }
}

fn cert_file_check(name: &str, path: &Path, now: i64) -> Check {
    let pem = match std::fs::read(path) {
        Ok(p) => p,
        Err(e) => return Check::fail(name, format!("cannot read {}: {e}", path.display())),
    };
    match cert_validity(&pem) {
        Ok((nb, na)) => {
            let mut c = cert_validity_check(name, nb, na, now);
            c.detail = format!("{}: {}", path.display(), c.detail);
            c
        }
        Err(e) => Check::fail(name, format!("{}: {e:#}", path.display())),
    }
}

fn key_file_check(name: &str, path: &Path) -> Check {
    if let Err(e) = std::fs::File::open(path) {
        return Check::fail(name, format!("cannot read {}: {e}", path.display()));
    }
    match file_mode(path) {
        Some(m) if m & 0o077 != 0 => Check::warn(
            name,
            format!("{} is accessible by group/others (mode {:o}); run: chmod 600", path.display(), m & 0o777),
        ),
        _ => Check::ok(name, format!("{} readable", path.display())),
    }
}

/// Validity window (unix seconds) of the first certificate in a PEM bundle.
fn cert_validity(pem: &[u8]) -> anyhow::Result<(i64, i64)> {
    use rustls::pki_types::{pem::PemObject, CertificateDer};
    let der = CertificateDer::pem_slice_iter(pem).next().context("no certificate in PEM")??;
    let (_, cert) = x509_parser::parse_x509_certificate(der.as_ref()).map_err(|e| anyhow!("x509: {e}"))?;
    let v = cert.validity();
    Ok((v.not_before.timestamp(), v.not_after.timestamp()))
}

// ---- connector ---------------------------------------------------------------

/// Lenient view of `connector.toml` (the connector's own loader is private to
/// its crate). Secret values are never deserialized, only their presence.
#[derive(Debug, Deserialize)]
pub struct ConnectorConfig {
    pub hub_url: Url,
    pub data_dir: PathBuf,
    #[serde(default = "default_listen")]
    pub listen: SocketAddr,
    #[serde(default)]
    enrollment_token: Option<IgnoredAny>,
    #[serde(default)]
    pub public_base_url: Option<Url>,
    #[serde(default)]
    pub hub_ca: Option<String>,
    #[serde(default)]
    pub hub_ca_file: Option<PathBuf>,
    #[serde(default)]
    pub tls: Option<String>,
    #[serde(default)]
    pub tls_cert_file: Option<PathBuf>,
    #[serde(default)]
    pub tls_key_file: Option<PathBuf>,
}

const CONNECTOR_KEYS: &[&str] = &[
    "hub_url",
    "data_dir",
    "listen",
    "enrollment_token",
    "public_base_url",
    "hub_ca",
    "hub_ca_file",
    "tls",
    "tls_cert_file",
    "tls_key_file",
    "tls_names",
];

fn default_listen() -> SocketAddr {
    SocketAddr::from(([127, 0, 0, 1], 8090))
}

impl ConnectorConfig {
    pub fn parse(text: &str) -> anyhow::Result<Self> {
        toml::from_str(text).context("invalid connector config")
    }

    pub fn has_enrollment_token(&self) -> bool {
        self.enrollment_token.is_some()
    }

    pub fn store_dir(&self) -> PathBuf {
        self.data_dir.join("store")
    }
}

/// Top-level keys this doctor does not know (likely typos).
pub fn unknown_keys(text: &str) -> Vec<String> {
    match text.parse::<toml::Table>() {
        Ok(t) => t.keys().filter(|k| !CONNECTOR_KEYS.contains(&k.as_str())).cloned().collect(),
        Err(_) => Vec::new(),
    }
}

async fn connector_report(path: &Path) -> Report {
    let mut r = Report::default();
    let text = match std::fs::read_to_string(path) {
        Ok(t) => t,
        Err(e) => {
            r.push(Check::fail("config file", format!("cannot read {}: {e}", path.display())));
            return r;
        }
    };
    let cfg = match ConnectorConfig::parse(&text) {
        Ok(c) => c,
        Err(e) => {
            r.push(Check::fail("config file", format!("{e:#}")));
            return r;
        }
    };
    r.push(Check::ok("config file", format!("{} parsed", path.display())));
    let unknown = unknown_keys(&text);
    if !unknown.is_empty() {
        r.push(Check::warn("config keys", format!("unknown key(s): {}", unknown.join(", "))));
    }
    r.push(config_secret_check(file_mode(path), cfg.has_enrollment_token()));
    r.push(master_key_check());
    r.push(hub_url_check(&cfg.hub_url));
    r.push(listen_check(cfg.listen, cfg.public_base_url.as_ref()));
    let pin = ca_pin(&cfg);
    if let Some(c) = &pin.1 {
        r.push(c.clone());
    }
    r.push(hub_reachable(&cfg.hub_url, pin.0.as_deref()).await);
    if cfg.tls.as_deref() == Some("files") {
        if let Some(cert) = &cfg.tls_cert_file {
            r.push(cert_file_check("listener TLS certificate", cert, now_unix()));
        }
        if let Some(key) = &cfg.tls_key_file {
            r.push(key_file_check("listener TLS private key", key));
        }
    }
    r.push(dir_check("store dir", &cfg.store_dir(), true));
    r
}

/// The config may hold a one-time enrollment token: keep it private.
pub fn config_secret_check(mode: Option<u32>, has_token: bool) -> Check {
    let name = "config permissions";
    match mode {
        Some(m) if has_token && m & 0o077 != 0 => Check::warn(
            name,
            format!(
                "contains enrollment_token but is accessible by group/others (mode {:o}); run: chmod 600",
                m & 0o777
            ),
        ),
        Some(m) => Check::ok(name, format!("mode {:o}", m & 0o777)),
        None => Check::ok(name, "not applicable on this platform"),
    }
}

/// Same rules as the connector: https, except plain http to loopback.
pub fn hub_url_check(url: &Url) -> Check {
    let name = "hub URL";
    if !url.username().is_empty() || url.password().is_some() {
        return Check::fail(name, "hub_url must not contain credentials");
    }
    if url.query().is_some() || url.fragment().is_some() {
        return Check::fail(name, "hub_url must not contain a query or fragment");
    }
    match url.scheme() {
        "https" => Check::ok(name, format!("{} (https)", origin(url))),
        "http" if is_loopback(url) => {
            Check::warn(name, format!("{} uses http (loopback development only)", origin(url)))
        }
        _ => Check::fail(name, "hub_url must use https (plain http is only allowed for loopback hosts)"),
    }
}

/// Warn when the listener is loopback-only although apps may be remote.
pub fn listen_check(listen: SocketAddr, public_base_url: Option<&Url>) -> Check {
    let name = "listen address";
    if !listen.ip().is_loopback() {
        return Check::ok(name, format!("{listen}"));
    }
    match public_base_url {
        Some(u) if !is_loopback(u) => Check::warn(
            name,
            format!(
                "{listen} is loopback-only but public_base_url is {}; apps on other hosts cannot reach it (set listen = \"0.0.0.0:{}\")",
                origin(u),
                listen.port()
            ),
        ),
        Some(_) => Check::ok(name, format!("{listen} (loopback, matches public_base_url)")),
        None => Check::warn(
            name,
            format!(
                "{listen} is loopback-only; if your apps run on other hosts or containers, set listen = \"0.0.0.0:{}\"",
                listen.port()
            ),
        ),
    }
}

/// Load the pinned hub CA (if configured): returns the PEM and a check line.
fn ca_pin(cfg: &ConnectorConfig) -> (Option<String>, Option<Check>) {
    let name = "hub CA pin";
    let (pem, origin) = match (&cfg.hub_ca, &cfg.hub_ca_file) {
        (Some(_), Some(_)) => return (None, Some(Check::fail(name, "set only one of hub_ca and hub_ca_file"))),
        (Some(p), None) => (p.clone(), "hub_ca".to_owned()),
        (None, Some(f)) => match std::fs::read_to_string(f) {
            Ok(p) => (p, f.display().to_string()),
            Err(e) => return (None, Some(Check::fail(name, format!("cannot read {}: {e}", f.display())))),
        },
        (None, None) => {
            return (None, Some(Check::ok(name, "not configured (public web PKI roots are trusted)")));
        }
    };
    let check = ca_pem_check(&pem, &origin);
    let pem = (check.level != Level::Fail).then_some(pem);
    (pem, Some(check))
}

pub fn ca_pem_check(pem: &str, origin: &str) -> Check {
    use rustls::pki_types::{pem::PemObject, CertificateDer};
    let name = "hub CA pin";
    let certs: Result<Vec<_>, _> = CertificateDer::pem_slice_iter(pem.as_bytes()).collect();
    match certs {
        Ok(c) if !c.is_empty() => {
            let fp = tls_server::pem_fingerprint(pem).map(|f| format!(", sha256 {f}")).unwrap_or_default();
            Check::ok(name, format!("{} certificate(s) from {origin}{fp}", c.len()))
        }
        Ok(_) => Check::fail(name, format!("{origin} contains no PEM certificate")),
        Err(e) => Check::fail(name, format!("{origin}: invalid PEM: {e}")),
    }
}

async fn hub_reachable(url: &Url, ca_pem: Option<&str>) -> Check {
    let name = "hub reachable";
    match connect_hub(url, ca_pem).await {
        Ok(detail) => Check::ok(name, detail),
        Err(e) => Check::fail(name, format!("{}: {e:#}", origin(url))),
    }
}

async fn connect_hub(url: &Url, ca_pem: Option<&str>) -> anyhow::Result<String> {
    use rustls::pki_types::{pem::PemObject, CertificateDer, ServerName};
    let host = match url.host().context("hub_url has no host")? {
        Host::Domain(d) => d.to_owned(),
        Host::Ipv4(ip) => ip.to_string(),
        Host::Ipv6(ip) => ip.to_string(),
    };
    let port = url.port_or_known_default().context("hub_url has no port")?;
    let tcp = tokio::time::timeout(CONNECT_TIMEOUT, tokio::net::TcpStream::connect((host.as_str(), port)))
        .await
        .map_err(|_| anyhow!("TCP connect timed out after {}s", CONNECT_TIMEOUT.as_secs()))?
        .context("TCP connect failed")?;
    if url.scheme() != "https" {
        return Ok(format!("TCP connect to {host}:{port} ok (plain http)"));
    }
    let mut roots = rustls::RootCertStore::empty();
    match ca_pem {
        Some(pem) => {
            for c in CertificateDer::pem_slice_iter(pem.as_bytes()) {
                roots.add(c.context("parsing hub CA")?).context("adding hub CA")?;
            }
        }
        None => roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned()),
    }
    let config = rustls::ClientConfig::builder_with_provider(Arc::new(tls_server::crypto_provider()))
        .with_safe_default_protocol_versions()
        .context("TLS configuration")?
        .with_root_certificates(roots)
        .with_no_client_auth();
    let server_name = ServerName::try_from(host.clone()).context("invalid TLS server name")?;
    let tls = tokio::time::timeout(
        CONNECT_TIMEOUT,
        tokio_rustls::TlsConnector::from(Arc::new(config)).connect(server_name, tcp),
    )
    .await
    .map_err(|_| anyhow!("TLS handshake timed out after {}s", CONNECT_TIMEOUT.as_secs()))?
    .context("TLS handshake failed")?;
    let version = tls.get_ref().1.protocol_version().map(|v| format!("{v:?}")).unwrap_or_else(|| "TLS".into());
    let trust = if ca_pem.is_some() { "pinned CA" } else { "public roots" };
    Ok(format!("{host}:{port} {version} handshake ok ({trust})"))
}

// ---- shared helpers ----------------------------------------------------------

/// Permission bits check for a private directory (expected 0700).
/// `strict`: any group/other access is a failure (else only write access).
pub fn dir_mode_check(name: &str, path: &Path, mode: u32, strict: bool) -> Check {
    let m = mode & 0o777;
    if m & 0o077 == 0 {
        Check::ok(name, format!("{} (mode {m:o})", path.display()))
    } else {
        let detail =
            format!("{} is accessible by group/others (mode {m:o}); run: chmod 700 {}", path.display(), path.display());
        if strict || m & 0o022 != 0 {
            Check::fail(name, detail)
        } else {
            Check::warn(name, detail)
        }
    }
}

fn dir_check(name: &str, path: &Path, strict: bool) -> Check {
    match std::fs::metadata(path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            Check::warn(name, format!("{} does not exist yet (created with mode 700 on first start)", path.display()))
        }
        Err(e) => Check::fail(name, format!("cannot access {}: {e}", path.display())),
        Ok(m) if !m.is_dir() => Check::fail(name, format!("{} is not a directory", path.display())),
        Ok(_) => match file_mode(path) {
            Some(mode) => dir_mode_check(name, path, mode, strict),
            None => Check::ok(name, format!("{} exists", path.display())),
        },
    }
}

#[cfg(unix)]
fn file_mode(path: &Path) -> Option<u32> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::metadata(path).ok().map(|m| m.permissions().mode())
}

#[cfg(not(unix))]
fn file_mode(_: &Path) -> Option<u32> {
    None
}

fn is_loopback(url: &Url) -> bool {
    match url.host() {
        Some(Host::Domain(d)) => d.eq_ignore_ascii_case("localhost"),
        Some(Host::Ipv4(ip)) => ip.is_loopback(),
        Some(Host::Ipv6(ip)) => ip.is_loopback(),
        None => false,
    }
}

/// `scheme://host[:port]` only, so paths or credentials are never echoed.
fn origin(url: &Url) -> String {
    url.origin().ascii_serialization()
}

fn now_unix() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn url(s: &str) -> Url {
        Url::parse(s).unwrap_or_else(|e| panic!("{e}"))
    }

    fn addr(s: &str) -> SocketAddr {
        s.parse().unwrap_or_else(|e| panic!("{e}"))
    }

    #[test]
    fn public_url_levels() {
        assert_eq!(public_url_check(&url("https://hub.example.com")).level, Level::Ok);
        assert_eq!(public_url_check(&url("http://127.0.0.1:8080")).level, Level::Warn);
        assert_eq!(public_url_check(&url("http://hub.example.com")).level, Level::Fail);
    }

    #[test]
    fn bind_levels() {
        assert_eq!(bind_check(addr("127.0.0.1:8080"), false).level, Level::Ok);
        assert_eq!(bind_check(addr("0.0.0.0:8443"), true).level, Level::Ok);
        assert_eq!(bind_check(addr("0.0.0.0:8080"), false).level, Level::Warn);
    }

    #[test]
    fn cert_validity_levels() {
        let day = 86_400;
        assert_eq!(cert_validity_check("c", 0, 100 * day, 10 * day).level, Level::Ok);
        assert_eq!(cert_validity_check("c", 0, 100 * day, 95 * day).level, Level::Warn);
        assert_eq!(cert_validity_check("c", 0, 100 * day, 100 * day).level, Level::Fail);
        assert_eq!(cert_validity_check("c", 10 * day, 100 * day, day).level, Level::Fail);
    }

    #[test]
    fn dir_modes() {
        let p = Path::new("/x");
        assert_eq!(dir_mode_check("d", p, 0o40700, true).level, Level::Ok);
        assert_eq!(dir_mode_check("d", p, 0o755, true).level, Level::Fail);
        assert_eq!(dir_mode_check("d", p, 0o750, false).level, Level::Warn);
        assert_eq!(dir_mode_check("d", p, 0o777, false).level, Level::Fail);
    }

    #[test]
    fn hub_url_rules() {
        assert_eq!(hub_url_check(&url("https://hub.example.com")).level, Level::Ok);
        assert_eq!(hub_url_check(&url("http://localhost:8080")).level, Level::Warn);
        assert_eq!(hub_url_check(&url("http://hub.example.com")).level, Level::Fail);
        assert_eq!(hub_url_check(&url("https://u:p@hub.example.com")).level, Level::Fail);
        assert_eq!(hub_url_check(&url("https://hub.example.com/?a=1")).level, Level::Fail);
    }

    #[test]
    fn listen_rules() {
        assert_eq!(listen_check(addr("0.0.0.0:8090"), None).level, Level::Ok);
        assert_eq!(listen_check(addr("127.0.0.1:8090"), None).level, Level::Warn);
        assert_eq!(listen_check(addr("127.0.0.1:8090"), Some(&url("http://10.0.0.5:8090"))).level, Level::Warn);
        assert_eq!(listen_check(addr("127.0.0.1:8090"), Some(&url("http://localhost:8090"))).level, Level::Ok);
    }

    #[test]
    fn config_permissions_only_matter_with_token() {
        assert_eq!(config_secret_check(Some(0o644), true).level, Level::Warn);
        assert_eq!(config_secret_check(Some(0o600), true).level, Level::Ok);
        assert_eq!(config_secret_check(Some(0o644), false).level, Level::Ok);
    }

    #[test]
    fn connector_config_parsing_never_keeps_token() {
        let text = "hub_url = \"https://hub.example.com\"\ndata_dir = \"/var/lib/nw\"\nenrollment_token = \"s3cret-token\"\ntypo_key = 1\n";
        let cfg = ConnectorConfig::parse(text).unwrap_or_else(|e| panic!("{e}"));
        assert!(cfg.has_enrollment_token());
        assert_eq!(cfg.listen, default_listen());
        assert_eq!(cfg.store_dir(), PathBuf::from("/var/lib/nw/store"));
        assert!(!format!("{cfg:?}").contains("s3cret"));
        assert_eq!(unknown_keys(text), vec!["typo_key".to_owned()]);
        assert!(ConnectorConfig::parse("data_dir = \"/x\"").is_err());
    }

    #[test]
    fn ca_pem_rules() {
        assert_eq!(ca_pem_check("not a pem", "hub_ca").level, Level::Fail);
        assert_eq!(ca_pem_check(&self_signed_pem(), "hub_ca").level, Level::Ok);
    }

    #[test]
    fn report_renders_symbols_and_counts() {
        let mut r = Report::default();
        r.push(Check::ok("a", "fine"));
        r.push(Check::warn("b", "hmm"));
        r.push(Check::fail("c", "bad"));
        let s = r.to_string();
        assert!(s.contains("✔ a: fine") && s.contains("⚠ b: hmm") && s.contains("✖ c: bad"));
        assert!(s.ends_with("1 ok, 1 warning(s), 1 problem(s)"));
    }

    fn self_signed_pem() -> String {
        rcgen::generate_simple_self_signed(vec!["hub.example.com".to_owned()])
            .map(|c| c.cert.pem())
            .unwrap_or_else(|e| panic!("{e}"))
    }

    #[test]
    fn cert_validity_parses_pem() {
        let (nb, na) = cert_validity(self_signed_pem().as_bytes()).unwrap_or_else(|e| panic!("{e}"));
        assert!(nb < na);
        assert!(cert_validity(b"garbage").is_err());
    }
}
