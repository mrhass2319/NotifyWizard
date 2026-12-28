//! Runtime configuration from environment variables.

use std::net::SocketAddr;
use std::path::PathBuf;

use anyhow::{anyhow, bail, Context};
use url::Url;

#[derive(Clone, Debug)]
pub struct OidcConfig {
    pub issuer: String,
    pub client_id: String,
    pub client_secret: Option<String>,
}

/// Built-in HTTPS server settings (`NOTIFYWIZARD_TLS` != off).
#[derive(Clone, Debug)]
pub struct HubTls {
    pub mode: tls_server::TlsMode,
    /// Optional plain-HTTP listener that only redirects to the public URL.
    pub redirect_bind: Option<SocketAddr>,
}

#[derive(Clone, Debug)]
pub struct Config {
    pub data_dir: PathBuf,
    pub bind: SocketAddr,
    /// Public origin, e.g. `https://hub.example.com` (no trailing slash).
    pub public_url: Url,
    pub setup_token: Option<String>,
    pub oidc: Option<OidcConfig>,
    pub insecure_cookies: bool,
    pub allow_local_login: bool,
    /// Use the right-most `X-Forwarded-For` entry as client IP (behind a trusted proxy).
    pub trust_forwarded_for: bool,
    /// Built-in HTTPS; `None` = plain HTTP (loopback dev or behind a TLS proxy).
    pub tls: Option<HubTls>,
}

fn env_opt(name: &str) -> Option<String> {
    std::env::var(name).ok().map(|v| v.trim().to_owned()).filter(|v| !v.is_empty())
}

pub fn parse_bool(v: &str) -> Option<bool> {
    match v.trim().to_ascii_lowercase().as_str() {
        "1" | "true" | "yes" | "on" => Some(true),
        "0" | "false" | "no" | "off" => Some(false),
        _ => None,
    }
}

/// True for loopback hosts (`localhost`, 127.0.0.0/8, ::1).
pub fn is_loopback_host(url: &Url) -> bool {
    match url.host() {
        Some(url::Host::Domain(d)) => d.eq_ignore_ascii_case("localhost"),
        Some(url::Host::Ipv4(ip)) => ip.is_loopback(),
        Some(url::Host::Ipv6(ip)) => ip.is_loopback(),
        None => false,
    }
}

/// Validate and normalize the public URL: http(s), no path/query/fragment
/// beyond `/`, https unless loopback.
pub fn parse_public_url(raw: &str) -> anyhow::Result<Url> {
    let url = Url::parse(raw.trim()).context("NOTIFYWIZARD_PUBLIC_URL is not a valid URL")?;
    match url.scheme() {
        "https" => {}
        "http" if is_loopback_host(&url) => {}
        "http" => bail!("NOTIFYWIZARD_PUBLIC_URL must use https (http is only allowed for loopback)"),
        _ => bail!("NOTIFYWIZARD_PUBLIC_URL must be http(s)"),
    }
    if url.path() != "/" || url.query().is_some() || url.fragment().is_some() {
        bail!("NOTIFYWIZARD_PUBLIC_URL must be an origin without path, e.g. https://hub.example.com");
    }
    if !url.username().is_empty() || url.password().is_some() {
        bail!("NOTIFYWIZARD_PUBLIC_URL must not contain credentials");
    }
    Ok(url)
}

/// Host of the public URL as a certificate name (IPv6 without brackets).
fn public_host(url: &Url) -> Option<String> {
    match url.host()? {
        url::Host::Domain(d) => Some(d.to_ascii_lowercase()),
        url::Host::Ipv4(ip) => Some(ip.to_string()),
        url::Host::Ipv6(ip) => Some(ip.to_string()),
    }
}

fn list(v: Option<String>) -> Vec<String> {
    v.map(|v| v.split(',').map(|s| s.trim().to_owned()).filter(|s| !s.is_empty()).collect()).unwrap_or_default()
}

/// `NOTIFYWIZARD_TLS` = `off` (default) | `internal` | `files` | `acme`.
fn parse_tls(public_url: &Url, env: &dyn Fn(&str) -> Option<String>) -> anyhow::Result<Option<HubTls>> {
    let kind = env("NOTIFYWIZARD_TLS").unwrap_or_else(|| "off".into()).to_ascii_lowercase();
    let host = || public_host(public_url).ok_or_else(|| anyhow!("NOTIFYWIZARD_PUBLIC_URL has no host"));
    let mode = match kind.as_str() {
        "off" | "0" | "false" | "no" => return Ok(None),
        "internal" => {
            let mut names = vec![host()?];
            names.extend(list(env("NOTIFYWIZARD_TLS_NAMES")));
            tls_server::TlsMode::Internal { names }
        }
        "files" => tls_server::TlsMode::Files {
            cert: env("NOTIFYWIZARD_TLS_CERT_FILE")
                .ok_or_else(|| anyhow!("NOTIFYWIZARD_TLS=files requires NOTIFYWIZARD_TLS_CERT_FILE"))?
                .into(),
            key: env("NOTIFYWIZARD_TLS_KEY_FILE")
                .ok_or_else(|| anyhow!("NOTIFYWIZARD_TLS=files requires NOTIFYWIZARD_TLS_KEY_FILE"))?
                .into(),
        },
        "acme" => {
            if !env("NOTIFYWIZARD_ACME_ACCEPT_TOS").and_then(|v| parse_bool(&v)).unwrap_or(false) {
                bail!("NOTIFYWIZARD_TLS=acme requires NOTIFYWIZARD_ACME_ACCEPT_TOS=1 (you agree to the CA's terms of service)");
            }
            let mut domains = list(env("NOTIFYWIZARD_ACME_DOMAINS"));
            if domains.is_empty() {
                domains.push(host()?);
            }
            let staging = env("NOTIFYWIZARD_ACME_STAGING").and_then(|v| parse_bool(&v)).unwrap_or(false);
            let directory_url = env("NOTIFYWIZARD_ACME_DIRECTORY").unwrap_or_else(|| {
                if staging { tls_server::LETS_ENCRYPT_STAGING } else { tls_server::LETS_ENCRYPT }.to_owned()
            });
            if !directory_url.starts_with("https://") {
                bail!("NOTIFYWIZARD_ACME_DIRECTORY must be an https URL");
            }
            tls_server::TlsMode::Acme(tls_server::AcmeConfig {
                domains,
                contact_email: env("NOTIFYWIZARD_ACME_EMAIL"),
                directory_url,
            })
        }
        other => bail!("NOTIFYWIZARD_TLS must be off, internal, files or acme (got {other:?})"),
    };
    if public_url.scheme() != "https" {
        bail!("NOTIFYWIZARD_TLS={kind} requires an https:// NOTIFYWIZARD_PUBLIC_URL");
    }
    let redirect_bind = env("NOTIFYWIZARD_HTTP_REDIRECT_BIND")
        .map(|v| v.parse::<SocketAddr>())
        .transpose()
        .context("NOTIFYWIZARD_HTTP_REDIRECT_BIND must be host:port")?;
    Ok(Some(HubTls { mode, redirect_bind }))
}

impl Config {
    pub fn from_env() -> anyhow::Result<Self> {
        let data_dir = PathBuf::from(env_opt("NOTIFYWIZARD_DATA_DIR").unwrap_or_else(|| "./data".into()));
        let public_url = parse_public_url(
            &env_opt("NOTIFYWIZARD_PUBLIC_URL").ok_or_else(|| anyhow!("NOTIFYWIZARD_PUBLIC_URL is required"))?,
        )?;
        let tls = parse_tls(&public_url, &env_opt)?;
        let default_bind = if tls.is_some() { "0.0.0.0:8443" } else { "127.0.0.1:8080" };
        let bind: SocketAddr = env_opt("NOTIFYWIZARD_BIND")
            .unwrap_or_else(|| default_bind.into())
            .parse()
            .context("NOTIFYWIZARD_BIND must be host:port")?;
        let setup_token = env_opt("NOTIFYWIZARD_SETUP_TOKEN");
        if let Some(t) = &setup_token {
            if t.len() < 16 {
                bail!("NOTIFYWIZARD_SETUP_TOKEN must be at least 16 characters");
            }
        }
        let oidc = match (env_opt("NOTIFYWIZARD_OIDC_ISSUER"), env_opt("NOTIFYWIZARD_OIDC_CLIENT_ID")) {
            (Some(issuer), Some(client_id)) => {
                Some(OidcConfig { issuer, client_id, client_secret: env_opt("NOTIFYWIZARD_OIDC_CLIENT_SECRET") })
            }
            (None, None) => None,
            _ => bail!("set both NOTIFYWIZARD_OIDC_ISSUER and NOTIFYWIZARD_OIDC_CLIENT_ID (or neither)"),
        };
        let insecure_cookies = env_opt("NOTIFYWIZARD_INSECURE_COOKIES").and_then(|v| parse_bool(&v)).unwrap_or(false);
        if insecure_cookies && public_url.scheme() == "https" {
            tracing::warn!("NOTIFYWIZARD_INSECURE_COOKIES is set while the public URL is https");
        }
        if !insecure_cookies && public_url.scheme() == "http" {
            bail!("an http public URL requires NOTIFYWIZARD_INSECURE_COOKIES=1 (local development only)");
        }
        let allow_local_login = env_opt("NOTIFYWIZARD_ALLOW_LOCAL_LOGIN").and_then(|v| parse_bool(&v)).unwrap_or(true);
        if !allow_local_login && oidc.is_none() {
            bail!("NOTIFYWIZARD_ALLOW_LOCAL_LOGIN=false requires OIDC to be configured");
        }
        let trust_forwarded_for =
            env_opt("NOTIFYWIZARD_TRUST_FORWARDED_FOR").and_then(|v| parse_bool(&v)).unwrap_or(false);
        if tls.is_some() && insecure_cookies {
            bail!("NOTIFYWIZARD_INSECURE_COOKIES must not be set when the built-in HTTPS server is enabled");
        }
        if tls.is_some() && trust_forwarded_for {
            // Clients connect directly; trusting X-Forwarded-For would let them spoof their IP.
            bail!(
                "NOTIFYWIZARD_TRUST_FORWARDED_FOR must not be set with the built-in HTTPS server (no proxy in front)"
            );
        }
        Ok(Self {
            data_dir,
            bind,
            public_url,
            setup_token,
            oidc,
            insecure_cookies,
            allow_local_login,
            trust_forwarded_for,
            tls,
        })
    }

    /// `scheme://host[:port]` without trailing slash.
    pub fn origin(&self) -> String {
        self.public_url.origin().ascii_serialization()
    }

    pub fn is_https(&self) -> bool {
        self.public_url.scheme() == "https"
    }

    /// Config for tests.
    pub fn for_tests() -> Self {
        Self {
            data_dir: PathBuf::from("./unused"),
            bind: SocketAddr::from(([127, 0, 0, 1], 0)),
            public_url: Url::parse("https://hub.test").unwrap_or_else(|_| unreachable!()),
            setup_token: Some("setup-token-for-tests-123".into()),
            oidc: None,
            insecure_cookies: false,
            allow_local_login: true,
            trust_forwarded_for: false,
            tls: None,
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    #[test]
    fn public_url_rules() {
        assert!(parse_public_url("https://hub.example.com").is_ok());
        assert!(parse_public_url("http://localhost:8080").is_ok());
        assert!(parse_public_url("http://127.0.0.1:8080/").is_ok());
        assert!(parse_public_url("http://hub.example.com").is_err());
        assert!(parse_public_url("https://hub.example.com/sub").is_err());
        assert!(parse_public_url("ftp://hub.example.com").is_err());
    }

    fn tls(url: &str, vars: &[(&str, &str)]) -> anyhow::Result<Option<HubTls>> {
        let vars: Vec<(String, String)> = vars.iter().map(|(k, v)| ((*k).to_owned(), (*v).to_owned())).collect();
        let get = move |k: &str| vars.iter().find(|(n, _)| n == k).map(|(_, v)| v.clone());
        parse_tls(&parse_public_url(url)?, &get)
    }

    #[test]
    fn tls_modes() {
        assert!(tls("https://hub.lan", &[]).unwrap().is_none());
        let t = tls(
            "https://192.168.1.5:8443",
            &[("NOTIFYWIZARD_TLS", "internal"), ("NOTIFYWIZARD_TLS_NAMES", "hub.lan, ,10.0.0.2")],
        )
        .unwrap()
        .unwrap();
        match t.mode {
            tls_server::TlsMode::Internal { names } => assert_eq!(names, ["192.168.1.5", "hub.lan", "10.0.0.2"]),
            other => panic!("{other:?}"),
        }
        // TLS needs an https public URL.
        assert!(tls("http://localhost:8080", &[("NOTIFYWIZARD_TLS", "internal")]).is_err());
        assert!(tls("https://hub.lan", &[("NOTIFYWIZARD_TLS", "files")]).is_err());
        assert!(tls("https://hub.lan", &[("NOTIFYWIZARD_TLS", "bogus")]).is_err());
        // ACME requires explicit ToS acceptance and an https directory.
        assert!(tls("https://hub.example.com", &[("NOTIFYWIZARD_TLS", "acme")]).is_err());
        let acme = |extra: &[(&str, &str)]| {
            let mut v = vec![("NOTIFYWIZARD_TLS", "acme"), ("NOTIFYWIZARD_ACME_ACCEPT_TOS", "1")];
            v.extend_from_slice(extra);
            tls("https://hub.example.com", &v)
        };
        match acme(&[("NOTIFYWIZARD_ACME_STAGING", "1")]).unwrap().unwrap().mode {
            tls_server::TlsMode::Acme(a) => {
                assert_eq!(a.domains, ["hub.example.com"]);
                assert_eq!(a.directory_url, tls_server::LETS_ENCRYPT_STAGING);
            }
            other => panic!("{other:?}"),
        }
        assert!(acme(&[("NOTIFYWIZARD_ACME_DIRECTORY", "http://ca.example/dir")]).is_err());
        let r = acme(&[("NOTIFYWIZARD_HTTP_REDIRECT_BIND", "0.0.0.0:80")]).unwrap().unwrap();
        assert_eq!(r.redirect_bind, Some("0.0.0.0:80".parse().unwrap()));
    }
}
