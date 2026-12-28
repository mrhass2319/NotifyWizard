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
    let url = Url::parse(raw.trim()).context("ARR_APPRISE_PUBLIC_URL is not a valid URL")?;
    match url.scheme() {
        "https" => {}
        "http" if is_loopback_host(&url) => {}
        "http" => bail!("ARR_APPRISE_PUBLIC_URL must use https (http is only allowed for loopback)"),
        _ => bail!("ARR_APPRISE_PUBLIC_URL must be http(s)"),
    }
    if url.path() != "/" || url.query().is_some() || url.fragment().is_some() {
        bail!("ARR_APPRISE_PUBLIC_URL must be an origin without path, e.g. https://hub.example.com");
    }
    if !url.username().is_empty() || url.password().is_some() {
        bail!("ARR_APPRISE_PUBLIC_URL must not contain credentials");
    }
    Ok(url)
}

impl Config {
    pub fn from_env() -> anyhow::Result<Self> {
        let data_dir = PathBuf::from(env_opt("ARR_APPRISE_DATA_DIR").unwrap_or_else(|| "./data".into()));
        let bind: SocketAddr = env_opt("ARR_APPRISE_BIND")
            .unwrap_or_else(|| "127.0.0.1:8080".into())
            .parse()
            .context("ARR_APPRISE_BIND must be host:port")?;
        let public_url = parse_public_url(
            &env_opt("ARR_APPRISE_PUBLIC_URL").ok_or_else(|| anyhow!("ARR_APPRISE_PUBLIC_URL is required"))?,
        )?;
        let setup_token = env_opt("ARR_APPRISE_SETUP_TOKEN");
        if let Some(t) = &setup_token {
            if t.len() < 16 {
                bail!("ARR_APPRISE_SETUP_TOKEN must be at least 16 characters");
            }
        }
        let oidc = match (env_opt("ARR_APPRISE_OIDC_ISSUER"), env_opt("ARR_APPRISE_OIDC_CLIENT_ID")) {
            (Some(issuer), Some(client_id)) => {
                Some(OidcConfig { issuer, client_id, client_secret: env_opt("ARR_APPRISE_OIDC_CLIENT_SECRET") })
            }
            (None, None) => None,
            _ => bail!("set both ARR_APPRISE_OIDC_ISSUER and ARR_APPRISE_OIDC_CLIENT_ID (or neither)"),
        };
        let insecure_cookies = env_opt("ARR_APPRISE_INSECURE_COOKIES").and_then(|v| parse_bool(&v)).unwrap_or(false);
        if insecure_cookies && public_url.scheme() == "https" {
            tracing::warn!("ARR_APPRISE_INSECURE_COOKIES is set while the public URL is https");
        }
        if !insecure_cookies && public_url.scheme() == "http" {
            bail!("an http public URL requires ARR_APPRISE_INSECURE_COOKIES=1 (local development only)");
        }
        let allow_local_login = env_opt("ARR_APPRISE_ALLOW_LOCAL_LOGIN").and_then(|v| parse_bool(&v)).unwrap_or(true);
        if !allow_local_login && oidc.is_none() {
            bail!("ARR_APPRISE_ALLOW_LOCAL_LOGIN=false requires OIDC to be configured");
        }
        let trust_forwarded_for =
            env_opt("ARR_APPRISE_TRUST_FORWARDED_FOR").and_then(|v| parse_bool(&v)).unwrap_or(false);
        Ok(Self {
            data_dir,
            bind,
            public_url,
            setup_token,
            oidc,
            insecure_cookies,
            allow_local_login,
            trust_forwarded_for,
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
        }
    }
}

#[cfg(test)]
mod tests {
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
}
