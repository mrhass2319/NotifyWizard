//! Hardened HTTP transport enforcing [`EgressPolicy`] before every request.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use ::url::{Host, Url};
use reqwest::header::{HeaderName, HeaderValue};
use reqwest::Method;

use crate::{EgressPolicy, Outcome, ParseError};

const PIN_TTL: Duration = Duration::from_secs(120);
const MAX_RETRY_AFTER: Duration = Duration::from_secs(3600);

/// Hardened HTTP/SMTP transport shared by all services.
#[derive(Clone)]
pub struct Transport {
    inner: Arc<Inner>,
}

struct Inner {
    client: reqwest::Client,
    policy: EgressPolicy,
    /// Test mode: plain http to loopback permitted.
    test_loopback: bool,
    pins: Arc<PinCache>,
    /// Test-only: send every HTTP request to this loopback port instead,
    /// recording the URL the service asked for.
    #[cfg(test)]
    redirect: Option<(u16, Mutex<Vec<Url>>)>,
}

impl std::fmt::Debug for Transport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Transport").field("policy", &self.inner.policy).finish_non_exhaustive()
    }
}

type PinCache = Mutex<HashMap<String, (Vec<IpAddr>, Instant)>>;

/// DNS resolver that serves addresses vetted by [`Transport::vet`] (pinning
/// them against DNS rebinding) and filters any fresh lookups by policy.
struct PolicyResolver {
    allow_private: bool,
    pins: Arc<PinCache>,
}

impl reqwest::dns::Resolve for PolicyResolver {
    fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        let host = name.as_str().trim_end_matches('.').to_ascii_lowercase();
        let pinned = self
            .pins
            .lock()
            .ok()
            .and_then(|m| m.get(&host).filter(|(_, at)| at.elapsed() < PIN_TTL).map(|(ips, _)| ips.clone()));
        let allow_private = self.allow_private;
        Box::pin(async move {
            let ips: Vec<IpAddr> = match pinned {
                Some(ips) => ips,
                None => tokio::net::lookup_host((host.as_str(), 0)).await?.map(|a| a.ip()).collect(),
            };
            let ok: Vec<SocketAddr> = ips
                .into_iter()
                .filter(|ip| !is_metadata(ip) && (allow_private || is_public(ip)))
                .map(|ip| SocketAddr::new(ip, 0))
                .collect();
            if ok.is_empty() {
                return Err("no addresses permitted by egress policy".into());
            }
            let addrs: reqwest::dns::Addrs = Box::new(ok.into_iter());
            Ok(addrs)
        })
    }
}

impl Transport {
    pub fn new(policy: EgressPolicy) -> Result<Self, ParseError> {
        Self::build(policy, false)
    }

    /// Transport for tests: allows plain http to loopback (wiremock).
    pub fn for_tests() -> Self {
        let policy = EgressPolicy {
            allow_private: true,
            allowed_hosts: None,
            timeout: Duration::from_secs(5),
            max_response_bytes: 64 * 1024,
        };
        #[allow(clippy::expect_used)]
        Self::build(policy, true).expect("test transport must build")
    }

    fn build(policy: EgressPolicy, test_loopback: bool) -> Result<Self, ParseError> {
        let invalid = |reason: &str| ParseError::InvalidValue { field: "egress_policy", reason: reason.to_string() };
        if policy.timeout.is_zero() {
            return Err(invalid("timeout must be > 0"));
        }
        if policy.max_response_bytes == 0 {
            return Err(invalid("max_response_bytes must be > 0"));
        }
        let pins: Arc<PinCache> = Arc::default();
        let client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(policy.timeout)
            .connect_timeout(policy.timeout.min(Duration::from_secs(10)))
            .user_agent(concat!("notifywizard/", env!("CARGO_PKG_VERSION")))
            .no_proxy()
            .dns_resolver(Arc::new(PolicyResolver { allow_private: policy.allow_private, pins: pins.clone() }))
            .build()
            .map_err(|e| invalid(&format!("cannot build HTTP client: {e}")))?;
        Ok(Self {
            inner: Arc::new(Inner {
                client,
                policy,
                test_loopback,
                pins,
                #[cfg(test)]
                redirect: None,
            }),
        })
    }

    /// Test transport that sends every HTTP request to `127.0.0.1:port`
    /// (keeping path and query) and records the originally requested URLs.
    #[cfg(test)]
    pub(crate) fn redirected(port: u16) -> Self {
        let t = Self::for_tests();
        let Ok(inner) = Arc::try_unwrap(t.inner) else { unreachable!("fresh transport is uniquely owned") };
        Self { inner: Arc::new(Inner { redirect: Some((port, Mutex::default())), ..inner }) }
    }

    /// URLs requested through a [`Transport::redirected`] transport.
    #[cfg(test)]
    pub(crate) fn requested(&self) -> Vec<Url> {
        self.inner.redirect.as_ref().and_then(|(_, seen)| seen.lock().ok().map(|v| v.clone())).unwrap_or_default()
    }

    pub(crate) fn policy(&self) -> &EgressPolicy {
        &self.inner.policy
    }

    /// Whether `host:port` matches an approved entry (`host`, `host:port`,
    /// `[v6]`, `[v6]:port` or a bare IPv6 address).
    fn host_listed(&self, host: &str, port: u16) -> bool {
        self.inner.policy.allowed_hosts.as_ref().is_some_and(|list| {
            list.iter().any(|entry| {
                let entry = entry.trim();
                let (h, p) = if let Some(rest) = entry.strip_prefix('[') {
                    match rest.split_once(']') {
                        Some((h, tail)) => (h, tail.strip_prefix(':')),
                        None => (rest, None),
                    }
                } else {
                    match entry.split_once(':') {
                        Some((h, p)) if !p.contains(':') => (h, Some(p)),
                        _ => (entry, None),
                    }
                };
                let port_ok = p.is_none_or(|p| p.parse::<u16>() == Ok(port));
                port_ok && h.trim_end_matches('.').eq_ignore_ascii_case(host)
            })
        })
    }

    /// Enforce the egress policy for `host:port`, returning vetted addresses.
    /// `fixed` marks the service's own well-known API host (exempt from
    /// `allowed_hosts`). `plaintext` marks unencrypted protocols.
    pub(crate) async fn vet(
        &self,
        host: &str,
        port: u16,
        plaintext: bool,
        fixed: bool,
    ) -> Result<Vec<IpAddr>, Outcome> {
        let policy = &self.inner.policy;
        let host = host.trim_start_matches('[').trim_end_matches(']').trim_end_matches('.').to_ascii_lowercase();
        if host.is_empty() {
            return Err(rejected("missing host"));
        }
        if policy.allowed_hosts.is_some() && !fixed && !self.host_listed(&host, port) {
            return Err(rejected(&format!("egress policy: host `{host}` is not in the approved host list")));
        }
        let ips: Vec<IpAddr> = if let Ok(ip) = host.parse::<IpAddr>() {
            vec![ip]
        } else {
            match tokio::time::timeout(policy.timeout, tokio::net::lookup_host((host.as_str(), port))).await {
                Ok(Ok(addrs)) => addrs.map(|a| a.ip()).collect(),
                Ok(Err(_)) | Err(_) => {
                    return Err(Outcome::Transient {
                        reason: format!("DNS resolution failed for `{host}`"),
                        retry_after: None,
                    })
                }
            }
        };
        if ips.is_empty() {
            return Err(Outcome::Transient { reason: format!("no addresses for `{host}`"), retry_after: None });
        }
        for ip in &ips {
            if is_metadata(ip) {
                return Err(rejected(&format!("egress policy: `{host}` resolves to a cloud metadata address")));
            }
            if !policy.allow_private && !is_public(ip) {
                return Err(rejected(&format!("egress policy: `{host}` resolves to a private/reserved address")));
            }
        }
        if plaintext {
            let test_ok = self.inner.test_loopback && ips.iter().all(IpAddr::is_loopback);
            let private_ok =
                policy.allow_private && (self.host_listed(&host, port) || ips.iter().all(|ip| !is_public(ip)));
            if !(test_ok || private_ok) {
                return Err(rejected(&format!("egress policy: plaintext connection to `{host}` refused (use TLS)")));
            }
        }
        if let Ok(mut pins) = self.inner.pins.lock() {
            pins.retain(|_, (_, at)| at.elapsed() < PIN_TTL);
            pins.insert(host, (ips.clone(), Instant::now()));
        }
        Ok(ips)
    }

    /// Perform a request after policy checks; returns the raw (capped) response.
    pub(crate) async fn execute(&self, req: HttpRequest) -> Result<HttpResponse, Outcome> {
        let secrets = req.secrets;
        let url = req.url;
        #[cfg(test)]
        let url = match &self.inner.redirect {
            Some((port, seen)) => {
                if let Ok(mut seen) = seen.lock() {
                    seen.push(url.clone());
                }
                let mut to = Url::parse(&format!("http://127.0.0.1:{port}/")).map_err(|_| rejected("bad redirect"))?;
                to.set_path(url.path());
                to.set_query(url.query());
                to
            }
            None => url,
        };
        let plaintext = match url.scheme() {
            "https" => false,
            "http" => true,
            _ => return Err(rejected("unsupported URL scheme")),
        };
        let host = match url.host() {
            Some(Host::Domain(d)) => d.to_string(),
            Some(Host::Ipv4(ip)) => ip.to_string(),
            Some(Host::Ipv6(ip)) => ip.to_string(),
            None => return Err(rejected("missing host")),
        };
        let port = url.port_or_known_default().unwrap_or(443);
        self.vet(&host, port, plaintext, req.fixed_host).await?;

        let mut rb = self.inner.client.request(req.method, url);
        for (k, v) in &req.headers {
            let name = HeaderName::from_bytes(k.as_bytes()).map_err(|_| rejected("invalid header name"))?;
            let value = HeaderValue::from_str(v).map_err(|_| rejected("invalid header value"))?;
            rb = rb.header(name, value);
        }
        if let Some((u, p)) = &req.basic_auth {
            rb = rb.basic_auth(u, p.as_ref());
        }
        if let Some(t) = &req.bearer {
            rb = rb.bearer_auth(t);
        }
        rb = match req.body {
            Body::None => rb,
            Body::Json(v) => rb.json(&v),
            Body::Form(f) => rb.form(&f),
            Body::Raw { content_type, data } => rb.header(reqwest::header::CONTENT_TYPE, content_type).body(data),
        };
        let mut resp = rb.send().await.map_err(|e| map_error(&e, &secrets))?;
        let status = resp.status().as_u16();
        let retry_after =
            resp.headers().get(reqwest::header::RETRY_AFTER).and_then(|v| v.to_str().ok()).and_then(parse_retry_after);
        let cap = self.inner.policy.max_response_bytes;
        let mut body = Vec::new();
        while let Ok(Some(chunk)) = resp.chunk().await {
            let room = cap.saturating_sub(body.len());
            body.extend_from_slice(&chunk[..chunk.len().min(room)]);
            if body.len() >= cap {
                break;
            }
        }
        Ok(HttpResponse { status, retry_after, body, secrets })
    }

    /// Execute and map with the generic status mapping; `id` extracts a
    /// provider id from a successful JSON response.
    pub(crate) async fn send(&self, req: HttpRequest, id: impl Fn(&serde_json::Value) -> Option<String>) -> Outcome {
        match self.execute(req).await {
            Ok(resp) => {
                let pid = if resp.ok() { resp.json().and_then(|v| id(&v)) } else { None };
                resp.outcome(pid)
            }
            Err(o) => o,
        }
    }
}

pub(crate) fn rejected(reason: &str) -> Outcome {
    Outcome::Rejected { reason: reason.to_string() }
}

fn map_error(e: &reqwest::Error, secrets: &[String]) -> Outcome {
    let detail = {
        use std::error::Error as _;
        let mut s = String::new();
        let mut src = e.source();
        while let Some(err) = src {
            s = err.to_string();
            src = err.source();
        }
        redact(&s, secrets)
    };
    if e.is_builder() {
        rejected(&format!("invalid request: {detail}"))
    } else if e.is_connect() {
        Outcome::Transient { reason: format!("connection failed: {detail}"), retry_after: None }
    } else if e.is_timeout() {
        Outcome::Unknown { reason: "timed out waiting for response".into() }
    } else {
        Outcome::Unknown { reason: format!("request error: {detail}") }
    }
}

/// Replace any occurrence of a secret with `****`.
pub(crate) fn redact(s: &str, secrets: &[String]) -> String {
    let mut out = s.to_string();
    for sec in secrets.iter().filter(|s| s.len() >= 3) {
        out = out.replace(sec.as_str(), "****");
    }
    out
}

pub(crate) fn parse_retry_after(v: &str) -> Option<Duration> {
    let v = v.trim();
    let d = if let Ok(secs) = v.parse::<f64>() {
        if !secs.is_finite() || secs < 0.0 {
            return None;
        }
        Duration::from_secs_f64(secs.min(MAX_RETRY_AFTER.as_secs_f64()))
    } else {
        let at = chrono::DateTime::parse_from_rfc2822(v).ok()?;
        let delta = at.with_timezone(&chrono::Utc) - chrono::Utc::now();
        delta.to_std().unwrap_or(Duration::ZERO)
    };
    Some(d.min(MAX_RETRY_AFTER))
}

pub(crate) enum Body {
    None,
    Json(serde_json::Value),
    Form(Vec<(String, String)>),
    Raw { content_type: String, data: Vec<u8> },
}

pub(crate) struct HttpRequest {
    pub method: Method,
    pub url: Url,
    pub headers: Vec<(String, String)>,
    pub body: Body,
    pub basic_auth: Option<(String, Option<String>)>,
    pub bearer: Option<String>,
    pub fixed_host: bool,
    pub secrets: Vec<String>,
}

impl HttpRequest {
    pub(crate) fn new(method: Method, url: Url) -> Self {
        Self {
            method,
            url,
            headers: Vec::new(),
            body: Body::None,
            basic_auth: None,
            bearer: None,
            fixed_host: false,
            secrets: Vec::new(),
        }
    }
    pub(crate) fn post(url: Url) -> Self {
        Self::new(Method::POST, url)
    }
    pub(crate) fn json(mut self, v: serde_json::Value) -> Self {
        self.body = Body::Json(v);
        self
    }
    pub(crate) fn form(mut self, f: Vec<(String, String)>) -> Self {
        self.body = Body::Form(f);
        self
    }
    pub(crate) fn raw(mut self, content_type: &str, data: Vec<u8>) -> Self {
        self.body = Body::Raw { content_type: content_type.to_string(), data };
        self
    }
    pub(crate) fn header(mut self, k: &str, v: impl Into<String>) -> Self {
        self.headers.push((k.to_string(), v.into()));
        self
    }
    pub(crate) fn basic(mut self, user: &str, pass: Option<&str>) -> Self {
        self.basic_auth = Some((user.to_string(), pass.map(str::to_string)));
        if let Some(p) = pass {
            self.secrets.push(p.to_string());
        }
        self
    }
    pub(crate) fn bearer(mut self, token: &str) -> Self {
        self.bearer = Some(token.to_string());
        self.secrets.push(token.to_string());
        self
    }
    pub(crate) fn fixed(mut self, fixed: bool) -> Self {
        self.fixed_host = fixed;
        self
    }
    pub(crate) fn secret(mut self, s: &str) -> Self {
        self.secrets.push(s.to_string());
        self
    }
}

pub(crate) struct HttpResponse {
    pub status: u16,
    pub retry_after: Option<Duration>,
    pub body: Vec<u8>,
    secrets: Vec<String>,
}

impl HttpResponse {
    pub(crate) fn ok(&self) -> bool {
        (200..300).contains(&self.status)
    }

    pub(crate) fn json(&self) -> Option<serde_json::Value> {
        serde_json::from_slice(&self.body).ok()
    }

    /// Short, redacted response excerpt for error reasons.
    pub(crate) fn snippet(&self) -> String {
        let text = String::from_utf8_lossy(&self.body);
        let text: String = text.chars().filter(|c| !c.is_control() || *c == ' ').take(200).collect();
        redact(text.trim(), &self.secrets)
    }

    /// `retry_after` from JSON bodies (Discord top-level, Telegram `parameters`).
    fn body_retry_after(&self) -> Option<Duration> {
        let v = self.json()?;
        let n = v.get("retry_after").or_else(|| v.get("parameters").and_then(|p| p.get("retry_after")))?;
        parse_retry_after(&n.to_string())
    }

    pub(crate) fn outcome(&self, provider_id: Option<String>) -> Outcome {
        let s = self.status;
        let reason = || {
            let snip = self.snippet();
            if snip.is_empty() {
                format!("HTTP {s}")
            } else {
                format!("HTTP {s}: {snip}")
            }
        };
        match s {
            200..=299 => Outcome::Accepted { provider_id },
            408 | 425 | 429 | 500..=599 => Outcome::Transient {
                reason: reason(),
                retry_after: self.retry_after.or_else(|| self.body_retry_after()),
            },
            300..=399 => rejected(&format!("unexpected redirect (HTTP {s})")),
            400..=499 => Outcome::Rejected { reason: reason() },
            _ => Outcome::Unknown { reason: reason() },
        }
    }
}

/// Cloud metadata endpoints: always refused.
pub(crate) fn is_metadata(ip: &IpAddr) -> bool {
    const V4: [Ipv4Addr; 3] =
        [Ipv4Addr::new(169, 254, 169, 254), Ipv4Addr::new(169, 254, 170, 2), Ipv4Addr::new(100, 100, 100, 200)];
    const V6: Ipv6Addr = Ipv6Addr::new(0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254);
    match ip {
        IpAddr::V4(v4) => V4.contains(v4),
        IpAddr::V6(v6) => *v6 == V6 || embedded_v4(v6).is_some_and(|v4| V4.contains(&v4)),
    }
}

fn embedded_v4(v6: &Ipv6Addr) -> Option<Ipv4Addr> {
    if let Some(v4) = v6.to_ipv4_mapped() {
        return Some(v4);
    }
    let s = v6.segments();
    let tail = Ipv4Addr::new((s[6] >> 8) as u8, (s[6] & 0xff) as u8, (s[7] >> 8) as u8, (s[7] & 0xff) as u8);
    // NAT64 well-known prefix 64:ff9b::/96 and deprecated IPv4-compatible ::/96.
    if (s[0] == 0x64 && s[1] == 0xff9b && s[2..6].iter().all(|x| *x == 0))
        || (s[..6].iter().all(|x| *x == 0) && !(s[6] == 0 && s[7] <= 1))
    {
        return Some(tail);
    }
    None
}

fn is_public_v4(ip: &Ipv4Addr) -> bool {
    let o = ip.octets();
    !(ip.is_private()
        || ip.is_loopback()
        || ip.is_link_local()
        || ip.is_broadcast()
        || ip.is_documentation()
        || ip.is_unspecified()
        || ip.is_multicast()
        || o[0] == 0
        || (o[0] == 100 && (o[1] & 0xc0) == 64) // CGNAT 100.64/10
        || (o[0] == 192 && o[1] == 0 && o[2] == 0) // 192.0.0.0/24
        || (o[0] == 198 && (o[1] & 0xfe) == 18) // benchmarking 198.18/15
        || o[0] >= 240)
}

/// True if the address is globally routable (not loopback/private/link-local/
/// CGNAT/ULA/multicast/unspecified/reserved).
pub(crate) fn is_public(ip: &IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_public_v4(v4),
        IpAddr::V6(v6) => {
            if let Some(v4) = embedded_v4(v6) {
                return is_public_v4(&v4);
            }
            let s = v6.segments();
            !(v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || (s[0] & 0xfe00) == 0xfc00 // ULA
                || (s[0] & 0xffc0) == 0xfe80 // link-local
                || (s[0] & 0xffc0) == 0xfec0 // site-local
                || (s[0] == 0x2001 && s[1] == 0x0db8) // documentation
                || (s[0] == 0x0100 && s[1..4].iter().all(|x| *x == 0))) // discard
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn policy(allow_private: bool, allowed: Option<Vec<&str>>) -> Transport {
        Transport::new(EgressPolicy {
            allow_private,
            allowed_hosts: allowed.map(|v| v.into_iter().map(String::from).collect()),
            ..Default::default()
        })
        .expect("transport")
    }

    #[test]
    fn classifies_addresses() {
        for bad in [
            "127.0.0.1",
            "10.1.2.3",
            "172.16.0.1",
            "192.168.1.1",
            "169.254.1.1",
            "100.64.0.1",
            "0.0.0.0",
            "224.0.0.1",
            "::1",
            "::",
            "fd12::1",
            "fe80::1",
            "ff02::1",
            "::ffff:10.0.0.1",
            "64:ff9b::a00:1",
        ] {
            let ip: IpAddr = bad.parse().expect("ip");
            assert!(!is_public(&ip), "{bad} should be non-public");
        }
        for good in ["1.1.1.1", "8.8.8.8", "2606:4700::1111", "::ffff:1.1.1.1"] {
            let ip: IpAddr = good.parse().expect("ip");
            assert!(is_public(&ip), "{good} should be public");
        }
        for meta in ["169.254.169.254", "fd00:ec2::254", "::ffff:169.254.169.254"] {
            assert!(is_metadata(&meta.parse().expect("ip")));
        }
    }

    #[tokio::test]
    async fn refuses_private_and_metadata() {
        let t = policy(false, None);
        for host in ["127.0.0.1", "10.0.0.5", "169.254.169.254", "fd00:ec2::254", "localhost"] {
            let r = t.vet(host, 443, false, false).await;
            assert!(matches!(r, Err(Outcome::Rejected { .. })), "{host}: {r:?}");
        }
        // Metadata is refused even when private targets are allowed.
        let t = policy(true, None);
        assert!(t.vet("169.254.169.254", 80, true, false).await.is_err());
        assert!(t.vet("192.168.1.10", 80, true, false).await.is_ok());
        // Plain http to a public address is refused.
        assert!(t.vet("1.1.1.1", 80, true, false).await.is_err());
    }

    #[tokio::test]
    async fn enforces_allowed_hosts() {
        let t = policy(true, Some(vec!["ntfy.lan", "10.0.0.9"]));
        let r = t.vet("10.0.0.8", 443, false, false).await;
        assert!(matches!(r, Err(Outcome::Rejected { ref reason }) if reason.contains("approved")));
        assert!(t.vet("10.0.0.9", 80, true, false).await.is_ok());
        // Entries may carry a port (as the hub UI allows), including IPv6.
        let t = policy(true, Some(vec!["10.0.0.9:8080", "[fd00::1]:80", "fd00::2"]));
        assert!(t.vet("10.0.0.9", 8080, true, false).await.is_ok());
        assert!(t.vet("10.0.0.9", 8081, true, false).await.is_err());
        assert!(t.vet("[fd00::1]", 80, true, false).await.is_ok());
        assert!(t.vet("fd00::1", 81, true, false).await.is_err());
        assert!(t.vet("fd00::2", 443, false, false).await.is_ok());
        // Fixed service hosts bypass the list (address checks still apply).
        assert!(t.vet("1.1.1.1", 443, false, true).await.is_ok());
    }

    #[tokio::test]
    async fn execute_refuses_before_sending() {
        let t = policy(false, None);
        let url = Url::parse("http://127.0.0.1:9/x").expect("url");
        let out = t.send(HttpRequest::post(url), |_| None).await;
        assert!(matches!(out, Outcome::Rejected { .. }));
    }

    #[test]
    fn retry_after_parsing() {
        assert_eq!(parse_retry_after("7"), Some(Duration::from_secs(7)));
        assert_eq!(parse_retry_after("999999"), Some(MAX_RETRY_AFTER));
        assert_eq!(parse_retry_after("soon"), None);
        assert!(parse_retry_after("Wed, 21 Oct 2015 07:28:00 GMT").is_some());
    }
}
