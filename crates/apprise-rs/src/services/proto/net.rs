//! SSRF-safe raw TCP / TLS / UDP connections for non-HTTP protocols.
//!
//! Every connection resolves the host through [`Transport::vet`], which
//! applies the same egress policy as HTTP requests (approved host list incl.
//! `host:port` entries, private/metadata address refusal, plaintext rules),
//! and then connects to a vetted IP only (no second DNS lookup).

use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::{Arc, OnceLock};
use std::task::{Context, Poll};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::{TcpStream, UdpSocket};
use tokio::time::{timeout_at, Instant};
use tokio_rustls::client::TlsStream;
use tokio_rustls::rustls::{self, pki_types::ServerName};
use tokio_rustls::TlsConnector;

use crate::transport::{redact, rejected};
use crate::{Outcome, Transport};

/// Per-operation connect/read/write timeout.
pub(crate) const IO_TIMEOUT: Duration = Duration::from_secs(10);
/// Upper bound for a whole protocol exchange.
const SESSION_TIMEOUT: Duration = Duration::from_secs(60);
/// Longest accepted line for line-based protocols.
const MAX_LINE: usize = 8 * 1024;

fn transient(reason: impl Into<String>) -> Outcome {
    Outcome::Transient { reason: reason.into(), retry_after: None }
}

/// After the payload was written, failures are ambiguous.
pub(crate) fn after_send(o: Outcome) -> Outcome {
    match o {
        Outcome::Transient { reason, .. } => Outcome::Unknown { reason },
        o => o,
    }
}

/// Strip a `[v6]` host to its bare form.
fn bare(host: &str) -> &str {
    host.trim_start_matches('[').trim_end_matches(']')
}

fn tls_config() -> Result<Arc<rustls::ClientConfig>, Outcome> {
    static CFG: OnceLock<Option<Arc<rustls::ClientConfig>>> = OnceLock::new();
    CFG.get_or_init(|| {
        let roots = rustls::RootCertStore { roots: webpki_roots::TLS_SERVER_ROOTS.to_vec() };
        // The crate is built with the ring backend only (no aws-lc-rs).
        #[allow(deprecated)]
        let provider = rustls::crypto::ring::default_provider();
        rustls::ClientConfig::builder_with_provider(Arc::new(provider))
            .with_safe_default_protocol_versions()
            .ok()
            .map(|b| Arc::new(b.with_root_certificates(roots).with_no_client_auth()))
    })
    .clone()
    .ok_or_else(|| rejected("TLS setup failed"))
}

enum Stream {
    Plain(TcpStream),
    Tls(Box<TlsStream<TcpStream>>),
    Closed,
}

impl AsyncRead for Stream {
    fn poll_read(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            Stream::Plain(s) => Pin::new(s).poll_read(cx, buf),
            Stream::Tls(s) => Pin::new(s.as_mut()).poll_read(cx, buf),
            Stream::Closed => Poll::Ready(Ok(())),
        }
    }
}

impl AsyncWrite for Stream {
    fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<std::io::Result<usize>> {
        match self.get_mut() {
            Stream::Plain(s) => Pin::new(s).poll_write(cx, buf),
            Stream::Tls(s) => Pin::new(s.as_mut()).poll_write(cx, buf),
            Stream::Closed => Poll::Ready(Err(std::io::ErrorKind::NotConnected.into())),
        }
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            Stream::Plain(s) => Pin::new(s).poll_flush(cx),
            Stream::Tls(s) => Pin::new(s.as_mut()).poll_flush(cx),
            Stream::Closed => Poll::Ready(Ok(())),
        }
    }
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            Stream::Plain(s) => Pin::new(s).poll_shutdown(cx),
            Stream::Tls(s) => Pin::new(s.as_mut()).poll_shutdown(cx),
            Stream::Closed => Poll::Ready(Ok(())),
        }
    }
}

/// A policy-vetted TCP (optionally TLS) connection with timeouts and a cap
/// on the total number of bytes read.
pub(crate) struct Conn {
    stream: Stream,
    host: String,
    buf: Vec<u8>,
    read_total: usize,
    max_read: usize,
    io_timeout: Duration,
    deadline: Instant,
    secrets: Vec<String>,
}

impl Conn {
    /// Connect to `host:port`. `tls` wraps the socket in TLS (SNI and
    /// certificate verification against `host`); `fixed` marks a service's
    /// well-known public host (exempt from the approved host list only).
    pub(crate) async fn connect(
        transport: &Transport,
        host: &str,
        port: u16,
        tls: bool,
        fixed: bool,
        secrets: Vec<String>,
    ) -> Result<Self, Outcome> {
        Self::open(transport, host, port, tls, !tls, fixed, secrets).await
    }

    /// Plaintext connection to a service's well-known public host for a
    /// protocol that has no TLS variant and carries only public data
    /// (APRS-IS: messages are rebroadcast over open radio and the passcode
    /// is a published function of the callsign). All address checks still
    /// apply; only the "plaintext to public host" refusal is waived.
    pub(crate) async fn connect_public_plaintext(
        transport: &Transport,
        host: &str,
        port: u16,
        secrets: Vec<String>,
    ) -> Result<Self, Outcome> {
        Self::open(transport, host, port, false, false, true, secrets).await
    }

    /// Connect for a protocol that upgrades with STARTTLS. The caller must
    /// call [`Conn::start_tls`] before sending anything sensitive; the
    /// target is vetted as a TLS destination.
    pub(crate) async fn connect_starttls(
        transport: &Transport,
        host: &str,
        port: u16,
        secrets: Vec<String>,
    ) -> Result<Self, Outcome> {
        Self::open(transport, host, port, false, false, false, secrets).await
    }

    async fn open(
        transport: &Transport,
        host: &str,
        port: u16,
        tls: bool,
        plaintext: bool,
        fixed: bool,
        secrets: Vec<String>,
    ) -> Result<Self, Outcome> {
        let ips = transport.vet(host, port, plaintext, fixed).await?;
        let policy = transport.policy();
        let io_timeout = policy.timeout.min(IO_TIMEOUT);
        let deadline = Instant::now() + SESSION_TIMEOUT.max(io_timeout);
        let mut last = String::from("no addresses");
        let mut tcp = None;
        for ip in ips.iter().take(4) {
            let at = SocketAddr::new(*ip, port);
            match tokio::time::timeout(io_timeout, TcpStream::connect(at)).await {
                Ok(Ok(s)) => {
                    tcp = Some(s);
                    break;
                }
                Ok(Err(e)) => last = e.to_string(),
                Err(_) => last = "connect timed out".into(),
            }
        }
        let host = bare(host).to_ascii_lowercase();
        let Some(tcp) = tcp else {
            return Err(transient(format!("connection to {host}:{port} failed: {}", redact(&last, &secrets))));
        };
        let _ = tcp.set_nodelay(true);
        let mut conn = Self {
            stream: Stream::Plain(tcp),
            host,
            buf: Vec::new(),
            read_total: 0,
            max_read: policy.max_response_bytes,
            io_timeout,
            deadline,
            secrets,
        };
        if tls {
            conn.start_tls().await?;
        }
        Ok(conn)
    }

    /// Upgrade a plaintext connection to TLS (direct TLS or STARTTLS).
    pub(crate) async fn start_tls(&mut self) -> Result<(), Outcome> {
        let Stream::Plain(tcp) = std::mem::replace(&mut self.stream, Stream::Closed) else {
            return Err(rejected("connection is not plaintext"));
        };
        let name = match bare(&self.host).parse::<IpAddr>() {
            Ok(ip) => ServerName::IpAddress(ip.into()),
            Err(_) => ServerName::try_from(self.host.clone()).map_err(|_| rejected("invalid TLS server name"))?,
        };
        let connector = TlsConnector::from(tls_config()?);
        match timeout_at(self.op_deadline(), connector.connect(name, tcp)).await {
            Ok(Ok(s)) => {
                self.stream = Stream::Tls(Box::new(s));
                self.buf.clear();
                Ok(())
            }
            Ok(Err(e)) => Err(rejected(&format!("TLS handshake with {} failed: {e}", self.host))),
            Err(_) => Err(transient(format!("TLS handshake with {} timed out", self.host))),
        }
    }

    fn op_deadline(&self) -> Instant {
        (Instant::now() + self.io_timeout).min(self.deadline)
    }

    fn io_err(&self, what: &str, e: &std::io::Error) -> Outcome {
        transient(format!("{what} {} failed: {}", self.host, redact(&e.to_string(), &self.secrets)))
    }

    pub(crate) async fn write_all(&mut self, data: &[u8]) -> Result<(), Outcome> {
        let deadline = self.op_deadline();
        let res = timeout_at(deadline, async {
            self.stream.write_all(data).await?;
            self.stream.flush().await
        })
        .await;
        match res {
            Ok(Ok(())) => Ok(()),
            Ok(Err(e)) => Err(self.io_err("write to", &e)),
            Err(_) => Err(transient(format!("write to {} timed out", self.host))),
        }
    }

    /// Read more bytes into the internal buffer, waiting at most `wait`.
    /// Returns `Ok(false)` if the wait elapsed without data.
    async fn fill(&mut self, wait: Option<Duration>) -> Result<bool, Outcome> {
        if self.read_total >= self.max_read {
            return Err(rejected("response exceeds size limit"));
        }
        let deadline = match wait {
            Some(w) => (Instant::now() + w).min(self.deadline),
            None => self.op_deadline(),
        };
        let mut chunk = [0u8; 4096];
        let room = (self.max_read - self.read_total).min(chunk.len());
        match timeout_at(deadline, self.stream.read(&mut chunk[..room])).await {
            Ok(Ok(0)) => Err(transient(format!("connection closed by {}", self.host))),
            Ok(Ok(n)) => {
                self.read_total += n;
                self.buf.extend_from_slice(&chunk[..n]);
                Ok(true)
            }
            Ok(Err(e)) => Err(self.io_err("read from", &e)),
            Err(_) if wait.is_some() && Instant::now() < self.deadline => Ok(false),
            Err(_) => Err(transient(format!("timed out waiting for {}", self.host))),
        }
    }

    /// Read one `\n`-terminated line (CR/LF stripped, lossy UTF-8).
    pub(crate) async fn read_line(&mut self) -> Result<String, Outcome> {
        self.read_line_within(None).await.and_then(|l| l.ok_or_else(|| transient("timed out")))
    }

    /// Like [`read_line`] but returns `Ok(None)` if no full line arrives
    /// within `wait`.
    pub(crate) async fn read_line_within(&mut self, wait: Option<Duration>) -> Result<Option<String>, Outcome> {
        let start = Instant::now();
        loop {
            if let Some(i) = self.buf.iter().position(|b| *b == b'\n') {
                let line: Vec<u8> = self.buf.drain(..=i).collect();
                let s = String::from_utf8_lossy(&line);
                return Ok(Some(s.trim_end_matches(['\r', '\n']).to_string()));
            }
            if self.buf.len() > MAX_LINE {
                return Err(rejected("server line too long"));
            }
            let remaining = wait.map(|w| w.saturating_sub(start.elapsed()));
            if remaining.is_some_and(|r| r.is_zero()) {
                return Ok(None);
            }
            if !self.fill(remaining).await? {
                return Ok(None);
            }
        }
    }

    /// Read exactly `n` bytes.
    pub(crate) async fn read_exact(&mut self, n: usize) -> Result<Vec<u8>, Outcome> {
        if n > self.max_read {
            return Err(rejected("response exceeds size limit"));
        }
        while self.buf.len() < n {
            self.fill(None).await?;
        }
        Ok(self.buf.drain(..n).collect())
    }

    /// Read until `pred` finds a complete item in the buffer; `pred` returns
    /// the number of bytes to consume.
    pub(crate) async fn read_until(&mut self, pred: impl Fn(&[u8]) -> Option<usize>) -> Result<Vec<u8>, Outcome> {
        loop {
            if let Some(n) = pred(&self.buf) {
                let n = n.min(self.buf.len());
                return Ok(self.buf.drain(..n).collect());
            }
            self.fill(None).await?;
        }
    }

    pub(crate) async fn shutdown(mut self) {
        let _ = tokio::time::timeout(Duration::from_secs(2), self.stream.shutdown()).await;
    }
}

/// Send one UDP datagram to a vetted address of `host:port`.
pub(crate) async fn send_udp(transport: &Transport, host: &str, port: u16, payload: &[u8]) -> Outcome {
    let ips = match transport.vet(host, port, true, false).await {
        Ok(ips) => ips,
        Err(o) => return o,
    };
    let Some(ip) = ips.first().copied() else {
        return rejected("no addresses");
    };
    let local: SocketAddr = if ip.is_ipv4() { ([0, 0, 0, 0], 0).into() } else { ([0u16; 8], 0).into() };
    let to = transport.policy().timeout.min(IO_TIMEOUT);
    let sock = match UdpSocket::bind(local).await {
        Ok(s) => s,
        Err(e) => return transient(format!("cannot open UDP socket: {e}")),
    };
    match tokio::time::timeout(to, sock.send_to(payload, SocketAddr::new(ip, port))).await {
        Ok(Ok(n)) if n == payload.len() => Outcome::Accepted { provider_id: None },
        Ok(Ok(n)) => transient(format!("sent {n} of {} bytes", payload.len())),
        Ok(Err(e)) => transient(format!("UDP send to {} failed: {e}", bare(host))),
        Err(_) => transient("UDP send timed out"),
    }
}

/// Remove CR/LF/NUL (line-protocol injection guard).
pub(crate) fn strip_crlf(s: &str) -> String {
    s.chars().filter(|c| !matches!(c, '\r' | '\n' | '\0')).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::EgressPolicy;

    #[tokio::test]
    async fn refuses_private_and_metadata_by_default() {
        let t = Transport::new(EgressPolicy::default()).expect("transport");
        for host in ["127.0.0.1", "10.0.0.1", "169.254.169.254", "[::1]", "localhost", "[fd00:ec2::254]"] {
            for tls in [false, true] {
                let r = Conn::connect(&t, host, 6667, tls, false, vec![]).await;
                assert!(matches!(r, Err(Outcome::Rejected { .. })), "{host}");
            }
            assert!(matches!(send_udp(&t, host, 514, b"x").await, Outcome::Rejected { .. }), "{host}");
        }
        // Metadata stays refused even when private targets are allowed.
        let t = Transport::new(EgressPolicy { allow_private: true, ..Default::default() }).expect("transport");
        assert!(Conn::connect(&t, "169.254.169.254", 80, true, false, vec![]).await.is_err());
        // Plaintext to a public address is refused.
        assert!(matches!(send_udp(&t, "1.1.1.1", 514, b"x").await, Outcome::Rejected { .. }));
    }

    #[tokio::test]
    async fn honours_allowed_hosts_with_port() {
        let t = Transport::new(EgressPolicy {
            allow_private: true,
            allowed_hosts: Some(vec!["127.0.0.1:1".into()]),
            ..Default::default()
        })
        .expect("transport");
        let r = Conn::connect(&t, "127.0.0.1", 2, false, false, vec![]).await;
        assert!(matches!(r, Err(Outcome::Rejected { ref reason }) if reason.contains("approved")));
    }

    #[tokio::test]
    async fn reads_lines_with_cap() {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let port = l.local_addr().expect("addr").port();
        tokio::spawn(async move {
            let (mut s, _) = l.accept().await.expect("accept");
            let _ = s.write_all(b"hello\r\n").await;
            let _ = s.write_all(&vec![b'a'; 70 * 1024]).await;
        });
        let t = Transport::for_tests();
        let mut c = Conn::connect(&t, "127.0.0.1", port, false, false, vec![]).await.expect("connect");
        assert_eq!(c.read_line().await.expect("line"), "hello");
        assert!(matches!(c.read_line().await, Err(Outcome::Rejected { .. })));
    }
}
