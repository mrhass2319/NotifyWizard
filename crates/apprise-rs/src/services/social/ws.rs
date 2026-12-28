//! Minimal RFC 6455 websocket client (text frames only) over policy-vetted
//! TCP / TLS, used for Nostr relays. The relay host is resolved through
//! [`Transport::vet`] and the socket connects to a vetted address only.

use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use base64::Engine as _;
use rand::RngCore;
use sha1::{Digest, Sha1};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::{timeout_at, Instant};
use tokio_rustls::client::TlsStream;
use tokio_rustls::rustls::{self, pki_types::ServerName};
use tokio_rustls::TlsConnector;
use url::Url;

use crate::transport::is_public;
use crate::{Outcome, Transport};

const MAX_HEADER: usize = 16 * 1024;
const MAX_MESSAGE: usize = 1024 * 1024;
const IO_TIMEOUT: Duration = Duration::from_secs(10);
const SESSION_TIMEOUT: Duration = Duration::from_secs(30);
const GUID: &str = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

const OP_CONT: u8 = 0x0;
const OP_TEXT: u8 = 0x1;
const OP_CLOSE: u8 = 0x8;
const OP_PING: u8 = 0x9;
const OP_PONG: u8 = 0xA;

fn transient(reason: impl Into<String>) -> Outcome {
    Outcome::Transient { reason: reason.into(), retry_after: None }
}

fn rejected(reason: impl Into<String>) -> Outcome {
    Outcome::Rejected { reason: reason.into() }
}

fn tls_config() -> Result<Arc<rustls::ClientConfig>, Outcome> {
    static CFG: OnceLock<Option<Arc<rustls::ClientConfig>>> = OnceLock::new();
    CFG.get_or_init(|| {
        let roots = rustls::RootCertStore { roots: webpki_roots::TLS_SERVER_ROOTS.to_vec() };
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
}

impl Stream {
    async fn write_all(&mut self, d: &[u8]) -> std::io::Result<()> {
        match self {
            Stream::Plain(s) => {
                s.write_all(d).await?;
                s.flush().await
            }
            Stream::Tls(s) => {
                s.write_all(d).await?;
                s.flush().await
            }
        }
    }

    async fn read(&mut self, b: &mut [u8]) -> std::io::Result<usize> {
        match self {
            Stream::Plain(s) => s.read(b).await,
            Stream::Tls(s) => s.read(b).await,
        }
    }

    async fn shutdown(&mut self) {
        let _ = match self {
            Stream::Plain(s) => s.shutdown().await,
            Stream::Tls(s) => s.shutdown().await,
        };
    }
}

pub(super) struct Ws {
    stream: Stream,
    buf: Vec<u8>,
    host: String,
    io_timeout: Duration,
    deadline: Instant,
}

/// Compute the `Sec-WebSocket-Accept` value for a client key.
pub(super) fn accept_key(key: &str) -> String {
    let mut h = Sha1::new();
    h.update(key.as_bytes());
    h.update(GUID.as_bytes());
    base64::engine::general_purpose::STANDARD.encode(h.finalize())
}

impl Ws {
    /// Open a websocket to a `ws://` or `wss://` URL. `fixed` marks a
    /// well-known public relay (exempt from the approved host list only);
    /// `public_only` refuses private/reserved addresses regardless of policy
    /// (for relays named by someone else).
    pub(super) async fn connect(
        transport: &Transport,
        url: &Url,
        fixed: bool,
        public_only: bool,
    ) -> Result<Self, Outcome> {
        let tls = match url.scheme() {
            "wss" => true,
            "ws" => false,
            _ => return Err(rejected("unsupported relay scheme")),
        };
        let host = url.host_str().ok_or_else(|| rejected("relay has no host"))?.to_string();
        let port = url.port().unwrap_or(if tls { 443 } else { 80 });
        let ips = transport.vet(&host, port, !tls, fixed).await?;
        if public_only && !ips.iter().all(is_public) {
            return Err(rejected(format!("relay `{host}` resolves to a private/reserved address")));
        }
        let io_timeout = transport.policy().timeout.min(IO_TIMEOUT);
        let deadline = Instant::now() + SESSION_TIMEOUT;
        let mut tcp = None;
        let mut last = String::from("no addresses");
        for ip in ips.iter().take(4) {
            match tokio::time::timeout(io_timeout, TcpStream::connect(SocketAddr::new(*ip, port))).await {
                Ok(Ok(s)) => {
                    tcp = Some(s);
                    break;
                }
                Ok(Err(e)) => last = e.to_string(),
                Err(_) => last = "connect timed out".into(),
            }
        }
        let bare = host.trim_start_matches('[').trim_end_matches(']').to_ascii_lowercase();
        let tcp = tcp.ok_or_else(|| transient(format!("connection to relay {bare}:{port} failed: {last}")))?;
        let _ = tcp.set_nodelay(true);
        let stream = if tls {
            let name = match bare.parse::<IpAddr>() {
                Ok(ip) => ServerName::IpAddress(ip.into()),
                Err(_) => ServerName::try_from(bare.clone()).map_err(|_| rejected("invalid TLS server name"))?,
            };
            let connector = TlsConnector::from(tls_config()?);
            match tokio::time::timeout(io_timeout, connector.connect(name, tcp)).await {
                Ok(Ok(s)) => Stream::Tls(Box::new(s)),
                Ok(Err(e)) => return Err(rejected(format!("TLS handshake with relay {bare} failed: {e}"))),
                Err(_) => return Err(transient(format!("TLS handshake with relay {bare} timed out"))),
            }
        } else {
            Stream::Plain(tcp)
        };
        let mut ws = Self { stream, buf: Vec::new(), host: bare, io_timeout, deadline };
        ws.handshake(url).await?;
        Ok(ws)
    }

    fn op_deadline(&self) -> Instant {
        (Instant::now() + self.io_timeout).min(self.deadline)
    }

    async fn write(&mut self, d: &[u8]) -> Result<(), Outcome> {
        let dl = self.op_deadline();
        match timeout_at(dl, self.stream.write_all(d)).await {
            Ok(Ok(())) => Ok(()),
            Ok(Err(e)) => Err(transient(format!("write to relay {} failed: {e}", self.host))),
            Err(_) => Err(transient(format!("write to relay {} timed out", self.host))),
        }
    }

    async fn fill(&mut self) -> Result<(), Outcome> {
        let mut chunk = [0u8; 8192];
        let dl = self.op_deadline();
        match timeout_at(dl, self.stream.read(&mut chunk)).await {
            Ok(Ok(0)) => Err(transient(format!("relay {} closed the connection", self.host))),
            Ok(Ok(n)) => {
                self.buf.extend_from_slice(&chunk[..n]);
                Ok(())
            }
            Ok(Err(e)) => Err(transient(format!("read from relay {} failed: {e}", self.host))),
            Err(_) => Err(transient(format!("timed out waiting for relay {}", self.host))),
        }
    }

    async fn handshake(&mut self, url: &Url) -> Result<(), Outcome> {
        let mut raw = [0u8; 16];
        rand::thread_rng().fill_bytes(&mut raw);
        let key = base64::engine::general_purpose::STANDARD.encode(raw);
        let host_hdr = match url.port() {
            Some(p) => format!("{}:{p}", url.host_str().unwrap_or_default()),
            None => url.host_str().unwrap_or_default().to_string(),
        };
        let path = match url.query() {
            Some(q) => format!("{}?{q}", url.path()),
            None => url.path().to_string(),
        };
        let path = if path.is_empty() { "/".to_string() } else { path };
        let req = format!(
            "GET {path} HTTP/1.1\r\nHost: {host_hdr}\r\nUser-Agent: {}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\
             Sec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n\r\n",
            concat!("notifywizard/", env!("CARGO_PKG_VERSION"))
        );
        self.write(req.as_bytes()).await?;
        let end = loop {
            if let Some(i) = self.buf.windows(4).position(|w| w == b"\r\n\r\n") {
                break i;
            }
            if self.buf.len() > MAX_HEADER {
                return Err(rejected("relay sent an oversized websocket handshake"));
            }
            self.fill().await?;
        };
        let head: Vec<u8> = self.buf.drain(..end + 4).collect();
        let head = String::from_utf8_lossy(&head);
        let mut lines = head.split("\r\n");
        let status = lines.next().unwrap_or_default();
        if status.split(' ').nth(1) != Some("101") {
            return Err(rejected(format!(
                "relay refused the websocket upgrade: {}",
                status.chars().take(80).collect::<String>()
            )));
        }
        let expected = accept_key(&key);
        let ok = lines
            .filter_map(|l| l.split_once(':'))
            .any(|(k, v)| k.trim().eq_ignore_ascii_case("sec-websocket-accept") && v.trim() == expected);
        if !ok {
            return Err(rejected("relay returned an invalid websocket handshake"));
        }
        Ok(())
    }

    async fn write_frame(&mut self, op: u8, payload: &[u8]) -> Result<(), Outcome> {
        let mut f = Vec::with_capacity(payload.len() + 14);
        f.push(0x80 | op);
        let n = payload.len();
        if n < 126 {
            f.push(0x80 | n as u8);
        } else if n < 65_536 {
            f.push(0x80 | 126);
            f.extend_from_slice(&(n as u16).to_be_bytes());
        } else {
            f.push(0x80 | 127);
            f.extend_from_slice(&(n as u64).to_be_bytes());
        }
        let mut mask = [0u8; 4];
        rand::thread_rng().fill_bytes(&mut mask);
        f.extend_from_slice(&mask);
        f.extend(payload.iter().enumerate().map(|(i, b)| b ^ mask[i % 4]));
        self.write(&f).await
    }

    pub(super) async fn send_text(&mut self, text: &str) -> Result<(), Outcome> {
        self.write_frame(OP_TEXT, text.as_bytes()).await
    }

    async fn read_frame(&mut self) -> Result<(u8, Vec<u8>), Outcome> {
        loop {
            if self.buf.len() >= 2 {
                let masked = self.buf[1] & 0x80 != 0;
                let len7 = usize::from(self.buf[1] & 0x7F);
                let off = match len7 {
                    126 => 4,
                    127 => 10,
                    _ => 2,
                };
                if self.buf.len() >= off {
                    let len = match len7 {
                        126 => usize::from(u16::from_be_bytes([self.buf[2], self.buf[3]])),
                        127 => {
                            let mut b = [0u8; 8];
                            b.copy_from_slice(&self.buf[2..10]);
                            usize::try_from(u64::from_be_bytes(b)).unwrap_or(usize::MAX)
                        }
                        n => n,
                    };
                    if len > MAX_MESSAGE {
                        return Err(rejected("relay sent an oversized frame"));
                    }
                    let mask_len = if masked { 4 } else { 0 };
                    let total = off + mask_len + len;
                    if self.buf.len() >= total {
                        let head = self.buf[0];
                        let mut payload: Vec<u8> = self.buf[off + mask_len..total].to_vec();
                        if masked {
                            let m = [self.buf[off], self.buf[off + 1], self.buf[off + 2], self.buf[off + 3]];
                            payload.iter_mut().enumerate().for_each(|(i, b)| *b ^= m[i % 4]);
                        }
                        self.buf.drain(..total);
                        return Ok((head, payload));
                    }
                }
            }
            if Instant::now() >= self.deadline {
                return Err(transient(format!("relay {} session timed out", self.host)));
            }
            self.fill().await?;
        }
    }

    /// Receive the next complete text message (answers pings).
    pub(super) async fn recv_text(&mut self) -> Result<String, Outcome> {
        let mut msg = Vec::new();
        loop {
            let (head, payload) = self.read_frame().await?;
            match head & 0x0F {
                OP_PING => self.write_frame(OP_PONG, &payload).await?,
                OP_CLOSE => return Err(transient(format!("relay {} closed the connection", self.host))),
                OP_TEXT | OP_CONT => {
                    msg.extend_from_slice(&payload);
                    if msg.len() > MAX_MESSAGE {
                        return Err(rejected("relay sent an oversized message"));
                    }
                    if head & 0x80 != 0 {
                        return Ok(String::from_utf8_lossy(&msg).into_owned());
                    }
                }
                _ => {}
            }
        }
    }

    pub(super) async fn close(mut self) {
        let _ = tokio::time::timeout(Duration::from_secs(2), self.write_frame(OP_CLOSE, &[0x03, 0xE8])).await;
        let _ = tokio::time::timeout(Duration::from_secs(2), self.stream.shutdown()).await;
    }
}
