# HTTPS and TLS

The hub includes its own HTTPS server (crate `tls-server`), written in Rust on top of **rustls** with the **aws-lc-rs** crypto provider. You do not need nginx, Caddy or Traefik, although running behind one is fully supported. The connector can use the same server for its webhook listener.

## Choosing a mode

| `NOTIFYWIZARD_TLS` | Certificate source | Use when |
|---|---|---|
| `internal` | The hub's own name-constrained CA | LAN / homelab without a public DNS name (installer default) |
| `acme` | Let's Encrypt via TLS-ALPN-01 | You have a public DNS name and port 443 reachable from the internet |
| `files` | Your PEM chain + key, hot-reloaded | You already run certbot, step-ca, an enterprise PKI, etc. |
| `off` | None (plain HTTP) | Behind a TLS reverse proxy, or loopback-only testing |

## Protocol and cipher details

| Property | Value |
|---|---|
| Protocol versions | **TLS 1.3 only**; TLS 1.2 and older are refused |
| Cipher suites | `TLS13_AES_256_GCM_SHA384`, `TLS13_CHACHA20_POLY1305_SHA256`, `TLS13_AES_128_GCM_SHA256` (server order) |
| Key exchange groups | `X25519MLKEM768` (post-quantum hybrid, preferred), then `X25519`, `secp256r1` (P-256), `secp384r1` (P-384) |
| ALPN | `h2`, `http/1.1` (plus `acme-tls/1` in ACME mode) |
| 0-RTT / early data | Disabled |
| Client certificates | Not requested |
| HSTS | `max-age=63072000; includeSubDomains` (2 years), sent on HTTPS responses |
| Handshake timeout | 10 s |
| Header read timeout | 15 s |
| Max header size | 64 KiB |
| HTTP/2 streams per connection | 64 |
| Concurrent connections | 1024 (further connections are closed immediately) |
| Graceful shutdown | In-flight connections drained for up to 10 s |

Private keys for `internal` and `acme` modes live **only inside the encrypted object store** (collection `tls`); nothing secret is written to disk in plaintext.

> [!NOTE]
> Clients need TLS 1.3. Very old OpenSSL/LibreSSL builds fail with `curl: (35) … protocol version`. Outbound connections made by the hub (to notification services) still support TLS 1.2.

## Internal CA (`internal`)

```ini
NOTIFYWIZARD_TLS=internal
NOTIFYWIZARD_PUBLIC_URL=https://192.168.1.20:8443
NOTIFYWIZARD_BIND=0.0.0.0:8443
NOTIFYWIZARD_TLS_NAMES=notifywizard.lan,10.0.0.5     # optional extra names
```

On first start the hub creates:

| Object | Details |
|---|---|
| CA certificate | ECDSA P-256, path length 0, valid ~10 years, **name-constrained** to exactly the public URL host plus `NOTIFYWIZARD_TLS_NAMES` |
| Server certificate | ECDSA P-256, `serverAuth` only, valid 90 days, renewed automatically after two-thirds of its lifetime (checked every 6 h) |

Because of the name constraints, importing the CA **cannot** be abused to impersonate any other website. If you change the names, the CA is regenerated automatically (and must be re-imported).

The public CA certificate is exported to `<data dir>/internal-ca.pem` (`/var/lib/notifywizard/hub/internal-ca.pem` under systemd) and shown with its SHA-256 fingerprint in **Settings → HTTPS certificate authority** and in the log:

```bash
journalctl -u notifywizard-hub | grep fingerprint
```

### Trusting the internal CA

Import `internal-ca.pem` once on each device that opens the UI, and compare the fingerprint your OS shows with the one in the log.

| Platform | Steps |
|---|---|
| Debian / Ubuntu | `sudo cp internal-ca.pem /usr/local/share/ca-certificates/notifywizard.crt && sudo update-ca-certificates` |
| Fedora / RHEL | `sudo cp internal-ca.pem /etc/pki/ca-trust/source/anchors/notifywizard.pem && sudo update-ca-trust` |
| Windows | Double-click → *Install Certificate* → *Local Machine* → *Trusted Root Certification Authorities* |
| macOS | Keychain Access → *System* keychain → import → set to *Always Trust* |
| Firefox (all OSes) | Settings → Privacy & Security → *View Certificates* → *Authorities* → *Import* (Firefox uses its own store unless enterprise roots are enabled) |
| Chrome / Edge | Use the OS store (above) |
| Android | Settings → Security → *Encryption & credentials* → *Install a certificate* → *CA certificate* |
| iOS / iPadOS | Install the file as a profile, then enable it under Settings → General → About → *Certificate Trust Settings* |

> [!TIP]
> For a quick test you can click through the browser warning once, but only importing the CA gives you real protection against interception.

If you browse by a name or IP that is not in the certificate, add it to `NOTIFYWIZARD_TLS_NAMES` and restart.

## Let's Encrypt (`acme`)

> [!WARNING]
> ACME mode is implemented (TLS-ALPN-01, RFC 8737) but has **not yet been tested against a live CA**. Start with `NOTIFYWIZARD_ACME_STAGING=1` and switch to production once a staging certificate is issued.

Requirements: a real, fully-qualified DNS name pointing at the hub, and **port 443 reachable from the internet** (validation runs on the HTTPS port itself; port 80 is not needed). IP addresses cannot be used.

```ini
NOTIFYWIZARD_TLS=acme
NOTIFYWIZARD_PUBLIC_URL=https://notify.example.com
NOTIFYWIZARD_BIND=0.0.0.0:443
NOTIFYWIZARD_ACME_ACCEPT_TOS=1            # you accept the CA's subscriber agreement
NOTIFYWIZARD_ACME_EMAIL=you@example.com   # optional
#NOTIFYWIZARD_ACME_DOMAINS=notify.example.com   # default: public URL host
#NOTIFYWIZARD_ACME_STAGING=1
#NOTIFYWIZARD_ACME_DIRECTORY=https://…    # another ACME CA
```

Binding port 443 needs `CAP_NET_BIND_SERVICE`. The shipped unit grants no capabilities; add a drop-in with `sudo systemctl edit notifywizard-hub`:

```ini
[Service]
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
AmbientCapabilities=CAP_NET_BIND_SERVICE
```

Behaviour:

- The first certificate is requested a few seconds after start-up. Until it is issued, HTTPS handshakes fail (so `/setup` is not reachable yet).
- The ACME account key and certificates are stored encrypted. The account is re-registered if the directory URL changes.
- Renewal starts after two-thirds of the certificate lifetime (checked every 12 h). Failed attempts back off from 10 minutes up to 6 hours.
- Progress: `journalctl -u notifywizard-hub | grep -i acme`.

## Your own certificate (`files`)

```ini
NOTIFYWIZARD_TLS=files
NOTIFYWIZARD_TLS_CERT_FILE=/etc/notifywizard/tls/fullchain.pem
NOTIFYWIZARD_TLS_KEY_FILE=/run/credentials/notifywizard-hub.service/tls_key
```

Keep the key `root:root 0600` on disk and hand it to the service with systemd credentials. Uncomment this line in the unit (or add it with `systemctl edit notifywizard-hub`):

```ini
LoadCredential=tls_key:/etc/notifywizard/tls/privkey.pem
```

- A key file readable by group or others is refused.
- The certificate and key must match; supported key formats are PEM (PKCS#8, PKCS#1, SEC1).
- Both files are checked every 60 s and reloaded when their modification time changes, so renewals done elsewhere are picked up **without a restart**. If a reload fails (e.g. a half-written pair), the previous certificate keeps being served.
- An expired certificate is logged as a warning.

## HTTP → HTTPS redirect

```ini
NOTIFYWIZARD_HTTP_REDIRECT_BIND=0.0.0.0:8080
```

Starts a tiny plain-HTTP listener that answers every request with **308 Permanent Redirect** to `NOTIFYWIZARD_PUBLIC_URL` + the request path. The target origin is fixed (the `Host` header is never reflected, so there is no open redirect), it serves no content, closes each connection, and is capped at 256 concurrent connections. Binding port 80 needs the same capability drop-in as port 443.

## Reverse proxy alternative

To terminate TLS in nginx, Caddy or Traefik instead:

```ini
NOTIFYWIZARD_TLS=off
NOTIFYWIZARD_BIND=127.0.0.1:8080
NOTIFYWIZARD_PUBLIC_URL=https://notify.example.com
NOTIFYWIZARD_TRUST_FORWARDED_FOR=1     # only with exactly one trusted proxy in front
```

Caddy example (`Caddyfile.example` in the tarball):

```caddyfile
notify.example.com {
	reverse_proxy 127.0.0.1:8080
}
```

Make sure the proxy preserves the `Host` and `Origin` headers; CSRF protection compares `Origin` against the public URL.

### SSH tunnel for testing

For a quick look without any certificate:

```ini
NOTIFYWIZARD_TLS=off
NOTIFYWIZARD_PUBLIC_URL=http://127.0.0.1:8080
NOTIFYWIZARD_BIND=127.0.0.1:8080
NOTIFYWIZARD_INSECURE_COOKIES=1
```

```bash
ssh -L 8080:127.0.0.1:8080 user@server    # then open http://127.0.0.1:8080
```

## Connector TLS

### Pinning the hub

When `hub_ca` or `hub_ca_file` is set in `connector.toml`, the connector trusts **only** that CA for the hub; public roots are ignored. The enrollment snippet includes `hub_ca` automatically in `internal` mode. Leave both unset when the hub uses Let's Encrypt or another public CA.

### HTTPS for the webhook listener

```toml
tls = "internal"
tls_names = ["192.168.1.20"]
# or
#tls = "files"
#tls_cert_file = "/etc/notifywizard/tls/connector.pem"
#tls_key_file  = "/etc/notifywizard/tls/connector.key"
```

In `internal` mode the connector runs its own name-constrained CA (kept in its encrypted store) and exports it to `<data_dir>/listener-ca.pem`. Use `https://<connector-ip>:8090/hooks/…` in your apps.

> [!IMPORTANT]
> The .NET *Arr apps validate certificates. Either import `listener-ca.pem` on the app host/container, or set *Settings → General → Certificate Validation* to *Disabled for Local Addresses*. On a trusted LAN, plain HTTP plus the per-source webhook credentials is also acceptable.
