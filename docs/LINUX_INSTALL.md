# Installing Arr Apprise on Linux

Arr Apprise ships as **one static executable**, `arr-apprise`. It contains the hub (web UI, rules, delivery engine), the connector (LAN agent for your *Arr apps) and the admin tools:

```
arr-apprise hub                      # web UI + delivery engine
arr-apprise connector --config FILE  # LAN agent that receives webhooks / polls apps
arr-apprise genkey [kid]             # new master key (kid:base64)
arr-apprise gentoken                 # random token (setup token etc.)
arr-apprise rekey <store-dir>        # re-encrypt a store under the primary key
arr-apprise version | help
```

Any subcommand also accepts `--env-file <path>`. The file must be `chmod 600`, and variables already set in the environment take precedence.

The binaries are statically linked against musl and include their own TLS root certificates. They have **no runtime dependencies** and run on any Linux distribution with kernel 3.2 or newer.

---

## 1. Requirements

| | |
|---|---|
| Architecture | `x86_64` (Intel/AMD) or `aarch64` (Raspberry Pi 4/5 on a 64-bit OS, ARM servers). Check with `uname -m`. |
| Init | systemd 247 or newer for the bundled units (Debian 11+, Ubuntu 22.04+, Fedora, Arch, RHEL 9). Without systemd, see [§9](#9-running-without-systemd). |
| RAM / disk | About 30 MB RAM per process; a few MB of disk plus delivery logs. |
| Network | The hub needs outbound HTTPS to your notification services. The connector needs to reach the hub and your *Arr apps, and the apps need to reach the connector on port 8090. |

## 2. Get the files onto the server

The release archive is `arr-apprise-<version>-linux-<arch>.tar.gz`. It contains the binary, `install.sh`, systemd units, config examples, this guide and `SHA256SUMS`.

```bash
# from your workstation
scp dist/arr-apprise-0.1.0-linux-x86_64.tar.gz dist/SHA256SUMS user@server:/tmp/

# on the server
cd /tmp
sha256sum -c --ignore-missing SHA256SUMS        # must print: OK
tar xzf arr-apprise-0.1.0-linux-x86_64.tar.gz
cd arr-apprise-0.1.0-linux-x86_64
./arr-apprise-linux-x86_64 version               # sanity check
```

## 3. Install (script)

```bash
sudo ./install.sh              # hub + connector on the same machine (recommended for testing)
# or
sudo ./install.sh --hub        # hub only
sudo ./install.sh --connector  # connector only (on the box next to Sonarr/Radarr)
sudo ./install.sh --host notify.lan   # name/IP for the hub's HTTPS URL (default: first IP of `hostname -I`)
```

The script is idempotent: re-running it upgrades the binary and **never overwrites** keys or configs. It does the following:

1. Verifies the checksum (if `SHA256SUMS` is present) and installs `/usr/local/bin/arr-apprise`.
2. Creates the system user `arr-apprise` (no shell, no home).
3. Creates `/etc/arr-apprise/` (`root:arr-apprise`, mode `0750`) containing:
   - `hub.keys`, `connector.keys`: master encryption keys (`root`, `0600`). Each one is passed to its service through systemd `LoadCredential`, so the service user never reads `/etc` directly.
   - `hub.env`: hub settings, including a freshly generated `ARR_APPRISE_SETUP_TOKEN`. It is preset to the **built-in HTTPS server**: `https://<host>:8443` with the hub's own internal CA (§5).
   - `connector.toml`, `connector.env`: connector settings.
4. Installs `arr-apprise-hub.service` and `arr-apprise-connector.service` and runs `systemctl daemon-reload`. It **does not start anything**, so you can review the config first.

Data is stored in encrypted object stores under `/var/lib/arr-apprise/hub` and `/var/lib/arr-apprise/connector`. systemd creates these directories with mode `0700`.

> ⚠️ **Back up `/etc/arr-apprise/*.keys` now.** Without the keys, the data in `/var/lib/arr-apprise` cannot be decrypted, by design.

### Manual install (equivalent)

```bash
sudo install -m 0755 arr-apprise-linux-$(uname -m) /usr/local/bin/arr-apprise
sudo useradd --system --no-create-home --shell /usr/sbin/nologin arr-apprise
sudo install -d -m 0750 -o root -g arr-apprise /etc/arr-apprise
sudo sh -c 'umask 077; arr-apprise genkey hub1 > /etc/arr-apprise/hub.keys; arr-apprise genkey conn1 > /etc/arr-apprise/connector.keys'
sudo install -m 0640 -o root -g arr-apprise hub.env.example /etc/arr-apprise/hub.env
sudo install -m 0640 -o root -g arr-apprise connector.toml.example /etc/arr-apprise/connector.toml
sudo sed -i "s/^ARR_APPRISE_SETUP_TOKEN=.*/ARR_APPRISE_SETUP_TOKEN=$(arr-apprise gentoken)/" /etc/arr-apprise/hub.env
sudo install -m 0644 arr-apprise-*.service /etc/systemd/system/
sudo systemctl daemon-reload
```

## 4. Configure and start the hub

Edit `/etc/arr-apprise/hub.env`:

| Variable | Meaning |
|---|---|
| `ARR_APPRISE_PUBLIC_URL` | The URL you type into the browser. Must be `https://…` unless it is a loopback address (`127.0.0.1` / `localhost`). The installer sets `https://<host-ip>:8443`. |
| `ARR_APPRISE_TLS` | Built-in HTTPS server: `internal` (default from the installer), `acme`, `files` or `off`. See §5. |
| `ARR_APPRISE_BIND` | Listen address. `0.0.0.0:8443` with built-in TLS; `127.0.0.1:8080` with `TLS=off` behind a proxy. |
| `ARR_APPRISE_TLS_NAMES` | Extra DNS names / IPs for the internal certificate (comma separated). |
| `ARR_APPRISE_HTTP_REDIRECT_BIND` | Optional plain-HTTP listener (e.g. `0.0.0.0:8080`) that only 308-redirects to the public URL. |
| `ARR_APPRISE_ACME_*` | Let's Encrypt settings (§5 B). |
| `ARR_APPRISE_TLS_CERT_FILE`, `ARR_APPRISE_TLS_KEY_FILE` | Own certificate (§5 C). |
| `ARR_APPRISE_INSECURE_COOKIES` | `1` only with `TLS=off` and a plain-http loopback URL (testing). Rejected when built-in TLS is on. |
| `ARR_APPRISE_SETUP_TOKEN` | One-time token for `/setup`. |
| `ARR_APPRISE_TRUST_FORWARDED_FOR` | `1` only with `TLS=off` behind exactly one trusted reverse proxy. Rejected when built-in TLS is on, since clients connect directly. |
| `ARR_APPRISE_OIDC_*`, `ARR_APPRISE_ALLOW_LOCAL_LOGIN` | Optional SSO (Authentik, Keycloak, …). Redirect URI: `<public url>/auth/oidc/callback`. |
| `RUST_LOG`, `ARR_APPRISE_LOG_FORMAT=json` | Logging. |

The data directory and keys are set by the unit. Do not put keys in `hub.env`.

```bash
sudo systemctl enable --now arr-apprise-hub
systemctl status arr-apprise-hub
journalctl -u arr-apprise-hub | grep fingerprint                       # internal CA SHA-256 fingerprint
curl --cacert /var/lib/arr-apprise/hub/internal-ca.pem https://<host-ip>:8443/healthz   # -> ok
```

## 5. HTTPS: the built-in server

The hub has its own HTTPS server, written in Rust (rustls with the aws-lc-rs crypto provider). You do **not** need nginx or Caddy. The server:

- uses **TLS 1.3 only** (TLS 1.2 and older are refused) with the AES-256-GCM, ChaCha20-Poly1305 and AES-128-GCM AEAD suites;
- prefers **post-quantum hybrid key exchange** (`X25519MLKEM768`), falling back to X25519 / P-256 / P-384;
- serves HTTP/2 and HTTP/1.1, refuses 0-RTT, and sends HSTS (2 years) plus the existing strict CSP and other security headers;
- enforces a 10 s handshake timeout, 15 s header timeout, 64 KiB header limit, 64 HTTP/2 streams per connection and 1024 concurrent connections (slow-loris / flood protection);
- keeps private keys **only inside the encrypted object store** (internal and ACME modes); nothing secret is written to disk in plaintext.

### A. `internal` (default): own certificate authority

On first start the hub creates a private CA and a server certificate for the public URL host plus `ARR_APPRISE_TLS_NAMES`.

- The CA is **name-constrained**: it can only ever vouch for those exact names/IPs, so importing it cannot be abused to impersonate other sites. It is regenerated automatically if you change the names.
- The server certificate (ECDSA P-256) is valid for 90 days and renewed automatically.
- The CA certificate (public) is exported to `/var/lib/arr-apprise/hub/internal-ca.pem` and shown, with its SHA-256 fingerprint, in **Settings → HTTPS certificate authority** and in the logs.

Trust it once on each device that opens the UI:

| Device | How |
|---|---|
| Linux | `sudo cp internal-ca.pem /usr/local/share/ca-certificates/arr-apprise.crt && sudo update-ca-certificates` (Debian/Ubuntu); Fedora/RHEL: `/etc/pki/ca-trust/source/anchors/` + `update-ca-trust` |
| Windows | Double-click → Install Certificate → Local Machine → *Trusted Root Certification Authorities* |
| macOS | Keychain Access → System → import → *Always Trust* |
| Firefox | Settings → Certificates → View Certificates → Authorities → Import |
| Android / iOS | Install as CA certificate (Android: Settings → Security → Encryption & credentials; iOS: install profile, then enable under *Certificate Trust Settings*) |

Compare the fingerprint shown by your OS with `journalctl -u arr-apprise-hub | grep fingerprint`. You can also skip importing and click through the browser warning once for testing, but importing is what makes it secure.

### B. `acme`: Let's Encrypt

For a real DNS name that points to this hub, with **port 443 reachable from the internet** (TLS-ALPN-01 validation runs on the HTTPS port itself; no port 80 needed):

```bash
ARR_APPRISE_TLS=acme
ARR_APPRISE_PUBLIC_URL=https://notify.example.com
ARR_APPRISE_BIND=0.0.0.0:443
ARR_APPRISE_ACME_ACCEPT_TOS=1            # you accept the Let's Encrypt subscriber agreement
ARR_APPRISE_ACME_EMAIL=you@example.com   # optional expiry notices
#ARR_APPRISE_ACME_STAGING=1              # recommended for the first try (untrusted test certs)
```

Binding port 443 needs `CAP_NET_BIND_SERVICE`. Add it with `sudo systemctl edit arr-apprise-hub`:

```ini
[Service]
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
AmbientCapabilities=CAP_NET_BIND_SERVICE
```

The first certificate is requested a few seconds after start-up; until it is issued, HTTPS handshakes fail (the setup page is not reachable yet). The ACME account key and certificates are stored encrypted, and renewal happens automatically after two thirds of the certificate lifetime (retries back off from 10 minutes to 6 hours). Watch progress with `journalctl -u arr-apprise-hub | grep -i acme`.

### C. `files`: your own certificate

```bash
ARR_APPRISE_TLS=files
ARR_APPRISE_TLS_CERT_FILE=/etc/arr-apprise/tls/fullchain.pem
ARR_APPRISE_TLS_KEY_FILE=/run/credentials/arr-apprise-hub.service/tls_key
```

Uncomment `LoadCredential=tls_key:/etc/arr-apprise/tls/privkey.pem` in the unit (or add it via `systemctl edit`), so the key stays `root:root 0600` on disk. A key file readable by group or others is refused. Both files are re-read every minute when they change, so renewals done elsewhere (certbot, step-ca, …) are picked up without a restart.

### D. Optional HTTP → HTTPS redirect

`ARR_APPRISE_HTTP_REDIRECT_BIND=0.0.0.0:8080` starts a tiny plain-HTTP listener that answers every request with a `308` to `ARR_APPRISE_PUBLIC_URL` (fixed origin, so there is no open redirect). It serves no content.

### E. Alternative: reverse proxy or SSH tunnel

If you prefer nginx/Caddy/Traefik, set `ARR_APPRISE_TLS=off`, `ARR_APPRISE_BIND=127.0.0.1:8080`, `ARR_APPRISE_PUBLIC_URL=https://notify.example.com` and `ARR_APPRISE_TRUST_FORWARDED_FOR=1`, and proxy to `127.0.0.1:8080` (see `Caddyfile.example`). For a quick test without any certificate, use `TLS=off`, `PUBLIC_URL=http://127.0.0.1:8080`, `INSECURE_COOKIES=1` and `ssh -L 8080:127.0.0.1:8080 user@server`.

## 6. First-run setup

1. Get the setup token: `sudo grep SETUP_TOKEN /etc/arr-apprise/hub.env`. If you left it unset, the hub logs one at startup: `journalctl -u arr-apprise-hub | grep -i setup`.
2. Open `<public url>/setup` and enter the token. Create the admin account (password of 12 or more characters) and the first workspace.
3. Sign in. **TOTP enrollment is mandatory** for local accounts, so scan the QR code (Aegis, 2FAS, Google Authenticator, 1Password, …).
4. The setup token stops working once an admin exists. You can delete it from `hub.env`.

## 7. Connect your *Arr apps

### 7.1 Enroll the connector

1. In the UI, go to **Connections → Add connector** and give it a name. The UI shows a TOML snippet **once**, containing `hub_url`, a single-use `enrollment_token` that is valid for 1 hour, and (in `internal` TLS mode) the hub CA as `hub_ca = """…"""`.
2. Put those values into `/etc/arr-apprise/connector.toml`:

   ```toml
   hub_url = "https://192.168.1.20:8443"
   data_dir = "/var/lib/arr-apprise/connector"
   listen = "0.0.0.0:8090"             # apps in Docker or on other hosts must reach this
   enrollment_token = "…"
   # Same machine as the hub (installer default):
   hub_ca_file = "/var/lib/arr-apprise/hub/internal-ca.pem"
   # Remote hub: paste hub_ca = """-----BEGIN CERTIFICATE-----…""" from the snippet instead.
   ```

   With `hub_ca`/`hub_ca_file` set, the connector trusts **only** that CA for the hub (public CAs are ignored), which pins the connection. Leave both out when the hub uses a Let's Encrypt or other public certificate. Set only one of the two.
3. Start the connector:

   ```bash
   sudo systemctl enable --now arr-apprise-connector
   journalctl -u arr-apprise-connector -f        # expect "enrolled" then periodic sync
   ```
4. The connector now shows as online in **Connections**. Remove the `enrollment_token` line; it has already been used.

The connector only makes **outbound** connections to the hub. Only port 8090 has to be reachable, and only from your apps.

**Optional HTTPS for the webhook listener.** Add `tls = "internal"` and `tls_names = ["<connector-ip>"]` (or `tls = "files"` with `tls_cert_file`/`tls_key_file`). The connector then serves TLS 1.3 on port 8090, using its own name-constrained CA exported to `/var/lib/arr-apprise/connector/listener-ca.pem`. Use `https://<connector-ip>:8090/hooks/…` in the apps. The .NET *Arr apps validate certificates, so either import `listener-ca.pem` on the app host/container, or set *Settings → General → Certificate Validation* to *Disabled for Local Addresses*. On a trusted LAN, plain HTTP with the per-source webhook credentials is also acceptable.

### 7.2 Add sources

Go to **Connections → Add source**, choose the app type and connector, and enter the base URL (for example `http://192.168.1.10:8989`) and the API key (used for read-only polling and health checks). The source page then shows its webhook URL, username and password, or for Apprise-style apps an ingest key.

| App | Where | Value |
|---|---|---|
| Sonarr, Radarr, Lidarr, Prowlarr, Whisparr | *Settings → Connect → + → Webhook* | URL `http://<connector-ip>:8090/hooks/<source_id>`, method POST, username/password from the hub. Click **Test**. |
| Seerr / Overseerr / Jellyseerr | *Settings → Notifications → Webhook* | Same URL. Authorization header `Basic <base64 user:pass>`; keep the default JSON payload. |
| Ombi | *Settings → Notifications → Webhook* | Base URL as above; application token = webhook password. |
| Unpackerr | `unpackerr.conf` | `[[webhook]] url = "http://USER:PASS@<connector-ip>:8090/hooks/<source_id>"` |
| Audiobookshelf, Bazarr, Shelfmark, Recyclarr | the app's Apprise setting | Apprise API URL `http://<connector-ip>:8090/notify/<ingest_key>` (or `apprise://<connector-ip>:8090/<ingest_key>`) |
| Others (polling only) | none | Base URL and API key are enough; the connector polls them. |

If the apps run in Docker on the same host, `<connector-ip>` is the host's LAN IP or the Docker bridge gateway (usually `172.17.0.1`), **not** `127.0.0.1`.

## 8. Destinations, rules, email

- **Destinations → New**: pick any of the 214 built-in services (Discord, Telegram, ntfy, Gotify, Pushover, Slack, Matrix, email, …) and fill in the form, or paste an Apprise URL. Use **Test** to send a message straight away. A quick check without any accounts is ntfy: `ntfys://ntfy.sh/<random-topic>`, then open that topic in a browser.
- **LAN targets** (a self-hosted Gotify/ntfy/Home Assistant on `192.168.x.x`) are blocked by default to prevent SSRF. Enable **Settings → Allow private targets** and list the hosts under **Approved hosts**.
- **Rules**: map *source + event types* (e.g. Sonarr `Download`, `HealthIssue`) to one or more destinations and a template. Built-in per-app templates exist; customise them under **Templates**, which offers a live preview.
- **Resend (email)**: put your Resend API key and webhook signing secret in **Settings**, verify your sending domain in Resend, and set the Resend webhook endpoint to `<public url>/webhooks/resend/<workspace_id>` (shown on the settings page) to receive delivery and bounce events.
- **Deliveries** shows every attempt, with retry and replay; **Audit** records every admin action.

## 9. Running without systemd

```bash
sudo -u arr-apprise sh -c 'umask 077; arr-apprise genkey > ~/hub.keys'   # or any 0600 file
cat > hub.env <<'EOF'
ARR_APPRISE_MASTER_KEYS_FILE=/path/to/hub.keys
ARR_APPRISE_DATA_DIR=/path/to/hub-data
ARR_APPRISE_PUBLIC_URL=https://192.168.1.20:8443
ARR_APPRISE_TLS=internal
EOF
chmod 600 hub.env
arr-apprise hub --env-file hub.env
arr-apprise connector --config connector.toml --env-file connector.env   # connector.env: ARR_APPRISE_MASTER_KEYS_FILE=…
```

Docker users can use `docker/Dockerfile` instead, with the same environment variables.

## 10. Firewall

```bash
# ufw: the hub UI (built-in HTTPS) and the connector for the apps' subnet
sudo ufw allow from 192.168.1.0/24 to any port 8443 proto tcp   # LAN-only UI; use 443/tcp for acme
sudo ufw allow from 192.168.1.0/24 to any port 8090 proto tcp
# with TLS=off behind a proxy: never expose 8080, only the proxy's 443
```

## 11. Operations

| Task | How |
|---|---|
| Logs | `journalctl -u arr-apprise-hub -u arr-apprise-connector -f` (secrets and payloads are never logged) |
| Upgrade | Copy the new binary: `sudo install -m 0755 arr-apprise-linux-$(uname -m) /usr/local/bin/arr-apprise && sudo systemctl restart arr-apprise-hub arr-apprise-connector`, or re-run `install.sh` |
| Backup | Stop the services, then archive **both** `/var/lib/arr-apprise` and `/etc/arr-apprise`. Store the keys separately from the data. |
| Restore | Put both trees back with the same owners (`arr-apprise` for `/var/lib/...`) and start the services |
| Key rotation | 1) `arr-apprise genkey hub2`; 2) put it **first** in `hub.keys` with the old key after it on the same line, comma-separated: `hub2:…,hub1:…`; 3) `systemctl stop arr-apprise-hub`; 4) `sudo ARR_APPRISE_MASTER_KEYS_FILE=/etc/arr-apprise/hub.keys arr-apprise rekey /var/lib/arr-apprise/hub`; 5) remove `hub1` from the file; 6) start the service. The connector works the same way, using the store dir `/var/lib/arr-apprise/connector/store`. |
| Revoke a connector | **Connections → Revoke**. Then enroll it again with a new token, wiping `/var/lib/arr-apprise/connector` first. |
| Uninstall | `sudo ./install.sh --uninstall` (keeps config and data); then `sudo rm -rf /etc/arr-apprise /var/lib/arr-apprise && sudo userdel arr-apprise` |

## 12. Troubleshooting

| Symptom | Cause and fix |
|---|---|
| `public URL must be https` at startup | Use the built-in HTTPS server (§5), https behind a proxy, or a loopback URL with `ARR_APPRISE_INSECURE_COOKIES=1` |
| Browser: "certificate not trusted" | Internal mode: import `internal-ca.pem` (§5 A). If you browse by a name/IP that is not in the certificate, add it to `ARR_APPRISE_TLS_NAMES` and restart. |
| `ARR_APPRISE_TLS=… requires an https:// ARR_APPRISE_PUBLIC_URL` / `must not be set with the built-in HTTPS server` | With built-in TLS, use an https public URL and remove `INSECURE_COOKIES` / `TRUST_FORWARDED_FOR` |
| `Permission denied` binding :443 | Add `CAP_NET_BIND_SERVICE` (§5 B) or use 8443 |
| ACME keeps failing | DNS must point to this host and **port 443 must be reachable from the internet**. Try `ARR_APPRISE_ACME_STAGING=1`, then check `journalctl -u arr-apprise-hub \| grep -i acme` |
| `curl: (35) … protocol version` | The client lacks TLS 1.3 (very old OpenSSL/LibreSSL); upgrade it |
| Connector: `invalid peer certificate: UnknownIssuer` | Set `hub_ca`/`hub_ca_file` to the hub's internal CA (§7.1) |
| `… is readable by group/others` | `chmod 600` the key file or env file you passed |
| `store is locked by another process` | Another hub/connector (or `rekey`) is using the same data dir; stop it |
| `unknown master key id …` | Wrong or missing key file for this data directory; restore the right `*.keys` |
| Connector: `enrollment token expired/invalid` | Tokens are single-use and last 1h; create a new one in **Connections** |
| Connector: `hub_url must be https` | Use the hub's https URL; plain http is only allowed for a hub on the same machine (loopback) |
| *Arr "Test" returns 401 | Wrong username/password; copy them again from the source page. Repeated failures give 429 for a while. |
| *Arr "Test" times out | The app can't reach `<connector-ip>:8090`. Check `listen = "0.0.0.0:8090"`, the firewall, and Docker networking. |
| Destination test: `blocked private address` | Enable *Allow private targets* and add the host to *Approved hosts* (§8) |
| Login loop over http | The browser dropped `Secure` cookies; use https (built-in server) or the SSH tunnel at `http://127.0.0.1:8080` with `TLS=off` |
| Unit fails with `status=226/NAMESPACE` or `218/CAPABILITIES` | Very old systemd or a container (LXC) host. Comment out `ProtectProc=`/`PrivateUsers=`-style lines in the unit, run `daemon-reload`, and report the issue. |

The systemd units apply strict sandboxing (`ProtectSystem=strict`, `NoNewPrivileges`, `MemoryDenyWriteExecute`, a syscall allow-list, `UMask=0077`). Check `systemd-analyze security arr-apprise-hub` for the resulting exposure score.
