# Installing NotifyWizard on Linux

NotifyWizard ships as **one static executable**, `notifywizard`. It contains the hub (web UI, rules, delivery engine), the connector (LAN agent for your *Arr apps) and the admin tools:

```
notifywizard hub                      # web UI + delivery engine
notifywizard connector --config FILE  # LAN agent that receives webhooks / polls apps
notifywizard genkey [kid]             # new master key (kid:base64)
notifywizard gentoken                 # random token (setup token etc.)
notifywizard rekey <store-dir>        # re-encrypt a store under the primary key
notifywizard doctor [--connector FILE] # read-only configuration check (v0.2.1)
notifywizard version | help
```

Any subcommand also accepts `--env-file <path>`. The file must not be group-writable or accessible by others (`0600`, or `0640` since v0.2.1), and variables already set in the environment take precedence.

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

The release archive is `notifywizard-<version>-linux-<arch>.tar.gz`. It contains the binary, `install.sh`, systemd units, config examples, this guide and `SHA256SUMS`.

```bash
# from your workstation
scp dist/notifywizard-0.3.0-linux-x86_64.tar.gz dist/SHA256SUMS user@server:/tmp/

# on the server
cd /tmp
sha256sum -c --ignore-missing SHA256SUMS        # must print: OK
tar xzf notifywizard-0.3.0-linux-x86_64.tar.gz
cd notifywizard-0.3.0-linux-x86_64
./notifywizard-linux-x86_64 version               # sanity check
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

1. Verifies the checksum (if `SHA256SUMS` is present) and installs `/usr/local/bin/notifywizard`.
2. Creates the system user `notifywizard` (no shell, no home).
3. Creates `/etc/notifywizard/` (`root:notifywizard`, mode `0750`) containing:
   - `hub.keys`, `connector.keys`: master encryption keys (`root`, `0600`). Each one is passed to its service through systemd `LoadCredential`, so the service user never reads `/etc` directly.
   - `hub.env`: hub settings, including a freshly generated `NOTIFYWIZARD_SETUP_TOKEN`. It is preset to the **built-in HTTPS server**: `https://<host>:8443` with the hub's own internal CA (§5).
   - `connector.toml`, `connector.env`: connector settings.
4. Installs `notifywizard-hub.service` and `notifywizard-connector.service` and runs `systemctl daemon-reload`. It **does not start anything**, so you can review the config first.

Data is stored in encrypted object stores under `/var/lib/notifywizard/hub` and `/var/lib/notifywizard/connector`. systemd creates these directories with mode `0700`.

> ⚠️ **Back up `/etc/notifywizard/*.keys` now.** Without the keys, the data in `/var/lib/notifywizard` cannot be decrypted, by design.

### Manual install (equivalent)

```bash
sudo install -m 0755 notifywizard-linux-$(uname -m) /usr/local/bin/notifywizard
sudo useradd --system --no-create-home --shell /usr/sbin/nologin notifywizard
sudo install -d -m 0750 -o root -g notifywizard /etc/notifywizard
sudo sh -c 'umask 077; notifywizard genkey hub1 > /etc/notifywizard/hub.keys; notifywizard genkey conn1 > /etc/notifywizard/connector.keys'
sudo install -m 0640 -o root -g notifywizard hub.env.example /etc/notifywizard/hub.env
sudo install -m 0640 -o root -g notifywizard connector.toml.example /etc/notifywizard/connector.toml
sudo sed -i "s/^NOTIFYWIZARD_SETUP_TOKEN=.*/NOTIFYWIZARD_SETUP_TOKEN=$(notifywizard gentoken)/" /etc/notifywizard/hub.env
sudo install -m 0644 notifywizard-*.service /etc/systemd/system/
sudo systemctl daemon-reload
```

## 4. Configure and start the hub

Edit `/etc/notifywizard/hub.env`:

| Variable | Meaning |
|---|---|
| `NOTIFYWIZARD_PUBLIC_URL` | The URL you type into the browser. Must be `https://…` unless it is a loopback address (`127.0.0.1` / `localhost`). The installer sets `https://<host-ip>:8443`. |
| `NOTIFYWIZARD_TLS` | Built-in HTTPS server: `internal` (default from the installer), `acme`, `files` or `off`. See §5. |
| `NOTIFYWIZARD_BIND` | Listen address. `0.0.0.0:8443` with built-in TLS; `127.0.0.1:8080` with `TLS=off` behind a proxy. |
| `NOTIFYWIZARD_TLS_NAMES` | Extra DNS names / IPs for the internal certificate (comma separated). |
| `NOTIFYWIZARD_HTTP_REDIRECT_BIND` | Optional plain-HTTP listener (e.g. `0.0.0.0:8080`) that only 308-redirects to the public URL. |
| `NOTIFYWIZARD_ACME_*` | Let's Encrypt settings (§5 B). |
| `NOTIFYWIZARD_TLS_CERT_FILE`, `NOTIFYWIZARD_TLS_KEY_FILE` | Own certificate (§5 C). |
| `NOTIFYWIZARD_INSECURE_COOKIES` | `1` only with `TLS=off` and a plain-http loopback URL (testing). Rejected when built-in TLS is on. |
| `NOTIFYWIZARD_SETUP_TOKEN` | One-time token for `/setup`. |
| `NOTIFYWIZARD_TRUST_FORWARDED_FOR` | `1` only with `TLS=off` behind exactly one trusted reverse proxy. Rejected when built-in TLS is on, since clients connect directly. |
| `NOTIFYWIZARD_OIDC_*`, `NOTIFYWIZARD_ALLOW_LOCAL_LOGIN` | Optional SSO (Authentik, Keycloak, …). Redirect URI: `<public url>/auth/oidc/callback`. |
| `RUST_LOG`, `NOTIFYWIZARD_LOG_FORMAT=json` | Logging. |

The data directory and keys are set by the unit. Do not put keys in `hub.env`.

```bash
sudo systemctl enable --now notifywizard-hub
systemctl status notifywizard-hub
journalctl -u notifywizard-hub | grep fingerprint                       # internal CA SHA-256 fingerprint
curl --cacert /var/lib/notifywizard/hub/internal-ca.pem https://<host-ip>:8443/healthz   # -> ok
```

## 5. HTTPS: the built-in server

The hub has its own HTTPS server, written in Rust (rustls with the aws-lc-rs crypto provider). You do **not** need nginx or Caddy. The server:

- uses **TLS 1.3 only** (TLS 1.2 and older are refused) with the AES-256-GCM, ChaCha20-Poly1305 and AES-128-GCM AEAD suites;
- prefers **post-quantum hybrid key exchange** (`X25519MLKEM768`), falling back to X25519 / P-256 / P-384;
- serves HTTP/2 and HTTP/1.1, refuses 0-RTT, and sends HSTS (2 years) plus the existing strict CSP and other security headers;
- enforces a 10 s handshake timeout, 15 s header timeout, 64 KiB header limit, 64 HTTP/2 streams per connection and 1024 concurrent connections (slow-loris / flood protection);
- keeps private keys **only inside the encrypted object store** (internal and ACME modes); nothing secret is written to disk in plaintext.

### A. `internal` (default): own certificate authority

On first start the hub creates a private CA and a server certificate for the public URL host plus `NOTIFYWIZARD_TLS_NAMES`.

- The CA is **name-constrained**: it can only ever vouch for those exact names/IPs, so importing it cannot be abused to impersonate other sites. It is regenerated automatically if you change the names.
- The server certificate (ECDSA P-256) is valid for 90 days and renewed automatically.
- The CA certificate (public) is exported to `/var/lib/notifywizard/hub/internal-ca.pem` and shown, with its SHA-256 fingerprint, in **Settings → HTTPS certificate authority** and in the logs.

Trust it once on each device that opens the UI:

| Device | How |
|---|---|
| Linux | `sudo cp internal-ca.pem /usr/local/share/ca-certificates/notifywizard.crt && sudo update-ca-certificates` (Debian/Ubuntu); Fedora/RHEL: `/etc/pki/ca-trust/source/anchors/` + `update-ca-trust` |
| Windows | Double-click → Install Certificate → Local Machine → *Trusted Root Certification Authorities* |
| macOS | Keychain Access → System → import → *Always Trust* |
| Firefox | Settings → Certificates → View Certificates → Authorities → Import |
| Android / iOS | Install as CA certificate (Android: Settings → Security → Encryption & credentials; iOS: install profile, then enable under *Certificate Trust Settings*) |

Compare the fingerprint shown by your OS with `journalctl -u notifywizard-hub | grep fingerprint`. You can also skip importing and click through the browser warning once for testing, but importing is what makes it secure.

### B. `acme`: Let's Encrypt

For a real DNS name that points to this hub, with **port 443 reachable from the internet** (TLS-ALPN-01 validation runs on the HTTPS port itself; no port 80 needed):

```bash
NOTIFYWIZARD_TLS=acme
NOTIFYWIZARD_PUBLIC_URL=https://notify.example.com
NOTIFYWIZARD_BIND=0.0.0.0:443
NOTIFYWIZARD_ACME_ACCEPT_TOS=1            # you accept the Let's Encrypt subscriber agreement
NOTIFYWIZARD_ACME_EMAIL=you@example.com   # optional expiry notices
#NOTIFYWIZARD_ACME_STAGING=1              # recommended for the first try (untrusted test certs)
```

Binding port 443 needs `CAP_NET_BIND_SERVICE`. Add it with `sudo systemctl edit notifywizard-hub`:

```ini
[Service]
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
AmbientCapabilities=CAP_NET_BIND_SERVICE
```

The first certificate is requested a few seconds after start-up; until it is issued, HTTPS handshakes fail (the setup page is not reachable yet). The ACME account key and certificates are stored encrypted, and renewal happens automatically after two thirds of the certificate lifetime (retries back off from 10 minutes to 6 hours). Watch progress with `journalctl -u notifywizard-hub | grep -i acme`.

### C. `files`: your own certificate

```bash
NOTIFYWIZARD_TLS=files
NOTIFYWIZARD_TLS_CERT_FILE=/etc/notifywizard/tls/fullchain.pem
NOTIFYWIZARD_TLS_KEY_FILE=/run/credentials/notifywizard-hub.service/tls_key
```

Uncomment `LoadCredential=tls_key:/etc/notifywizard/tls/privkey.pem` in the unit (or add it via `systemctl edit`), so the key stays `root:root 0600` on disk. A key file readable by group or others is refused. Both files are re-read every minute when they change, so renewals done elsewhere (certbot, step-ca, …) are picked up without a restart.

### D. Optional HTTP → HTTPS redirect

`NOTIFYWIZARD_HTTP_REDIRECT_BIND=0.0.0.0:8080` starts a tiny plain-HTTP listener that answers every request with a `308` to `NOTIFYWIZARD_PUBLIC_URL` (fixed origin, so there is no open redirect). It serves no content.

### E. Alternative: reverse proxy or SSH tunnel

If you prefer nginx/Caddy/Traefik, set `NOTIFYWIZARD_TLS=off`, `NOTIFYWIZARD_BIND=127.0.0.1:8080`, `NOTIFYWIZARD_PUBLIC_URL=https://notify.example.com` and `NOTIFYWIZARD_TRUST_FORWARDED_FOR=1`, and proxy to `127.0.0.1:8080` (see `Caddyfile.example`). For a quick test without any certificate, use `TLS=off`, `PUBLIC_URL=http://127.0.0.1:8080`, `INSECURE_COOKIES=1` and `ssh -L 8080:127.0.0.1:8080 user@server`.

## 6. First-run setup

1. Get the setup token: `sudo grep SETUP_TOKEN /etc/notifywizard/hub.env`. If you left it unset, the hub logs one at startup: `journalctl -u notifywizard-hub | grep -i setup`.
2. Open `<public url>/setup` and enter the token. Create the admin account (password of 12 or more characters) and the first workspace.
3. Sign in. **TOTP enrollment is mandatory** for local accounts, so scan the QR code (Aegis, 2FAS, Google Authenticator, 1Password, …).
4. The setup token stops working once an admin exists. You can delete it from `hub.env`.

## 7. Connect your *Arr apps

### 7.1 Enroll the connector

1. In the UI, go to **Connections → Add connector** and give it a name. The UI shows a TOML snippet **once**, containing `hub_url`, a single-use `enrollment_token` that is valid for 1 hour, and (in `internal` TLS mode) the hub CA as `hub_ca = """…"""`.
2. Put those values into `/etc/notifywizard/connector.toml`:

   ```toml
   hub_url = "https://192.168.1.20:8443"
   data_dir = "/var/lib/notifywizard/connector"
   listen = "0.0.0.0:8090"             # apps in Docker or on other hosts must reach this
   enrollment_token = "…"
   # Same machine as the hub (installer default):
   hub_ca_file = "/var/lib/notifywizard/hub/internal-ca.pem"
   # Remote hub: paste hub_ca = """-----BEGIN CERTIFICATE-----…""" from the snippet instead.
   ```

   With `hub_ca`/`hub_ca_file` set, the connector trusts **only** that CA for the hub (public CAs are ignored), which pins the connection. Leave both out when the hub uses a Let's Encrypt or other public certificate. Set only one of the two.
3. Start the connector:

   ```bash
   sudo systemctl enable --now notifywizard-connector
   journalctl -u notifywizard-connector -f        # expect "enrolled" then periodic sync
   ```
4. The connector now shows as online in **Connections**. Remove the `enrollment_token` line; it has already been used.

The connector only makes **outbound** connections to the hub. Only port 8090 has to be reachable, and only from your apps.

**Optional HTTPS for the webhook listener.** Add `tls = "internal"` and `tls_names = ["<connector-ip>"]` (or `tls = "files"` with `tls_cert_file`/`tls_key_file`). The connector then serves TLS 1.3 on port 8090, using its own name-constrained CA exported to `/var/lib/notifywizard/connector/listener-ca.pem`. Use `https://<connector-ip>:8090/hooks/…` in the apps. The .NET *Arr apps validate certificates, so either import `listener-ca.pem` on the app host/container, or set *Settings → General → Certificate Validation* to *Disabled for Local Addresses*. On a trusted LAN, plain HTTP with the per-source webhook credentials is also acceptable.

### 7.2 Add sources

Go to **Connections → Add source**, choose the app type and connector, and enter the base URL (for example `http://192.168.1.10:8989`) and the API key (used for read-only polling and health checks). The source page then shows its webhook URL, username and password, or for Apprise-style apps an ingest key.

| App | Where | Value |
|---|---|---|
| Sonarr, Radarr, Lidarr, Prowlarr, Whisparr | *Settings → Connect → + → Webhook* | URL `http://<connector-ip>:8090/hooks/<source_id>`, method POST, username/password from the hub. Click **Test**. |
| Seerr / Overseerr / Jellyseerr | *Settings → Notifications → Webhook* | Same URL. Authorization header `Basic <base64 user:pass>`; keep the default JSON payload. |
| Ombi | *Settings → Notifications → Webhook* | Base URL as above; application token = webhook password. |
| Unpackerr | `unpackerr.conf` | `[[webhook]] url = "http://USER:PASS@<connector-ip>:8090/hooks/<source_id>"` |
| Audiobookshelf, Bazarr, Shelfmark, Recyclarr | the app's Apprise setting | Apprise API URL `http://<connector-ip>:8090/notify/<ingest_key>` (or `apprise://<connector-ip>:8090/<ingest_key>`, `json://<connector-ip>:8090/notify/<ingest_key>`) |
| ntfy-capable apps and scripts | the app's ntfy setting | Server `http://<connector-ip>:8090` (or `…:8090/ntfy`), any topic, access token = ingest key. From Apprise: `ntfy://<ingest_key>@<connector-ip>:8090/<topic>?auth=token` |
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
sudo -u notifywizard sh -c 'umask 077; notifywizard genkey > ~/hub.keys'   # or any 0600 file
cat > hub.env <<'EOF'
NOTIFYWIZARD_MASTER_KEYS_FILE=/path/to/hub.keys
NOTIFYWIZARD_DATA_DIR=/path/to/hub-data
NOTIFYWIZARD_PUBLIC_URL=https://192.168.1.20:8443
NOTIFYWIZARD_TLS=internal
EOF
chmod 600 hub.env
notifywizard hub --env-file hub.env
notifywizard connector --config connector.toml --env-file connector.env   # connector.env: NOTIFYWIZARD_MASTER_KEYS_FILE=…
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
| Logs | `journalctl -u notifywizard-hub -u notifywizard-connector -f` (secrets and payloads are never logged) |
| Upgrade | Copy the new binary: `sudo install -m 0755 notifywizard-linux-$(uname -m) /usr/local/bin/notifywizard && sudo systemctl restart notifywizard-hub notifywizard-connector`, or re-run `install.sh` |
| Backup | Stop the services, then archive **both** `/var/lib/notifywizard` and `/etc/notifywizard`. Store the keys separately from the data. |
| Restore | Put both trees back with the same owners (`notifywizard` for `/var/lib/...`) and start the services |
| Key rotation | 1) `notifywizard genkey hub2`; 2) put it **first** in `hub.keys` with the old key after it on the same line, comma-separated: `hub2:…,hub1:…`; 3) `systemctl stop notifywizard-hub`; 4) `sudo NOTIFYWIZARD_MASTER_KEYS_FILE=/etc/notifywizard/hub.keys notifywizard rekey /var/lib/notifywizard/hub`; 5) remove `hub1` from the file; 6) start the service. The connector works the same way, using the store dir `/var/lib/notifywizard/connector/store`. |
| Revoke a connector | **Connections → Revoke**. Then enroll it again with a new token, wiping `/var/lib/notifywizard/connector` first. |
| Uninstall | `sudo ./install.sh --uninstall` (keeps config and data); then `sudo rm -rf /etc/notifywizard /var/lib/notifywizard && sudo userdel notifywizard` |

### Upgrading to 0.3.0

1. Download and verify the 0.3.0 tarball (§2) and replace the binary on **every** host, or re-run `sudo ./install.sh` from the new tarball, as for 0.2.0 below.
2. Restart both roles: `sudo systemctl restart notifywizard-hub notifywizard-connector`.

- **No data migration**, and **no new environment variables or `connector.toml` keys**. New settings and fields (health notifications, recipient lists, a Resend destination's recipients mode, a newsletter's segment/topic) get defaults. Newsletters saved with `audience_id` keep working.
- **Upgrade the hub and every connector.** App discovery (version, tags, profiles, genres…), the new app health checks, and source/app health notifications run on the connector. Older connectors still work with a 0.3.0 hub, without these features.
- **Health notifications are off** until you enable them in *Settings → Health notifications*. Existing catch-all rules don't receive them.
- For the Resend pickers, the `/resend` page and **Register webhook**, use a full-access Resend API key and an `https` `NOTIFYWIZARD_PUBLIC_URL`. Sending-only keys keep working with manual entry.

### Upgrading to 0.2.1

1. Download and verify the 0.2.1 tarball (§2) and replace the binary on **every** host, or re-run `sudo ./install.sh` from the new tarball, exactly as for 0.2.0 below.
2. Restart both roles: `sudo systemctl restart notifywizard-hub notifywizard-connector`.
3. Check the configuration with the new read-only `doctor` command:

   ```bash
   sudo NOTIFYWIZARD_MASTER_KEYS_FILE=/etc/notifywizard/hub.keys notifywizard doctor --env-file /etc/notifywizard/hub.env
   sudo NOTIFYWIZARD_MASTER_KEYS_FILE=/etc/notifywizard/connector.keys notifywizard doctor --connector /etc/notifywizard/connector.toml
   ```

- **No data migration**, and **no new environment variables or `connector.toml` keys**. The optional webhook HMAC secret and the ingest counters get defaults when an existing store is read.
- **Upgrade the hub and every connector.** The new routes (Apprise API v2 `POST /notify` and ntfy at `/` and `/<topic>`), HMAC checks and ingest diagnostics run on the connector. They use the existing port 8090. An older connector does not check webhook signatures.
- `--env-file` now also accepts `0640` files (`root:notifywizard`, as `install.sh` creates them). Files that are group-writable or accessible by others are still refused.
- If an app was set up with `apprise://…?version=1` as a workaround, you can drop `?version=1` now.

### Upgrading to 0.2.0

1. Download and verify the 0.2.0 tarball (§2), then replace the binary on **every** host: `sudo install -m 0755 notifywizard-linux-$(uname -m) /usr/local/bin/notifywizard`, or re-run `sudo ./install.sh` from the new tarball (with `--hub` / `--connector` as in the original install). It never overwrites keys or configs.
2. Restart both roles: `sudo systemctl restart notifywizard-hub notifywizard-connector`.
3. Check `notifywizard version` and the logs.

- **No data migration.** The 0.2.0 fields (rule order, keywords, quiet hours, throttle, app login, ntfy ingest, newsletter jobs) are optional and get defaults when an existing store is read. Existing rules get order `0`, so they keep their name-based order.
- **No new environment variables or `connector.toml` keys.** The ntfy-compatible ingest (`/ntfy/<topic>`) uses the existing connector listener (port 8090), so no new firewall rule is needed.
- **Upgrade the hub and every connector together.** Newsletters, health checks, the new apps and the ntfy ingest are all handled by the connector. An old connector doesn't collect newsletter data, so newsletter runs only get data from upgraded connectors.
- Browsers fetch the new stylesheet automatically (`/static/app.css?v=0.2.0`), so you don't need a hard refresh.

## 12. Troubleshooting

| Symptom | Cause and fix |
|---|---|
| `public URL must be https` at startup | Use the built-in HTTPS server (§5), https behind a proxy, or a loopback URL with `NOTIFYWIZARD_INSECURE_COOKIES=1` |
| Browser: "certificate not trusted" | Internal mode: import `internal-ca.pem` (§5 A). If you browse by a name/IP that is not in the certificate, add it to `NOTIFYWIZARD_TLS_NAMES` and restart. |
| `NOTIFYWIZARD_TLS=… requires an https:// NOTIFYWIZARD_PUBLIC_URL` / `must not be set with the built-in HTTPS server` | With built-in TLS, use an https public URL and remove `INSECURE_COOKIES` / `TRUST_FORWARDED_FOR` |
| `Permission denied` binding :443 | Add `CAP_NET_BIND_SERVICE` (§5 B) or use 8443 |
| ACME keeps failing | DNS must point to this host and **port 443 must be reachable from the internet**. Try `NOTIFYWIZARD_ACME_STAGING=1`, then check `journalctl -u notifywizard-hub \| grep -i acme` |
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

The systemd units apply strict sandboxing (`ProtectSystem=strict`, `NoNewPrivileges`, `MemoryDenyWriteExecute`, a syscall allow-list, `UMask=0077`). Check `systemd-analyze security notifywizard-hub` for the resulting exposure score.
