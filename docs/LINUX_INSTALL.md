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
```

The script is idempotent: re-running it upgrades the binary and **never overwrites** keys or configs. It does the following:

1. Verifies the checksum (if `SHA256SUMS` is present) and installs `/usr/local/bin/arr-apprise`.
2. Creates the system user `arr-apprise` (no shell, no home).
3. Creates `/etc/arr-apprise/` (`root:arr-apprise`, mode `0750`) containing:
   - `hub.keys`, `connector.keys`: master encryption keys (`root`, `0600`). Each one is passed to its service through systemd `LoadCredential`, so the service user never reads `/etc` directly.
   - `hub.env`: hub settings, including a freshly generated `ARR_APPRISE_SETUP_TOKEN`.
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
| `ARR_APPRISE_PUBLIC_URL` | The URL you type into the browser. Must be `https://…` unless it is a loopback address (`127.0.0.1` / `localhost`). |
| `ARR_APPRISE_BIND` | Listen address. Keep it at `127.0.0.1:8080` and put a reverse proxy in front (§5). |
| `ARR_APPRISE_INSECURE_COOKIES` | `1` only with a plain-http loopback URL (testing). Remove it when using https. |
| `ARR_APPRISE_SETUP_TOKEN` | One-time token for `/setup`. |
| `ARR_APPRISE_TRUST_FORWARDED_FOR` | `1` only behind exactly one trusted reverse proxy. |
| `ARR_APPRISE_OIDC_*`, `ARR_APPRISE_ALLOW_LOCAL_LOGIN` | Optional SSO (Authentik, Keycloak, …). Redirect URI: `<public url>/auth/oidc/callback`. |
| `RUST_LOG`, `ARR_APPRISE_LOG_FORMAT=json` | Logging. |

The data directory and keys are set by the unit. Do not put keys in `hub.env`.

```bash
sudo systemctl enable --now arr-apprise-hub
systemctl status arr-apprise-hub
curl -s http://127.0.0.1:8080/healthz          # -> ok
```

## 5. Reach the web UI

The hub deliberately refuses a plain-http public URL that is not loopback. Pick one of these options.

**A. SSH tunnel (quickest for testing, no changes needed):**

```bash
ssh -L 8080:127.0.0.1:8080 user@server
# then browse http://127.0.0.1:8080 on your workstation
```

**B. Caddy with automatic HTTPS (LAN or internet).** See `Caddyfile.example`:

```caddyfile
notify.example.com {            # real domain -> Let's Encrypt certificate
    reverse_proxy 127.0.0.1:8080
}
# LAN only, self-signed by Caddy's internal CA:
# https://arr-apprise.lan { tls internal
#     reverse_proxy 127.0.0.1:8080 }
```

Then set `ARR_APPRISE_PUBLIC_URL=https://notify.example.com` and `ARR_APPRISE_TRUST_FORWARDED_FOR=1`, remove `ARR_APPRISE_INSECURE_COOKIES`, and run `sudo systemctl restart arr-apprise-hub`.

**C. nginx:**

```nginx
server {
    listen 443 ssl http2;
    server_name notify.example.com;
    ssl_certificate     /etc/letsencrypt/live/notify.example.com/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/notify.example.com/privkey.pem;
    location / {
        proxy_pass http://127.0.0.1:8080;
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto https;
    }
}
```

## 6. First-run setup

1. Get the setup token: `sudo grep SETUP_TOKEN /etc/arr-apprise/hub.env`. If you left it unset, the hub logs one at startup: `journalctl -u arr-apprise-hub | grep -i setup`.
2. Open `<public url>/setup` and enter the token. Create the admin account (password of 12 or more characters) and the first workspace.
3. Sign in. **TOTP enrollment is mandatory** for local accounts, so scan the QR code (Aegis, 2FAS, Google Authenticator, 1Password, …).
4. The setup token stops working once an admin exists. You can delete it from `hub.env`.

## 7. Connect your *Arr apps

### 7.1 Enroll the connector

1. In the UI, go to **Connections → Add connector** and give it a name. The UI shows a TOML snippet **once**, containing `hub_url` and a single-use `enrollment_token` that is valid for 1 hour.
2. Put those two values into `/etc/arr-apprise/connector.toml`:

   ```toml
   hub_url = "http://127.0.0.1:8080"   # same box; use https://notify.example.com when remote
   data_dir = "/var/lib/arr-apprise/connector"
   listen = "0.0.0.0:8090"             # apps in Docker or on other hosts must reach this
   enrollment_token = "…"
   ```
3. Start the connector:

   ```bash
   sudo systemctl enable --now arr-apprise-connector
   journalctl -u arr-apprise-connector -f        # expect "enrolled" then periodic sync
   ```
4. The connector now shows as online in **Connections**. Remove the `enrollment_token` line; it has already been used.

The connector only makes **outbound** connections to the hub. Only port 8090 has to be reachable, and only from your apps.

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
ARR_APPRISE_PUBLIC_URL=http://127.0.0.1:8080
ARR_APPRISE_BIND=127.0.0.1:8080
ARR_APPRISE_INSECURE_COOKIES=1
EOF
chmod 600 hub.env
arr-apprise hub --env-file hub.env
arr-apprise connector --config connector.toml --env-file connector.env   # connector.env: ARR_APPRISE_MASTER_KEYS_FILE=…
```

Docker users can use `docker/Dockerfile` instead, with the same environment variables.

## 10. Firewall

```bash
# ufw: allow the apps' subnet to reach the connector; never expose 8080 directly
sudo ufw allow from 192.168.1.0/24 to any port 8090 proto tcp
sudo ufw allow 443/tcp          # only if a reverse proxy serves the UI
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
| `public URL must be https` at startup | Use https behind a proxy, or a loopback URL with `ARR_APPRISE_INSECURE_COOKIES=1` (§5) |
| `… is readable by group/others` | `chmod 600` the key file or env file you passed |
| `store is locked by another process` | Another hub/connector (or `rekey`) is using the same data dir; stop it |
| `unknown master key id …` | Wrong or missing key file for this data directory; restore the right `*.keys` |
| Connector: `enrollment token expired/invalid` | Tokens are single-use and last 1h; create a new one in **Connections** |
| Connector: `hub_url must be https` | Use the proxy's https URL; plain http is only allowed for a hub on the same machine (loopback) |
| *Arr "Test" returns 401 | Wrong username/password; copy them again from the source page. Repeated failures give 429 for a while. |
| *Arr "Test" times out | The app can't reach `<connector-ip>:8090`. Check `listen = "0.0.0.0:8090"`, the firewall, and Docker networking. |
| Destination test: `blocked private address` | Enable *Allow private targets* and add the host to *Approved hosts* (§8) |
| Login loop over http | The browser dropped `Secure` cookies; use https or the SSH tunnel at `http://127.0.0.1:8080` |
| Unit fails with `status=226/NAMESPACE` or `218/CAPABILITIES` | Very old systemd or a container (LXC) host. Comment out `ProtectProc=`/`PrivateUsers=`-style lines in the unit, run `daemon-reload`, and report the issue. |

The systemd units apply strict sandboxing (`ProtectSystem=strict`, `NoNewPrivileges`, `MemoryDenyWriteExecute`, a syscall allow-list, `UMask=0077`). Check `systemd-analyze security arr-apprise-hub` for the resulting exposure score.
