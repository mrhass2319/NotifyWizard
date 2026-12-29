# Configuration

The **hub** is configured entirely through environment variables. The **connector** reads a TOML file plus a few environment variables. Both accept `--env-file <path>` to load `KEY=VALUE` lines from a file.

> [!NOTE]
> `--env-file` files must not be group-writable or accessible by others: `0600`, or `0640` (group-read) since v0.2.1. Check a configuration with [`notifywizard doctor`](Operations#doctor). Variables already present in the process environment take precedence over the file.

Boolean variables accept `1`/`true`/`yes`/`on` and `0`/`false`/`no`/`off` (case-insensitive).

> [!NOTE]
> **v0.2.0**, **v0.2.1** and **v0.3.0** add no environment variables and no `connector.toml` keys. In v0.2.1, the webhook HMAC secret and the qBittorrent API key are per-source settings in the UI, like the other app secrets. Newsletters, the URL builder, health checks and the ntfy ingest need no extra configuration. Their settings live in the UI and are stored in the encrypted store, and new source settings (app login, ntfy ingest, newsletter jobs) reach the connector through its normal sync.

## Hub environment variables

### Core

| Variable | Default | Description |
|---|---|---|
| `NOTIFYWIZARD_PUBLIC_URL` | **required** | External origin users open in the browser, e.g. `https://hub.example.com`. Must be `https://` unless the host is loopback (`localhost`, `127.0.0.0/8`, `::1`). Must be a bare origin: no path, query, fragment or credentials. Used for Origin/CSRF checks, links, the OIDC redirect and HSTS. |
| `NOTIFYWIZARD_MASTER_KEYS` | one of the two is **required** | Object-store master keys: `kid:base64(32 bytes)[,kid:...]`. The **first** key encrypts new writes; the others remain readable for rotation. Generate with `notifywizard genkey [kid]`. |
| `NOTIFYWIZARD_MASTER_KEYS_FILE` | | Path to a file with the same content. Must not be group/other-readable (files in systemd's `$CREDENTIALS_DIRECTORY` may be group-readable). Used when `NOTIFYWIZARD_MASTER_KEYS` is unset or empty. |
| `NOTIFYWIZARD_DATA_DIR` | `./data` | Encrypted object store directory: the entire database. The systemd unit sets `/var/lib/notifywizard/hub`; the Docker image sets `/data`. |
| `NOTIFYWIZARD_BIND` | `127.0.0.1:8080`, or `0.0.0.0:8443` when TLS is enabled | Listen address (`host:port`). |
| `NOTIFYWIZARD_SETUP_TOKEN` | generated and logged once | Token required by `/setup` while no users exist. At least 16 characters. Generate with `notifywizard gentoken`. Stops working once an admin exists. |
| `RUST_LOG` | `info` | Log filter, e.g. `info`, `debug`, `hub=debug`. |

### Built-in HTTPS

See [HTTPS and TLS](HTTPS-and-TLS) for guidance.

| Variable | Default | Description |
|---|---|---|
| `NOTIFYWIZARD_TLS` | `off` | `internal`, `acme`, `files` or `off`. Any mode other than `off` requires an `https://` public URL and rejects `NOTIFYWIZARD_INSECURE_COOKIES` and `NOTIFYWIZARD_TRUST_FORWARDED_FOR`. |
| `NOTIFYWIZARD_TLS_NAMES` | unset | `internal` mode: extra DNS names / IPs (comma-separated) for the certificate. The public URL host is always included. Wildcards are not supported. |
| `NOTIFYWIZARD_TLS_CERT_FILE` | unset | `files` mode (required): PEM certificate chain. |
| `NOTIFYWIZARD_TLS_KEY_FILE` | unset | `files` mode (required): PEM private key. Must not be group/other-readable. |
| `NOTIFYWIZARD_ACME_ACCEPT_TOS` | unset | `acme` mode (required): set to `1` to accept the CA's terms of service. |
| `NOTIFYWIZARD_ACME_EMAIL` | unset | `acme` mode: contact address for the ACME account. |
| `NOTIFYWIZARD_ACME_DOMAINS` | public URL host | `acme` mode: comma-separated DNS names. Must be fully-qualified DNS names, not IPs. |
| `NOTIFYWIZARD_ACME_STAGING` | `false` | `acme` mode: use the Let's Encrypt staging directory (untrusted test certificates). |
| `NOTIFYWIZARD_ACME_DIRECTORY` | Let's Encrypt production (or staging) | `acme` mode: custom ACME directory URL. Must be `https://`. |
| `NOTIFYWIZARD_HTTP_REDIRECT_BIND` | unset | Optional plain-HTTP listener (`host:port`) that only answers `308` redirects to the public URL. Only used with built-in TLS. |

### Authentication

| Variable | Default | Description |
|---|---|---|
| `NOTIFYWIZARD_OIDC_ISSUER` | unset | OIDC issuer URL. Set together with `NOTIFYWIZARD_OIDC_CLIENT_ID` (both or neither) to enable "Sign in with SSO". |
| `NOTIFYWIZARD_OIDC_CLIENT_ID` | unset | OIDC client ID. |
| `NOTIFYWIZARD_OIDC_CLIENT_SECRET` | unset | OIDC client secret (optional for public clients). |
| `NOTIFYWIZARD_ALLOW_LOCAL_LOGIN` | `true` | Password + TOTP login. Can only be set to `false` when OIDC is configured. |

OIDC redirect URI to register at your IdP: `<public url>/auth/oidc/callback`.

### Development and reverse proxy

| Variable | Default | Description |
|---|---|---|
| `NOTIFYWIZARD_INSECURE_COOKIES` | `false` | Drops `Secure` and the `__Host-` cookie prefix. **Required** when the public URL is plain `http://` (loopback only). Rejected with built-in TLS. |
| `NOTIFYWIZARD_TRUST_FORWARDED_FOR` | `false` | Use the right-most (proxy-appended) `X-Forwarded-For` entry as the client IP for rate limiting. Only behind **exactly one** trusted reverse proxy. Rejected with built-in TLS. |

### Startup validation

The hub refuses to start when:

| Condition | Error |
|---|---|
| `NOTIFYWIZARD_PUBLIC_URL` missing | `NOTIFYWIZARD_PUBLIC_URL is required` |
| Plain `http://` public URL on a non-loopback host | `... must use https (http is only allowed for loopback)` |
| `http://` loopback URL without `INSECURE_COOKIES=1` | `an http public URL requires NOTIFYWIZARD_INSECURE_COOKIES=1` |
| TLS enabled with an `http://` public URL | `NOTIFYWIZARD_TLS=… requires an https:// NOTIFYWIZARD_PUBLIC_URL` |
| TLS enabled with `INSECURE_COOKIES` or `TRUST_FORWARDED_FOR` | `… must not be set …` |
| `acme` without `ACME_ACCEPT_TOS` | `NOTIFYWIZARD_TLS=acme requires NOTIFYWIZARD_ACME_ACCEPT_TOS=1` |
| `files` without cert or key path | `NOTIFYWIZARD_TLS=files requires …` |
| Setup token shorter than 16 chars | `… must be at least 16 characters` |
| Only one of `OIDC_ISSUER` / `OIDC_CLIENT_ID` | `set both … (or neither)` |
| `ALLOW_LOCAL_LOGIN=false` without OIDC | `… requires OIDC to be configured` |

### Example `/etc/notifywizard/hub.env`

```ini
NOTIFYWIZARD_PUBLIC_URL=https://192.168.1.20:8443
NOTIFYWIZARD_TLS=internal
NOTIFYWIZARD_BIND=0.0.0.0:8443
#NOTIFYWIZARD_TLS_NAMES=notifywizard.lan,10.0.0.5
#NOTIFYWIZARD_HTTP_REDIRECT_BIND=0.0.0.0:8080
NOTIFYWIZARD_SETUP_TOKEN=<output of notifywizard gentoken>
#NOTIFYWIZARD_OIDC_ISSUER=https://auth.example.com/application/o/notifywizard/
#NOTIFYWIZARD_OIDC_CLIENT_ID=
#NOTIFYWIZARD_OIDC_CLIENT_SECRET=
RUST_LOG=info
```

> [!IMPORTANT]
> Do not put master keys in `hub.env`. Under systemd they come from `/etc/notifywizard/hub.keys` via `LoadCredential`, and the unit sets `NOTIFYWIZARD_MASTER_KEYS_FILE` and `NOTIFYWIZARD_DATA_DIR` for you.

## Connector configuration

The connector reads a TOML file given by `--config <path>` (or `--config=<path>`), falling back to `NOTIFYWIZARD_CONNECTOR_CONFIG`. Unknown keys are rejected.

### TOML keys

| Key | Type | Default | Description |
|---|---|---|---|
| `hub_url` | URL | **required** | Hub base URL. Must be `https://`; plain `http://` only for loopback hosts. No credentials, query or fragment. |
| `data_dir` | path | **required** | Connector state directory. The encrypted store lives in `<data_dir>/store`. |
| `listen` | `host:port` | `127.0.0.1:8090` | Webhook / ingest listener. Use `0.0.0.0:8090` when apps run on other hosts or in containers. |
| `enrollment_token` | string | unset | One-time token from **Connections → Add connector**. Valid for 1 hour, single use. Remove after the first successful start. |
| `public_base_url` | URL | unset | How apps reach the connector (`http`/`https`). Used only for log hints. |
| `hub_ca` | PEM string | unset | CA certificate to trust for the hub (inline, e.g. `"""-----BEGIN CERTIFICATE-----…"""`). When set, **only** this CA is trusted; public roots are ignored. |
| `hub_ca_file` | path | unset | Same as `hub_ca`, from a file. Set at most one of `hub_ca` / `hub_ca_file`. |
| `tls` | `"off"` \| `"internal"` \| `"files"` | `"off"` | Serve the listener over HTTPS (TLS 1.3 only, `X25519MLKEM768` preferred). |
| `tls_names` | array of strings | `[]` | **Required** for `tls = "internal"`: DNS names / IPs apps use to reach the connector. |
| `tls_cert_file` | path | unset | **Required** for `tls = "files"`: PEM certificate chain (hot-reloaded). |
| `tls_key_file` | path | unset | **Required** for `tls = "files"`: PEM key; must not be group/other-readable. |

### Connector environment variables

| Variable | Description |
|---|---|
| `NOTIFYWIZARD_CONNECTOR_CONFIG` | Config path when `--config` is not given. |
| `NOTIFYWIZARD_MASTER_KEYS` / `NOTIFYWIZARD_MASTER_KEYS_FILE` | Master keys for the connector's local store. Use a **different** key than the hub in production. |
| `RUST_LOG` | Log filter (default `info`). |
| `NOTIFYWIZARD_LOG_FORMAT` | Set to `json` for JSON log lines. |

### Example `/etc/notifywizard/connector.toml`

```toml
hub_url = "https://192.168.1.20:8443"
data_dir = "/var/lib/notifywizard/connector"
listen = "0.0.0.0:8090"
enrollment_token = "PASTE_FROM_HUB"

# Same host as the hub (installer default). For a remote hub, paste
# hub_ca = """-----BEGIN CERTIFICATE-----…""" from the enrollment snippet instead.
hub_ca_file = "/var/lib/notifywizard/hub/internal-ca.pem"

# Optional HTTPS for the webhook listener:
#tls = "internal"
#tls_names = ["192.168.1.20"]

# public_base_url = "http://192.168.1.20:8090"
```

Sources (URLs, API keys, webhook credentials) are **not** configured here. They are managed in the hub and fetched by the connector every 30 seconds. See [Connecting Apps](Connecting-Apps).

## Workspace settings (UI)

Some settings live in the encrypted store and are edited under **Settings** by a workspace admin:

![Settings page with brand, send quota, Resend email, self-hosted targets and the HTTPS certificate authority](images/15-settings.png)

| Setting | Default | Notes |
|---|---|---|
| Brand | `NotifyWizard` | Name shown in the email layout header |
| Resend API key / webhook secret | unset | Write-only. A full-access key enables pickers and **Register webhook**; a sending-only key works with manual entry. See [Resend](Resend) |
| Health notifications *(v0.3.0)* | off (categories: connector offline, source unreachable) | Categories and destinations; manages the rule "Health notifications". See [Health Notifications](Health-Notifications) |
| Allow private targets | off | Permits LAN destinations, see [Destinations](Destinations#private-network-targets-and-ssrf-protection) |
| Approved hosts | empty | Up to 100 entries (`host`, `host:port`, `[v6]:port`) |
| Send quota per hour | `500` | 1 – 100,000 sends per workspace per hour; excess deliveries are deferred |
