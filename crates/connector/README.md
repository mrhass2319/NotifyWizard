# notifywizard-connector

A LAN-side agent. It receives webhooks and Apprise notifications from your local apps, polls their APIs read-only, and forwards normalized events to the NotifyWizard hub. It only connects **outbound** to the hub. Nothing on the hub side needs to reach your network.

## Configuration

Pass the config path with `--config <path>` or the `NOTIFYWIZARD_CONNECTOR_CONFIG` environment variable.

```toml
# Hub URL. Must use https (plain http is accepted only for localhost/loopback during development).
hub_url = "https://notify.example.org"
# Where the encrypted local store lives (identity, poll state, outbox).
data_dir = "/var/lib/notifywizard/connector"
# Address local apps send webhooks to. Defaults to 127.0.0.1:8090.
listen = "0.0.0.0:8090"
# One-time token from the hub UI. You can remove it after the first successful start.
enrollment_token = "paste-token-here"
# Optional. Tells the connector how your apps reach it; used only in log hints.
public_base_url = "http://192.168.1.20:8090"
```

TLS options:

| Key | Purpose |
|---|---|
| `hub_ca` / `hub_ca_file` | PEM CA (inline or file) for the hub, e.g. the hub's internal CA (included in the enrollment snippet). When set, **only** this CA is trusted for hub connections; public roots are ignored. Set at most one. |
| `tls` | `"off"` (default), `"internal"` or `"files"`: serve the webhook/ingest listener over HTTPS (TLS 1.3 only, X25519MLKEM768 preferred). |
| `tls_names` | Required for `internal`: names/IPs apps use to reach the connector. Its own name-constrained CA is kept in the encrypted store and exported to `<data_dir>/listener-ca.pem`. |
| `tls_cert_file`, `tls_key_file` | Required for `files` (PEM; key must not be group/other-readable; hot-reloaded). |

The .NET *Arr apps validate certificates: import `listener-ca.pem` where the app runs, or set *Certificate Validation* to *Disabled for Local Addresses*.

The local store is encrypted with master keys provided in `NOTIFYWIZARD_MASTER_KEYS` (`kid:base64key[,…]`) or in a file named by `NOTIFYWIZARD_MASTER_KEYS_FILE` (that file must be chmod 600). Set `RUST_LOG` to change verbosity and `NOTIFYWIZARD_LOG_FORMAT=json` for JSON logs. Logs never contain secrets or webhook bodies.

Sources (URLs, API keys, webhook credentials) are managed in the hub. The connector fetches them every 30 s. Secrets are sealed to this connector's X25519 key and are held only in memory.

## Endpoints

| Route | Purpose |
|---|---|
| `GET /healthz` | Liveness check |
| `POST /hooks/<source_id>` | App webhooks (HTTP Basic auth with the source's webhook username/password, JSON body, 1 MiB max). If the source has an HMAC secret, a signature is also required (see below). |
| `POST /notify/<ingest_key>` | Apprise API v1-compatible ingest |
| `POST /notify` | Apprise API v2-compatible ingest: the ingest key goes in the `X-Apprise-Config-ID` header |
| `PUT\|POST /ntfy/<topic>` and `PUT\|POST /<topic>` | ntfy-compatible publish: the body is the message. Metadata goes in the headers `X-Title`/`Title`/`t`, `X-Message`/`Message`/`m`, `X-Priority`/`Priority`/`p` (1–5 or min/low/default/high/urgent/max), `X-Tags`/`Tags`/`ta`, `X-Markdown`/`Markdown`/`md`, `X-Click` and `X-Icon`. |
| `POST /ntfy` and `POST /` | ntfy JSON publish: `{topic, message, title, priority, tags, click, icon, markdown}` (Apprise's `ntfy://` plugin posts here) |

Both Apprise routes accept JSON, `application/x-www-form-urlencoded` and `multipart/form-data` bodies with the fields `title`, `body`, `type`, `format` and `tag`. Attachments in multipart bodies are ignored. Multipart bodies may be up to 1 MiB; the text fields (and JSON/form bodies) are limited to 64 KiB.

Repeated authentication failures from one IP are rate-limited and receive HTTP 429.

The ntfy endpoints work only for sources with *ntfy ingest* enabled. Authenticate with either:
- `Authorization: Bearer <ingest_key>`, or
- HTTP Basic auth with any username and the ingest key as the password.

Credentials in the URL query (`?auth=`) are rejected. Topics must match `[A-Za-z0-9_-]{1,64}`. Header values may use RFC 2047 encoded words (`=?UTF-8?B?...?=` or `=?UTF-8?Q?...?=`) for non-ASCII text. File uploads (an `X-Filename` header or a binary body) are not stored; the message then comes from `X-Message`. The response mimics ntfy's format: `{id, time, event: "message", topic, message}`.

### Copy-ready URLs

Replace `host` with the connector's address and `KEY` with the source's ingest key.

| Client | URL |
|---|---|
| Apprise (API v1 and v2) | `apprise://host:8090/KEY` |
| Apprise JSON | `json://host:8090/notify/KEY` |
| Apprise ntfy | `ntfy://KEY@host:8090/topic?auth=token` (the `auth=token` option is read by Apprise, which then sends `Authorization: Bearer KEY`; `ntfy://user:KEY@host:8090/topic` uses Basic auth) |
| ntfy apps / scripts | Server `http://host:8090/ntfy` or `http://host:8090`, any topic, access token `KEY` |

Use `apprises://`, `jsons://`, `ntfys://` and `https://` when the listener runs with TLS.

### Signed webhooks (HMAC)

If a source has a *webhook HMAC secret* in the hub, `/hooks/<source_id>` additionally requires

```
X-NotifyWizard-Signature: sha256=<hex HMAC-SHA256 of the raw request body>
```

`X-Hub-Signature-256` (GitHub style) is accepted as well. HTTP Basic auth is still required. A missing or wrong signature returns 401. Example:

```sh
body='{"eventType":"Test"}'
sig=$(printf '%s' "$body" | openssl dgst -sha256 -hmac "$HMAC_SECRET" | sed 's/^.* //')
curl -u "$USER:$PASS" -H 'Content-Type: application/json' \
  -H "X-NotifyWizard-Signature: sha256=$sig" -d "$body" http://host:8090/hooks/<source_id>
```

### Ingest diagnostics

The connector reports, per source, how many requests were accepted and how many were refused after the source was identified (ingest toggle off, bad payload, bad signature, wrong method), plus the time and a short reason for the last refusal. Requests with an unknown key, unknown source id or bad credentials cannot be attributed to a source and are counted per connector. Both appear in the hub.

## Webhook setup per app

In the examples below, `<connector>` is the connector's address (for example `192.168.1.20:8090`), and `<source_id>`, the username, the password and `<ingest_key>` come from the source page in the hub.

- **Sonarr / Radarr / Lidarr / Prowlarr / Whisparr**: go to *Settings → Connect → + → Webhook*.
  - URL: `http://<connector>/hooks/<source_id>`
  - Method: `POST`
  - Username and password: from the hub
  - Enable the triggers you want, then press *Test*.
- **Seerr (Overseerr/Jellyseerr)**: go to *Settings → Notifications → Webhook*.
  - Webhook URL: `http://<connector>/hooks/<source_id>`
  - Authorization header: `Basic <base64 of username:password>`
  - Keep the default JSON payload.
- **Ombi**: go to *Settings → Notifications → Webhook*.
  - Base URL: `http://<connector>/hooks/<source_id>`
  - Application token: the webhook password. Ombi sends it as the `Access-Token` header. HTTP Basic auth is also accepted.
- **Unpackerr**: add a webhook block like this to `unpackerr.conf`:
  ```toml
  [[webhook]]
    url = "http://USERNAME:PASSWORD@<connector>/hooks/<source_id>"
    events = [0]
  ```
- **Audiobookshelf / Bazarr / Shelfmark / Recyclarr** (Apprise-based notifications): add the Apprise URL `apprise://<connector>/<ingest_key>`. Older Apprise versions send to `/notify/<ingest_key>`; newer ones send to `/notify` with the key in `X-Apprise-Config-ID`. Both work.
  - Audiobookshelf: *Settings → Notifications*, with the Apprise API URL set to `http://<connector>/notify/<ingest_key>`.

- **Any ntfy-capable app (including *Custom* sources)**:
  - Server: `http://<connector>/ntfy` or `http://<connector>`
  - Topic: any valid topic
  - Access token: the ingest key

Polling needs no setup on the app side. Give the source's base URL and API key to the hub. The API key is sent only in request headers.

The poller also calls each app's health endpoints, at most every 5 minutes per source, and reports the result in the source status. Two apps can use a username and password instead of an API key; both are configured in the hub:
- **qBittorrent**: an API key (qBittorrent 5.2+) is sent as `Authorization: Bearer <key>` and needs no login. Otherwise the WebUI login is used, and the session cookie is kept in memory only. After a failed login, further logins for that source pause for 15 minutes to avoid qBittorrent's IP ban. Leave both empty if the connector's IP bypasses WebUI authentication.
- **JDownloader**: credentials are sent with HTTP Basic auth.

## Newsletters

The hub can hand the connector newsletter jobs through its config. For each job:
- The connector collects the data from the local app. All requests are read-only and time out after 120 s.
- It POSTs the report to `/connector/v1/newsletter`, retrying with backoff on failure.
- It records the job id in the local store so the job never runs twice.

If collection fails, the report contains only a short sanitized error. It never includes URLs, keys or upstream response bodies.
