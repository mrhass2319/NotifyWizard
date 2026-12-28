# Connecting Apps

Apps never talk to the hub directly. They talk to a **connector** on your LAN, which forwards normalized events to the hub over an outbound HTTPS connection. This page covers enrolling a connector, adding sources, and the per-app setup.

## How signals get in

| Mechanism | Endpoint on the connector | Auth | Notes |
|---|---|---|---|
| **Webhook** | `POST /hooks/<source_id>` | HTTP Basic (per-source username/password); Ombi may use `Access-Token` | JSON body, 1 MiB max |
| **Apprise ingest** | `POST /notify/<ingest_key>` | The secret ingest key in the URL | Apprise API-compatible JSON |
| **Polling** | Connector → app, `GET` only | App API key, sent in headers only | Responses must be JSON, capped at 4 MiB; every request must stay on the source's `base_url` origin |

Additionally `GET /healthz` returns `ok`. Repeated authentication failures from one IP are rate-limited and receive **HTTP 429**.

Polling primes its state quietly on the first run and emits only differences afterwards. A webhook and a poll that observe the same event produce the same de-duplication key (`<source_id>:<app>:<suffix>`), so the hub reports it once.

## Supported applications

| App | Webhook | Poll | Apprise ingest | Notes |
|---|:-:|:-:|:-:|---|
| Sonarr v4 (API v3) | ✓ | ✓ | | Core |
| Radarr v5+ (API v3) | ✓ | ✓ | | Core |
| Lidarr (API v1) | ✓ | ✓ | | Core |
| Prowlarr (API v1) | ✓ | ✓ | | Core; no custom webhook headers upstream |
| Whisparr v2 / Eros | ✓ | ✓ | | Core; **sensitive** by default; Eros is branch-only and unverified |
| Seerr / Overseerr / Jellyseerr | ✓ | ✓ | | Phase 2 |
| Ombi | ✓ | ✓ | | Phase 2 |
| Unpackerr | ✓ | ✓ | | Phase 2 |
| Bazarr | | ✓ | ✓ | Phase 2 |
| Recyclarr | | ✓ | ✓ | Phase 2 |
| Audiobookshelf | | ✓ | ✓ | Phase 2 (set "Apprise API URL") |
| Shelfmark | | ✓ | ✓ | Phase 2 |
| BookOrbit | | ✓ | | Phase 2; read-only GET polling |
| Readarr | — | — | — | **Not supported**: archived upstream |

The source page in the hub shows each app's exact capabilities and setup steps.

### Events per app

| App | Event types |
|---|---|
| Sonarr, Whisparr v2 | Test, Grab, Imported, Upgraded, Import complete, Renamed, Media added/deleted, File deleted, Manual interaction required, Download failed, Queue stalled |
| Radarr, Whisparr Eros | Test, Grab, Imported, Upgraded, Renamed, Media added/deleted, File deleted, Manual interaction required, Download failed, Queue stalled |
| Lidarr | Test, Grab, Imported, Upgraded, Download failed, Import failed, Renamed, Retagged, Media added/deleted, Queue stalled |
| Prowlarr | Test, Grab, Indexer down, Indexer recovered |
| Seerr, Ombi | Test, Request created/approved/declined/available/failed, Issue reported/resolved |
| BookOrbit, Shelfmark | Request created/approved/declined/available/failed |
| Bazarr | Subtitle downloaded, Health issue, Health restored |
| Unpackerr | Extraction started/complete/failed |
| Recyclarr | Sync completed, Sync failed |
| Audiobookshelf | Book added, Podcast episode downloaded, Backup completed/failed, Feed failed |

Core apps (Sonarr, Radarr, Lidarr, Prowlarr, Whisparr) additionally emit **Health issue**, **Health restored** and **Application update**. Free-form Apprise pushes that are not recognized become **Generic** events.

## Step 1: enrol a connector

1. Hub UI → **Connections → Add connector**, give it a name.
2. A TOML snippet is shown **once**. It contains `hub_url`, a single-use `enrollment_token` valid for **1 hour**, and (in `internal` TLS mode) the hub CA as `hub_ca = """…"""`.
3. Merge it into `/etc/notifywizard/connector.toml`:

   ```toml
   hub_url = "https://192.168.1.20:8443"
   data_dir = "/var/lib/notifywizard/connector"
   listen = "0.0.0.0:8090"            # apps in Docker or on other hosts must reach this
   enrollment_token = "…"
   # Same host as the hub:
   hub_ca_file = "/var/lib/notifywizard/hub/internal-ca.pem"
   # Remote hub: paste hub_ca = """-----BEGIN CERTIFICATE-----…""" instead (set only one)
   ```

4. Start and watch it enrol:

   ```bash
   sudo systemctl enable --now notifywizard-connector
   journalctl -u notifywizard-connector -f      # expect "enrolled", then periodic sync
   ```

5. Once the connector is online in **Connections**, remove the `enrollment_token` line.

During enrolment the connector generates an X25519 key pair; the hub seals each source's secrets to that public key. The connector re-fetches its source list every 30 seconds.

> [!TIP]
> Only port **8090** must be reachable, and only from your apps. The hub never connects into your LAN.

## Step 2: add a source

**Connections → Add source**:

| Field | Meaning |
|---|---|
| Application | App type (grouped as *Core* and *Phase 2*) |
| Name | Display name, also available to templates as `event.source_name` |
| Connector | Which connector handles this source |
| Base URL | The app's URL **as reachable from the connector**, e.g. `http://192.168.1.10:8989` |
| Receive webhooks / Poll the API / Accept Apprise-compatible notifications | Enable the mechanisms you want |
| Poll interval (seconds) | Default `300`; allowed `30` – `86400` |
| Skip TLS certificate verification | Only for polling an app with a self-signed certificate; avoid when possible |
| API key | Used for read-only polling and health checks |
| Webhook username/password | Generate or enter; shown on the source page |
| Ingest key | Generate or enter; for Apprise-style apps |

Secrets are sealed to the connector on submit; the hub cannot read them back.

## Step 3: configure the app

In the examples, `<connector>` is the connector address (e.g. `192.168.1.20:8090`). `<source_id>`, username, password and `<ingest_key>` come from the source page.

> [!IMPORTANT]
> If the apps run in Docker on the same host, `<connector>` is the host's LAN IP or the Docker bridge gateway (usually `172.17.0.1`), **not** `127.0.0.1`.

### Sonarr, Radarr, Lidarr, Prowlarr, Whisparr

*Settings → Connect → + → Webhook*

| Field | Value |
|---|---|
| URL | `http://<connector>/hooks/<source_id>` |
| Method | `POST` |
| Username / Password | From the hub |
| Triggers | Enable those you want |

Click **Test**: a 2xx means it works; 401 means wrong credentials.

### Seerr / Overseerr / Jellyseerr

*Settings → Notifications → Webhook*

| Field | Value |
|---|---|
| Webhook URL | `http://<connector>/hooks/<source_id>` |
| Authorization Header | `Basic <base64 of username:password>` |
| JSON payload | Keep the default |

```bash
printf '%s' 'USERNAME:PASSWORD' | base64       # value after "Basic "
```

### Ombi

*Settings → Notifications → Webhook*: Base URL `http://<connector>/hooks/<source_id>`, Application Token = the webhook password (sent as `Access-Token`). HTTP Basic auth is also accepted.

### Unpackerr

In `unpackerr.conf`:

```toml
[[webhook]]
  url = "http://USERNAME:PASSWORD@<connector>/hooks/<source_id>"
  events = [0]
```

### Audiobookshelf, Bazarr, Shelfmark, Recyclarr (Apprise-based)

Point the app's Apprise setting at the connector:

| Form | URL |
|---|---|
| Apprise API URL | `http://<connector>/notify/<ingest_key>` |
| Apprise URL | `apprise://<connector>/<ingest_key>` |

Audiobookshelf: *Settings → Notifications*, set **Apprise API URL** to `http://<connector>/notify/<ingest_key>`.

### Polling-only apps (e.g. BookOrbit)

Nothing to configure in the app. Give the source a base URL and API key and enable polling.

## Optional: HTTPS for the listener

Set `tls = "internal"` + `tls_names` (or `tls = "files"`) in `connector.toml` and use `https://<connector>/hooks/…`. See [HTTPS and TLS → Connector TLS](HTTPS-and-TLS#connector-tls) for the certificate-validation caveat with .NET *Arr apps.

## Revoking a connector

**Connections → Revoke** invalidates its token immediately. To re-enrol, stop the service, wipe `/var/lib/notifywizard/connector`, put a new `enrollment_token` in `connector.toml`, and start it again.

## Privacy

Adapters emit only safe fields: events never include filesystem paths, API keys or email addresses. Whisparr events are marked **sensitive**; titles and fields are redacted unless the destination opts in (see [Rules and Templates](Rules-and-Templates#sensitive-content)).
