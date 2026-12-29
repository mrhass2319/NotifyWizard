# Connecting Apps

Apps never talk to the hub directly. They talk to a **connector** on your LAN, which forwards normalized events to the hub over an outbound HTTPS connection. This page covers enrolling a connector, adding sources, and the per-app setup.

## How signals get in

| Mechanism | Endpoint on the connector | Auth | Notes |
|---|---|---|---|
| **Webhook** | `POST /hooks/<source_id>` | HTTP Basic (per-source username/password); Ombi may use `Access-Token`. Optionally also an HMAC signature *(v0.2.1)*, see [Signed webhooks](#signed-webhooks-hmac) | JSON body, 1 MiB max |
| **Apprise ingest** | `POST /notify` (API v2, key in the `X-Apprise-Config-ID` header) *(v0.2.1)*, `POST /notify/<ingest_key>` (API v1) | The secret ingest key | JSON, form or multipart (attachments ignored); `body` or `message` |
| **ntfy ingest** *(v0.2.0)* | `PUT\|POST /<topic>`, `POST /` *(v0.2.1)*, `PUT\|POST /ntfy/<topic>`, `POST /ntfy` | The ingest key as `Bearer` token or Basic password | See [ntfy-compatible Ingest](ntfy-Ingest) |
| **Polling** | Connector → app, read-only | App API key (or app login), sent in headers only | Responses must be JSON, capped at 4 MiB; every request must stay on the source's `base_url` origin. Only qBittorrent's login and JDownloader's package query use `POST`. |

Additionally `GET /healthz` returns `ok`. Repeated authentication failures from one IP are rate-limited and receive **HTTP 429**.

Polling primes its state quietly on the first run and emits only differences afterwards. A webhook and a poll that observe the same event produce the same de-duplication key (`<source_id>:<app>:<suffix>`), so the hub reports it once.

## Supported applications

| App | Webhook | Poll | Apprise ingest | ntfy ingest | Newsletter | Notes |
|---|:-:|:-:|:-:|:-:|:-:|---|
| Sonarr v4 (API v3) | ✓ | ✓ | | | ✓ | Core |
| Radarr v5+ (API v3) | ✓ | ✓ | | | ✓ | Core |
| Lidarr (API v1) | ✓ | ✓ | | | ✓ | Core |
| Prowlarr (API v1) | ✓ | ✓ | | | | Core; no custom webhook headers upstream |
| Whisparr v2 / Eros | ✓ | ✓ | | | | Core; **sensitive** by default; Eros is branch-only and unverified |
| Seerr / Overseerr / Jellyseerr | ✓ | ✓ | | | | Phase 2 |
| Ombi | ✓ | ✓ | | | | Phase 2 |
| Unpackerr | ✓ | ✓ | | | | Phase 2 |
| Bazarr | | ✓ | ✓ | ✓ | | Phase 2 |
| Recyclarr | | ✓ | ✓ | ✓ | | Phase 2 |
| Audiobookshelf | | ✓ | ✓ | ✓ | ✓ | Phase 2 (set "Apprise API URL") |
| Shelfmark | | ✓ | ✓ | ✓ | ✓ | Phase 2, **Beta** |
| BookOrbit | | ✓ | | | ✓ | Phase 2, **Beta**; read-only GET polling; requests need `book_request_access` |
| qBittorrent *(v0.2.0)* | | ✓ | | ✓ | | WebUI API v2; API key (5.2+) or WebUI login |
| Soulseek (slskd) *(v0.2.0)* | | ✓ | | ✓ | | **Beta**; API key (`X-API-Key`) |
| JDownloader 2 *(v0.2.0)* | | ✓ | | ✓ | | **Beta**; local "Deprecated API" (port 3128) |
| Questarr *(v0.2.0)* | ✓ *(v0.2.1)* | ✓ | ✓ | ✓ | ✓ *(v0.2.1)* | **Beta**; game manager; Integration API key; signed outbound webhooks |
| Other app (Apprise / ntfy) *(v0.2.0)* | | | ✓ | ✓ | | Custom, ingest-only source for any app |
| Readarr | — | — | — | — | — | **Not supported**: archived upstream |

The source page in the hub shows each app's exact capabilities and setup steps. Since v0.2.1 the source form only shows the inputs and secrets the selected app supports. A **Beta** badge marks integrations whose API mapping has not yet been verified on all versions: JDownloader, Questarr, BookOrbit, Shelfmark and Soulseek (slskd).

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
| qBittorrent | Download added, Download completed, Download failed, Queue stalled (no progress for 30 min) |
| Soulseek (slskd), JDownloader | Download added, Download completed, Download failed |
| Questarr | Polling: Media added, Grab, Imported, Download failed (derived from status changes, see [API assumptions](#api-assumptions)). Webhooks *(v0.2.1)*: Imported, Download failed, Import failed, Request available (game released), Generic "Release delayed", Test |

Core apps (Sonarr, Radarr, Lidarr, Prowlarr, Whisparr) additionally emit **Health issue**, **Health restored** and **Application update**. Free-form Apprise or ntfy pushes that are not recognized become **Generic** events. Apps with the ntfy ingest can always emit Generic.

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

![Connections page listing connectors with their status and the sources each one handles](images/03-connections.png)

**Connections → Add connector** shows the single-use enrolment snippet:

![Enrolment snippet with hub_url, the one-time enrollment_token and the hub CA](images/03b-enrollment-token.png)

**Connections → Add source**:

![Add source form with application, connector, base URL and the ingest mechanisms](images/04-add-source.png)

| Field | Meaning |
|---|---|
| Application | App type (grouped as *Core* and *Phase 2*) |
| Name | Display name, also available to templates as `event.source_name` |
| Connector | Which connector handles this source |
| Base URL | The app's URL **as reachable from the connector**, e.g. `http://192.168.1.10:8989` |
| Receive webhooks / Poll the API / Accept Apprise-compatible notifications / Accept ntfy publishes | Enable the mechanisms you want. Only the ones the app supports apply. |
| Poll interval (seconds) | Default `300`; allowed `30` – `86400` |
| Skip TLS certificate verification | Only for polling an app with a self-signed certificate; avoid when possible |
| API key | Used for read-only polling and health checks |
| Webhook username/password | Generate or enter; shown on the source page |
| Webhook HMAC secret *(v0.2.1)* | Optional. Generate or enter 24–128 characters of `[A-Za-z0-9_-]`; see [Signed webhooks](#signed-webhooks-hmac) |
| Application login *(v0.2.0)* | Username/password for qBittorrent's WebUI (when no API key is used) or for JDownloader behind Basic auth |
| Ingest key | Generate or enter; used by both the Apprise and ntfy ingest |

Secrets are sealed to the connector on submit; the hub cannot read them back. The source page shows which secrets are set, without their values, and the setup steps for the app:

![Source secrets panel showing which credentials are stored, with generate and replace options](images/05-source-secrets.png)

*Since v0.2.1* the source page also has:

- **Copy-ready URLs**: the webhook URL, `apprise://`, `json://` and ntfy values with the connector's real host and port 8090. They cover the inputs you enabled, or every supported input if none is enabled yet. Right after you generate a key, the confirmation lists them with the key filled in. Later, the key shows as `<ingest key>` because it cannot be displayed again.
- **Ingest diagnostics**: accepted and rejected counts, the time and reason of the last rejection, and the last poll error. The **Connections** list shows the same counts in an **Ingest** column, plus a per-connector warning when requests used an unknown ingest key. The counters reset when the connector restarts. See [Troubleshooting](Troubleshooting#ingest-diagnostics).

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

Click **Test**: a 2xx means it works; 401 means wrong credentials (or a missing signature, if an HMAC secret is set; the *Arr apps cannot sign, so leave it empty for them).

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
| Apprise JSON *(v0.2.1)* | `json://<connector>/notify/<ingest_key>` |
| Apprise ntfy *(v0.2.1)* | `ntfy://<ingest_key>@<connector>/<topic>?auth=token` |

Since v0.2.1, `apprise://` works as is with current Apprise, which uses API v2: `POST /notify` with the key in `X-Apprise-Config-ID`. Only very old Apprise clients that fail with it may need `?version=1` appended, to force the v1 path `/notify/<ingest_key>`. Use `apprises://`, `jsons://`, `ntfys://` or `https://` when the listener runs with TLS.

Audiobookshelf: *Settings → Notifications*, set **Apprise API URL** to `http://<connector>/notify/<ingest_key>`.

### Polling-only apps (e.g. BookOrbit)

Nothing to configure in the app. Give the source a base URL and API key and enable polling.

**BookOrbit permissions:** `/api/v1/auth/me` checks the key. Request events come from `/api/v1/book-requests`, which needs the **`book_request_access`** permission on the key. Without it, polling and newsletters keep working, request events are skipped, and the source shows a health warning: "API key lacks book_request_access permission; book requests are not monitored". After you grant the permission, existing requests are recorded quietly; only later changes notify. Shelfmark behaves the same way for `/api/requests`.

### qBittorrent

1. In qBittorrent, enable *Tools → Options → Web UI*.
2. Source: base URL = the WebUI address (e.g. `http://192.168.1.10:8080`), polling on. Then choose **one** way to authenticate:
   - **API key** *(v0.2.1, qBittorrent 5.2+)*: copy it from *Tools → Options → Web UI → API key* and paste it into **API key**. It is sent as `Authorization: Bearer <key>` and no login happens.
   - **WebUI login**: enter the username and password under **Application login**. The connector logs in with `POST /api/v2/auth/login` and keeps the session cookie in memory only.
3. The connector reads `/api/v2/app/version` and `/api/v2/torrents/info`. Keep WebUI authentication on. Bypassing it for whitelisted subnets is not needed. If neither a key nor a username is set, the connector assumes that bypass is on.

> [!WARNING]
> qBittorrent bans an IP after several failed logins. Since v0.2.1, after a failed login (401, 403 or `Fails.`) the connector stops logging in for that source for **15 minutes**. Meanwhile the error reads "login failed recently; waiting before retrying to avoid an IP ban". Saving new credentials ends the pause. See [Troubleshooting](Troubleshooting#qbittorrent-login-paused-or-ip-banned).

You can also send qBittorrent's own "run external program" notifications through the [ntfy ingest](ntfy-Ingest) (e.g. with `curl`).

### Soulseek (slskd)

1. In `slskd.yml` add an API key under `web → authentication → api_keys`, e.g. `notifywizard: { key: <random 16+ chars>, role: readonly }`, then restart slskd.
2. Source: base URL = the slskd web address (e.g. `http://192.168.1.10:5030`), API key = that key, polling on. The connector sends it as `X-API-Key` and reads `/api/v0/application` and `/api/v0/transfers/downloads`.

### JDownloader 2

1. In JDownloader: *Settings → Advanced Settings*, search "API", enable **Deprecated API** (the local API, port 3128), restart JDownloader.
2. Source: base URL = `http://<jdownloader-host>:3128`, polling on. Fill in **Application login** only if you put the local API behind a proxy with Basic auth.
3. The connector reads `/jd/version` (falling back to `/jd/getCoreRevision`) and `POST /downloadsV2/queryPackages` with the body `{"params": [<PackageQuery>]}` (read-only, up to 500 packages). Before v0.2.1 a bare JSON array was sent, and JDownloader answered with HTTP 500. Download folders (`saveTo`) are never requested. My.JDownloader cloud access is not supported, only the local API.

### Questarr

1. In Questarr, go to *Settings → Connections → API Keys* and create a key (`qsr_…`) with the `read` (or `all`) access level. A `requests`-only key can't read the library.
2. Source: base URL = Questarr as reachable from the connector, API key = that key, polling on. The connector sends it as `X-Api-Key` and reads `/api/integration/ping` and `/api/integration/library`. Polling drives library events, health checks and [newsletters](Newsletters) (New games, Games released, Coming soon).
3. **Signed webhooks** *(v0.2.1, recommended)*: in Questarr, go to *Settings → Notifications → Outbound Webhooks*, add the URL `http://<connector>:8090/hooks/<source_id>`, and select the events. In NotifyWizard, tick **Receive webhooks** and set up the secret in one of two ways:
   - generate a **Webhook HMAC secret** on the source and paste it into the Questarr webhook's secret, **or**
   - copy the `whsec_…` secret that Questarr generated into the source's HMAC secret field.

   Questarr webhooks carry **no username or password**. Each delivery is verified only by `X-Questarr-Signature: sha256=<hex HMAC-SHA256 of "<timestamp>.<raw body>">`, with `X-Questarr-Timestamp` (Unix seconds) within **±5 minutes** of the connector's clock. A missing secret, a stale timestamp or a bad signature gets **401** (`invalid signature`). Basic credentials are not accepted as an alternative.

   | Questarr event | NotifyWizard event |
   |---|---|
   | `download.completed` | Imported |
   | `download.failed` | Download failed |
   | `import.failed` | Import failed |
   | `game.released` | Request available |
   | `game.delayed` | Generic, titled "Release delayed: <game>" |
   | `webhook.test` | Test |

   Other event types are accepted and ignored. Questarr's retries reuse the delivery id (`X-Questarr-Delivery`), so they are de-duplicated. While webhooks are enabled, polling stops deriving *Imported* and *Download failed* from status changes, so these come only from the webhook. *Media added* and *Grab* still come from polling.
4. Optionally, also point Questarr's Apprise (API mode) notifications at `http://<connector>/notify/<ingest_key>`, or use the [ntfy ingest](ntfy-Ingest).

### Any other app (Apprise / ntfy)

Choose **Other app (Apprise / ntfy)**. This is an ingest-only source: generate an ingest key and enable the Apprise and/or ntfy ingest. Use `apprise://<connector>/<ingest_key>`, `json://<connector>/notify/<ingest_key>` or the [ntfy-compatible ingest](ntfy-Ingest).

## Health checks

*New in v0.2.0.* While polling, the connector also checks each app's health at most every **5 minutes** (30 s timeout) and attaches the result to the source's poll status. The dashboard tiles and source pages show a badge: *healthy*, *N warnings*, *errors*, *unreachable*, *degraded* or *no report yet*.

| App | Check |
|---|---|
| Sonarr, Radarr, Lidarr, Prowlarr, Whisparr | `{api}/system/status` + `{api}/health` (the app's own health warnings). *v0.3.0:* `{api}/diskspace` (low disk: warning under 5 % **and** 20 GiB free, error under 1 GiB; mounts under 2 GiB ignored), `{api}/update` (update available), `{api}/system/task` (overdue scheduled tasks), and a warning for queue items stalled or flagged on 2 consecutive polls |
| Seerr | `/api/v1/status` (update available) |
| Bazarr | `/api/system/health`; *v0.3.0:* `/api/badges` (throttled subtitle providers) |
| Audiobookshelf | `/ping`; *v0.3.0:* `/api/libraries` (notice when no library exists) |
| Ombi | `/api/v1/Status` |
| Unpackerr | `/api/history` |
| Recyclarr | `/api/v1/sync/jobs` |
| BookOrbit | `/api/v1/auth/me`, plus a permission probe of `/api/v1/book-requests` (warning if the key lacks `book_request_access`) |
| Shelfmark | `/api/status`, plus a permission probe of `/api/requests` |
| qBittorrent | `/api/v2/transfer/info` (connected / firewalled / disconnected) and `/api/v2/sync/maindata` free disk space (warning under 10 GiB, error under 1 GiB) |
| Soulseek (slskd) | `/api/v0/server` (connected / logged in), update notice from `/api/v0/application` |
| JDownloader | The version check; *v0.3.0:* `/downloadcontroller/getCurrentState` (notice when downloads are paused) and `/system/getSystemInfos` (warning at ≥ 90 % Java heap) |
| Questarr | `/api/integration/ping` (key expired → error; expiring within 14 days → warning; `requests`-only scope → warning) and `/api/ready` (database and IGDB checks). Each poll also adds a notice such as "Library: 42 games (10 wanted, 30 owned, 2 completed)" |

Messages are capped at 300 characters, and only `https` wiki links from the app are kept. Health checks need polling enabled. The optional v0.3.0 endpoints are skipped when an older app version answers 404 (or 403).

To be **notified** when a source becomes unreachable, its credentials stop working, or a health warning appears or clears, turn on [Health Notifications](Health-Notifications).

Since v0.2.1 a **401** shows as "upstream authentication failed (check the API key / credentials)". A **403** shows as "access denied by upstream: <reason>", with an **access denied** badge. The reason is a short, sanitized excerpt of the app's reply. See [Troubleshooting](Troubleshooting#authentication-failed-vs-access-denied).

## Discovery and metadata

*New in v0.3.0.* About every **30 minutes**, the connector reads lookup data from each polled source's API (read-only `GET`s). It uses it to:

- show a **Discovered** panel on the source page: the app and version, the instance name, how many tags/profiles/genres… were found, and when they were refreshed;
- fill the [rule field filters](Rules-and-Templates#field-filters) and the [newsletter category checkboxes](Newsletters#creating-a-newsletter);
- resolve Servarr **tag and quality profile ids** in events to names (unknown tag ids show as `#<id>`).

| App | APIs read |
|---|---|
| Sonarr, Radarr, Lidarr, Whisparr | `{api}/system/status` (app name, version, `instanceName`), `{api}/tag`, `{api}/indexer`, `{api}/qualityprofile`, `{api}/downloadclient` |
| Prowlarr | `{api}/system/status`, `{api}/tag`, `{api}/indexer`, `{api}/applications` |
| qBittorrent | `/api/v2/app/version`, `/api/v2/torrents/categories`, `/api/v2/torrents/tags` |
| Audiobookshelf | `/status` (server version), `/api/libraries`, `/api/libraries/<id>/filterdata` (genres and tags) |
| Seerr | `/api/v1/status` (version), `/api/v1/genres/movie`, `/api/v1/genres/tv` |
| Bazarr | `/api/system/status` (version) |
| Soulseek (slskd) | `/api/v0/application` (version) |
| Questarr | `/api/integration/library` (genres) |

Optional endpoints fall back to "empty" on 404, 403 or an unexpected payload, so older app versions keep working. Lists are bounded to **200 values** of at most **100 characters**. Id → name maps stay on the connector and are not sent to the hub.

On the source form:

- If the URL answers as a **different app** (for example a Radarr URL on a Sonarr source), the panel warns and links to creating the right kind of source.
- Leave **Name** blank to use the instance name reported by the app (Servarr `instanceName`), or the app name before discovery. On an existing source, tick **Use the name reported by the app** to switch to it.

> [!NOTE]
> Discovery appears only after the connector's **first poll** of the source, so a new source's panel and pickers are empty until then. Connectors older than v0.3.0 send no metadata.

## API assumptions

These behaviours follow upstream source code and docs, but have **not been verified against live instances**:

- **qBittorrent API key**: assumed to be sent as `Authorization: Bearer <key>` (qBittorrent 5.2+). Not yet verified against a live 5.2 instance; the WebUI login still works.
- **Questarr** (polling only): the Integration API has no download events, so without webhooks failure detection is **heuristic**. Signed webhooks *(v0.2.1)* give exact Imported/Download failed events instead. When polling, events come from status changes: a new game → *Media added*, `→ downloading` → *Grab*, `downloading → owned` → *Imported*, `downloading → wanted` → *Download failed*.
- **BookOrbit** newsletters read `/api/v1/books` and fall back to fulfilled `/api/v1/book-requests`.
- **Shelfmark**: the shape of `/api/status` (done/completed/available buckets) is assumed. Newsletters fall back to `/api/requests`.
- **Sonarr/Radarr/Lidarr** newsletters use `history/since` filtered by an `eventType` **name** (`downloadFolderImported`, Lidarr `downloadImported`) rather than a numeric id.
- **Whisparr Eros**, **Unpackerr** `/api/history` and the BookOrbit/Shelfmark request payloads, as before.

Resolved in v0.2.1:

- **JDownloader** `queryPackages` takes `{"params": [<PackageQuery>]}`. The earlier bare-array assumption caused HTTP 500. Responses are `{"data": […]}`.
- The source form no longer shows inputs that do not apply, such as qBittorrent's webhook and Apprise toggles.

## Signed webhooks (HMAC)

*New in v0.2.1.* Give a source a **Webhook HMAC secret** to require a signature as well as Basic auth on `/hooks/<source_id>`:

```text
X-NotifyWizard-Signature: sha256=<hex HMAC-SHA256 of the raw request body>
```

`X-Hub-Signature-256` (GitHub style) is accepted as well. The prefix and hex are case-insensitive and compared in constant time. A missing or wrong signature gets **401**, recorded as `invalid signature` in the diagnostics. This is meant for scripts and custom senders that can sign. The *Arr apps cannot, so leave it empty for them. Like other secrets, it is sealed to the connector and shown once when generated.

```bash
BODY='{"eventType":"Test"}'
SIG=$(printf '%s' "$BODY" | openssl dgst -sha256 -hmac "$HMAC_SECRET" | sed 's/^.* //')
curl -u "$USER:$PASS" -H "Content-Type: application/json" \
     -H "X-NotifyWizard-Signature: sha256=$SIG" \
     -d "$BODY" http://<connector>/hooks/<source_id>
```

## Optional: HTTPS for the listener

Set `tls = "internal"` + `tls_names` (or `tls = "files"`) in `connector.toml` and use `https://<connector>/hooks/…`. See [HTTPS and TLS → Connector TLS](HTTPS-and-TLS#connector-tls) for the certificate-validation caveat with .NET *Arr apps.

## Revoking a connector

**Connections → Revoke** invalidates its token immediately. To re-enrol, stop the service, wipe `/var/lib/notifywizard/connector`, put a new `enrollment_token` in `connector.toml`, and start it again.

## Privacy

Adapters emit only safe fields: events never include filesystem paths, API keys or email addresses. Whisparr events are marked **sensitive**; titles and fields are redacted unless the destination opts in (see [Rules and Templates](Rules-and-Templates#sensitive-content)).
