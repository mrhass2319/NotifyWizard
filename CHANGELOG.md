# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/).

## [Unreleased]

### Security

- Update `ammonia` to 4.2.9 to address RUSTSEC-2026-0756.

## [0.3.1] - 2026-12-29

### Fixed
- **Apprise emails now look the same as Resend emails.** Apprise email services (`mailto://`/`mailtos://`, SendGrid, Mailgun, SES, Postmark, Brevo, Office 365 and the other email APIs) re-sanitized the rendered email with a strict default policy. That stripped the layout, inline CSS, `<style>` block and table attributes, leaving a broken, unstyled message. The hub now marks its own already-sanitized email document as trusted, and these services send it unchanged with the rendered text part as the plain-text alternative. HTML from any other source is still sanitized, and the trusted flag can't be set from a deserialized payload.
- **Chat services no longer receive the email layout.** HTML-capable chat services (Telegram, Pushover, Matrix, Apprise API and others) were sent the whole email document, including hidden preview text and footer. They now get the template's Markdown part, or plain text.

## [0.3.0] - 2026-12-29

### Added
- **Resend account page (`/resend`):** an overview of domains (verification, sending/receiving), inboxes, segments with contact and subscriber counts, topics, webhooks, 7-day email stats, recent emails and broadcasts, the suppression count, and Resend health checks. **Refresh** reloads the cached data (cached for 60 s).
- **One-click "Register webhook"** (admin, https public URL, full-access key): creates the Resend webhook for `<public url>/webhooks/resend/<workspace_id>`, or adopts the existing one, and stores its signing secret encrypted.
- **Recipient lists** (`/recipient-lists`): reusable lists of up to 1000 addresses, shared by Resend destinations.
- **Resend destination pickers:**
  - Sender: a Resend inbox, or a local part plus a verified domain (with an optional display name).
  - Recipients: manual (up to 50), a recipient list, or a Resend segment with an optional topic.
  - Reply-to: an inbox or any address.
- **List and segment delivery:** one private email per recipient through `POST /emails/batch` (100 per call). Unsubscribed and suppressed contacts are skipped, and deliveries are capped at 1000 recipients. Each chunk has its own idempotency key bound to its recipients. A 409 idempotency conflict is retried, never assumed delivered. Webhook statuses of every per-recipient email map back to the delivery.
- **Newsletter segment and topic dropdowns** for Resend broadcasts. Broadcasts can be limited to a topic. Newsletters saved with the old `audience_id` are still read.
- **Sending-only Resend keys** keep working: the pickers fall back to manual entry, with a hint explaining why.
- **Health notifications** (opt-in: *Settings → Health notifications*, which manages a rule named "Health notifications"). Each problem is announced once and each recovery once:
  - connector offline / back online (no heartbeat for 5 minutes);
  - source unreachable / reachable again, and authentication failed / access denied (after 2 failed polls in a row);
  - app health warnings appearing / clearing (after 2 consecutive health checks);
  - app update available (once per version);
  - destination failing / recovered (3 consecutive failed deliveries);
  - Resend account issues: domain, webhook, API key, bounce or complaint rate. These are checked every 10 minutes and announced after 2 failing checks.

  The events carry `app`, `source_name`, `status`, `health_category`, `reason` (redacted), `since` and `downtime_minutes`. The built-in health templates show them.
- **More app APIs** (read-only; optional endpoints fall back gracefully on 404):
  - Sonarr, Radarr, Lidarr, Prowlarr, Whisparr:
    - `system/status` (version, instance name);
    - `diskspace` (low-disk warnings), `update` (update available) and `system/task` (overdue tasks);
    - tag, quality profile, indexer and download client names;
    - a warning for queue items that are stalled or flagged on 2 consecutive polls.
    - Tag and quality profile ids in events are now shown as names.
  - Prowlarr: linked applications.
  - Bazarr: version and `/api/badges` (throttled subtitle providers).
  - Audiobookshelf: libraries, server version, genres and tags (`/api/libraries/<id>/filterdata`); a notice when no library exists.
  - qBittorrent: version, categories and tags.
  - Seerr: version and movie/TV genres.
  - JDownloader: `getCurrentState` (downloads paused) and `getSystemInfos` (Java heap ≥ 90 %).
  - slskd and Questarr: version and genres.
- **Less manual entry:**
  - Rule builder **Field filters** (tags, quality profile, indexer, download client, download category, genre, library, health category). The multi-selects are filled from source metadata, and other values can be typed.
  - Newsletter category checkboxes filled from source metadata.
  - A **Discovered** panel on the source page: app, version, instance name and list sizes. It warns when the URL answers as a different app and offers the app-reported name. Metadata is refreshed by the connector about every 30 minutes and appears after its first poll.
- **Tests:**
  - contract tests for every apprise-rs service (214) against a local mock server, plus a guard that fails when a service has no contract case;
  - wiremock tests for every resend-client endpoint;
  - endpoint tests for the app adapters (health and metadata);
  - a black-box security probe of a running hub (`scripts/blackbox_probe.py`), run in CI: 150+ checks covering every UI route.

### Changed
- "Audience" is now called **segment** throughout, following Resend's current API.
- Catch-all rules (no event kinds selected) no longer receive NotifyWizard's own status events (events with a `health_category` field). Select the health event kinds to receive them; **Test rule** explains this.
- The Settings page explains full-access vs sending-only Resend keys and links to the Resend account page.

### Fixed

- Questarr discovery now collects genres; it previously read the game library with the generic list reader and found none.
- An oversized reply from JDownloader's optional state or system-info endpoints no longer fails the whole health check; the call is skipped like other failures.
- Wiremock tests now cover every adapter upstream call (73 endpoints, with 401, 403, 404, 500, oversized and malformed replies), every apprise-rs service has a contract test, and every accepted webhook type has a fixture.

### Security
- Reviewed: Resend ids (segments, topics, webhooks, broadcasts) are validated before they are used in API paths. Webhook endpoints must be `https` without credentials, and signing secrets must look like `whsec_…`.
- Resend listings are bounded to 20 pages and 1000 items. API calls on the hub side are cached and time-boxed (20 s).
- Source metadata is bounded to 200 values of at most 100 characters per list; control characters are stripped. The connector keeps id → name maps to itself.
- Health-event reasons are redacted: words containing URLs or `@` are replaced, and the text is capped at 200 characters.

## [0.2.1] - 2026-12-29

### Added
- **Apprise API v2 ingest:** `POST /notify` with the ingest key in the `X-Apprise-Config-ID` header, so `apprise://host:8090/KEY` works with current Apprise releases. The v1 route `POST /notify/<key>` still works.
- **Apprise `json://`:** the `message` field is accepted as the body, so `json://host:8090/notify/KEY` works.
- **Multipart Apprise ingest:** both Apprise routes accept `multipart/form-data` (up to 1 MiB). Attachments are ignored.
- **ntfy at the server root:** `POST /` (JSON) and `PUT|POST /<topic>`, alongside `/ntfy` and `/ntfy/<topic>`. Apprise's `ntfy://KEY@host:8090/topic?auth=token` and ntfy apps pointed at server `http://host:8090` now work.
- **More ntfy headers:** RFC 2047 encoded-word headers are decoded, and `X-Message` and `X-Icon` are read. File uploads are not stored; their message comes from `X-Message`.
- **Signed webhooks (optional):** a per-source HMAC secret makes `/hooks/<source_id>` also require `X-NotifyWizard-Signature: sha256=<hex>` (or `X-Hub-Signature-256`) over the raw body. Basic auth is still required.
- **Ingest diagnostics:** per-source accepted/rejected counters with the time and reason of the last rejection, plus a per-connector count of requests with an unknown key. They appear in **Connections** and on the source page.
- **Copy-ready ingest URLs** on the source page, using the connector's real host and port.
- **"Beta" badges** for JDownloader, Questarr, BookOrbit, Shelfmark and Soulseek (slskd), whose API mapping is not yet verified on all versions.
- **Questarr newsletters:** the sections "New games" (by `addedAt`), "Games released" (release date in the period; delayed and TBD games are left out) and "Coming soon" (release date in the look-ahead window). All three come from one shared `GET /api/integration/library` fetch, which needs a key with `read` (or `all`) scope.
- **Signed Questarr webhooks:** Questarr's outbound webhooks (*Settings → Notifications → Outbound Webhooks*) can post to `http://<connector>:8090/hooks/<source_id>`. They authenticate only with the HMAC secret: `X-Questarr-Signature: sha256=…` over `"<timestamp>.<body>"`, with `X-Questarr-Timestamp` within ±5 minutes, and no Basic auth. Either paste NotifyWizard's generated secret into Questarr, or copy Questarr's `whsec_…` secret into the source. Mapping:
  - `download.completed` → Imported
  - `download.failed` → Download failed
  - `import.failed` → Import failed
  - `game.released` → Request available
  - `game.delayed` → Generic "Release delayed: …"
  - `webhook.test` → Test

  Retries are de-duplicated by delivery id. While webhooks are enabled, polling no longer derives Imported or Download failed.
- **Questarr health:**
  - `/api/integration/ping` checks the key: expired is an error; expiring within 14 days, or a `requests`-only scope, is a warning.
  - `/api/ready` checks the database and IGDB.
  - Polling adds a library notice, e.g. "Library: 42 games (10 wanted, 30 owned, …)".
- **qBittorrent API key** (qBittorrent 5.2+), sent as `Authorization: Bearer`, as an alternative to the WebUI login.
- **`notifywizard doctor`:** a read-only ✔/⚠/✖ configuration check for the hub (environment) or for a connector (`--connector <connector.toml>`, including a TLS handshake with the hub). It exits non-zero on any ✖.

### Changed
- The source form only shows the inputs, secrets and options the selected app supports.
- Template editor: the variable palette is grouped by namespace in collapsible sections, so it no longer needs a page reload. The **Dark** preview applies the email layout's real `prefers-color-scheme: dark` styles instead of inverting colours.
- A **403** from an app is now reported as `access denied by upstream: <reason>`, separately from a 401 (`upstream authentication failed (check the API key / credentials)`). The reason is sanitized and capped at 160 characters.
- BookOrbit and Shelfmark keep polling when the key may not read requests. They report a health warning instead, e.g. "API key lacks book_request_access permission".
- `--env-file` accepts group-readable files (`0640`, as installed by `install.sh`). Group-writable or other-accessible files are still refused.
- `minijinja` upgraded from 2.x to 3.1.
- CI: the e2e smoke test sends through the real Python Apprise library (hash-pinned in `scripts/requirements-e2e.txt`) using `apprise://`, `json://` and `ntfy://`. The pins require Python 3.10+ and urllib3 2.8+ (patched advisories).
- CodeQL uses a config that ignores test code, fuzz targets and scripts.
- The `main` branch now requires status checks.
- The release notes footer now has getting-started steps: verify the download, install, run `doctor`, and initialise the wiki once.

### Security
- Optional HMAC-SHA256 webhook signatures (see Added). Prefix and hex are case-insensitive and compared in constant time. A wrong or missing signature returns `401` with reason `invalid signature`.
- Upstream 403 reasons are stripped of control characters, and URLs, e-mail addresses and token-like words become `[redacted]` before they reach the hub.
- After a failed qBittorrent login, further logins for that source are paused for 15 minutes to avoid qBittorrent's IP ban. Changing the credentials ends the pause.
- Fuzzing: cargo-fuzz targets (`apprise_ingest`, `apprise_url`, `ntfy_parse`, `template_render`) run in a weekly workflow (`fuzz.yml`, also runnable on demand).
- A new test, `sandbox_environment_stays_minimal`, re-verifies the template sandbox under MiniJinja 3. It checks there are no built-in filters, tests or globals, that the recursion limit holds, that auto-escaping is on, and the whitespace settings.

### Fixed
- JDownloader: `queryPackages` now sends `{"params": [...]}`. A bare JSON array was answered with HTTP 500.

## [0.2.0] - 2026-12-29

### Added
- **Newsletters** (`/newsletters`): scheduled daily, weekly or monthly digests built from the app APIs. The hub queues one job per source, the connector reads the local app and posts a report to `/connector/v1/newsletter`, and the hub renders and sends the digest. Each run is recorded once per period and missed slots are caught up within 24 h.
  - Per source: enable/disable, choose sections (new series, episodes, movies, artists, albums, books, audiobooks, podcast episodes, coming soon, requests fulfilled), set a category/genre/library filter and a maximum number of items.
  - Supported apps: Sonarr, Radarr, Lidarr, BookOrbit, Audiobookshelf and Shelfmark.
  - Four built-in templates (Modern, Compact, Magazine, Plain) or a custom template. Titles and overviews are truncated, sections show "+N more", and you choose the details to show (poster, overview, genres, rating, year, runtime, network, quality, link).
  - Delivered to any destination and/or as a Resend audience broadcast. Includes a live preview, **Send now**, run history and "skip when empty".
- **Redesigned UI** in the SoulSync style, still JavaScript-free. The new dashboard has a welcome hero, an onboarding checklist, app tiles with health badges, recent activity, latest deliveries, upcoming newsletters and quick actions. The layout works on phones.
- **Visual rule builder:** app and event pickers with icons, events grouped by category with a hint of which apps emit them, keyword include/exclude, "received via" (webhook, poll, Apprise, ntfy…), quiet hours, per-destination throttling, an explicit evaluation order, and a **Test rule** panel that explains every condition.
- **Apprise URL builder** (`/url-builder`) for every apprise-rs service. It offers a form per service, secret fields, scheme/format/overflow options, extra parameters, "paste an existing URL to edit" and one-click **Create destination**.
- **Template editor:** tabs for Subject/Text/Markdown/HTML, starting presets, a variable palette with a filter, a live preview for any sample app/event in a light or dark mail client, line-numbered errors, and version history with diffs.
- **App icons and brand colours** for every app in the UI, rules and emails.
- **Modern email layout:** responsive, table-based and aware of dark mode, with app-coloured headers, poster cards and a new `date` filter.
- **Health checks:** the connector reads each app's health endpoint (Servarr `/health`, Seerr status, Bazarr system health, Audiobookshelf ping, qBittorrent connection and free disk space, slskd server state, Questarr `/api/ready`) at most every 5 minutes. Results appear as badges on the dashboard and source pages.
- **New apps:** qBittorrent (WebUI API v2), Soulseek via slskd, JDownloader 2 (local Deprecated API), Questarr (game manager), and **Other app (Apprise / ntfy)** for anything that can push notifications. Download clients emit *Download added*, *Download completed* and *Download failed* events. qBittorrent also emits *Queue stalled*.
- **ntfy-compatible ingest** on the connector: `PUT|POST /ntfy/<topic>` and JSON `POST /ntfy`, authenticated with the source's ingest key. Priority and tags set the severity.
- **Fuller use of the app APIs:** newsletters read Servarr history, library and calendar, Audiobookshelf libraries and recent podcast episodes, and BookOrbit/Shelfmark books and requests.

### Changed
- Dependency updates: `toml` 1, `hmac` 0.13, `sha2` 0.11, `argon2` 0.6, `totp-rs` 6, `pulldown-cmark` 0.13, `jsonwebtoken` 12, `webpki-roots` 1, and the matching RustCrypto crates in apprise-rs.
- Time zones (newsletter schedules) use `jiff` with a bundled tz database instead of `chrono-tz`.
- `minijinja` stays on 2.x. The 3.x release changes the API and will be adopted separately.
- The stylesheet is served as `/static/app.css?v=<version>`, so browsers fetch the new CSS after an upgrade.
- Rules have an explicit **Order** field. Rules are evaluated by order, then name.

### Security
- Newsletter artwork and links are limited to public `https` URLs. App URLs, LAN hosts, `/MediaCover` paths and credentials are dropped on the connector and again on the hub.
- The ntfy endpoint rejects credentials in the URL (`?auth=`). Failed attempts count towards the per-IP rate limit.
- The qBittorrent session cookie is kept in memory only. App login passwords are sealed to the connector like API keys.
- URL builder secrets are never echoed back into the form, and the result page is not cached.

### Fixed
- The mobile navigation toggle no longer shows on desktop.
- The URL builder listed Microsoft Teams twice.
- Connector poll and newsletter errors are sanitized before they reach the hub, so no upstream URLs, keys or response bodies leak into the UI.

## [0.1.1] - 2026-12-28

### Fixed
- **Every browser form returned "Request blocked", starting with first-run setup.** The `no-referrer` referrer policy made browsers send `Origin: null`, which failed the hub's Origin check. The hub now uses `Referrer-Policy: same-origin`. When a browser still withholds the Origin, the hub falls back to Fetch Metadata (`Sec-Fetch-Site: same-origin`) and then to the Referer.

### Changed
- Opening the UI at an address other than `NOTIFYWIZARD_PUBLIC_URL` now shows an error naming both addresses and how to fix it, and logs a warning.

## [0.1.0] - 2026-12-28

First public release of **NotifyWizard**.

### Added
- **Hub:** a JavaScript-free web UI with workspaces, members, invites, rules, templates, destinations, deliveries (retry/replay) and an audit log. Sign-in uses argon2id plus mandatory TOTP, or OIDC SSO.
- **Connector:** a LAN agent for 14 apps (Sonarr, Radarr, Lidarr, Prowlarr, Whisparr v2/Eros, Seerr, Ombi, Unpackerr, Audiobookshelf, Bazarr, Shelfmark, Recyclarr, BookOrbit). It receives webhooks and Apprise-compatible ingest and does read-only API polling, keeping a durable encrypted outbox.
- **apprise-rs:** a native Rust notification engine covering 214 Apprise services.
- **Resend:** email delivery with idempotency keys and signed status webhooks.
- **Templates:** built-in HTML/CSS and text templates for each app and event, with a sandboxed live preview.
- **Encrypted object store:** the database, using AES-256-GCM with per-object keys, rotatable master keys and `notifywizard rekey`.
- **Built-in HTTPS server:** TLS 1.3 only, with `X25519MLKEM768` post-quantum hybrid key exchange, HTTP/2 and HSTS. Certificates come from an internal name-constrained CA, ACME (TLS-ALPN-01) or your own files, plus an optional HTTP→HTTPS redirect. Connectors can pin the hub CA.
- **Packaging:** a single static `notifywizard` executable for Linux x86_64 and aarch64, an idempotent `install.sh` and hardened systemd units (exposure score 1.4).
- **Supply chain:** CI (fmt, clippy, tests, end-to-end), cargo-deny, CodeQL, OpenSSF Scorecard, Dependabot, SHA-256 checksums, SPDX SBOM and build-provenance attestations for releases.

[Unreleased]: https://github.com/mrhass2319/NotifyWizard/compare/v0.3.0...HEAD
[0.3.0]: https://github.com/mrhass2319/NotifyWizard/compare/v0.2.1...v0.3.0
[0.2.1]: https://github.com/mrhass2319/NotifyWizard/compare/v0.2.0...v0.2.1
[0.2.0]: https://github.com/mrhass2319/NotifyWizard/compare/v0.1.1...v0.2.0
[0.1.1]: https://github.com/mrhass2319/NotifyWizard/compare/v0.1.0...v0.1.1
[0.1.0]: https://github.com/mrhass2319/NotifyWizard/releases/tag/v0.1.0
