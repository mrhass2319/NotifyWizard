# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/).

## [Unreleased]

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

[Unreleased]: https://github.com/mrhass2319/NotifyWizard/compare/v0.2.0...HEAD
[0.2.0]: https://github.com/mrhass2319/NotifyWizard/compare/v0.1.1...v0.2.0
[0.1.1]: https://github.com/mrhass2319/NotifyWizard/compare/v0.1.0...v0.1.1
[0.1.0]: https://github.com/mrhass2319/NotifyWizard/releases/tag/v0.1.0
