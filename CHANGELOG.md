# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/).

## [Unreleased]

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

[Unreleased]: https://github.com/mrhass2319/NotifyWizard/compare/v0.1.1...HEAD
[0.1.1]: https://github.com/mrhass2319/NotifyWizard/compare/v0.1.0...v0.1.1
[0.1.0]: https://github.com/mrhass2319/NotifyWizard/releases/tag/v0.1.0
