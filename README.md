<div align="center">

# 🧙 NotifyWizard

**Security-first notification hub for the \*Arr stack, written entirely in Rust.**

Turn Sonarr, Radarr, Lidarr, Prowlarr, Seerr and friends into rich, templated notifications on 200+ services and email, from one static binary.

[![CI](https://github.com/mrhass2319/NotifyWizard/actions/workflows/ci.yml/badge.svg)](https://github.com/mrhass2319/NotifyWizard/actions/workflows/ci.yml)
[![CodeQL](https://github.com/mrhass2319/NotifyWizard/actions/workflows/codeql.yml/badge.svg)](https://github.com/mrhass2319/NotifyWizard/actions/workflows/codeql.yml)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/mrhass2319/NotifyWizard/badge)](https://scorecard.dev/viewer/?uri=github.com/mrhass2319/NotifyWizard)
[![Release](https://img.shields.io/github/v/release/mrhass2319/NotifyWizard?sort=semver)](https://github.com/mrhass2319/NotifyWizard/releases/latest)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
![Rust](https://img.shields.io/badge/rust-1.85%2B-orange?logo=rust)
![unsafe forbidden](https://img.shields.io/badge/unsafe-forbidden-success)

[**Quick start**](#-quick-start) · [**Documentation**](https://github.com/mrhass2319/NotifyWizard/wiki) · [**Releases**](https://github.com/mrhass2319/NotifyWizard/releases) · [**Security**](SECURITY.md) · [**Contributing**](CONTRIBUTING.md)

</div>

---

## ✨ Highlights

| | |
|---|---|
| 🔌 **18 apps out of the box** | Sonarr, Radarr, Lidarr, Prowlarr, Whisparr (v2 / Eros), Seerr/Overseerr/Jellyseerr, Ombi, Unpackerr, Audiobookshelf, Bazarr, Shelfmark, Recyclarr, BookOrbit, plus **new in v0.2.0**: qBittorrent (API key or login), Soulseek (slskd), JDownloader and Questarr. Integrations not yet verified on all versions are marked **Beta**. |
| 📥 **Drop-in ingest** | Any other app can push with current Apprise (`apprise://host:8090/KEY`, `json://`, `ntfy://KEY@host:8090/topic?auth=token`) or any ntfy client pointed at `http://host:8090`. Webhooks can be **HMAC-signed**, and the source page shows copy-ready URLs plus accepted/rejected counts with the last rejection reason. |
| 📰 **Newsletters** | Scheduled daily, weekly or monthly digests of what's new and coming soon, read straight from the Sonarr, Radarr, Lidarr, Audiobookshelf, BookOrbit, Shelfmark and Questarr (new and upcoming games) APIs. Choose per-app sections, tick categories discovered from the apps, and pick one of four templates. |
| 📣 **214 notification services** | `apprise-rs` is a native Rust port of every network-capable [Apprise](https://github.com/caronc/apprise) plugin: Discord, Telegram, Slack, Teams, Matrix, ntfy, Gotify, Pushover, email, SMS gateways, MQTT and more. A built-in **URL builder** creates the URL for any of them. |
| ✉️ **Resend email** | Modern, responsive, dark-mode-aware HTML email with idempotency keys and signed delivery, bounce and complaint webhooks. **New in v0.3.0:** a Resend account page (domains, inboxes, segments, webhooks, 7-day stats), one-click webhook registration, sender/segment/topic pickers, **recipient lists**, and one private email per recipient for lists and segments. Newsletters can go out as Resend segment broadcasts, optionally limited to a topic. |
| 🎨 **App-specific templates** | Built-in templates for every app and event, with original app icons and colours. The tabbed editor has a grouped variable palette, version history, and a live preview that renders the email's real light and dark-mode styles. |
| 🖥️ **Modern, JavaScript-free web UI** | A redesigned dashboard with app health at a glance, a visual rule builder (keywords, field filters, quiet hours, throttling, "test rule"), deliveries with retry and replay, an audit log, members and SSO. Works on phones too. |
| 🩺 **Health checks and alerts** | The connector reads each app's health API (Servarr health, disk space, updates and overdue tasks; Seerr/Bazarr status; qBittorrent disk space; slskd connection…) and shows badges in the UI. **New in v0.3.0:** opt-in health notifications, sent once when a connector goes offline, a source is unreachable or its key stops working, an app warns, a destination keeps failing, or the Resend account has issues, and once when it recovers. |
| 🧭 **Less typing** | **New in v0.3.0:** the connector discovers each app's version, instance name, tags, quality profiles, indexers, categories, genres and libraries. These fill the rule builder's field filters and the newsletter checkboxes, and Servarr tag/profile ids show as names. |
| 🔐 **Encrypted object store database** | Every record is encrypted with AES-256-GCM under rotatable master keys. App API keys are sealed to the connector, so the hub never sees them. |
| 🔒 **Built-in hardened HTTPS** | rustls with aws-lc-rs: TLS 1.3 only, post-quantum `X25519MLKEM768`, HTTP/2 and HSTS. Certificates come from an internal name-constrained CA, Let's Encrypt (ACME) or your own files. |
| 📦 **One static executable** | `notifywizard` for Linux x86_64 and aarch64 (musl), with no runtime dependencies. Ships with a hardened systemd installer, signed build provenance and a read-only `notifywizard doctor` configuration check. |

## 📸 Screenshots

<p align="center"><img src="docs/wiki/images/02-dashboard.png" alt="NotifyWizard dashboard with app tiles, health badges, recent activity and upcoming newsletters" width="100%"></p>

<table>
  <tr>
    <td width="50%"><img src="docs/wiki/images/09-rule-builder.png" alt="Visual rule builder with app, event, keyword and quiet-hours conditions" width="100%"><br><sub><b>Visual rule builder</b></sub></td>
    <td width="50%"><img src="docs/wiki/images/11-newsletters.png" alt="Newsletters list with schedules and next run times" width="100%"><br><sub><b>Scheduled newsletters</b></sub></td>
  </tr>
  <tr>
    <td width="50%"><img src="docs/wiki/images/06-url-builder.png" alt="Apprise URL builder service picker" width="100%"><br><sub><b>Apprise URL builder</b></sub></td>
    <td width="50%"><img src="docs/wiki/images/14-template-editor.png" alt="Template editor with tabs and a live email preview" width="100%"><br><sub><b>Template editor with live preview</b></sub></td>
  </tr>
</table>

More screenshots are in the [wiki](https://github.com/mrhass2319/NotifyWizard/wiki).

## 🏗️ Architecture

```mermaid
flowchart LR
  subgraph LAN["Your LAN"]
    S["Sonarr / Radarr / Lidarr / …"] -- webhook --> C
    A["Audiobookshelf / Bazarr / qBittorrent / …"] -- "Apprise / ntfy push" --> C
    C -- "read-only polling, health,<br/>newsletter data" --> S
    C["notifywizard connector<br/>encrypted local store"]
  end
  C -- "outbound HTTPS only<br/>(CA-pinned)" --> H
  subgraph HUB["notifywizard hub"]
    H["Ingest API"] --> R["Rules engine"] --> T["Templates"] --> O["Outbox + retries"]
    O --> AP["apprise-rs<br/>214 services"]
    O --> RS["Resend email"]
    UI["Web UI (no JS)<br/>built-in TLS 1.3"]
    DB[("Encrypted<br/>object store")]
  end
  AP --> N["Discord · Telegram · ntfy · Slack · …"]
  RS --> E["Email inboxes"]
```

The **connector** sits next to your apps and only ever makes outbound connections. The **hub** can run on the same machine or anywhere else. Both roles are provided by the same `notifywizard` binary.

## 🚀 Quick start

```bash
# 1. Download the release for your architecture and verify it
VER=0.3.0; ARCH=$(uname -m)
curl -LO https://github.com/mrhass2319/NotifyWizard/releases/download/v$VER/notifywizard-$VER-linux-$ARCH.tar.gz
curl -LO https://github.com/mrhass2319/NotifyWizard/releases/download/v$VER/SHA256SUMS
sha256sum -c --ignore-missing SHA256SUMS
gh attestation verify notifywizard-$VER-linux-$ARCH.tar.gz --repo mrhass2319/NotifyWizard   # optional, proves provenance

# 2. Install (creates the user, keys, config and hardened systemd units)
tar xzf notifywizard-$VER-linux-$ARCH.tar.gz && cd notifywizard-$VER-linux-$ARCH
sudo ./install.sh

# 3. Start and open the UI
sudo systemctl enable --now notifywizard-hub
#    -> https://<server-ip>:8443/setup  (setup token: sudo grep SETUP_TOKEN /etc/notifywizard/hub.env)
```

Then go to **Connections → Add connector**, paste the snippet into `/etc/notifywizard/connector.toml`, and run `sudo systemctl enable --now notifywizard-connector`.

📖 The full walkthrough is in the [Linux installation guide](docs/LINUX_INSTALL.md) and the [Getting Started](https://github.com/mrhass2319/NotifyWizard/wiki/Getting-Started) wiki page. For Docker, see [docker/compose.example.yml](docker/compose.example.yml).

## 🧰 Command line

```text
notifywizard hub                       web UI + delivery engine
notifywizard connector --config FILE   LAN agent that receives webhooks / polls apps
notifywizard genkey [kid]              new master key (kid:base64)
notifywizard gentoken                  random token (setup token, …)
notifywizard rekey <store-dir>         re-encrypt a store under the primary key
notifywizard doctor [--connector FILE] read-only configuration check (✔/⚠/✖)
notifywizard version | help
```

## 🛡️ Security at a glance

- **Memory-safe Rust only.** `unsafe_code = forbid` across the workspace, and rustls everywhere (no OpenSSL).
- **Transport:** TLS 1.3 only, with post-quantum hybrid key exchange, HSTS, no 0-RTT, and handshake/header timeouts and connection caps. Connectors pin the hub's CA.
- **Identity:** invite-only accounts, argon2id passwords with mandatory TOTP, or OIDC (PKCE + nonce). `__Host-` cookies, CSRF token plus Origin checks, and rate-limited logins.
- **Data at rest:** an encrypted object store with per-object DEKs and key rotation (`rekey`). Tokens are stored only as hashes, and app credentials are sealed to the connector's X25519 key.
- **Egress:** SSRF protection blocks private and metadata addresses unless you explicitly approve them per workspace.
- **Web:** a strict CSP and no JavaScript. Template previews are rendered in a sandboxed iframe.
- **Host:** systemd sandboxing (`systemd-analyze security` exposure **1.4 OK**), master keys delivered as systemd credentials, and a dedicated system user.
- **Supply chain:** `cargo deny` (RustSec, licenses, sources), CodeQL, Dependabot, OpenSSF Scorecard, SHA-256 checksums and [build provenance attestations](https://docs.github.com/actions/security-guides/using-artifact-attestations-to-establish-provenance-for-builds) on every release.

To report a vulnerability, see [SECURITY.md](SECURITY.md). Please do not open public issues for security problems.

## 📚 Documentation

| Topic | Where |
|---|---|
| Install, configure, HTTPS, operations | [docs/LINUX_INSTALL.md](docs/LINUX_INSTALL.md) |
| Full documentation | [GitHub Wiki](https://github.com/mrhass2319/NotifyWizard/wiki) (source: [docs/wiki/](docs/wiki/Home.md)) |
| Hub configuration reference | [crates/hub/README.md](crates/hub/README.md) |
| Connector configuration reference | [crates/connector/README.md](crates/connector/README.md) |
| Notification services | [crates/apprise-rs/README.md](crates/apprise-rs/README.md) |
| Templates | [crates/templates/README.md](crates/templates/README.md) |
| Storage format and key rotation | [crates/objstore/README.md](crates/objstore/README.md) |
| Release history | [CHANGELOG.md](CHANGELOG.md) |

## 🧑‍💻 Development

```bash
cargo build --workspace
cargo test --workspace                          # 360+ unit/integration tests
cargo clippy --workspace --all-targets -- -D warnings
cargo deny check
python3 scripts/e2e_smoke.py [--tls]            # hub + connector + webhook end-to-end
scripts/build_linux_release.sh                  # static musl release (needs zig + cargo-zigbuild)
```

| Crate | Purpose |
|---|---|
| `notifywizard` | The single executable (subcommand dispatcher) |
| `hub` | Web UI, auth, rules, delivery outbox, connector API |
| `connector` | LAN agent: webhooks, Apprise and ntfy ingest, polling, health checks, newsletter jobs, outbox |
| `apprise-rs` | Rust Apprise engine (214 services) |
| `resend-client` | Resend email API and webhook verification |
| `templates` | Sandboxed MiniJinja templates, built-in app and newsletter templates, email layout |
| `adapters` | Per-app webhook parsers, read-only pollers, health checks and newsletter collectors |
| `objstore` | Encrypted object store (the database) |
| `tls-server` | Built-in HTTPS server and certificate management |
| `shared-types` | Cross-crate contracts and protocol types |

See [CONTRIBUTING.md](CONTRIBUTING.md) for the workflow and coding standards.

## ⚠️ Known limitations

- App support has been checked against upstream source code and API specifications, not against every live app version. Whisparr Eros, Unpackerr `/api/history`, and the BookOrbit/Shelfmark payload shapes are assumptions.
- Also unverified against live instances (JDownloader, Questarr, BookOrbit, Shelfmark and slskd are marked **Beta**):
  - The qBittorrent API key (qBittorrent 5.2+) is sent as a `Bearer` token.
  - Without its signed webhooks, Questarr download failures are inferred from game status changes (`downloading → wanted`).
  - BookOrbit newsletters read `/api/v1/books`.
  - The shape of Shelfmark's `/api/status` is assumed.
  - Sonarr/Radarr/Lidarr newsletters use `history/since` filtered by an `eventType` name.
  - The v0.3.0 metadata and health endpoints (e.g. Bazarr `/api/badges`, JDownloader `getSystemInfos`) are optional and fall back on 404.
  See the [per-app notes](docs/wiki/Connecting-Apps.md#api-assumptions).
- Resend pickers, the account page, webhook registration and segment destinations need a **full-access** Resend API key. A sending-only key works with manually entered senders and recipients. List and segment deliveries are capped at 1000 recipients.
- Discovered values (rule field filters, newsletter checkboxes, the source **Discovered** panel) appear only after the connector's first poll, and are refreshed about every 30 minutes.
- BookOrbit request events need an API key with the `book_request_access` permission. Without it, only a health warning is shown.
- Some mail clients (Gmail, Outlook) apply their own dark-mode changes, so they can differ from the editor's dark preview.
- `apprise-rs` does not port the desktop, OS, printer or USB plugins, and it doesn't support attachments. Every service has a contract test against a mock server, but tier-2 services aren't tested against live accounts.
- ACME (Let's Encrypt) issuance is implemented but has not been exercised against a live CA in CI.
- Storage is the local filesystem only, so run one hub instance per data directory.

## 📄 License

[MIT](LICENSE). `apprise-rs` ports behaviour from [Apprise](https://github.com/caronc/apprise) (BSD-2-Clause); see [NOTICE](NOTICE).

<div align="center"><sub>Built with 🦀 Rust · Not affiliated with the Servarr, Apprise or Resend projects.</sub></div>
