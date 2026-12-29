# NotifyWizard

**NotifyWizard** is a Rust-only, security-first notification hub for the *Arr stack. It collects signals from Sonarr, Radarr, Lidarr, Prowlarr, Seerr and friends, normalizes them into a common event model, matches them against your rules, renders them with app-aware templates, and delivers them to more than 200 notification services or to email through Resend.

It ships as **one static Linux executable**, `notifywizard`, that contains both runtime roles (hub and connector) and the admin tools.

> [!NOTE]
> NotifyWizard is at version **0.3.0**. Version 0.2.0 added newsletters, a redesigned dashboard, a visual rule builder, an Apprise URL builder, health checks, an ntfy-compatible ingest and four new apps. Version 0.2.1 makes the ingest work with current Apprise and ntfy clients, and adds optional HMAC-signed webhooks, ingest diagnostics, a `doctor` command and a real dark-mode email preview. Version 0.3.0 adds a [Resend](Resend) account page with pickers, recipient lists and per-recipient segment delivery, opt-in [health notifications](Health-Notifications), and app discovery that fills rule and newsletter filters. See the [changelog](https://github.com/mrhass2319/NotifyWizard/blob/main/CHANGELOG.md). App support has been checked against upstream source code and API specs, not against live app instances. See [Known gaps](#known-gaps).

---

## Feature highlights

| Area | What you get |
|---|---|
| 🔌 **Apps** | Sonarr, Radarr, Lidarr, Prowlarr, Whisparr, Seerr, Ombi, Unpackerr, Audiobookshelf, Bazarr, Shelfmark, Recyclarr, BookOrbit, **qBittorrent, Soulseek (slskd), JDownloader, Questarr**, plus a custom source for any app that speaks Apprise or ntfy. |
| 📥 **Ingest** | *Arr webhooks (optionally [HMAC-signed](Connecting-Apps#signed-webhooks-hmac)), Apprise API v1/v2-compatible pushes (`apprise://`, `json://`), [ntfy-compatible publishes](ntfy-Ingest) (`/<topic>` or `/ntfy/<topic>`), and read-only API polling with [health checks](Connecting-Apps#health-checks) and [discovery](Connecting-Apps#discovery-and-metadata) of tags, profiles, genres and libraries. Per-source [ingest diagnostics](Troubleshooting#ingest-diagnostics) show what was accepted or rejected, and why. A webhook and a poll that see the same event are de-duplicated. |
| 🧭 **Routing** | A visual rule builder that matches on source, app, event type (41 normalized kinds), severity, keywords and origin, with [field filters](Rules-and-Templates#field-filters) (tags, quality profile, genre…), quiet hours, throttling and a "test rule" panel. |
| 🩺 **Health notifications** | Opt-in [alerts](Health-Notifications), sent once when a connector goes offline, a source is unreachable or its key stops working, an app reports a health warning or update, a destination keeps failing, or the Resend account has a problem, and once when it recovers. |
| 📰 **Newsletters** | [Scheduled digests](Newsletters) of new and upcoming media, read from the Sonarr, Radarr, Lidarr, Audiobookshelf, BookOrbit, Shelfmark and Questarr APIs. |
| 📝 **Templates** | Built-in templates per app and event, with app icons and colours and modern responsive email; sandboxed MiniJinja with a tabbed editor and a light/dark live preview. |
| 📤 **Delivery** | `apprise-rs`, a Rust-native Apprise engine with 214 services (with a [URL builder](URL-Builder)), plus [Resend](Resend) email with sender/segment/topic pickers, [recipient lists](Resend#recipient-lists) and one private email per recipient. Durable outbox with exponential backoff and operator replay. |
| 🔐 **Security** | Encrypted object store (AES-256-GCM per object), invite-only access with argon2id + TOTP or OIDC, a no-JavaScript UI with strict CSP, SSRF-safe egress. |
| 🌐 **HTTPS built in** | rustls + aws-lc-rs, TLS 1.3 only, post-quantum hybrid key exchange (`X25519MLKEM768`) preferred. Certificates from an internal name-constrained CA, Let's Encrypt (ACME TLS-ALPN-01) or your own files. |
| 📦 **Packaging** | One static musl binary for `x86_64` and `aarch64`, an idempotent `install.sh`, hardened systemd units, `SHA256SUMS` and build provenance attestations. |

## Mobile friendly

The UI has no JavaScript and adapts to small screens, so you can check deliveries and app health from your phone.

<p align="center"><img src="images/16-mobile-dashboard.png" alt="NotifyWizard dashboard on a phone, with the collapsed menu and app health tiles" width="300"></p>

## Architecture

NotifyWizard is split into two roles that run from the same executable:

- **Hub**: the internet-facing (or LAN-facing) service. It serves the web UI, stores everything in an encrypted object store, evaluates rules, renders templates and runs the delivery engine.
- **Connector**: a small LAN agent that sits next to your apps. It receives webhooks and Apprise/ntfy-style pushes, polls app APIs read-only (events, health, newsletter data), and forwards normalized events to the hub. It **only makes outbound connections**.

```mermaid
flowchart LR
  subgraph LAN["Your LAN"]
    A["Sonarr / Radarr / Lidarr /<br/>Prowlarr / Whisparr / Seerr /<br/>Ombi / Unpackerr"] -- "webhook (Basic auth)" --> C
    B["Audiobookshelf / Bazarr / Shelfmark /<br/>qBittorrent / slskd / JDownloader / …"] -- "Apprise /notify/&lt;key&gt;<br/>or ntfy /ntfy/&lt;topic&gt;" --> C
    C["notifywizard connector<br/>:8090"] -- "read-only GET polling" --> A
  end
  C == "HTTPS, outbound only<br/>(optionally CA-pinned)" ==> H
  subgraph HUB["notifywizard hub"]
    H["Connector API"] --> E["Events"] --> R["Rules"] --> T["Templates"] --> O["Outbox"]
    O --> AR["apprise-rs<br/>(214 services)"]
    O --> RS["Resend email"]
    UI["Web UI (no JS)"]
    DB[("Encrypted<br/>object store")]
  end
  AR --> S["Discord, Telegram, ntfy,<br/>Gotify, Slack, Matrix, …"]
  RS --> M["Email inboxes"]
```

<details>
<summary>Plain-text diagram</summary>

```text
 LAN                                         Internet-facing
┌──────────────────────────────┐  HTTPS    ┌──────────────────────────────────────┐
│ Sonarr/Radarr/... ──webhook──┤ outbound  │ notifywizard hub                     │
│ Audiobookshelf ──Apprise────▶│ connector ├─▶ events → rules → templates →       │
│ (polled read-only) ◀──GET────┤  only     │   outbox → apprise-rs / Resend       │
└──────────────────────────────┘           │ web UI (no JS) · encrypted objstore  │
                                           └──────────────────────────────────────┘
```

</details>

## The `notifywizard` executable

```text
notifywizard hub                      # web UI + delivery engine
notifywizard connector --config FILE  # LAN agent that receives webhooks / polls apps
notifywizard genkey [kid]             # new master key (kid:base64)
notifywizard gentoken                 # random token (setup token etc.)
notifywizard rekey <store-dir>        # re-encrypt a store under the primary key
notifywizard doctor [--connector FILE] # read-only configuration check (v0.2.1)
notifywizard version | help
```

Every subcommand also accepts `--env-file <path>`. The file must be `0600`, or `0640` since v0.2.1 (group-read, as `install.sh` installs it); variables already in the environment take precedence. `notifywizard doctor` *(v0.2.1)* checks a hub or connector configuration read-only; see [Operations → Doctor](Operations#doctor).

## Quick links

| I want to… | Go to |
|---|---|
| Try it in five minutes | [Getting Started](Getting-Started) |
| Install for real (installer, Docker, source) | [Installation](Installation) |
| Look up an environment variable or TOML key | [Configuration](Configuration) |
| Set up certificates | [HTTPS and TLS](HTTPS-and-TLS) |
| Hook up Sonarr, Radarr, qBittorrent… | [Connecting Apps](Connecting-Apps) |
| Receive ntfy publishes from any app | [ntfy-compatible Ingest](ntfy-Ingest) |
| Send to Discord, ntfy, email… | [Destinations](Destinations) · [URL Builder](URL-Builder) · [Resend](Resend) |
| Get told when something breaks | [Health Notifications](Health-Notifications) |
| Decide what gets sent and how it looks | [Rules and Templates](Rules-and-Templates) |
| Send a weekly "what's new" digest | [Newsletters](Newsletters) |
| Understand the threat model | [Security Model](Security-Model) |
| Back up, upgrade, rotate keys | [Operations](Operations) |
| Fix a problem | [Troubleshooting](Troubleshooting) · [FAQ](FAQ) |
| Build or contribute | [Development](Development) |

## Known gaps

> [!WARNING]
> Be aware of these limitations before relying on NotifyWizard in production.

- App support has been verified against upstream source code and API specs, **not against live app instances**.
- Whisparr Eros, Unpackerr `/api/history`, and the BookOrbit/Shelfmark request response shapes are **assumed**. v0.2.0 added more assumptions (Questarr, newsletter endpoints), v0.2.1 adds the qBittorrent API key as a Bearer token, and v0.3.0 adds the optional metadata and health endpoints (which fall back on 404). They are listed in [Connecting Apps → API assumptions](Connecting-Apps#api-assumptions). JDownloader, Questarr, BookOrbit, Shelfmark and Soulseek (slskd) are marked **Beta** in the UI.
- Mail clients' own dark-mode transformations (Gmail, Outlook) can differ from the editor's **Dark** preview.
- `apprise-rs` does not port the desktop, OS, printer or USB Apprise plugins, and **does not support attachments**. Tier-2 services are contract-tested against mocks only, not live accounts.
- ACME (Let's Encrypt) mode has **not been tested against a live CA**; use `NOTIFYWIZARD_ACME_STAGING=1` first.
- Storage is the local filesystem only: **one hub instance per data directory**.

## About this wiki

These pages live in `docs/wiki/` in the repository, and the `wiki.yml` workflow publishes them to the GitHub wiki. The GitHub wiki has to be **initialised once** by creating any page at <https://github.com/mrhass2319/NotifyWizard/wiki>. Until then the sync job skips with a notice.

## License

MIT. `apprise-rs` ports behaviour from [Apprise](https://github.com/caronc/apprise) (BSD-2-Clause); see `NOTICE` in the repository.

Source code and releases: <https://github.com/mrhass2319/NotifyWizard>
