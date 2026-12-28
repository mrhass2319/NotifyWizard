# NotifyWizard

**NotifyWizard** is a Rust-only, security-first notification hub for the *Arr stack. It collects signals from Sonarr, Radarr, Lidarr, Prowlarr, Seerr and friends, normalizes them into a common event model, matches them against your rules, renders them with app-aware templates, and delivers them to more than 200 notification services or to email through Resend.

It ships as **one static Linux executable**, `notifywizard`, that contains both runtime roles (hub and connector) and the admin tools.

> [!NOTE]
> NotifyWizard is at version **0.1.0**. App support has been checked against upstream source code and API specs, not against live app instances. See [Known gaps](#known-gaps).

---

## Feature highlights

| Area | What you get |
|---|---|
| 📥 **Ingest** | *Arr webhooks, Apprise API-compatible pushes (`/notify/<key>`), and read-only API polling. A webhook and a poll that see the same event are de-duplicated. |
| 🧭 **Routing** | Rules match on source, app, event type (39 normalized kinds) and minimum severity, and fan out to one or more destinations. |
| 📝 **Templates** | Built-in templates per app and event; sandboxed MiniJinja for subject, text, Markdown and HTML, with a live preview. |
| 📤 **Delivery** | `apprise-rs`, a Rust-native Apprise engine with 214 services, plus the Resend email API. Durable outbox with exponential backoff and operator replay. |
| 🔐 **Security** | Encrypted object store (AES-256-GCM per object), invite-only access with argon2id + TOTP or OIDC, a no-JavaScript UI with strict CSP, SSRF-safe egress. |
| 🌐 **HTTPS built in** | rustls + aws-lc-rs, TLS 1.3 only, post-quantum hybrid key exchange (`X25519MLKEM768`) preferred. Certificates from an internal name-constrained CA, Let's Encrypt (ACME TLS-ALPN-01) or your own files. |
| 📦 **Packaging** | One static musl binary for `x86_64` and `aarch64`, an idempotent `install.sh`, hardened systemd units, `SHA256SUMS` and build provenance attestations. |

## Architecture

NotifyWizard is split into two roles that run from the same executable:

- **Hub**: the internet-facing (or LAN-facing) service. It serves the web UI, stores everything in an encrypted object store, evaluates rules, renders templates and runs the delivery engine.
- **Connector**: a small LAN agent that sits next to your apps. It receives webhooks and Apprise-style pushes, polls app APIs read-only, and forwards normalized events to the hub. It **only makes outbound connections**.

```mermaid
flowchart LR
  subgraph LAN["Your LAN"]
    A["Sonarr / Radarr / Lidarr /<br/>Prowlarr / Whisparr / Seerr /<br/>Ombi / Unpackerr"] -- "webhook (Basic auth)" --> C
    B["Audiobookshelf / Bazarr /<br/>Shelfmark / Recyclarr"] -- "Apprise push /notify/&lt;key&gt;" --> C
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
notifywizard version | help
```

Every subcommand also accepts `--env-file <path>` (the file must be `chmod 600`; variables already in the environment take precedence).

## Quick links

| I want to… | Go to |
|---|---|
| Try it in five minutes | [Getting Started](Getting-Started) |
| Install for real (installer, Docker, source) | [Installation](Installation) |
| Look up an environment variable or TOML key | [Configuration](Configuration) |
| Set up certificates | [HTTPS and TLS](HTTPS-and-TLS) |
| Hook up Sonarr, Radarr, Seerr… | [Connecting Apps](Connecting-Apps) |
| Send to Discord, ntfy, email… | [Destinations](Destinations) |
| Decide what gets sent and how it looks | [Rules and Templates](Rules-and-Templates) |
| Understand the threat model | [Security Model](Security-Model) |
| Back up, upgrade, rotate keys | [Operations](Operations) |
| Fix a problem | [Troubleshooting](Troubleshooting) · [FAQ](FAQ) |
| Build or contribute | [Development](Development) |

## Known gaps

> [!WARNING]
> Be aware of these limitations before relying on NotifyWizard in production.

- App support has been verified against upstream source code and API specs, **not against live app instances**.
- Whisparr Eros, Unpackerr `/api/history`, and the BookOrbit/Shelfmark request response shapes are **assumed**.
- `apprise-rs` does not port the desktop, OS, printer or USB Apprise plugins, and **does not support attachments**. Tier-2 services are contract-tested against mocks only, not live accounts.
- ACME (Let's Encrypt) mode has **not been tested against a live CA**; use `NOTIFYWIZARD_ACME_STAGING=1` first.
- Storage is the local filesystem only: **one hub instance per data directory**.

## License

MIT. `apprise-rs` ports behaviour from [Apprise](https://github.com/caronc/apprise) (BSD-2-Clause); see `NOTICE` in the repository.

Source code and releases: <https://github.com/mrhass2319/NotifyWizard>
