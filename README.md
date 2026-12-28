# Arr Apprise

A Rust-only, security-first notification hub for the *Arr stack. Signals from your apps (webhooks, read-only API polling, and Apprise-compatible pushes) are normalized, matched against rules, rendered with app-specific templates, and delivered through a built-in Rust Apprise engine or the Resend email API.

```
 LAN                                         Internet-facing
┌──────────────────────────────┐  HTTPS    ┌──────────────────────────────────────┐
│ Sonarr/Radarr/... ──webhook──┤ outbound  │ arr-apprise hub                      │
│ Audiobookshelf ──Apprise────▶│ connector ├─▶ events → rules → templates →       │
│ (polled read-only) ◀──GET────┤  only     │   outbox → apprise-rs / Resend       │
└──────────────────────────────┘           │ web UI (no JS) · encrypted objstore  │
                                           └──────────────────────────────────────┘
```

## Install (Linux, single executable)

Everything ships as one static binary, `arr-apprise`, built for x86_64 and aarch64 with no runtime dependencies. Subcommands: `hub`, `connector`, `genkey`, `gentoken`, `rekey`, `version`. Follow **[docs/LINUX_INSTALL.md](docs/LINUX_INSTALL.md)**: unpack the release tarball, run `sudo ./install.sh`, then open `/setup`.

Build the release artifacts yourself (requires [zig](https://ziglang.org) and `cargo install cargo-zigbuild`):

```sh
scripts/build_linux_release.sh        # -> dist/arr-apprise-<ver>-linux-{x86_64,aarch64}.tar.gz + SHA256SUMS
```

## Crates

| Crate | Purpose |
|---|---|
| [`arr-apprise`](crates/arr-apprise) | The single executable: subcommand dispatcher for hub, connector and key tools. |
| [`hub`](crates/hub) | Multi-user web UI and API, routing, durable outbox, Resend webhooks. See its README for env vars and the security model. |
| [`connector`](crates/connector) | LAN agent: receives webhooks, `/notify/<key>` Apprise ingest, polls apps, forwards events outbound to the hub. |
| [`adapters`](crates/adapters) | Per-app webhook parsing, polling and capabilities. |
| [`apprise-rs`](crates/apprise-rs) | Rust re-implementation of Apprise URL schemes, with an SSRF-safe transport. |
| [`resend-client`](crates/resend-client) | Resend send (idempotent) + Svix webhook verification. |
| [`templates`](crates/templates) | Sandboxed templates (subject/text/markdown/HTML) and built-in sets per app and event. HTML is sanitized and contains no scripts. |
| [`objstore`](crates/objstore) | Encrypted object store used as the database: AES-256-GCM per object, HMAC-hashed names, CAS versions, key rotation. |
| [`shared-types`](crates/shared-types) | Wire and domain contracts (apps, 39 event kinds, connector protocol). |

## Supported applications

| App | Webhook | Poll | Apprise ingest | Notes |
|---|---|---|---|---|
| Sonarr v4 (API v3) | ✓ | ✓ | | |
| Radarr v5+ (API v3) | ✓ | ✓ | | |
| Lidarr (API v1) | ✓ | ✓ | | |
| Prowlarr (API v1) | ✓ | ✓ | | no custom webhook headers upstream |
| Whisparr v2 / Eros | ✓ | ✓ | | sensitive by default; Eros is branch-only, unverified |
| Seerr / Overseerr / Jellyseerr | ✓ | ✓ | | Phase 2 |
| Ombi | ✓ | ✓ | | Phase 2 |
| Bazarr | | ✓ | ✓ | Phase 2 |
| Unpackerr | ✓ | ✓ | | Phase 2 |
| Recyclarr | | ✓ | ✓ | Phase 2 |
| Audiobookshelf | | ✓ | ✓ | Phase 2 (set "Apprise API URL") |
| Shelfmark | | ✓ | ✓ | Phase 2 |
| BookOrbit | | ✓ | | Phase 2, read-only GET polling |
| Readarr | — | — | — | not supported: archived upstream |

The **Connections** page in the hub shows each app's exact capabilities and setup steps.

## Delivery

- **apprise-rs (200+ services):** a Rust port of every network-capable upstream Apprise plugin.
  - Chat and workspace apps, social networks, mobile push, incident and ops tools, about 50 SMS gateways, transactional email and cloud APIs (SES/SNS/Graph/FCM/Web Push).
  - Non-HTTP protocols: MQTT, IRC, XMPP, AMQP, SMPP, remote syslog, Growl and APRS.
  - The core set (email, Discord, Slack, Teams, Telegram, Matrix, ntfy, Gotify, Pushover and more) has the deepest contract tests.
  - The full searchable catalog is on the Destinations page; see [crates/apprise-rs/README.md](crates/apprise-rs/README.md).
- **Resend:** HTML and text email sent with `Idempotency-Key` = delivery id. Delivery, bounce and complaint statuses arrive through signed webhooks at `/webhooks/resend/<workspace>`.
- **Retries:** exponential backoff (30 s·2ⁿ, capped at 1 h, 8 attempts, then `dead`). If an Apprise result is ambiguous, the delivery is marked `unknown` and must be replayed by an operator, which avoids duplicate sends.

## Quick start (development)

```sh
cargo build --release -p arr-apprise
export ARR_APPRISE_MASTER_KEYS="$(./target/release/arr-apprise genkey k1)"
ARR_APPRISE_PUBLIC_URL=http://127.0.0.1:8080 ARR_APPRISE_INSECURE_COOKIES=1 \
  ./target/release/arr-apprise hub          # prints a one-time setup token
# open http://127.0.0.1:8080/setup, then Connections → Add connector
./target/release/arr-apprise connector --config connector.toml   # separate master key in production
```

Production: enable the built-in HTTPS server (`ARR_APPRISE_TLS=internal|acme|files`, see [docs/LINUX_INSTALL.md §5](docs/LINUX_INSTALL.md#5-https-the-built-in-server)) or run with `ARR_APPRISE_TLS=off` behind a TLS reverse proxy. Container builds are in [docker/](docker); see [docker/compose.example.yml](docker/compose.example.yml). Back up the data directory **and** its master keys. Without the keys the data cannot be read.

An end-to-end smoke test (hub + connector + Sonarr webhook + local sink) lives in [scripts/e2e_smoke.py](scripts/e2e_smoke.py).

## Security summary

- Written entirely in Rust with `unsafe_code = forbid` and rustls only. CI runs clippy `-D warnings` and `cargo deny` (RustSec advisories, licenses, sources).
- Built-in HTTPS server (rustls + aws-lc-rs): TLS 1.3 only, post-quantum hybrid key exchange (X25519MLKEM768) preferred, HTTP/2, HSTS, no 0-RTT, handshake/header timeouts and connection caps. Certificates come from a name-constrained internal CA, Let's Encrypt (ACME TLS-ALPN-01) or your own files; private keys live only in the encrypted store. Connectors can pin the hub's CA (`hub_ca`) and serve their webhook listener over TLS too.
- Invite-only access: argon2id + TOTP or OIDC (PKCE + nonce). Sessions use `__Host-` cookies. CSRF is checked with a token plus Origin. Logins are rate-limited.
- Strict CSP with no JavaScript. Previews of user templates run in a sandboxed iframe.
- Encryption at rest:
  - Every object is encrypted.
  - Upstream API keys are sealed to the connector's X25519 key; the hub cannot read them.
  - Tokens are stored only as hashes.
- The connector only makes outbound connections. Polling uses GET only and pins requests to the source's origin, and API keys go in headers, never in query strings.
- SSRF-safe egress: private and metadata addresses are blocked unless explicitly allowed per workspace.

## Known gaps

- App support has been checked against upstream source code and API specs, not against live app instances.
- Whisparr Eros, Unpackerr `/api/history`, and the BookOrbit/Shelfmark request response shapes are assumed.
- `apprise-rs` ports every network-capable Apprise plugin. It doesn't port the desktop, OS, printer or USB plugins, and it doesn't support attachments. Tier-2 services are contract-tested against mocks only, not live accounts.
- Storage is the local filesystem only: one hub instance per data directory.

## License

MIT (see [LICENSE](LICENSE)). `apprise-rs` ports behaviour from Apprise (BSD-2-Clause). See [NOTICE](NOTICE).
