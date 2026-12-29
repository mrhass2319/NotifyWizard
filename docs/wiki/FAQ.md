# FAQ

## General

<details>
<summary><strong>What is NotifyWizard, in one sentence?</strong></summary>

A self-hosted, Rust-only notification hub that turns events from Sonarr, Radarr and the rest of the *Arr stack into well-formatted messages for 200+ services (via the built-in Apprise engine) and email (via Resend), with all data encrypted at rest.
</details>

<details>
<summary><strong>How is it different from configuring notifications in each *Arr app?</strong></summary>

You configure each app **once** (a webhook to the connector) and manage destinations, routing rules, templates, quotas, retries and delivery history centrally. Credentials for Discord, Telegram, SMTP and so on live in one encrypted place instead of being copied into every app.
</details>

<details>
<summary><strong>Do I need Python or the upstream Apprise project?</strong></summary>

No. `apprise-rs` is a Rust port of Apprise's URL formats and service behaviour, compiled into the binary. Python is only used by the developer end-to-end test.
</details>

<details>
<summary><strong>Is it affiliated with Servarr, Apprise or Resend?</strong></summary>

No. NotifyWizard is an independent project. `apprise-rs` ports behaviour from [Apprise](https://github.com/caronc/apprise) (BSD-2-Clause) and credits it in `NOTICE`.
</details>

## Architecture

<details>
<summary><strong>Why are there two components (hub and connector)?</strong></summary>

The **connector** sits next to your apps on the LAN, receives their webhooks and polls their APIs. The **hub** hosts the UI and talks to notification services. This split means the hub never needs to reach into your LAN, app API keys are sealed so that only the connector can read them, and the hub can live on a different host or network segment. See [Security Model](Security-Model).
</details>

<details>
<summary><strong>Can I run both on one machine?</strong></summary>

Yes, that is the default: `sudo ./install.sh` installs both. Use `--hub` or `--connector` to split them across hosts. A hub can serve several connectors.
</details>

<details>
<summary><strong>What database does it use?</strong></summary>

None externally. The `objstore` crate is an encrypted object store on the local filesystem: each record is encrypted with AES-256-GCM, and even file names are HMAC-hashed. There is nothing to install or tune.
</details>

<details>
<summary><strong>Can I run several hub instances for high availability?</strong></summary>

No. Storage is local, and each data directory holds an exclusive process lock. Run one hub per data directory and rely on backups plus `Restart=on-failure` for resilience.
</details>

## Apps and destinations

<details>
<summary><strong>Which apps are supported?</strong></summary>

Sonarr, Radarr, Lidarr, Prowlarr, Whisparr, Seerr/Overseerr/Jellyseerr, Ombi, Unpackerr, Bazarr, Recyclarr, Audiobookshelf, Shelfmark and BookOrbit. Since v0.2.0 also qBittorrent, Soulseek (slskd), JDownloader 2 and Questarr. Any other app that can send Apprise or ntfy notifications can use an **Other app (Apprise / ntfy)** source. See the capability table in [Connecting Apps](Connecting-Apps#supported-applications).
</details>

<details>
<summary><strong>Why is Readarr not supported?</strong></summary>

Readarr has been archived upstream. For books, Audiobookshelf, Shelfmark and BookOrbit are supported.
</details>

<details>
<summary><strong>Can I send attachments or images?</strong></summary>

Not yet. `apprise-rs` does not support attachments, and Apprise pushes that include `attach` are delivered without them.
</details>

<details>
<summary><strong>Can apps that only support ntfy send to NotifyWizard?</strong></summary>

Yes. Since v0.2.0 the connector accepts ntfy publishes on `/ntfy/<topic>`, and since v0.2.1 also at the root (`/<topic>`). Point the app's ntfy server at `http://<connector>:8090` (or `…/ntfy`) and use the source's ingest key as the access token. From Apprise, use `ntfy://<ingest_key>@<connector>:8090/<topic>?auth=token`. See [ntfy-compatible Ingest](ntfy-Ingest).
</details>

<details>
<summary><strong>Can NotifyWizard send a weekly "what's new" email?</strong></summary>

Yes: see [Newsletters](Newsletters). It reads Sonarr, Radarr, Lidarr, Audiobookshelf, BookOrbit, Shelfmark and Questarr and sends a digest on a daily, weekly or monthly schedule, to any destination or as a Resend broadcast.
</details>

<details>
<summary><strong>How do I find the right Apprise URL for a service?</strong></summary>

Use the [URL builder](URL-Builder): pick the service, fill in the form, and create the destination directly.
</details>

<details>
<summary><strong>Which Apprise services are missing?</strong></summary>

Desktop, OS-level, printer and USB plugins are not ported because they make no sense on a headless server. All network services are available; see [Destinations](Destinations).
</details>

<details>
<summary><strong>Why does my Gotify / ntfy / Home Assistant URL fail with an egress error?</strong></summary>

Private and reserved addresses are blocked by default (SSRF protection). Enable **Settings → Allow private targets** and add the host to **Approved hosts**. See [Destinations](Destinations#private-network-targets-and-ssrf-protection).
</details>

<details>
<summary><strong>Do I need a Resend account?</strong></summary>

Only for email delivery through the Resend API. Apprise's `mailto://`/`mailtos://` SMTP URLs work without Resend. See [Resend](Resend).
</details>

<details>
<summary><strong>Can I email a group without everyone seeing each other's address?</strong></summary>

Yes, since v0.3.0. Point a Resend destination at a [recipient list](Resend#recipient-lists) or a Resend segment: each recipient gets their own email (up to 1000 per delivery). Manual recipients still share one email.
</details>

<details>
<summary><strong>Can NotifyWizard tell me when an app, connector or destination stops working?</strong></summary>

Yes, since v0.3.0: turn on [Health Notifications](Health-Notifications) in **Settings**. You get one message when something breaks (after repeated failures) and one when it recovers.
</details>

## HTTPS and access

<details>
<summary><strong>Do I need a domain name?</strong></summary>

No. The default `internal` mode creates a private CA and a certificate for your LAN IP or hostname; you import the CA once per device. A public DNS name is only required for `acme` mode.
</details>

<details>
<summary><strong>Why does it only support TLS 1.3?</strong></summary>

TLS 1.3 removes legacy cipher suites and downgrade paths. Every current browser, curl and the .NET runtime used by the *Arr apps support it. The hub also prefers the hybrid post-quantum key exchange `X25519MLKEM768`.
</details>

<details>
<summary><strong>Can I use my own reverse proxy (Caddy, Traefik, nginx)?</strong></summary>

Yes. Set `NOTIFYWIZARD_TLS=off`, bind to loopback or a private interface, and set `NOTIFYWIZARD_TRUST_FORWARDED_FOR=1` only if the proxy is the sole client. See [HTTPS and TLS](HTTPS-and-TLS#reverse-proxy-alternative).
</details>

<details>
<summary><strong>Is it safe to expose the hub to the internet?</strong></summary>

It is designed for it: TLS 1.3, invite-only accounts, argon2id passwords with TOTP or OIDC, CSRF protection, strict CSP and login rate limiting. The connector, however, belongs on the LAN only; never port-forward 8090.
</details>

<details>
<summary><strong>Is Let's Encrypt (ACME) production ready?</strong></summary>

ACME TLS-ALPN-01 issuance is implemented but has not yet been exercised against a live CA in CI. Try it with `NOTIFYWIZARD_ACME_STAGING=1` first; `files` mode or a reverse proxy are dependable alternatives.
</details>

## Platforms

<details>
<summary><strong>Which platforms are supported?</strong></summary>

Linux on `x86_64` and `aarch64` (static musl binaries, any distribution with systemd ≥ 247 for the bundled units, or none at all). Developers can build from source on macOS. Windows is not supported.
</details>

<details>
<summary><strong>Is there a Docker image?</strong></summary>

A `docker/Dockerfile` and `docker/compose.example.yml` are provided, but no pre-built image is published. Build it locally; see [Installation](Installation#docker-and-compose).
</details>

<details>
<summary><strong>Does it run on a Raspberry Pi?</strong></summary>

Yes, on 64-bit OS images (`aarch64`). 32-bit ARM is not built.
</details>

## Keys and data

<details>
<summary><strong>I lost my master keys. Can I recover my data?</strong></summary>

No. Without the key file the store cannot be decrypted, by design. Restore the keys from a backup, or start over with a fresh data directory. Back up `*.keys` separately from the data ([Operations](Operations#backup)).
</details>

<details>
<summary><strong>How do I rotate keys?</strong></summary>

Add a new key first in the key file, stop the service, run `notifywizard rekey <store-dir>`, then remove the old key. Step-by-step in [Operations](Operations#key-rotation).
</details>

<details>
<summary><strong>Does the hub see my Sonarr API key?</strong></summary>

No. App credentials (API keys, webhook passwords, ingest keys) are sealed on submit to the connector's X25519 public key. The hub stores only the sealed blob; the connector decrypts it and keeps the secret in memory only.
</details>
