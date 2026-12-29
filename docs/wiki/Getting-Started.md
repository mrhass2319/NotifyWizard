# Getting Started

This page takes you from zero to a working notification in about five minutes on a single Linux machine, using the release tarball. Hub and connector run side by side, the hub serves HTTPS with its own internal CA, and you send a first test message to [ntfy](https://ntfy.sh) without creating any account.

> [!TIP]
> For production layouts (connector on a different host, Let's Encrypt, reverse proxy, Docker) see [Installation](Installation) and [HTTPS and TLS](HTTPS-and-TLS).

## Prerequisites

| Requirement | Details |
|---|---|
| Architecture | `x86_64` or `aarch64` (`uname -m`) |
| OS | Any Linux with kernel 3.2+; systemd 247+ for the bundled units (Debian 11+, Ubuntu 22.04+, Fedora, Arch, RHEL 9) |
| Access | `sudo` on the server, a browser on your workstation |
| Network | Port **8443/tcp** (UI) and **8090/tcp** (connector, for your apps) reachable on the LAN |

## 1. Download and verify

Pick the version and architecture, then download the tarball and the checksum file from the [Releases page](https://github.com/mrhass2319/NotifyWizard/releases):

```bash
VER=0.3.0
ARCH=$(uname -m)            # x86_64 or aarch64
BASE=https://github.com/mrhass2319/NotifyWizard/releases/download/v$VER
curl -fLO "$BASE/notifywizard-$VER-linux-$ARCH.tar.gz"
curl -fLO "$BASE/SHA256SUMS"

sha256sum -c --ignore-missing SHA256SUMS      # must print: ... OK
```

Optionally verify the build provenance attestation (requires the [GitHub CLI](https://cli.github.com)):

```bash
gh attestation verify "notifywizard-$VER-linux-$ARCH.tar.gz" --repo mrhass2319/NotifyWizard
```

## 2. Install

```bash
tar xzf "notifywizard-$VER-linux-$ARCH.tar.gz"
cd "notifywizard-$VER-linux-$ARCH"
./notifywizard-linux-$ARCH version            # sanity check
sudo ./install.sh                             # hub + connector on this machine
```

The installer copies the binary to `/usr/local/bin/notifywizard`, creates the `notifywizard` system user, generates master keys and a setup token in `/etc/notifywizard/`, and installs the systemd units. It **does not start anything**.

> [!WARNING]
> Back up `/etc/notifywizard/hub.keys` and `/etc/notifywizard/connector.keys` now. Without them the encrypted data in `/var/lib/notifywizard` cannot be read, by design.

## 3. Start the hub

The installer preset `/etc/notifywizard/hub.env` to `https://<first-host-ip>:8443` with the built-in internal CA. Review it, then start:

```bash
sudo systemctl enable --now notifywizard-hub
journalctl -u notifywizard-hub | grep fingerprint    # internal CA SHA-256 fingerprint
curl --cacert /var/lib/notifywizard/hub/internal-ca.pem https://<host-ip>:8443/healthz   # -> ok
```

## 4. Trust the internal CA and run setup

1. Copy `/var/lib/notifywizard/hub/internal-ca.pem` to your workstation and import it as a trusted root (per-OS steps in [HTTPS and TLS](HTTPS-and-TLS#trusting-the-internal-ca)). Compare the fingerprint with the one in the log.
2. Read the setup token: `sudo grep SETUP_TOKEN /etc/notifywizard/hub.env`.
3. Open `https://<host-ip>:8443/setup`, enter the token, and create the admin account (password of 12+ characters) and the first workspace.

   ![First-run setup page asking for the setup token, admin account and workspace name](images/01-setup.png)

4. Sign in and enrol **TOTP** (mandatory for local accounts) with any authenticator app.

   ![TOTP enrolment page with a QR code and a field for the first code](images/01b-totp-enrol.png)

After enrolment you land on the **dashboard**. Its *Get started* checklist walks you through the next steps (connector, source, destination, rule), and the app tiles show each source's health once it reports.

![Dashboard with the welcome hero, onboarding checklist, app tiles, recent activity and quick actions](images/02-dashboard.png)

## 5. Enrol the connector

1. In the UI go to **Connections → Add connector** and name it. A TOML snippet is shown **once**.
2. Copy the `enrollment_token` value into `/etc/notifywizard/connector.toml`. On the same machine the installer already set `hub_url` and `hub_ca_file`.
3. Start it:

   ```bash
   sudo systemctl enable --now notifywizard-connector
   journalctl -u notifywizard-connector -f       # expect "enrolled", then periodic sync
   ```

4. Once the connector shows as online, delete the `enrollment_token` line (tokens are single-use).

## 6. Add a source

**Connections → Add source**: choose *Sonarr* (or any app), the connector, the base URL (for example `http://192.168.1.10:8989`) and the API key. The source page then shows a webhook URL, username and password. In Sonarr, go to *Settings → Connect → + → Webhook*, paste them, and click **Test**.

Download clients (qBittorrent, slskd, JDownloader) are polled instead of sending webhooks. Questarr is polled and can also send signed webhooks. Apps that only publish to Apprise or ntfy use the [ntfy-compatible ingest](ntfy-Ingest). Details for every app: [Connecting Apps](Connecting-Apps).

## 7. Add a destination and a rule

1. **Destinations → New**, use the [URL builder](URL-Builder) for *ntfy* or paste `ntfys://ntfy.sh/<random-topic>`. Click **Test**, and open `https://ntfy.sh/<random-topic>` in a browser to see it arrive.
2. **Rules → New**: leave sources, apps and event types empty to match everything (or pick e.g. Sonarr `Imported`, `HealthIssue`), select the ntfy destination, and keep the built-in template.
3. Trigger **Test** in Sonarr again. The notification appears in ntfy, and **Deliveries** shows the attempt.

## Next steps

- Lock down the UI with a firewall rule: [Installation → Firewall](Installation#firewall)
- Use a real certificate: [HTTPS and TLS](HTTPS-and-TLS)
- Customize messages: [Rules and Templates](Rules-and-Templates)
- Send a weekly digest of new media: [Newsletters](Newsletters)
- Plan backups and key rotation: [Operations](Operations)
