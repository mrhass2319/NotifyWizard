# Operations

Day-2 tasks for a systemd installation using the default paths. Adjust paths if you run without systemd or in Docker.

## File layout

| Path | Owner / mode | Contents |
|---|---|---|
| `/usr/local/bin/notifywizard` | `root` `0755` | The executable |
| `/etc/notifywizard/` | `root:notifywizard` `0750` | Configuration |
| `/etc/notifywizard/hub.keys`, `connector.keys` | `root` `0600` | Master keys |
| `/etc/notifywizard/hub.env` | `root:notifywizard` `0640` | Hub environment |
| `/etc/notifywizard/connector.toml`, `connector.env` | `root:notifywizard` `0640` | Connector config |
| `/var/lib/notifywizard/hub/` | `notifywizard` `0700` | Hub encrypted store (store dir = this directory), `internal-ca.pem` |
| `/var/lib/notifywizard/connector/` | `notifywizard` `0700` | Connector data; encrypted store in `store/`, optional `listener-ca.pem` |
| `/etc/systemd/system/notifywizard-{hub,connector}.service` | `root` `0644` | Units |
| `/usr/share/doc/notifywizard/` | `root` `0755` | `LINUX_INSTALL.md`, `README.md` |

## Service control

```bash
sudo systemctl status  notifywizard-hub notifywizard-connector
sudo systemctl restart notifywizard-hub
sudo systemctl stop    notifywizard-connector
```

Both units use `Restart=on-failure` with a 5-second delay.

## Logs

```bash
journalctl -u notifywizard-hub -u notifywizard-connector -f
journalctl -u notifywizard-hub | grep -i acme          # certificate issuance
journalctl -u notifywizard-hub | grep fingerprint      # internal CA fingerprint
```

| Setting | Effect |
|---|---|
| `RUST_LOG` | Log filter (`info` default; e.g. `debug`, `hub=debug`) |
| `NOTIFYWIZARD_LOG_FORMAT=json` | JSON log lines (connector) |

Secrets and webhook/notification payloads are never logged.

## Monitoring

| Check | Expected |
|---|---|
| `GET https://<hub>/healthz` | `200 ok` |
| `GET http(s)://<connector>:8090/healthz` | `200 ok` |
| UI **Connections** | Connector *online*; per-source last webhook / last poll / last error |
| UI **Deliveries** | Filter by status; watch for `dead` and `unknown` |
| UI **Audit** | Admin actions, logins, secret changes |
| [Health notifications](Health-Notifications) *(v0.3.0)* | Opt-in messages when a connector goes offline, a source or destination keeps failing, an app reports problems, or the Resend account needs attention |

```bash
curl -fsS --cacert /var/lib/notifywizard/hub/internal-ca.pem https://192.168.1.20:8443/healthz
curl -fsS http://192.168.1.20:8090/healthz
```

> [!TIP]
> Point Uptime Kuma, Gatus or a similar monitor at both `/healthz` endpoints. With the internal CA, give the monitor `internal-ca.pem` rather than disabling verification.

## Backup

The data directory **is** the database, and it is useless without the keys.

```bash
sudo systemctl stop notifywizard-hub notifywizard-connector
sudo tar czf notifywizard-data-$(date +%F).tar.gz -C / var/lib/notifywizard
sudo tar czf notifywizard-etc-$(date +%F).tar.gz  -C / etc/notifywizard
sudo systemctl start notifywizard-hub notifywizard-connector
```

> [!IMPORTANT]
> Store the `*.keys` files (in the `etc` archive) **separately** from the data archive. Anyone with both can read everything; anyone with only the data can read nothing.

Stopping the services gives a consistent snapshot; the store holds a process lock, so only one process can use a data directory at a time.

## Restore

```bash
sudo systemctl stop notifywizard-hub notifywizard-connector
sudo tar xzf notifywizard-etc-YYYY-MM-DD.tar.gz  -C /
sudo tar xzf notifywizard-data-YYYY-MM-DD.tar.gz -C /
sudo chown -R notifywizard:notifywizard /var/lib/notifywizard
sudo chown root:root /etc/notifywizard/*.keys && sudo chmod 600 /etc/notifywizard/*.keys
sudo systemctl start notifywizard-hub notifywizard-connector
```

`unknown master key id …` at start-up means the keys do not belong to this data directory.

## Upgrade

Either re-run the installer from the new tarball (it never overwrites keys or configs):

```bash
tar xzf notifywizard-<new>-linux-$(uname -m).tar.gz && cd notifywizard-<new>-linux-$(uname -m)
sudo ./install.sh                  # or --hub / --connector, matching the original install
sudo systemctl restart notifywizard-hub notifywizard-connector
```

or replace the binary directly:

```bash
sudo install -m 0755 notifywizard-linux-$(uname -m) /usr/local/bin/notifywizard
sudo systemctl restart notifywizard-hub notifywizard-connector
```

> [!NOTE]
> Re-running `install.sh` also refreshes the systemd units. Local changes belong in drop-ins (`systemctl edit`), which survive upgrades. Take a backup before upgrading.

**0.1.x → 0.2.0:** no data migration and no new configuration keys. Upgrade the hub **and every connector**, because newsletters, health checks, the new apps and the ntfy ingest all run on the connector. Existing rules get order `0` and keep their name-based order. Details: [LINUX_INSTALL.md → Upgrading to 0.2.0](https://github.com/mrhass2319/NotifyWizard/blob/main/docs/LINUX_INSTALL.md#upgrading-to-020).

**0.2.1 → 0.3.0:** no data migration and no new environment variables or configuration keys. New settings (health notifications), records (recipient lists) and fields (destination recipients mode, newsletter segment/topic) get defaults. Newsletters saved with `audience_id` are read as the segment. Upgrade the hub **and every connector**: discovery, source/app health transitions and the new app API checks run on the connector. Older connectors keep working with a 0.3.0 hub, without them. Health notifications stay off until you enable them in Settings.

**0.2.0 → 0.2.1:** no data migration and no new configuration keys. The new source fields (webhook HMAC secret) and the ingest counters get defaults. Upgrade the hub and every connector: the new ingest routes, HMAC checks and diagnostics run on the connector, and an older connector does not check webhook signatures. Afterwards, run [`notifywizard doctor`](#doctor) on each host. Details: [LINUX_INSTALL.md → Upgrading to 0.2.1](https://github.com/mrhass2319/NotifyWizard/blob/main/docs/LINUX_INSTALL.md#upgrading-to-021).

## Doctor

*New in v0.2.1.* `notifywizard doctor` is a read-only configuration check. It prints a ✔/⚠/✖ checklist, never prints secrets, and does not contact your apps. It exits non-zero if any check fails (✖), so you can use it in scripts after an upgrade or config change.

```bash
# Hub: checks the NOTIFYWIZARD_* environment
sudo NOTIFYWIZARD_MASTER_KEYS_FILE=/etc/notifywizard/hub.keys \
  notifywizard doctor --env-file /etc/notifywizard/hub.env

# Connector: checks connector.toml and the connection to the hub
sudo NOTIFYWIZARD_MASTER_KEYS_FILE=/etc/notifywizard/connector.keys \
  notifywizard doctor --connector /etc/notifywizard/connector.toml
```

| Role | Checks |
|---|---|
| Hub | Master key loads (primary key id); `NOTIFYWIZARD_*` configuration is valid; data directory exists and its permissions; public URL; bind address; TLS mode. With `files` TLS: certificate validity (warns within 14 days of expiry) and private-key permissions |
| Connector | `connector.toml` parses; unknown keys (warning); file permissions (warning if it still holds an `enrollment_token` and is group/other-accessible); master key; `hub_url` rules; listen address (warning if loopback-only, as LAN apps can't reach it); CA pin; **hub reachable** (TCP + TLS handshake, 5 s timeout, shows the TLS version); listener certificate and key with `tls = "files"`; store directory (must be `0700`) |

Example output ends with a summary such as `9 ok, 1 warning(s), 0 problem(s)`.

## Key rotation

Rotate the hub key (the connector works the same way):

1. Generate a new key:

   ```bash
   notifywizard genkey hub2
   ```

2. Edit `/etc/notifywizard/hub.keys` so the new key is **first**, followed by the old one, comma-separated on one line:

   ```text
   hub2:<new-base64>,hub1:<old-base64>
   ```

3. Stop the service and re-encrypt every object under the primary key:

   ```bash
   sudo systemctl stop notifywizard-hub
   sudo NOTIFYWIZARD_MASTER_KEYS_FILE=/etc/notifywizard/hub.keys \
     notifywizard rekey /var/lib/notifywizard/hub
   # -> re-encrypted N objects under the primary key; you can now drop old keys from the key file
   ```

4. Remove `hub1:…` from `hub.keys`, and start the service:

   ```bash
   sudo systemctl start notifywizard-hub
   ```

| Role | Key file | Store directory for `rekey` |
|---|---|---|
| Hub | `/etc/notifywizard/hub.keys` | `/var/lib/notifywizard/hub` |
| Connector | `/etc/notifywizard/connector.keys` | `/var/lib/notifywizard/connector/store` |

> [!WARNING]
> `rekey` refuses to run while the service holds the store lock (`store is locked by another process`). Always stop the service first. Run `rekey` as root or as a user that can write the store, and fix ownership afterwards if needed (`chown -R notifywizard:notifywizard /var/lib/notifywizard`).

## Certificates

| Mode | Renewal |
|---|---|
| `internal` | Server certificate renewed automatically (90-day lifetime, after 2/3). CA regenerated if names change |
| `acme` | Automatic after 2/3 of lifetime; retries back off 10 min → 6 h |
| `files` | Replace the files; reloaded within 60 s without restart |

## Connectors

| Task | How |
|---|---|
| Add | **Connections → Add connector**, paste the snippet, start the service |
| Revoke | **Connections → Revoke** (immediate) |
| Re-enrol | Stop, `sudo rm -rf /var/lib/notifywizard/connector/*`, new `enrollment_token`, start |
| Move to another host | Install with `--connector` on the new host, enrol a new connector, re-point sources, revoke the old one |

## Members and access

Under **Members**, admins invite users (single-use invite links), change roles (viewer/operator/admin) and remove members. All actions appear in **Audit**.

## Uninstall

```bash
sudo ./install.sh --uninstall          # removes binary, units and docs; keeps config and data
# to wipe everything:
sudo rm -rf /etc/notifywizard /var/lib/notifywizard
sudo userdel notifywizard
```
