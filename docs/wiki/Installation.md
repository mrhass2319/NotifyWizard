# Installation

NotifyWizard is distributed as a single static executable, `notifywizard`, for Linux `x86_64` and `aarch64` (musl, no runtime dependencies, bundled TLS root certificates). This page covers every supported way to install it.

| Method | Best for |
|---|---|
| [Installer script](#installer-script-recommended) | systemd hosts; the recommended path |
| [Manual install](#manual-install) | Custom layouts, auditing what the installer does |
| [Without systemd](#running-without-systemd) | Alpine/OpenRC, containers, ad-hoc testing |
| [Docker / Compose](#docker-and-compose) | Container-based homelabs |
| [From source](#building-from-source) | Development, custom builds, unsupported targets |

## Requirements

| | |
|---|---|
| Architecture | `x86_64` (Intel/AMD) or `aarch64` (Raspberry Pi 4/5 on a 64-bit OS, ARM servers) |
| Kernel | Linux 3.2 or newer |
| Init | systemd 247+ for the bundled units (Debian 11+, Ubuntu 22.04+, Fedora, Arch, RHEL 9) |
| Resources | About 30 MB RAM per process; a few MB of disk plus delivery logs |
| Network | Hub: outbound HTTPS to notification services. Connector: reaches the hub and your apps; apps reach the connector on port 8090 |

## Release artifacts

Each [GitHub release](https://github.com/mrhass2319/NotifyWizard/releases) contains:

| File | Contents |
|---|---|
| `notifywizard-<ver>-linux-x86_64.tar.gz` | Binary, `install.sh`, systemd units, config examples, `LINUX_INSTALL.md`, `README.md`, `LICENSE`, `NOTICE`, and a `SHA256SUMS` for the binary |
| `notifywizard-<ver>-linux-aarch64.tar.gz` | Same for ARM64 |
| `notifywizard-linux-x86_64`, `notifywizard-linux-aarch64` | Bare binaries |
| `SHA256SUMS` | Checksums of all tarballs and bare binaries |
| `notifywizard-sbom.spdx.json` | Software bill of materials (SPDX JSON) |

### Verifying downloads

```bash
sha256sum -c --ignore-missing SHA256SUMS
```

Releases also carry **build provenance attestations** (tarballs and bare binaries) and an **SBOM attestation** (tarballs), signed via Sigstore by the project's `release` workflow. They prove the artifact was built by GitHub Actions from the tagged source:

```bash
gh attestation verify notifywizard-0.1.1-linux-x86_64.tar.gz --repo mrhass2319/NotifyWizard
```

> [!TIP]
> `install.sh` re-checks the binary against the `SHA256SUMS` inside the tarball and aborts on a mismatch.

## Installer script (recommended)

```bash
tar xzf notifywizard-0.1.1-linux-x86_64.tar.gz
cd notifywizard-0.1.1-linux-x86_64
sudo ./install.sh                     # hub + connector on this machine
```

| Option | Effect |
|---|---|
| *(none)* | Install hub **and** connector |
| `--hub` | Hub only |
| `--connector` | Connector only (on the box next to Sonarr/Radarr) |
| `--host <name-or-ip>` | Host used in the hub's HTTPS URL (default: first IP from `hostname -I`) |
| `--uninstall` | Remove binary, units and docs; keeps `/etc/notifywizard` and `/var/lib/notifywizard` |
| `-h`, `--help` | Usage |

The script is **idempotent**: re-running it upgrades the binary and never overwrites keys or configs. It:

1. Verifies the checksum and installs `/usr/local/bin/notifywizard` (`root:root`, `0755`).
2. Creates the system user `notifywizard` (no login shell).
3. Creates `/etc/notifywizard/` (`root:notifywizard`, `0750`) with:

   | File | Mode | Purpose |
   |---|---|---|
   | `hub.keys` | `root` `0600` | Hub master key (kid `hub1`), passed via systemd `LoadCredential` |
   | `connector.keys` | `root` `0600` | Connector master key (kid `conn1`) |
   | `hub.env` | `root:notifywizard` `0640` | Hub settings, preset to built-in HTTPS on `https://<host>:8443` with the internal CA and a fresh `NOTIFYWIZARD_SETUP_TOKEN` |
   | `connector.toml` | `0640` | Connector settings; `hub_ca_file` is preset when the hub is on the same host and commented out for `--connector` |
   | `connector.env` | `0640` | Optional connector environment (`RUST_LOG`) |

4. Installs docs to `/usr/share/doc/notifywizard/`, installs `notifywizard-hub.service` and `notifywizard-connector.service`, and runs `systemctl daemon-reload`. **Nothing is started.**

Data lives in encrypted object stores under `/var/lib/notifywizard/hub` and `/var/lib/notifywizard/connector`, created by systemd (`StateDirectory`, mode `0700`).

> [!WARNING]
> Back up `/etc/notifywizard/*.keys` immediately and store them separately from the data. Lost keys mean lost data.

Then continue with [Getting Started](Getting-Started#3-start-the-hub) from step 3.

## Manual install

Equivalent to the installer:

```bash
sudo install -m 0755 notifywizard-linux-$(uname -m) /usr/local/bin/notifywizard
sudo useradd --system --no-create-home --shell /usr/sbin/nologin notifywizard
sudo install -d -m 0750 -o root -g notifywizard /etc/notifywizard
sudo sh -c 'umask 077; notifywizard genkey hub1 > /etc/notifywizard/hub.keys; notifywizard genkey conn1 > /etc/notifywizard/connector.keys'
sudo install -m 0640 -o root -g notifywizard hub.env.example /etc/notifywizard/hub.env
sudo install -m 0640 -o root -g notifywizard connector.toml.example /etc/notifywizard/connector.toml
sudo sed -i "s/^NOTIFYWIZARD_SETUP_TOKEN=.*/NOTIFYWIZARD_SETUP_TOKEN=$(notifywizard gentoken)/" /etc/notifywizard/hub.env
sudo sed -i "s/__HOST__/192.168.1.20/g" /etc/notifywizard/hub.env /etc/notifywizard/connector.toml
sudo install -m 0644 notifywizard-*.service /etc/systemd/system/
sudo systemctl daemon-reload
```

## Running without systemd

```bash
umask 077
notifywizard genkey > hub.keys                 # any 0600 file
cat > hub.env <<'EOF'
NOTIFYWIZARD_MASTER_KEYS_FILE=/path/to/hub.keys
NOTIFYWIZARD_DATA_DIR=/path/to/hub-data
NOTIFYWIZARD_PUBLIC_URL=https://192.168.1.20:8443
NOTIFYWIZARD_TLS=internal
EOF
chmod 600 hub.env
notifywizard hub --env-file hub.env
notifywizard connector --config connector.toml --env-file connector.env   # connector.env: NOTIFYWIZARD_MASTER_KEYS_FILE=…
```

Run both as an unprivileged user. Key files and env files passed with `--env-file` must not be readable by group or others.

## Docker and Compose

The repository contains a multi-stage `docker/Dockerfile` (build on `rust:1-bookworm`, run on `gcr.io/distroless/cc-debian12:nonroot`). One image serves both roles; the default command is `hub` and `NOTIFYWIZARD_DATA_DIR` defaults to `/data`.

> [!NOTE]
> No pre-built container image is published. Build it locally from a source checkout.

```bash
docker build -f docker/Dockerfile -t notifywizard .
umask 077
docker run --rm notifywizard genkey hub1  > hub_keys
docker run --rm notifywizard genkey conn1 > connector_keys
```

Example `compose.yml` (from `docker/compose.example.yml`):

```yaml
services:
  hub:
    image: notifywizard
    command: ["hub"]
    environment:
      NOTIFYWIZARD_PUBLIC_URL: https://notify.example.com:8443
      NOTIFYWIZARD_TLS: internal        # or acme (+ NOTIFYWIZARD_ACME_ACCEPT_TOS=1) / files / off behind a proxy
      NOTIFYWIZARD_BIND: 0.0.0.0:8443
      NOTIFYWIZARD_MASTER_KEYS_FILE: /run/secrets/hub_keys
    secrets: [hub_keys]
    volumes: [hub-data:/data]
    ports: ["8443:8443"]
    read_only: true
    cap_drop: [ALL]
    security_opt: ["no-new-privileges:true"]
  connector:   # runs on the LAN next to Sonarr/Radarr/...
    image: notifywizard
    command: ["connector", "--config", "/config/connector.toml"]
    environment:
      NOTIFYWIZARD_MASTER_KEYS_FILE: /run/secrets/connector_keys
    secrets: [connector_keys]
    volumes: [connector-data:/var/lib/notifywizard/connector, ./connector.toml:/config/connector.toml:ro]
    ports: ["8090:8090"]
    read_only: true
    cap_drop: [ALL]
    security_opt: ["no-new-privileges:true"]
secrets:
  hub_keys: { file: ./hub_keys }
  connector_keys: { file: ./connector_keys }
volumes:
  hub-data: {}
  connector-data: {}
```

Notes:

- The internal CA is exported to the hub volume as `/data/internal-ca.pem`.
- In `connector.toml` set `data_dir = "/var/lib/notifywizard/connector"` and `listen = "0.0.0.0:8090"` so the published port works.
- The setup token is logged once at startup if you do not set `NOTIFYWIZARD_SETUP_TOKEN`: `docker compose logs hub | grep -i setup`.
- Key files must not be accessible by group or others (`chmod 600`), yet readable by the container user. The distroless `nonroot` user is UID/GID `65532`, so on the host run `sudo chown 65532:65532 hub_keys connector_keys`.

## Building from source

Requirements: Rust **1.85+** (stable). Everything is pure Rust with rustls; no OpenSSL is needed.

```bash
git clone https://github.com/mrhass2319/NotifyWizard.git
cd NotifyWizard
cargo build --release --locked -p notifywizard
./target/release/notifywizard version
```

### Static release tarballs (cargo-zigbuild)

The release script cross-compiles static musl binaries for both architectures from any host (Linux or macOS):

```bash
# one-time: install zig (https://ziglang.org), then
cargo install cargo-zigbuild --locked
scripts/build_linux_release.sh
```

It adds the `x86_64-unknown-linux-musl` and `aarch64-unknown-linux-musl` targets via `rustup`, and writes to `dist/`:

```text
dist/notifywizard-<ver>-linux-x86_64.tar.gz
dist/notifywizard-<ver>-linux-aarch64.tar.gz
dist/notifywizard-linux-x86_64
dist/notifywizard-linux-aarch64
dist/SHA256SUMS
```

The version comes from `[workspace.package] version` in the root `Cargo.toml`.

## Firewall

```bash
# ufw: the hub UI (built-in HTTPS) and the connector for the apps' subnet
sudo ufw allow from 192.168.1.0/24 to any port 8443 proto tcp   # LAN-only UI; use 443/tcp for acme
sudo ufw allow from 192.168.1.0/24 to any port 8090 proto tcp
```

> [!CAUTION]
> With `NOTIFYWIZARD_TLS=off` behind a reverse proxy, never expose the hub's plain-HTTP port (8080); expose only the proxy's 443.

## Next steps

- [Configuration](Configuration) for every setting
- [HTTPS and TLS](HTTPS-and-TLS) to choose a certificate mode
- [Connecting Apps](Connecting-Apps) to enrol the connector and add sources
