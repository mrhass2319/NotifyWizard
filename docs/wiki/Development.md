# Development

NotifyWizard is a single Cargo workspace. Everything (hub, connector, notification engine, TLS server, store) compiles into one `notifywizard` binary.

## Requirements

| Tool | Needed for |
|---|---|
| Rust stable **1.85+** (edition 2021) | Everything |
| Python **3.9+** with OpenSSL (TLS 1.3) | End-to-end smoke test (standard library only; the `--apprise` run needs Python 3.10+) |
| [zig](https://ziglang.org) + `cargo install cargo-zigbuild` | Static musl release builds |
| `cargo-deny` | Supply-chain checks (when changing dependencies) |
| `shellcheck` | Linting shell scripts |

```bash
git clone https://github.com/mrhass2319/NotifyWizard.git && cd NotifyWizard
cargo build --workspace
```

## Workspace map

| Crate | Path | Role |
|---|---|---|
| `shared-types` | `crates/shared-types` | Event model, severities, hub ↔ connector wire types |
| `objstore` | `crates/objstore` | Encrypted object store: AES-256-GCM envelope encryption, HMAC-hashed names, master-key rotation, process lock |
| `apprise-rs` | `crates/apprise-rs` | Rust-native Apprise engine: URL parsing and 214 notification services, egress policy |
| `resend-client` | `crates/resend-client` | Resend email API client and webhook signature verification |
| `templates` | `crates/templates` | Sandboxed MiniJinja rendering with output escaping and limits |
| `adapters` | `crates/adapters` | Per-app webhook parsers and read-only pollers that normalise to events |
| `tls-server` | `crates/tls-server` | rustls/aws-lc-rs HTTPS server: internal CA, ACME TLS-ALPN-01, files mode, HTTP redirect |
| `connector` | `crates/connector` | LAN connector: webhook/Apprise listener, poller, sealed upload to the hub |
| `hub` | `crates/hub` | Web UI (`crates/hub/ui/*.html`), auth, rules, templates, delivery engine, connector API |
| `notifywizard` | `crates/notifywizard` | CLI entry point: `hub`, `connector`, `genkey`, `gentoken`, `rekey`, `version` |

Each crate has its own `README.md` with design notes.

```mermaid
flowchart LR
  nw[notifywizard] --> hub & connector
  hub --> apprise-rs & resend-client & templates & adapters & objstore & tls-server & shared-types
  connector --> adapters & apprise-rs & objstore & tls-server & shared-types
  adapters --> shared-types & apprise-rs
```

## Running locally

```bash
cargo build --release -p notifywizard
export NOTIFYWIZARD_MASTER_KEYS="$(./target/release/notifywizard genkey k1)"
NOTIFYWIZARD_PUBLIC_URL=http://127.0.0.1:8080 \
NOTIFYWIZARD_INSECURE_COOKIES=1 \
NOTIFYWIZARD_DATA_DIR=./dev-data/hub \
./target/release/notifywizard hub
```

Open <http://127.0.0.1:8080>, use the setup token printed in the log, and enrol a connector with a TOML config (see [Configuration](Configuration#connector-configuration)). Plain HTTP is accepted only for loopback URLs.

> [!TIP]
> To test the built-in HTTPS server locally, use `NOTIFYWIZARD_TLS=internal`, `NOTIFYWIZARD_PUBLIC_URL=https://127.0.0.1:8443` and omit `NOTIFYWIZARD_INSECURE_COOKIES`.

## Checks

Run these before opening a pull request; CI enforces all of them.

```bash
cargo fmt --all
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo deny check                          # if you changed dependencies
python3 scripts/e2e_smoke.py --tls        # if you touched hub/connector/TLS
shellcheck packaging/linux/install.sh scripts/build_linux_release.sh scripts/release_notes.sh
```

| Workflow | Jobs |
|---|---|
| `ci.yml` | `cargo fmt --all -- --check`; `cargo clippy --workspace --all-targets --locked -- -D warnings`; `cargo test --workspace --locked`; e2e (plain with `--apprise` + `--no-build --tls`); `cargo-deny`; shellcheck |
| `codeql.yml` | CodeQL analysis (Rust and Actions); `.github/codeql/codeql-config.yml` ignores test code, `fuzz/` and `scripts/` |
| `fuzz.yml` | *(v0.2.1)* Weekly (and manual) cargo-fuzz run of each target, 60 s by default; crash artifacts are uploaded |
| `dependency-review.yml` | Dependency review on pull requests |
| `scorecard.yml` | OpenSSF Scorecard |
| `release.yml` | Tagged releases (see below) |

### Test layout

| Area | Location |
|---|---|
| Unit tests | `#[cfg(test)]` modules inside each crate |
| Webhook parsing | `crates/adapters/tests/webhooks.rs` with fixtures in `crates/adapters/tests/fixtures/` |
| Polling | `crates/adapters/tests/poll.rs` (mock HTTP servers via `wiremock`) |
| App health extras and metadata *(v0.3.0)* | `crates/adapters/tests/health_metadata.rs`: the new health and discovery endpoints against `wiremock`, including the 404 fallbacks for older app versions |
| Hub web layer | `crates/hub/src/web/tests.rs`; *v0.3.0:* `tests_health.rs` (health transitions, metadata pickers, discovery) and `tests_resend.rs` (pickers, recipient lists, segment delivery, webhook registration, with Resend mocked) |
| resend-client | `crates/resend-client/src/tests.rs` and *(v0.3.0)* `tests_account.rs`: every endpoint against `wiremock` |
| apprise-rs services | `crates/apprise-rs/src/services/contracts.rs` *(v0.3.0)*: see [Service contract tests](#service-contract-tests) |

### Service contract tests

*New in v0.3.0.* `contracts.rs` has one table-driven case for **every** apprise-rs service (214). Each case:

1. parses a representative URL and rejects a malformed one;
2. sends through a test transport (`Transport::redirected`) to a local mock server, and checks the production URL the service asked for, the method, the auth headers, and the payload (title/body escaping and notify-type mapping);
3. maps upstream 401 and 500 responses to failures.

Services that are not plain HTTP (email over SMTP, Delta Chat, Nostr, AMQP, APRS, Growl, IRC, MQTT, rsyslog, SMPP, XMPP) are listed in `NON_HTTP` with the tests that exercise them against local stubs. The guard test `every_service_has_a_contract` fails when a service has no case, or a case names an unknown service, so a new service can't land without a contract.

```bash
cargo test -p apprise-rs contracts
```

## End-to-end smoke test

`scripts/e2e_smoke.py` builds the binary and runs a real hub and connector on loopback:

```text
Sonarr-style webhook → connector → (sealed) → hub → rule → json:// sink
```

It asserts that the event is accepted and delivered, the source **Test** button works, wrong webhook credentials get `401`, duplicates are suppressed, and no plaintext secrets appear in the data directories.

```bash
python3 scripts/e2e_smoke.py                 # build + plain HTTP on loopback
python3 scripts/e2e_smoke.py --tls           # hub with NOTIFYWIZARD_TLS=internal, connector trusts its CA
python3 scripts/e2e_smoke.py --no-build      # reuse an existing build
python3 scripts/e2e_smoke.py --bin ./notifywizard-linux-x86_64   # test a prebuilt binary (implies --no-build)
python3 scripts/e2e_smoke.py --keep          # keep data and logs for inspection
python3 scripts/e2e_smoke.py --apprise       # also send through the real Python apprise library
```

`--apprise` *(v0.2.1)* creates an "Other app" source with the Apprise and ntfy ingest enabled. It then sends through the Python `apprise` library: `apprise://` (API v2 and v1), `apprise://…?method=json`, `json://…/notify/KEY` and `ntfy://…?auth=token`. Each must be accepted and delivered. CI installs the pinned library with hashes:

```bash
python3 -m venv .e2e-venv && .e2e-venv/bin/pip install --require-hashes -r scripts/requirements-e2e.txt
.e2e-venv/bin/python scripts/e2e_smoke.py --apprise
```

### Fuzzing

*v0.2.1.* `fuzz/` is a separate cargo-fuzz crate (excluded from the workspace, nightly only) with the targets `apprise_ingest`, `apprise_url`, `ntfy_parse` and `template_render`:

```bash
cargo install cargo-fuzz
cargo +nightly fuzz run ntfy_parse -- -max_total_time=60
```

Scratch data lives in a temporary directory under `<target dir>/e2e-smoke/`.

## Release builds

`scripts/build_linux_release.sh` cross-compiles static musl binaries with `cargo-zigbuild`:

```bash
cargo install cargo-zigbuild
scripts/build_linux_release.sh
ls dist/
# notifywizard-<ver>-linux-x86_64.tar.gz  notifywizard-<ver>-linux-aarch64.tar.gz
# notifywizard-linux-x86_64  notifywizard-linux-aarch64  SHA256SUMS
```

For each architecture it runs `cargo zigbuild --release --locked -p notifywizard --target <arch>-unknown-linux-musl`, bundles the binary with `packaging/linux/*`, `docs/LINUX_INSTALL.md`, `README.md`, `LICENSE` and `NOTICE`, and writes checksums. It works on Linux and macOS.

The release profile uses thin LTO, one codegen unit and stripped symbols.

### Publishing (maintainers)

1. Bump `version` in the workspace `Cargo.toml`; move *Unreleased* entries in `CHANGELOG.md` under the new version.
2. Merge to `main`, then push a signed tag: `git tag -s vX.Y.Z -m vX.Y.Z && git push origin vX.Y.Z`.
3. `release.yml` checks the tag matches the Cargo version (`scripts/release_notes.sh --check`), runs the tests, builds, generates an SPDX SBOM, creates build provenance and SBOM attestations, and publishes the GitHub release with notes from `CHANGELOG.md`.

## Coding standards

- **No `unsafe`** — the workspace sets `unsafe_code = "forbid"`.
- **No panics on untrusted input** — `clippy::unwrap_used` is enabled; return errors.
- **Secrets** are never logged, `Debug`-formatted or written unencrypted; use `secrecy::SecretString` and the encrypted store.
- **Dependencies** must be permissively licensed (accepted by `deny.toml`), maintained, and preferably rustls-based. `openssl-sys` and `native-tls` are banned.
- **Docs** — update `README.md`, `docs/`, crate READMEs and `CHANGELOG.md` when behaviour or configuration changes.

### Adding an app adapter

1. Add the parser/poller in `crates/adapters` and map app events onto the shared event kinds.
2. Add a captured or spec-derived payload under `crates/adapters/tests/fixtures/` and a test in `tests/webhooks.rs` (and `tests/poll.rs` for polling).
3. Expose the app in the hub source form and document it in the README and [Connecting Apps](Connecting-Apps).

### Adding a notification service

Port the service into `crates/apprise-rs` following the existing service modules, route all HTTP through the shared transport (so the egress policy applies), add a case to `services/contracts.rs` (or a `NON_HTTP` entry pointing at its stub test; the coverage guard enforces this), and list it in the crate README.

## Documentation and the wiki

The wiki pages are the Markdown files in `docs/wiki/`, with screenshots in `docs/wiki/images/` (referenced as `images/NN-name.png`). On every push to `main` that changes `docs/wiki/**` (or when run manually), the `.github/workflows/wiki.yml` workflow syncs them to the GitHub wiki.

> [!IMPORTANT]
> The GitHub wiki must be **initialised once** before the sync works: create any page at <https://github.com/mrhass2319/NotifyWizard/wiki>. Until then the workflow skips with a notice.

## Contributing

- Read `CONTRIBUTING.md` and the Code of Conduct; open an issue or discussion before large changes.
- Keep each PR focused, fill in the PR template, and sign off commits (`git commit -s`, DCO).
- Report security issues privately (see [Security Model](Security-Model#reporting-a-vulnerability)).

Contributions are licensed under the MIT License.
