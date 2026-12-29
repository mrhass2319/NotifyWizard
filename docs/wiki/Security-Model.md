# Security Model

NotifyWizard handles API keys for your media stack and credentials for your notification services. It is designed so that a compromise of any single component exposes as little as possible. This page describes the threat model and the controls behind it.

## Threat model

| Asset | Threat | Primary controls |
|---|---|---|
| *Arr API keys | Hub compromise, database theft | Sealed to the connector's X25519 key; the hub cannot decrypt them |
| Destination secrets (bot tokens, SMTP passwords) | Database/backup theft | Encrypted at rest; write-only in the UI; scrubbed from logs and errors |
| Hub web UI | Credential stuffing, CSRF, XSS, session theft | argon2id + mandatory TOTP or OIDC, rate limiting, CSRF token + Origin check, no-JS UI with strict CSP, `__Host-` cookies |
| Your LAN | Hub used as an SSRF pivot; inbound exposure | SSRF-safe egress with IP pinning; connector is outbound-only |
| Network traffic | Interception, downgrade | TLS 1.3 only, PQ-hybrid key exchange, HSTS, optional CA pinning for the connector |
| Host | Exploitation of the service process | Memory-safe Rust with `unsafe_code = forbid`, strict systemd sandbox |
| Build | Supply-chain tampering | `cargo deny`, rustls-only, locked builds, checksums and provenance attestations |

**Out of scope:** a fully compromised host with root access (it can read the master keys), and malicious workspace admins (they can configure destinations by design).

## Encryption at rest

The hub's database **is** an encrypted object store (crate `objstore`) on the local filesystem.

| Property | Implementation |
|---|---|
| Object encryption | AES-256-GCM envelope encryption: a random data key per object, wrapped by the master key |
| File and directory names | HMAC-hashed; the names key is stored wrapped in `store.meta` |
| Integrity | Authenticated encryption; atomic writes; compare-and-swap versions |
| Concurrency | Process lock file (`LOCK`): one process per store |
| Master keys | `kid:base64(32 bytes)`, from `NOTIFYWIZARD_MASTER_KEYS` or `NOTIFYWIZARD_MASTER_KEYS_FILE` |

Everything is encrypted: users, sessions, sources, destinations, events, deliveries, audit log, and TLS private keys. The `scripts/e2e_smoke.py` test asserts that no secret or event string appears in plaintext in either data directory.

### Key management

- The installer generates **separate** keys for hub (`hub1`) and connector (`conn1`) in `/etc/notifywizard/*.keys` (`root`, `0600`).
- systemd passes them to the service via `LoadCredential`, so the unprivileged `notifywizard` user never reads `/etc` directly.
- Key files are refused if group/other-readable (files in `$CREDENTIALS_DIRECTORY` may be group-readable).
- Keys never belong in `hub.env`.

### Key rotation

Key lists are ordered: the **first** key encrypts new writes; any others are only used to read. Rotation is: prepend a new key → `notifywizard rekey <store-dir>` → remove the old key. Step-by-step instructions are in [Operations → Key rotation](Operations#key-rotation).

> [!CAUTION]
> Lost keys cannot be recovered. Back up the keys separately from the data.

## Authentication and sessions

| Control | Details |
|---|---|
| Invite-only | No public sign-up. The first admin is created at `/setup` with the one-time setup token; others join via invite links |
| Passwords | argon2id (OWASP parameters: 19 MiB, 2 iterations, 1 lane); minimum 12 characters |
| TOTP | **Mandatory** for local accounts; codes compared in constant time with replay protection |
| OIDC | Authorization code + PKCE + nonce. Logins must match an invited email or an already-linked subject. Optionally disable local login with `NOTIFYWIZARD_ALLOW_LOCAL_LOGIN=false` |
| Rate limiting | Per IP (10/min) and per email (20/h, burst 5); generic errors; equal timing for unknown users |
| Session token | 32 random bytes, only in the cookie `__Host-nw_session` (`HttpOnly`, `Secure`, `SameSite=Strict`); the store keeps only its SHA-256 |
| Session lifetime | 12 hours absolute, 30 minutes idle |

### Authorization (RBAC per workspace)

| Role | Permissions |
|---|---|
| viewer | Read-only |
| operator | Manage sources, destinations, rules and templates; run tests and replays |
| admin | Everything above, plus members, settings and connectors |

Workspace data is reachable only with a workspace ID taken from an authorized session membership or a connector token (tenant isolation).

## Web protections

| Control | Details |
|---|---|
| No JavaScript | The UI is fully server-rendered |
| CSP | `default-src 'none'`, no scripts, `frame-ancestors 'none'` |
| Other headers | `X-Content-Type-Options: nosniff`, `Referrer-Policy: same-origin`, COOP, HSTS (with HTTPS), `Cache-Control: no-store` on HTML |
| CSRF | Every POST checks `Origin`/`Referer` against the public URL **and** a per-session token (constant-time compare). Pre-login forms use a double-submit cookie |
| Template previews | Rendered in a sandboxed iframe with their own CSP |
| Templates | Restricted MiniJinja 3.1: no loader, no built-in filters, tests or globals beyond the allow-list, output escaping, fuel and recursion limits. A regression test guards the sandbox across engine upgrades (see [Rules and Templates → Language restrictions](Rules-and-Templates#language-restrictions)) |
| HTML output | Sanitized by ammonia; see [Rules and Templates](Rules-and-Templates#html-safety) |

## Secrets handling

- **Upstream app credentials** (API keys, webhook passwords, ingest keys) are sealed on submit to the connector's X25519 public key. The hub stores only the sealed blob; the connector decrypts them and holds them **in memory only**.
- **Destination URLs, the Resend API key and webhook secret** are write-only in the UI. *v0.3.0:* **Register webhook** (admin only) stores the signing secret returned by Resend directly, encrypted, and records `settings.secret_changed` in the audit log. Recipient lists are stored encrypted like other records.
- **Tokens** (sessions, invites, enrolments, connectors) are stored only as SHA-256 hashes.
- **Logs** never contain secrets or webhook/payload bodies.

## Connector security

- Makes **outbound connections only**; nothing on the hub side needs to reach your LAN.
- Enrols with a single-use token valid for 1 hour, then authenticates with a bearer token. Revocation takes effect immediately.
- Can post events only for its own sources; size limits are enforced.
- Can pin the hub's CA (`hub_ca` / `hub_ca_file`) so that public CAs are not trusted for hub connections.
- Webhooks require per-source HTTP Basic credentials; bodies are capped at 1 MiB; repeated auth failures yield HTTP 429.
- **Optional webhook signatures** *(v0.2.1)*: with a per-source HMAC secret (sealed to the connector like other secrets), `/hooks/<source_id>` also requires `X-NotifyWizard-Signature: sha256=<hex>` (or `X-Hub-Signature-256`). This is an HMAC-SHA256 over the raw body, compared in constant time. It adds integrity and proof of the sender on top of Basic auth, but it doesn't prevent replay: there is no timestamp or nonce.
- Ingest keys travel in headers (`Authorization`, or `X-Apprise-Config-ID` for Apprise API v2) or in the Apprise v1 path. The ntfy ingest refuses `?auth=` query credentials with 400, so keys don't end up in access logs.
- Polling is read-only and pinned to the source's origin, JSON-only with a 4 MiB cap. It uses `GET`, except for qBittorrent's login and JDownloader's read-only package query (`POST`). API keys travel in headers, never in query strings.
- Upstream error text is never forwarded verbatim. Since v0.2.1, a 403 reason is cut to 160 characters, control characters are removed, and URLs, e-mail addresses and token-like words are replaced by `[redacted]`. Failed qBittorrent logins pause further attempts for 15 minutes.
- Ingest diagnostics carry only counts, timestamps and fixed reason strings, never payloads or keys.
- Events never contain filesystem paths, API keys or email addresses.
- **Metadata discovery** *(v0.3.0)* uses read-only `GET`s on the same pinned, size-capped client. Each list is bounded to 200 values of at most 100 characters, with control characters stripped and duplicates removed. Id → name maps stay on the connector.
- **Health transitions** *(v0.3.0)* carry a sanitized reason: words containing `://` or `@` become `[redacted]`, control characters are removed, and the text is capped (200 characters for hub-side reasons).

## SSRF-safe egress

All delivery traffic goes through the `apprise-rs` transport:

- Resolves the host and vets **every** IP; connects only to the vetted IPs (no DNS rebinding).
- Blocks loopback, private, link-local, CGNAT, ULA and multicast addresses unless the workspace enables *Allow private targets* and lists the host in *Approved hosts*.
- **Always** blocks cloud metadata addresses.
- Never follows redirects; caps response sizes; requires TLS except for approved private hosts.

See [Destinations → Private-network targets](Destinations#private-network-targets-and-ssrf-protection).

## Delivery integrity

- Per-workspace hourly send quota (default 500).
- Resend sends use idempotency keys; Resend webhooks are Svix-verified (5-minute tolerance) and de-duplicated.
- *v0.3.0:* list and segment destinations send **one email per recipient** (batch API), so recipients never see each other. Each batch chunk's idempotency key includes a hash of its recipients, so a changed segment never reuses a key. A 409 conflict is retried, never assumed delivered. Unsubscribed and suppressed contacts are skipped, with at most 1000 recipients.

### Resend API calls *(v0.3.0)*

- Resend ids from forms or API responses (segments, topics, webhooks, broadcasts, contacts) are **validated** before they are used in a URL path. Invalid ids are rejected or dropped.
- Listings use cursor pagination bounded to **20 pages and 1000 items**. Account loads are time-boxed (20 s) and cached per workspace and key (60 s; contacts and suppressions 5 min).
- Webhook registration only accepts an `https` endpoint without credentials, valid event names, and a `whsec_…` signing secret.
- A sending-only key is detected (`restricted_api_key`) and degrades to manual entry instead of failing.
- Ambiguous Apprise outcomes are marked `unknown` and never retried automatically, avoiding duplicate sends.
- Every change is recorded in a per-workspace **audit log**: logins, invites, secret changes, replays, and every create/update/delete.

## Transport security

See [HTTPS and TLS](HTTPS-and-TLS) for the full cipher and protocol table. Summary: TLS 1.3 only, `X25519MLKEM768` preferred, no 0-RTT, handshake/header timeouts and connection caps, internal CA name-constrained to your hostnames.

## systemd hardening

Both units run as the unprivileged `notifywizard` user with:

| Directive | Value |
|---|---|
| Privileges | `NoNewPrivileges=yes`, `CapabilityBoundingSet=` (empty), `AmbientCapabilities=` (empty) |
| Filesystem | `ProtectSystem=strict`, `ProtectHome=yes`, `PrivateTmp=yes`, `PrivateDevices=yes`, `UMask=0077`, `StateDirectoryMode=0700` |
| Kernel | `ProtectKernelTunables`, `ProtectKernelModules`, `ProtectKernelLogs`, `ProtectControlGroups`, `ProtectClock`, `ProtectHostname` |
| Process visibility | `ProtectProc=invisible`, `ProcSubset=pid` |
| Misc | `RestrictNamespaces`, `RestrictRealtime`, `RestrictSUIDSGID`, `LockPersonality`, `MemoryDenyWriteExecute`, `RemoveIPC` |
| Syscalls | `SystemCallArchitectures=native`, `SystemCallFilter=@system-service`, `SystemCallFilter=~@privileged` |
| Network | `RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX` |
| Secrets | `LoadCredential=master_keys:/etc/notifywizard/<role>.keys` |

Check the resulting exposure score:

```bash
systemd-analyze security notifywizard-hub
```

## Supply chain

| Control | Details |
|---|---|
| Language | 100% Rust; workspace lint `unsafe_code = "forbid"` |
| TLS | rustls only; `openssl-sys` and `native-tls` are **banned** in `deny.toml` |
| CI | `cargo fmt --check`, `cargo clippy -D warnings`, `cargo test --locked`, end-to-end smoke tests (plain and TLS, since v0.2.1 also with the real Python Apprise client, hash-pinned via `pip --require-hashes`), shellcheck, CodeQL (test code, fuzz targets and scripts excluded via `.github/codeql/codeql-config.yml`), dependency review and OpenSSF Scorecard; actions pinned by commit SHA, runners hardened with `step-security/harden-runner`. `main` requires the status checks to pass |
| Tests *(v0.3.0)* | Contract tests for every apprise-rs service (214) against a local mock server, with a guard that fails when a service lacks one; `wiremock` tests for every resend-client endpoint; adapter endpoint tests for the new health and metadata APIs |
| Review *(v0.3.0)* | A security review of the release, including a black-box probe of a running hub (`scripts/blackbox_probe.py`: unauthenticated access, CSRF, roles, XSS/header injection, caps, path tricks, body limits, headers, log hygiene) |
| Fuzzing | *(v0.2.1)* cargo-fuzz (libFuzzer) targets in `fuzz/`: `apprise_ingest`, `apprise_url`, `ntfy_parse`, `template_render`. The `fuzz` workflow runs them weekly and on demand, and uploads crash artifacts |
| `cargo deny` | RustSec advisories (yanked crates denied), license allow-list, unknown registries and git sources denied, wildcard dependencies denied |
| Releases | `release` workflow on `v*` tags (tag must match the Cargo version): tests, static musl build, `SHA256SUMS`, SPDX SBOM, build provenance and SBOM attestations (Sigstore) |
| Dependencies | Dependabot updates |

Documented advisory exceptions in `deny.toml`:

| Advisory | Reason |
|---|---|
| RUSTSEC-2023-0071 (`rsa`, Marvin attack) | Only public-key JWT signature verification is performed |
| RUSTSEC-2026-0620 (`curve25519-dalek` AVX-512 backend) | Backend not enabled on stable; X25519 unaffected |
| RUSTSEC-2026-0543 (`chrono` unmaintained notice) | No maintained alternative yet; tracked |

Verify a release:

```bash
sha256sum -c --ignore-missing SHA256SUMS
gh attestation verify notifywizard-<ver>-linux-<arch>.tar.gz --repo mrhass2319/NotifyWizard
```

## Reporting a vulnerability

Please report security issues privately through [GitHub Private Vulnerability Reporting](https://github.com/mrhass2319/NotifyWizard/security/advisories/new) (*Security → Report a vulnerability*), never as a public issue. Only the latest release line receives security fixes. Target response times (from `SECURITY.md`): acknowledgement within 3 business days, initial assessment within 7 days, fix for critical/high issues within 30 days.
