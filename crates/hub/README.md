# notifywizard-hub

The internet-facing, multi-user hub of NotifyWizard. It receives normalized
events from outbound-only connectors. It routes them through rules to Apprise
destinations (`apprise-rs`) or Resend email, then tracks every delivery. It
serves a server-rendered admin UI that contains no JavaScript.

## Configuration (environment)

| Variable | Default | Purpose |
|---|---|---|
| `NOTIFYWIZARD_PUBLIC_URL` | **required** | External origin, e.g. `https://hub.example.com`. Must be `https` unless the host is loopback. Used for Origin/CSRF checks, links, OIDC redirect and HSTS. |
| `NOTIFYWIZARD_MASTER_KEYS` / `NOTIFYWIZARD_MASTER_KEYS_FILE` | **required** | Encryption keys for the object store: `kid:base64(32 bytes)[,kid:...]`. The first key encrypts new writes; the others stay readable for rotation. |
| `NOTIFYWIZARD_DATA_DIR` | `./data` | Encrypted object store directory. This is the whole database; back it up together with the keys. |
| `NOTIFYWIZARD_BIND` | `127.0.0.1:8080` (`0.0.0.0:8443` with TLS) | Listen address. |
| `NOTIFYWIZARD_TLS` | `off` | Built-in HTTPS server (rustls/aws-lc-rs, TLS 1.3 only, X25519MLKEM768 preferred, HTTP/2): `internal` (own name-constrained CA; CA exported to `<data dir>/internal-ca.pem` and shown in Settings), `acme` (Let's Encrypt via TLS-ALPN-01), `files` (PEM chain + key, hot-reloaded) or `off` (behind a TLS proxy). Requires an `https` public URL; rejects `INSECURE_COOKIES` and `TRUST_FORWARDED_FOR`. |
| `NOTIFYWIZARD_TLS_NAMES` | unset | Extra DNS names / IPs for `internal` (the public URL host is always included). |
| `NOTIFYWIZARD_TLS_CERT_FILE`, `NOTIFYWIZARD_TLS_KEY_FILE` | unset | Certificate chain and private key for `files`. The key must not be group/other-readable. |
| `NOTIFYWIZARD_ACME_ACCEPT_TOS`, `_EMAIL`, `_DOMAINS`, `_STAGING`, `_DIRECTORY` | unset | `acme` mode: ToS acceptance (required), contact, domains (default: public URL host), Let's Encrypt staging, custom https directory. Port 443 must be reachable. |
| `NOTIFYWIZARD_HTTP_REDIRECT_BIND` | unset | Optional plain-HTTP listener that only 308-redirects to the public URL. |
| `NOTIFYWIZARD_SETUP_TOKEN` | generated | Needed for `/setup` while no users exist. If unset, a token is generated and logged once at startup. Minimum 16 characters. |
| `NOTIFYWIZARD_OIDC_ISSUER`, `_CLIENT_ID`, `_CLIENT_SECRET` | unset | Enables "Sign in with SSO". Uses authorization code + PKCE + nonce. Redirect URI: `<public url>/auth/oidc/callback`. |
| `NOTIFYWIZARD_ALLOW_LOCAL_LOGIN` | `true` | Password + TOTP login. Can only be disabled when OIDC is configured. |
| `NOTIFYWIZARD_INSECURE_COOKIES` | `false` | Local plain-http development only. Drops `Secure` and the `__Host-` cookie prefix. |
| `NOTIFYWIZARD_TRUST_FORWARDED_FOR` | `false` | Use the last (proxy-appended) `X-Forwarded-For` address as the client IP for rate limiting. Enable only behind exactly one trusted reverse proxy. |
| `RUST_LOG` | `info` | Log filter. |

## First run

1. Generate a key: `echo "k1:$(openssl rand -base64 32)"` and export it as
   `NOTIFYWIZARD_MASTER_KEYS`.
2. Start the hub. If you did not set `NOTIFYWIZARD_SETUP_TOKEN`, copy the token
   from the log.
3. Open `<public url>/setup`. Create the first admin account and workspace,
   then enroll TOTP at first sign-in.
4. Go to **Connections → Add connector**. Copy the config snippet that is
   shown once into the connector's configuration. Then add sources and follow
   the per-app setup instructions.
5. Add destinations, then add rules that link sources to destinations. For
   email, set the Resend API key and webhook secret in **Settings**.

## Security model

- **Invite-only access.** No public sign-up. Local accounts use argon2id
  passwords and mandatory TOTP, with replay protection for codes. OIDC logins
  must match an invited email or an already-linked subject. Login is
  rate-limited per IP and per email, and errors are generic. Unknown users get
  the same timing as known ones.
- **Sessions.** The token is 32 random bytes held only in a cookie:
  `__Host-nw_session`, with `HttpOnly`, `Secure` and `SameSite=Strict`. The
  store keeps only its SHA-256. Sessions expire after 12 h, or after 30 min
  idle.
- **CSRF.** Every POST checks the `Origin`/`Referer` against the public URL. It
  also needs a per-session token, compared in constant time. Pre-login forms
  use a double-submit cookie.
- **Headers.** Strict CSP (`default-src 'none'`, no scripts). Also set:
  `frame-ancestors 'none'`, `nosniff`, `Referrer-Policy: same-origin`, COOP, HSTS (with https),
  and `no-store` on HTML. Template previews are served inside a sandboxed
  iframe with their own CSP.
- **RBAC per workspace.**
  - viewer: read-only.
  - operator: manages sources, destinations, rules and templates, and can run
    tests and replays.
  - admin: everything an operator can do, plus members, settings and
    connectors.
- **Tenant isolation.** Workspace data can only be reached with a workspace id
  taken from an authorized session membership or a connector token.
- **Secrets.**
  - The store encrypts all data at rest.
  - Upstream app credentials are sealed on submit to the
    connector's X25519 public key. The hub never keeps them in plaintext.
  - Destination URLs, the Resend key and the webhook secret are write-only in
    the UI.
  - Tokens (sessions, invites, enrollments, connectors) are stored only as
    SHA-256 hashes.
- **Connectors** authenticate with a bearer token. They can only post events
  for their own sources, and their size limits are enforced. Revoking a
  connector makes its token stop working immediately.
- **Egress.** Apprise destinations go through an SSRF-safe transport that
  blocks private addresses by default. Self-hosted targets need "allow private
  targets" plus an explicit host allow-list.
- **Delivery.**
  - Each workspace has an hourly send quota.
  - Resend sends use idempotency keys.
  - Sends with an ambiguous Apprise outcome are marked `unknown` and are not
    retried automatically, so no duplicates are sent. An operator can replay
    them.
  - Resend webhooks are verified with their Svix signature (5 min tolerance)
    and de-duplicated.
- Every change is recorded in a per-workspace audit log. That covers logins,
  invites, secret changes, replays and every create, update or delete.
