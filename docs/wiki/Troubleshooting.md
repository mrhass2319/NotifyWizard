# Troubleshooting

Start with the logs; most errors are self-explanatory and name the offending setting.

```bash
journalctl -u notifywizard-hub -u notifywizard-connector -n 200 --no-pager
```

## Hub start-up

| Symptom | Cause and fix |
|---|---|
| `NOTIFYWIZARD_PUBLIC_URL is required` | Set it in `hub.env` |
| `public URL must use https (http is only allowed for loopback)` | Use built-in HTTPS ([HTTPS and TLS](HTTPS-and-TLS)), HTTPS behind a proxy, or a loopback URL with `NOTIFYWIZARD_INSECURE_COOKIES=1` |
| `… must be an origin without path` | Remove any path/query from the public URL (e.g. `https://hub.example.com`, not `…/notify`) |
| `an http public URL requires NOTIFYWIZARD_INSECURE_COOKIES=1` | Loopback HTTP testing only; set the variable or switch to HTTPS |
| `NOTIFYWIZARD_TLS=… requires an https:// NOTIFYWIZARD_PUBLIC_URL` | With built-in TLS the public URL must be `https://` |
| `… must not be set when the built-in HTTPS server is enabled` / `… must not be set with the built-in HTTPS server` | Remove `NOTIFYWIZARD_INSECURE_COOKIES` / `NOTIFYWIZARD_TRUST_FORWARDED_FOR` when `NOTIFYWIZARD_TLS` ≠ `off` |
| `NOTIFYWIZARD_TLS=acme requires NOTIFYWIZARD_ACME_ACCEPT_TOS=1` | Accept the CA terms explicitly |
| `ACME certificates need DNS names, not IP addresses` / `… is not fully qualified` | Use a public FQDN for ACME, or switch to `internal` |
| `invalid TLS name … wildcards are not supported` | Remove wildcards from `NOTIFYWIZARD_TLS_NAMES` |
| `NOTIFYWIZARD_SETUP_TOKEN must be at least 16 characters` | Generate one: `notifywizard gentoken` |
| `Permission denied` binding :443 or :80 | Add `CAP_NET_BIND_SERVICE` via `systemctl edit` ([HTTPS and TLS](HTTPS-and-TLS#lets-encrypt-acme)) or use 8443 |
| `… is readable by group/others` / `must not be accessible by group/others (chmod 600)` | `chmod 600` the key file, TLS key, or `--env-file` you passed |
| `store is locked by another process` | Another hub/connector or a `rekey` uses the same data directory; stop it |
| `unknown master key id …` | Wrong or missing key file for this data directory; restore the matching `*.keys` |
| `… is not a NotifyWizard store (no store.meta)` (rekey) | Wrong directory; connector stores are in `<data_dir>/store` |
| Unit fails with `status=226/NAMESPACE` or `218/CAPABILITIES` | Very old systemd or an LXC container. Override `ProtectProc=` (and, if needed, `RestrictNamespaces=`) in a drop-in (`systemctl edit`), `daemon-reload`, and please report it |

## Browser and login

| Symptom | Cause and fix |
|---|---|
| "Certificate not trusted" | Internal mode: import `internal-ca.pem` ([steps](HTTPS-and-TLS#trusting-the-internal-ca)) |
| Certificate name mismatch | You browse by a name/IP not in the certificate: add it to `NOTIFYWIZARD_TLS_NAMES` and restart (re-import the regenerated CA) |
| Login loop over `http://` | The browser dropped `Secure` cookies. Use HTTPS, or the SSH tunnel with `TLS=off` at `http://127.0.0.1:8080` |
| "Request blocked" on first setup or every form (v0.1.0) | Fixed in **v0.1.1**: v0.1.0 sent `Referrer-Policy: no-referrer`, which makes browsers send `Origin: null`. Upgrade the binary and restart the hub |
| "Request blocked … only accepts forms submitted from X, but this page was opened at Y" | The browser address differs from `NOTIFYWIZARD_PUBLIC_URL` (other IP/hostname/port, or a proxy rewriting `Origin`). Open the UI exactly at the public URL, or set the public URL to the address you use (and add the name to `NOTIFYWIZARD_TLS_NAMES` for internal TLS) and restart |
| Setup page rejects the token | An admin already exists (token disabled), or the token differs from `hub.env`. If unset, it is printed in the hub log on first start (`journalctl -u notifywizard-hub \| grep -i setup`) |
| Locked out after failed logins | Rate limits reset over time (per IP: 10/min; per email: 20/h) |
| Lost TOTP device | Another admin must remove and re-invite the account |
| `curl: (35) … protocol version` | The client lacks TLS 1.3; upgrade OpenSSL/curl |

## ACME

| Symptom | Cause and fix |
|---|---|
| HTTPS fails right after start | The first certificate is requested a few seconds after start; wait and check the logs |
| Issuance keeps failing | DNS must point at this host and **port 443 must be reachable from the internet** (TLS-ALPN-01). Test with `NOTIFYWIZARD_ACME_STAGING=1`; check `journalctl -u notifywizard-hub \| grep -i acme` |
| Rate-limited by Let's Encrypt | Use staging while experimenting; retries back off up to 6 h |

> [!NOTE]
> ACME mode has not yet been validated against a live CA. If it fails for you, the `files` mode with certbot or a reverse proxy is a reliable fallback; please report the log output.

## Connector

| Symptom | Cause and fix |
|---|---|
| `hub_url must use https` | Use the hub's HTTPS URL; plain HTTP is only for a loopback hub |
| `invalid peer certificate: UnknownIssuer` | Set `hub_ca` / `hub_ca_file` to the hub's internal CA |
| `set only one of hub_ca and hub_ca_file` | Remove one of them |
| `hub refused enrollment (…); the token may be invalid, expired or already used` | Tokens are single-use and valid for 1 hour; create a new one in **Connections** |
| `tls = "internal" requires tls_names` | Add the names/IPs your apps use |
| `invalid connector config` … `unknown field` | Typo in `connector.toml`; unknown keys are rejected |
| Connector offline after revocation | Wipe `/var/lib/notifywizard/connector`, enrol again |

## Apps and webhooks

| Symptom | Cause and fix |
|---|---|
| *Arr **Test** returns 401 | Wrong username/password; copy them again from the source page |
| *Arr **Test** returns 429 | Too many failed auth attempts from that IP; wait, then fix credentials |
| *Arr **Test** times out | App cannot reach `<connector>:8090`. Check `listen = "0.0.0.0:8090"`, firewall, and Docker networking (use the host LAN IP or `172.17.0.1`, not `127.0.0.1`) |
| *Arr rejects `https://` connector URL | .NET certificate validation: import `listener-ca.pem` or set *Certificate Validation* to *Disabled for Local Addresses* |
| New source not active | The connector refreshes every 30 s; wait or restart it |
| Polling errors on the source page | Base URL must be reachable **from the connector**; check the API key; responses must be JSON |
| Same event appears twice | Should not happen (dedup); if it does with webhook + polling, please report with app and event type |
| Poll error `upstream unreachable` / `upstream returned status N` / `upstream authentication failed` / `upstream returned an unexpected response` | Since v0.2.0 the connector sanitizes errors before they reach the hub, so no URLs or secrets are shown. Check the base URL, credentials and that the API answers JSON. The connector log (`journalctl -u notifywizard-connector`) has the details. |
| Poll error `invalid source configuration` | The source settings could not be applied on the connector (e.g. a bad base URL). Edit and save the source again. |
| "Polling qBittorrent needs the WebUI username and password." | Enter the WebUI login under **Application login** on the source |
| Health badge *unreachable* or *no report yet* | Health checks need polling enabled and run at most every 5 minutes; see [health checks](Connecting-Apps#health-checks) |
| ntfy publish returns 401 | Missing or wrong ingest key, or **Accept ntfy publishes** is off for the source. Send the key as `Authorization: Bearer <key>` |
| ntfy publish returns 400 `credentials in the URL are not accepted` | Don't use `?auth=`; use the `Authorization` header. See [ntfy-compatible Ingest](ntfy-Ingest) |
| ntfy publish returns 400 `invalid topic` | Topics must be 1–64 characters of `A-Z a-z 0-9 _ -` |

## Destinations and delivery

| Symptom | Cause and fix |
|---|---|
| `egress policy: … resolves to a private/reserved address` | Enable **Settings → Allow private targets** and add the host to **Approved hosts** |
| `egress policy: host … is not in the approved host list` | With private targets enabled, every self-hosted host must be listed (including public ones on your domain) |
| `egress policy: plaintext connection to … refused (use TLS)` | Use the TLS scheme (`gotifys://`, `ntfys://`, …) or approve the private host |
| URL fails to parse | apprise-rs rejects invalid targets (phone numbers, emails, IDs) instead of dropping them; fix the URL |
| Delivery `unknown` | Ambiguous result; not retried to avoid duplicates. Check the target and **Replay** manually |
| Delivery `dead` | 8 attempts failed; fix the cause, then **Replay** |
| Deliveries delayed | Hourly send quota reached (default 500); raise it in **Settings** |
| Resend statuses never update | Webhook endpoint `<public url>/webhooks/resend/<workspace_id>` must be reachable from the internet and use the correct signing secret |
| No notifications at all | No rule matches: check filters, minimum severity, and that the destination is enabled. Use **Test rule** on the rule page to see which condition fails (quiet hours, keywords, throttle…) |
| Newsletter run *skipped* | Nothing new in the period and **Skip sending when nothing new** is on |
| Newsletter is missing a source | The connector didn't report within 15 minutes (offline, or the app was unreachable); see the run notes on the run page |
| Newsletter has no posters | Only public `https` artwork is kept; LAN/`/MediaCover` URLs are dropped on purpose. The destination also needs **Allow remote images** |
| Newsletter run *failed* with `Resend broadcast failed` | The audience destination must be a Resend destination with a valid API key, and the audience id must exist |

## Still stuck?

1. Raise verbosity: `RUST_LOG=debug` in `hub.env` / `connector.env`, then restart.
2. Check `systemd-analyze security notifywizard-hub` if you suspect sandboxing.
3. Open an issue at <https://github.com/mrhass2319/NotifyWizard/issues> with the version (`notifywizard version`), mode, and relevant log lines. **Redact** hostnames if needed; logs never contain secrets.
