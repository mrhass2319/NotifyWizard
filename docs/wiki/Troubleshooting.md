# Troubleshooting

Start with the logs, which usually name the offending setting, and with [`notifywizard doctor`](#doctor) *(v0.2.1)*.

```bash
journalctl -u notifywizard-hub -u notifywizard-connector -n 200 --no-pager
```

## Doctor

`notifywizard doctor` (hub) and `notifywizard doctor --connector /etc/notifywizard/connector.toml` check the configuration read-only. They print ✔/⚠/✖ per item and exit non-zero on any ✖. See [Operations → Doctor](Operations#doctor) for the full command lines and the list of checks.

| Doctor line | Fix |
|---|---|
| `✖ master key` | Pass the key file: `sudo NOTIFYWIZARD_MASTER_KEYS_FILE=/etc/notifywizard/<role>.keys notifywizard doctor …` |
| `✖ configuration` | The message names the bad `NOTIFYWIZARD_*` variable; see the start-up table below |
| `⚠ config keys: unknown key(s)` | Typo in `connector.toml` (the connector refuses unknown keys at start) |
| `⚠ listen address` (loopback-only) | Apps on other hosts or in Docker can't reach it; use `listen = "0.0.0.0:8090"` |
| `✖ hub reachable` | DNS, firewall or certificate problem between connector and hub. Check `hub_url` and `hub_ca` / `hub_ca_file` |
| `✖ store dir` | `chmod 700` the connector store directory and check its owner (`notifywizard`) |
| `⚠ … certificate: certificate expires in N day(s)` | The `files`-mode certificate expires within 14 days; renew it |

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
| `… is readable by group/others` / `must not be accessible by group/others (chmod 600)` | `chmod 600` the key file or TLS key |
| `… is writable by group or accessible by others (mode …); run: chmod 600 …` | The `--env-file` you passed. Since v0.2.1, `0600` and `0640` (group-read, as `install.sh` sets for `root:notifywizard`) are accepted |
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
| *Arr **Test** returns 401 | Wrong username/password; copy them again from the source page. If the source has a **webhook HMAC secret**, remove it: the *Arr apps cannot sign requests |
| *Arr **Test** returns 429 | Too many failed auth attempts from that IP; wait, then fix credentials |
| *Arr **Test** times out | App cannot reach `<connector>:8090`. Check `listen = "0.0.0.0:8090"`, firewall, and Docker networking (use the host LAN IP or `172.17.0.1`, not `127.0.0.1`) |
| *Arr rejects `https://` connector URL | .NET certificate validation: import `listener-ca.pem` or set *Certificate Validation* to *Disabled for Local Addresses* |
| New source not active | The connector refreshes every 30 s; wait or restart it |
| Polling errors on the source page | Base URL must be reachable **from the connector**; check the API key; responses must be JSON |
| Same event appears twice | Should not happen (dedup); if it does with webhook + polling, please report with app and event type |
| Poll error `upstream unreachable` / `upstream returned status N` / `upstream authentication failed` / `upstream returned an unexpected response` | Since v0.2.0 the connector sanitizes errors before they reach the hub, so no URLs or secrets are shown. Check the base URL, credentials and that the API answers JSON. The connector log (`journalctl -u notifywizard-connector`) has the details. |
| Poll error `upstream authentication failed (check the API key / credentials)` | **401**: the key or login is wrong or expired. Paste the API key (or login) again. See [below](#authentication-failed-vs-access-denied) |
| Poll error `access denied by upstream: <reason>` (**access denied** badge) | **403**: the credentials were accepted but lack a permission. See [below](#authentication-failed-vs-access-denied) |
| Poll error `login failed recently; waiting before retrying to avoid an IP ban …` | qBittorrent login paused for 15 minutes; see [below](#qbittorrent-login-paused-or-ip-banned) |
| Health warning `API key lacks book_request_access permission; book requests are not monitored` | BookOrbit: give the API key the `book_request_access` permission. Polling continues meanwhile. Shelfmark shows a similar warning for `requests` |
| Poll error `invalid source configuration` | The source settings could not be applied on the connector (e.g. a bad base URL). Edit and save the source again. |
| "Polling qBittorrent needs an API key (qBittorrent 5.2+) or the WebUI username and password." | Paste the qBittorrent API key, or enter the WebUI login under **Application login** |
| "… does not send webhooks, so a webhook HMAC secret does not apply." | Leave the HMAC secret empty for apps without webhooks |
| Questarr webhook test fails with 401 (`invalid signature`) | The source needs the **same** HMAC secret as the Questarr webhook (either side may generate it), and **Receive webhooks** must be on. Questarr sends no Basic auth. Check that both clocks are in sync: `X-Questarr-Timestamp` must be within ±5 minutes |
| Questarr health: "The Questarr API key has expired / expires in N days" | Create a new key in Questarr (*Settings → Connections → API Keys*) and paste it into the source |
| Questarr health: "… has the 'requests' scope and cannot read the library" | Use a key with the `read` (or `all`) scope; library events and newsletters need it |
| Webhook returns 401, reason `invalid signature` | The source has an HMAC secret: sign the exact raw body. See [Signed webhooks](Connecting-Apps#signed-webhooks-hmac) |
| JDownloader poll error `upstream returned status 500` (v0.2.0) | Fixed in v0.2.1: `queryPackages` now sends `{"params": […]}`. Upgrade the connector |
| Apprise reports **"Page not found"** / HTTP 404 with `apprise://` | Current Apprise uses API v2 (`POST /notify` with `X-Apprise-Config-ID`), which connectors before v0.2.1 don't have. Upgrade the connector. As a stop-gap for old connectors (or very old Apprise clients), append `?version=1`. On v0.2.1, a 404 means an unknown key or **Accept Apprise-compatible notifications** is off (reason `apprise ingest disabled`) |
| Apprise `json://` posts are rejected with 400 | Use `json://<connector>/notify/<ingest_key>`. The `message` field is accepted since v0.2.1 |
| Health badge *unreachable* or *no report yet* | Health checks need polling enabled and run at most every 5 minutes; see [health checks](Connecting-Apps#health-checks) |
| ntfy publish returns 401 | Missing or wrong ingest key, or **Accept ntfy publishes** is off for the source (reason `ntfy ingest disabled`). Send the key as `Authorization: Bearer <key>`, or use `ntfy://KEY@<connector>/<topic>?auth=token` from Apprise |
| ntfy app gets 404 with server `http://<connector>:8090` (v0.2.0) | Connectors before v0.2.1 only served `/ntfy/…`. Upgrade, or set the server URL to `http://<connector>:8090/ntfy` |
| ntfy publish returns 400 `credentials in the URL are not accepted` | Don't use `?auth=`; use the `Authorization` header. See [ntfy-compatible Ingest](ntfy-Ingest) |
| ntfy publish returns 400 `invalid topic` | Topics must be 1–64 characters of `A-Z a-z 0-9 _ -` |

### Authentication failed vs access denied

| Error | HTTP | Meaning | Fix |
|---|---|---|---|
| `upstream authentication failed (check the API key / credentials)` | 401 (or a rejected login) | The app did not accept the key or login at all | Copy the API key (or username/password) again and save the source |
| `access denied by upstream: <reason>` | 403 | The app accepted the credentials, but they lack a permission | Give the key or user the permission named in `<reason>` (for example a read-only key without access to one endpoint), or use a key with more rights |

The `<reason>` is a short excerpt of the app's own error: at most 160 characters, with URLs, e-mail addresses and token-like words replaced by `[redacted]`. BookOrbit and Shelfmark don't fail on a 403 from their optional requests endpoint. They show a health warning instead.

### qBittorrent login paused or IP banned

qBittorrent bans a client IP after repeated failed WebUI logins (*Tools → Options → Web UI → Ban client after consecutive failures*). After a failed login, the connector stops logging in for that source for **15 minutes**, so a wrong password does not lead to a ban.

- To fix it, enter the correct login, or switch to an **API key** (qBittorrent 5.2+), which needs no login. Saving new credentials ends the pause.
- If the connector's IP is already banned, unban it in qBittorrent (or restart qBittorrent), then fix the credentials.

### Ingest diagnostics

*v0.2.1.* The **Ingest** column in **Connections** and the **Ingest diagnostics** panel on the source page show how many webhook, Apprise and ntfy requests were accepted and rejected, with the time and reason of the last rejection. The counters reset when the connector restarts.

| Last rejection reason | Fix |
|---|---|
| `webhook disabled` / `apprise ingest disabled` / `ntfy ingest disabled` / `source disabled` | Enable the input (or the source) on the source page |
| `webhooks not supported for this app` | Use the app's supported input (see [Supported applications](Connecting-Apps#supported-applications)) |
| `invalid signature` | HMAC secret set but the signature is missing or wrong |
| `invalid payload` / `empty body` / `unsupported content type` | The sender's body format; check the app's notification settings |
| `payload too large` | Webhook/ntfy bodies are limited to 1 MiB, Apprise JSON/form to 64 KiB, multipart to 1 MiB |
| `invalid topic` | ntfy topics must be 1–64 characters of `A-Z a-z 0-9 _ -` |
| `method not allowed` | Use `POST` (or `PUT` for ntfy topics) |

Requests that can't be tied to a source (an **unknown ingest key**, unknown source id or bad webhook credentials) are counted per connector instead. A warning shows under the connector in **Connections** (and on its sources' pages): "N requests used an unknown ingest key — check the key in the sending app." Usually an app still has an old key after you replaced it.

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
| Resend statuses never update | Webhook endpoint `<public url>/webhooks/resend/<workspace_id>` must be reachable from the internet and use the correct signing secret. Since v0.3.0, **Register webhook** on `/resend` sets both up; the page's health list says what is missing |
| Resend pickers are empty, with "This Resend API key is sending-only…" | The key only has sending access. Enter the sender, segment and topic by hand, or save a **full-access** key in Settings. See [Resend → API key permissions](Resend#api-key-permissions) |
| **Register webhook** fails: "Resend only delivers webhooks to https URLs" | Set `NOTIFYWIZARD_PUBLIC_URL` to an `https` address reachable from the internet, or add the webhook in Resend manually and paste its secret into Settings |
| **Register webhook** fails: "needs a full-access Resend API key" | Use a full-access key, or add the webhook in the Resend dashboard and paste its signing secret into Settings |
| Segment destination rejected: "segment delivery needs a Resend API key with full access" | Segment contacts can only be listed with a full-access key. Use a recipient list, or change the key |
| Rejected: "more than 1000 recipients; use a newsletter broadcast for large segments" | Lists and segments are capped at 1000 recipients per delivery. Use a [newsletter](Newsletters) broadcast, or split the segment |
| Rejected: "no (subscribed) recipients to send to" | The segment has no subscribed, unsuppressed contacts (or the list is empty) |
| Rejected: "the recipient list was deleted" | Pick another list in the destination |
| Health notifications never arrive | Turn them on in **Settings → Health notifications** and choose categories and destinations. Your own catch-all rules don't receive them; select the health event kinds (see [Health Notifications](Health-Notifications#using-your-own-rules)). Source and app transitions need v0.3.0 connectors |
| Rule field filters / newsletter checkboxes have no values, or the source page has no **Discovered** panel | Discovery appears after the connector's first poll and refreshes about every 30 minutes. Polling must be on, and the connector must run v0.3.0 |
| Source page warns "This URL answers as …" | The base URL points at a different app than the source kind; fix the URL or create a source of the reported kind |
| No notifications at all | No rule matches: check filters, minimum severity, and that the destination is enabled. Use **Test rule** on the rule page to see which condition fails (quiet hours, keywords, throttle…) |
| Newsletter run *skipped* | Nothing new in the period and **Skip sending when nothing new** is on |
| Newsletter is missing a source | The connector didn't report within 15 minutes (offline, or the app was unreachable); see the run notes on the run page |
| Newsletter has no posters | Only public `https` artwork is kept; LAN/`/MediaCover` URLs are dropped on purpose. The destination also needs **Allow remote images** |
| Newsletter run *failed* with `Resend broadcast failed` | The sending destination must be a Resend destination with a valid API key, and the segment (and topic, if set) must exist |

## Still stuck?

1. Raise verbosity: `RUST_LOG=debug` in `hub.env` / `connector.env`, then restart.
2. Check `systemd-analyze security notifywizard-hub` if you suspect sandboxing.
3. Open an issue at <https://github.com/mrhass2319/NotifyWizard/issues> with the version (`notifywizard version`), mode, and relevant log lines. **Redact** hostnames if needed; logs never contain secrets.
