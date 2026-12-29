# ntfy-compatible Ingest

*New in v0.2.0.* Many self-hosted apps (qBittorrent scripts, slskd, JDownloader, Audiobookshelf, Questarr, …) can publish to an [ntfy](https://ntfy.sh) server. The connector speaks enough of ntfy's publish API to receive these messages directly, so they go through NotifyWizard's rules, templates and destinations like any other event.

## Enabling it

1. Open the source in **Connections** and tick **Accept ntfy publishes**.
2. Generate (or enter) an **ingest key** and save. The same key is used by the Apprise ingest.
3. In the app, set the ntfy **server URL** to `http://<connector-host>:8090` or `http://<connector-host>:8090/ntfy` (both work since v0.2.1). Use **any topic**, and set the ingest key as the **access token**. Under **Copy-ready URLs**, the source page shows the exact values for its connector.

From Apprise (or any tool that uses Apprise, such as Questarr), use the `ntfy://` scheme:

```text
ntfy://KEY@<connector-host>:8090/<topic>?auth=token
```

`?auth=token` tells Apprise to send the key as `Authorization: Bearer KEY`. Apprise reads this parameter itself and never sends it to the connector. `ntfy://user:KEY@<connector-host>:8090/<topic>` (Basic auth) also works. Use `ntfys://` when the connector listener runs with TLS.

The ntfy ingest is available for Audiobookshelf, Shelfmark, Bazarr, Recyclarr, Questarr, qBittorrent, Soulseek (slskd), JDownloader and **Other app (Apprise / ntfy)**. The last one is a custom, ingest-only source for any app not listed.

## Endpoints

| Method | Path | Body |
|---|---|---|
| `PUT` or `POST` | `/<topic>` or `/ntfy/<topic>` | The message text. Metadata goes in headers. |
| `POST` | `/` or `/ntfy` | JSON: `{"topic", "message", "title", "priority", "tags", "click", "icon", "markdown"}` |

The root routes (`/`, `/<topic>`) were added in v0.2.1, so the ntfy apps and Apprise's `ntfy://` work with a bare server URL. Other HTTP methods get **405**.

Topics must match `[A-Za-z0-9_-]{1,64}`. The body is limited to 1 MiB, and an empty message becomes `triggered` (as in ntfy).

Supported headers (first match wins). Values may use RFC 2047 encoded words (`=?UTF-8?B?…?=` or `=?UTF-8?Q?…?=`), as the ntfy CLI and some libraries send for non-ASCII text; they are decoded.

| Field | Headers |
|---|---|
| Message (when the body is empty or a file) | `X-Message`, `Message`, `m` |
| Title | `X-Title`, `Title`, `ti`, `t` |
| Priority | `X-Priority`, `Priority`, `prio`, `p`: `1`–`5` or `min`, `low`, `default`, `high`, `urgent`, `max` |
| Tags | `X-Tags`, `Tags`, `tag`, `ta` (comma-separated) |
| Markdown | `X-Markdown`, `Markdown`, `md` |
| Click URL | `X-Click`, `Click` |
| Icon URL | `X-Icon`, `Icon` |
| File name (upload) | `X-Filename`, `Filename`, `file`, `f` |

**File uploads** (a file name header or a body that is not UTF-8) are not stored. The message comes from `X-Message`, or it becomes `You received a file: <name>`.

A successful publish returns ntfy's response shape: `{"id", "time", "event": "message", "topic", "message"}`.

## Authentication

- `Authorization: Bearer <ingest key>`, or
- `Authorization: Basic …` with any username and the ingest key as the password.

Credentials in the query string (`?auth=…`) are rejected with **400**, so keys never end up in access logs. A missing or unknown key, or a source without **Accept ntfy publishes** (reason `ntfy ingest disabled`), gets **401** with `WWW-Authenticate`. Failed attempts count towards the connector's per-IP rate limit (**429**).

```sh
curl -H "Authorization: Bearer $INGEST_KEY" \
     -H "Title: Backup finished" -H "Tags: white_check_mark" \
     -d "Nightly backup completed in 4 min" \
     http://192.168.1.20:8090/backups
```

Rejected publishes appear in the source's **Ingest diagnostics**, and requests with an unknown key in the connector's unknown-key counter. See [Troubleshooting](Troubleshooting#ingest-diagnostics).

## How messages become events

Each publish becomes a **Generic** event with origin `ntfy_ingest`, so rules can match it with **Received via → ntfy ingest**. Template fields: `body`, `topic`, `tags`, `priority`, `link` (the click URL, https only) and `icon` (https only). For Audiobookshelf, Shelfmark and Recyclarr the title is classified into the matching event kind, as with the Apprise ingest.

The severity comes from the priority and tags, whichever is higher:

| Input | Severity |
|---|---|
| Priority 5 (`max`/`urgent`), or tags such as `rotating_light`, `x`, `skull`, `fire`, `sos`, `no_entry`, `red_circle` | failure |
| Priority 4 (`high`), or tags such as `warning`, `exclamation`, `triangular_flag_on_post` | warning |
| Tags such as `white_check_mark`, `heavy_check_mark`, `tada`, `+1` | success |
| Anything else | info |

Identical messages from the same source within a minute are deduplicated.

## Not supported

This is not a full ntfy server. Subscribing (`/json`, `/sse`, WebSockets), storing attachments, scheduled delivery, actions and e-mail/phone forwarding are not implemented. The click and icon URLs are the only extra fields that are kept.
