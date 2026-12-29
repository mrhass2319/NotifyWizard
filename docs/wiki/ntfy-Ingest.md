# ntfy-compatible Ingest

*New in v0.2.0.* Many self-hosted apps (qBittorrent scripts, slskd, JDownloader, Audiobookshelf, Questarr, …) can publish to an [ntfy](https://ntfy.sh) server. The connector speaks enough of ntfy's publish API to receive these messages directly, so they go through NotifyWizard's rules, templates and destinations like any other event.

## Enabling it

1. Open the source in **Connections** and tick **Accept ntfy publishes**.
2. Generate (or enter) an **ingest key** and save. The same key is used by the Apprise ingest.
3. In the app, set the ntfy **server URL** to `http://<connector-host>:8090/ntfy`, use **any topic**, and set the ingest key as the **access token**. The source page shows the exact URL.

The ntfy ingest is available for Audiobookshelf, Shelfmark, Bazarr, Recyclarr, Questarr, qBittorrent, Soulseek (slskd), JDownloader and **Other app (Apprise / ntfy)**. The last one is a custom, ingest-only source for any app not listed.

## Endpoints

| Method | Path | Body |
|---|---|---|
| `PUT` or `POST` | `/ntfy/<topic>` | The message text. Metadata goes in headers. |
| `POST` | `/ntfy` | JSON: `{"topic", "message", "title", "priority", "tags", "click", "markdown"}` |

Topics must match `[A-Za-z0-9_-]{1,64}`. The body is limited to 1 MiB, and an empty message becomes `triggered` (as in ntfy).

Supported headers (first match wins):

| Field | Headers |
|---|---|
| Title | `X-Title`, `Title`, `ti`, `t` |
| Priority | `X-Priority`, `Priority`, `prio`, `p`: `1`–`5` or `min`, `low`, `default`, `high`, `urgent`, `max` |
| Tags | `X-Tags`, `Tags`, `tag`, `ta` (comma-separated) |
| Markdown | `X-Markdown`, `Markdown`, `md` |
| Click URL | `X-Click`, `Click` |

A successful publish returns ntfy's response shape: `{"id", "time", "event": "message", "topic", "message"}`.

## Authentication

- `Authorization: Bearer <ingest key>`, or
- `Authorization: Basic …` with any username and the ingest key as the password.

Credentials in the query string (`?auth=…`) are rejected with **400**, so keys never end up in access logs. A missing or unknown key, or a source without **Accept ntfy publishes**, gets **401** with `WWW-Authenticate`. Failed attempts count towards the connector's per-IP rate limit (**429**).

```sh
curl -H "Authorization: Bearer $INGEST_KEY" \
     -H "Title: Backup finished" -H "Tags: white_check_mark" \
     -d "Nightly backup completed in 4 min" \
     http://192.168.1.20:8090/ntfy/backups
```

## How messages become events

Each publish becomes a **Generic** event with origin `ntfy_ingest`, so rules can match it with **Received via → ntfy ingest**. Template fields: `body`, `topic`, `tags`, `priority`, and `link` (the click URL, https only). For Audiobookshelf, Shelfmark and Recyclarr the title is classified into the matching event kind, as with the Apprise ingest.

The severity comes from the priority and tags, whichever is higher:

| Input | Severity |
|---|---|
| Priority 5 (`max`/`urgent`), or tags such as `rotating_light`, `x`, `skull`, `fire`, `sos`, `no_entry`, `red_circle` | failure |
| Priority 4 (`high`), or tags such as `warning`, `exclamation`, `triangular_flag_on_post` | warning |
| Tags such as `white_check_mark`, `heavy_check_mark`, `tada`, `+1` | success |
| Anything else | info |

Identical messages from the same source within a minute are deduplicated.

## Not supported

This is not a full ntfy server. Subscribing (`/json`, `/sse`, WebSockets), attachments, scheduled delivery, actions and e-mail/phone forwarding are not implemented. The click URL is the only extra field that is kept.
