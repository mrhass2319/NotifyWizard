# adapters

Per-app adapters that turn local app activity into `shared_types::NormalizedEvent`s.

- `parse_webhook(app, source_id, body)`: handles Servarr (Sonarr, Radarr, Lidarr, Prowlarr, Whisparr v2/eros), Seerr, Ombi and Unpackerr webhook payloads.
- `from_apprise_ingest(app, source_id, payload)`: maps Apprise notifications, recognizing Audiobookshelf, Shelfmark, Bazarr and Recyclarr messages.
- `poll(client, spec, state)`: read-only polling of each app's API.
  - The first poll primes state quietly; later polls emit differences.
  - Requests are GET only, except documented read-safe POSTs (qBittorrent login, JDownloader package query, BookOrbit queries). API keys are sent in headers only.
  - Responses must be JSON and are capped at 4 MiB.
  - Every request URL must have the same origin as the source's `base_url`.
- `capabilities(app)`: reports which delivery modes and events each app supports.
- `from_ntfy(app, source_id, &NtfyMessage)`: maps an ntfy publish to an event.
  - Severity comes from the priority (5 → failure, 4 → warning) and from tags such as `warning`, `rotating_light` and `white_check_mark`.
  - Events are deduplicated by content hash per minute.
- `health(client, spec)`: reads each app's health checks.
  - Servarr apps: `/api/v{3,1}/health`. Seerr: `/api/v1/status`. Bazarr: `/api/system/health`. Audiobookshelf: `/ping`.
  - qBittorrent reports connection state and free disk space. slskd reports server connection. Questarr uses `/api/ready`.
  - Messages are truncated to 300 characters, and only https wiki links are kept.
- `newsletter(client, spec, job)`: read-only collection of newsletter sections.
  - Sonarr, Radarr and Lidarr: history/since, library and calendar.
  - Audiobookshelf: library items and recent podcast episodes.
  - BookOrbit and Shelfmark: completed requests.
  - Artwork and links are public https only (TMDB/TVDB/IMDb/MusicBrainz/Open Library). Local `/MediaCover` URLs, LAN hosts and the app's own host are never used.
  - Results are filtered by category and limited to the requested details. Items are sorted, `total` is counted, and then the list is capped at 100.
- Download clients and game manager, all polled:
  - qBittorrent (WebUI v2; the login cookie is kept in memory only).
  - slskd (`X-API-Key`).
  - JDownloader (local Deprecated API: `POST /downloadsV2/queryPackages` as a read-only query, optional Basic auth).
  - Questarr (Integration API, `X-Api-Key`).
  - Download clients emit download added, completed and failed events, plus queue stalled for qBittorrent. Their API assumptions are documented in each module.
  - `Custom` sources are ingest-only (Apprise or ntfy).

Dedup keys are `"{source_id}:{app}:{suffix}"`. A webhook and a poll that observe the same event produce the same key, so the hub reports it once.

Only safe fields are emitted. Events never include filesystem paths, API keys or email addresses. Whisparr events are marked `sensitive`.

Tests: `tests/webhooks.rs` (fixtures in `tests/fixtures/`) and `tests/poll.rs` (wiremock).
