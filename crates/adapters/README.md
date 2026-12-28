# adapters

Per-app adapters that turn local app activity into `shared_types::NormalizedEvent`s.

- `parse_webhook(app, source_id, body)`: handles Servarr (Sonarr, Radarr, Lidarr, Prowlarr, Whisparr v2/eros), Seerr, Ombi and Unpackerr webhook payloads.
- `from_apprise_ingest(app, source_id, payload)`: maps Apprise notifications, recognizing Audiobookshelf, Shelfmark, Bazarr and Recyclarr messages.
- `poll(client, spec, state)`: read-only polling of each app's API.
  - The first poll primes state quietly; later polls emit differences.
  - Requests are GET only and send the API key in headers only.
  - Responses must be JSON and are capped at 4 MiB.
  - Every request URL must have the same origin as the source's `base_url`.
- `capabilities(app)`: reports which delivery modes and events each app supports.

Dedup keys are `"{source_id}:{app}:{suffix}"`. A webhook and a poll that observe the same event produce the same key, so the hub reports it once.

Only safe fields are emitted. Events never include filesystem paths, API keys or email addresses. Whisparr events are marked `sensitive`.

Tests: `tests/webhooks.rs` (fixtures in `tests/fixtures/`) and `tests/poll.rs` (wiremock).
