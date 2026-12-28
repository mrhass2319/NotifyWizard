# Rules and Templates

Every event that reaches the hub is matched against the workspace's **rules**. Each matching rule creates a **delivery** to its destinations, rendered with a **template**.

```text
event ──▶ rules (source · app · event type · severity) ──▶ destinations ──▶ template ──▶ outbox
```

## The event model

Adapters normalize every app's payload into one shape:

| Property | Description |
|---|---|
| App | One of 14 app kinds (`sonarr`, `radarr`, `lidarr`, `prowlarr`, `whisparr_v2`, `whisparr_eros`, `seerr`, `ombi`, `bazarr`, `unpackerr`, `recyclarr`, `audiobookshelf`, `shelfmark`, `book_orbit`) |
| Kind | One of 39 normalized event kinds (see below) |
| Severity | `info` < `success` < `warning` < `failure` |
| Title / summary | e.g. "Severance S02E03" / "Imported WEBDL-1080p" |
| Fields | Safe, structured, app-specific values for templates |
| Sensitive | When true, content is redacted unless the destination allows sensitive content |

### Event kinds

| Group | Kinds |
|---|---|
| General | `test`, `generic` |
| Media lifecycle | `grab`, `imported`, `upgraded`, `import_complete`, `renamed`, `media_added`, `media_deleted`, `file_deleted`, `retagged` |
| Problems | `manual_interaction_required`, `download_failed`, `import_failed`, `queue_stalled`, `missing_digest` |
| Health | `health_issue`, `health_restored`, `application_update`, `indexer_down`, `indexer_recovered` |
| Requests | `request_created`, `request_approved`, `request_declined`, `request_available`, `request_failed`, `issue_reported`, `issue_resolved` |
| Subtitles / extraction / sync | `subtitle_downloaded`, `extraction_started`, `extraction_complete`, `extraction_failed`, `sync_completed`, `sync_failed` |
| Books & backups | `book_added`, `podcast_episode_downloaded`, `backup_completed`, `backup_failed`, `feed_failed` |

Which kinds each app emits is listed in [Connecting Apps](Connecting-Apps#events-per-app).

## Rules

Create rules under **Rules → New**.

| Field | Behaviour |
|---|---|
| Name | Also determines evaluation order (see below) |
| Enabled | Disabled rules never match |
| Sources | Specific sources; **empty = all** |
| Apps | Specific app kinds; **empty = all** |
| Event types | Specific kinds; **empty = all** |
| Minimum severity | Event severity must be ≥ this value |
| Destinations | One or more destinations to deliver to |
| Template | *Built-in* (per app and event) or a custom template |

### Matching semantics

- A rule matches when **all** of its non-empty filters match and the severity threshold is met.
- Rules are evaluated sorted by **name** (then ID). For each destination, the **first** matching rule wins, so an event is delivered **at most once per destination**, even if several rules target it.
- Disabled destinations are skipped.
- With no rules, events are stored but nothing is sent.

> [!TIP]
> To give a destination a special template for certain events, create a narrowly-filtered rule whose name sorts **before** the general rule (e.g. `10 Sonarr failures` and `90 Everything`).

### Examples

| Goal | Sources | Apps | Event types | Min severity | Destinations |
|---|---|---|---|---|---|
| Everything to ntfy | — | — | — | `info` | ntfy |
| Only problems to Pushover | — | — | — | `warning` | Pushover |
| New episodes to Discord | — | Sonarr | `imported`, `upgraded` | `info` | Discord |
| Requests to email | — | Seerr, Ombi | `request_created`, `request_available` | `info` | Resend |

## Templates

Templates use a **restricted MiniJinja** dialect. A template set has up to four parts:

| Part | Used for |
|---|---|
| `subject` | Title / email subject (control characters stripped, max 200 characters) |
| `text` | Plain-text body (always required) |
| `markdown` | Optional; used by services that support Markdown |
| `html` | Optional; used by services that support HTML (e.g. email). Sanitized and wrapped in the built-in email layout |

Body selection per destination: **HTML** if the service supports it and an HTML part exists, otherwise **Markdown** if supported, otherwise **text**.

### Built-in templates

A built-in template exists for every app/event combination (`<app>.<kind>`) plus generic fallbacks (`generic.<kind>`). Browse them under **Templates**, preview them with sample data, and click **Customize** to create an editable copy. Custom templates keep a version history and can be **restored** to an earlier version.

### Variables

| Variable | Description |
|---|---|
| `event.kind` | Kind slug, e.g. `imported` |
| `event.kind_label` | Human label |
| `event.severity` | `info`, `success`, `warning` or `failure` |
| `event.title` | Title (or `[redacted]`) |
| `event.summary` | One-line summary |
| `event.occurred_at` | RFC 3339 timestamp (UTC, seconds) |
| `event.app` / `event.app_name` | App slug / display name |
| `event.source_name` | Name of the source in the hub |
| `event.fields` | App-specific fields (empty when redacted) |
| `event.sensitive` / `event.redacted` | Sensitivity flags |
| `brand` | Workspace brand name (default `NotifyWizard`) |

Common fields by app (all optional; check with `is defined`):

| App | Fields |
|---|---|
| Generic | `message`, `health_type`, `wiki_url`, `version_old`, `version_new`, `request_user`, `media_type`, `count`, `items`, `quality`, `size_bytes`, `indexer`, `download_client`, `app_url` |
| Sonarr | `series`, `season`, `episode`, `episode_title`, `quality`, `release_group`, `size_bytes`, `indexer`, `download_client`, `app_url`, `poster_url` |
| Radarr | `movie`, `year`, `quality`, `release_group`, `size_bytes`, `indexer`, `download_client`, `app_url`, `poster_url` |
| Lidarr | `artist`, `album`, `track_count`, `quality`, `release_group`, `size_bytes`, `indexer`, `download_client`, `app_url`, `poster_url` |
| Prowlarr | `indexer`, `release_title`, `source_app`, `size_bytes`, `app_url` |
| Whisparr | `site`, `quality`, `size_bytes`, `app_url` (never artwork) |
| Seerr / Ombi | `media_title`, `media_type`, `year`, `request_user`, `issue_type`, `app_url`, `poster_url` |
| Bazarr | `media_title`, `language`, `provider`, `score`, `count`, `items`, `app_url` |
| Unpackerr | `name`, `files_count`, `size_bytes`, `elapsed`, `source_app` |
| Recyclarr | `instance`, `cf_created`, `cf_updated`, `profiles_updated` |
| Audiobookshelf | `library`, `book`, `author`, `podcast`, `episode_title`, `app_url`, `poster_url` |
| BookOrbit / Shelfmark | `book`, `author`, `format`, `request_user`, `app_url`, `poster_url` |

### Language restrictions

| Allowed | Not allowed |
|---|---|
| `{% if %}` / `{% elif %}` / `{% else %}` / `{% endif %}` | `set`, `macro`, `call`, `filter`, `with`, `autoescape`, `raw` |
| `{% for %}` / `{% endfor %}` | `include`, `import`, `extends` (no template loader) |
| Expressions `{{ … }}` | `for … recursive`, `*` / `**` operators |

**Filters:** `truncate(length=255, end="…")`, `upper`, `lower`, `default(value, boolean=false)`, `join(sep="")`, `filesizeformat`, `datetimeformat`, `severity_color`.
**Tests:** `defined`, `undefined`, `none`.

`trim_blocks` and `lstrip_blocks` are enabled. Each template part is limited to 32 KiB of source and 256 KiB of output; rendering is bounded by a fuel budget and recursion limit.

### Example

```jinja
{# subject #}
[{{ event.app_name }}] {{ event.kind_label }}: {{ event.title | truncate(80) }}

{# text #}
{{ event.summary }}
{% if event.fields.quality is defined %}Quality: {{ event.fields.quality }}
{% endif %}{% if event.fields.size_bytes is defined %}Size: {{ event.fields.size_bytes | filesizeformat }}
{% endif %}Source: {{ event.source_name }} · {{ event.occurred_at }}
```

### HTML safety

HTML output is sanitized (ammonia): no scripts, event handlers, forms, iframes or unsafe URL schemes; inline CSS is limited to an allowlist of properties. Remote images are stripped unless the destination has **Allow remote images** enabled (and then only `https`). HTML parts are auto-escaped. Previews of user templates render inside a sandboxed iframe with their own CSP.

## Sensitive content

Events marked sensitive (all Whisparr events) are rendered with `event.title = "[redacted]"`, a generic summary such as "Imported (Whisparr v2)", and empty `event.fields` unless the destination has **Allow sensitive content** enabled. Built-in Whisparr subjects never contain the title, even when allowed.
