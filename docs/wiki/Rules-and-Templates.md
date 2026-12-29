# Rules and Templates

Every event that reaches the hub is matched against the workspace's **rules**. Each matching rule creates a **delivery** to its destinations, rendered with a **template**.

```text
event ──▶ rules (source · app · event type · severity · keywords · origin · schedule) ──▶ destinations ──▶ template ──▶ outbox
```

## The event model

Adapters normalize every app's payload into one shape:

| Property | Description |
|---|---|
| App | One of 19 app kinds (`sonarr`, `radarr`, `lidarr`, `prowlarr`, `whisparr_v2`, `whisparr_eros`, `seerr`, `ombi`, `bazarr`, `unpackerr`, `recyclarr`, `audiobookshelf`, `shelfmark`, `book_orbit`, and since v0.2.0 `qbittorrent`, `slskd`, `jdownloader`, `questarr`, `custom`) |
| Origin | How it arrived: `webhook`, `poll`, `apprise_ingest`, `ntfy_ingest`, `manual` or `newsletter` |
| Kind | One of 41 normalized event kinds (see below) |
| Severity | `info` < `success` < `warning` < `failure` |
| Title / summary | e.g. "Severance S02E03" / "Imported WEBDL-1080p" |
| Fields | Safe, structured, app-specific values for templates |
| Sensitive | When true, content is redacted unless the destination allows sensitive content |

### Event kinds

| Group | Kinds |
|---|---|
| General | `test`, `generic` |
| Media lifecycle | `grab`, `imported`, `upgraded`, `import_complete`, `renamed`, `media_added`, `media_deleted`, `file_deleted`, `retagged` |
| Downloads | `download_added`, `download_completed` (v0.2.0) |
| Problems | `manual_interaction_required`, `download_failed`, `import_failed`, `queue_stalled`, `missing_digest` |
| Health | `health_issue`, `health_restored`, `application_update`, `indexer_down`, `indexer_recovered` |
| Requests | `request_created`, `request_approved`, `request_declined`, `request_available`, `request_failed`, `issue_reported`, `issue_resolved` |
| Subtitles / extraction / sync | `subtitle_downloaded`, `extraction_started`, `extraction_complete`, `extraction_failed`, `sync_completed`, `sync_failed` |
| Books & backups | `book_added`, `podcast_episode_downloaded`, `backup_completed`, `backup_failed`, `feed_failed` |

Which kinds each app emits is listed in [Connecting Apps](Connecting-Apps#events-per-app).

## Rules

The **Rules** page lists every rule with its conditions, destinations and order:

![Rules list showing each rule's order, conditions and destinations](images/09b-rules.png)

Create rules under **Rules → New**. Since v0.2.0 this is a visual builder with a **When…** section (conditions) and a **Then send to…** section (actions):

![Visual rule builder with app icons, grouped event kinds, keywords, received-via, quiet hours and throttle](images/09-rule-builder.png)

| Field | Behaviour |
|---|---|
| Name | Display name; breaks ties in the evaluation order |
| Order | Lower values are evaluated first (default `0`). *v0.2.0* |
| Enabled | Disabled rules never match |
| Applications | Specific app kinds, shown with their icons; **empty = all** |
| Sources | Specific sources; **empty = all** |
| Event kinds | Grouped by category, each with a hint of the apps that emit it; **empty = all** |
| Minimum severity | Event severity must be ≥ this value |
| Title or summary contains | Comma-separated, case-insensitive; the event must contain **at least one**. *v0.2.0* |
| Exclude keywords | Comma-separated, case-insensitive; the event is rejected if it contains **any**. *v0.2.0* |
| Field filters | Tags, quality profile, indexer, download client, download category, genre, library and health category. See [Field filters](#field-filters). *v0.3.0* |
| Received via | Origins: webhook, poll, Apprise ingest, ntfy ingest, manual…; **empty = all**. *v0.2.0* |
| Quiet hours | From/Until (local time given as a UTC offset in minutes, e.g. `60` for UTC+01:00). The rule doesn't match during this window. **Still send failures** lets failure events through. *v0.2.0* |
| Throttle | At most *N* deliveries per *X* minutes per destination. Extra events are dropped. *v0.2.0* |
| Destinations | One or more destinations to deliver to |
| Template | *Built-in* (per app and event) or a custom template |

Keyword lists hold up to 20 entries.

**Test rule** (at the bottom of a saved rule) evaluates the rule against a sample event that you describe (app, event, severity, received via, source, optional title). It shows which condition passed or failed. Nothing is sent.

### Field filters

*New in v0.3.0.* Under **Field filters (tags, quality profiles, categories, genres…)** a rule can require event fields to have certain values:

| Filter | Event field | Filled from |
|---|---|---|
| Tags | `tags` | Servarr tags (ids are resolved to names), qBittorrent tags, Audiobookshelf tags |
| Quality profile | `quality_profile` | Sonarr, Radarr, Lidarr, Whisparr quality profiles |
| Indexer | `indexer` | Servarr indexers |
| Download client | `download_client` | Servarr download clients |
| Download category | `category` | qBittorrent categories |
| Genre | `genres` | Seerr, Audiobookshelf, Questarr genres (and Servarr series/movie/artist genres in events) |
| Library | `library` | Audiobookshelf libraries |
| Health category | `health_category` | The [health notification](Health-Notifications#categories) categories |

Each filter is a **multi-select** filled with the values the connector [discovered](Connecting-Apps#discovery-and-metadata) from your sources, plus a text box for other values (comma-separated). A filter matches when the field equals **any** of its values (case-insensitive; for list fields such as `tags`, any element). **Every** filled-in filter must match, and an event without the field doesn't match. A rule holds up to 12 filters with up to 50 values each. Values are refreshed by the connector about every 30 minutes.

### Matching semantics

- A rule matches when **all** of its non-empty filters match and the severity threshold is met.
- *v0.3.0:* NotifyWizard's own status events (those with a `health_category` field, see [Health Notifications](Health-Notifications)) only match rules that **select their event kinds**. Catch-all rules don't receive them.
- Rules are evaluated sorted by **order**, then **name** (then ID). Existing rules have order `0`, so they keep their previous name-based order. For each destination, the **first** matching rule wins, so an event is delivered **at most once per destination**, even if several rules target it.
- Disabled destinations are skipped.
- With no rules, events are stored but nothing is sent.
- Throttle counters are kept in memory per hub process and reset when the hub restarts.
- [Newsletters](Newsletters) are not routed through rules: they go straight to their own destinations.

> [!TIP]
> To give a destination a special template for certain events, create a narrowly-filtered rule with a **lower order** than the general rule (e.g. order `10` for *Sonarr failures* and `90` for *Everything*).

### Examples

| Goal | Sources | Apps | Event types | Min severity | Destinations |
|---|---|---|---|---|---|
| Everything to ntfy | — | — | — | `info` | ntfy |
| Only problems to Pushover | — | — | — | `warning` | Pushover |
| New episodes to Discord | — | Sonarr | `imported`, `upgraded` | `info` | Discord |
| Requests to email | — | Seerr, Ombi | `request_created`, `request_available` | `info` | Resend |
| Finished downloads, but not at night | — | qBittorrent, slskd, JDownloader | `download_completed` | `info` | ntfy, quiet hours 23:00–07:00 |
| No more than 10 alerts an hour | — | — | — | `warning` | Pushover, throttle 10 / 60 min |

## Templates

Templates use a **restricted MiniJinja** dialect. A template set has up to four parts:

| Part | Used for |
|---|---|
| `subject` | Title / email subject (control characters stripped, max 200 characters) |
| `text` | Plain-text body (always required) |
| `markdown` | Optional; used by chat services that support Markdown or HTML (Telegram, Discord, Matrix, ntfy…) |
| `html` | Optional; the email body. Sanitized and wrapped in the built-in email layout. If absent, the email body is built from `markdown`, else `text` |

Body selection per destination:

- **Email** (Resend and Apprise email services such as `mailto://`/`mailtos://`, SendGrid, Mailgun, SES, Postmark, Brevo, Office 365): the complete HTML email, identical to what Resend sends, with the `text` part as the plain-text alternative.
- **Other services:** **Markdown** if the service supports Markdown or HTML and a Markdown part exists, otherwise **text**. The email layout is never sent to chat services.

### Built-in templates

A built-in template exists for every app/event combination (`<app>.<kind>`) plus generic fallbacks (`generic.<kind>`) and four [newsletter templates](Newsletters#templates) (`newsletter.<style>`). Browse them under **Templates**, preview them with sample data, and click **Customize** to create an editable copy. Custom templates keep a version history and can be **restored** to an earlier version.

![Templates list with built-in and custom templates](images/10-templates.png)

![Preview of a built-in template rendered as a modern email with the app's icon and colour](images/10b-template-builtin-preview.png)

Since v0.2.0 built-in emails use a modern, responsive, dark-mode-aware layout. It has the app's **original icon and brand colour** in the header, a poster when remote images are allowed, and a fact panel.

### Template editor

![Template editor with Subject/Text/Markdown/HTML tabs, the variable palette and a live light/dark mail preview](images/14-template-editor.png)

- **Tabs** for Subject, Text, Markdown and HTML, with line and character counts. Errors show the line number.
- **Start from** a preset (*Card*, *Minimal*, *Compact*, *Plain text*), or press **Customize** on a built-in template.
- **Live preview** for any sample app and event, shown as subject/text/Markdown or as an email in a **Light** or **Dark** mail client.
- **Variable palette** grouped by namespace (`event`, `event.fields` for this sample and for the app's other fields, `newsletter`, `section`, `item`, `workspace`). Each group is a collapsible section, so browsing it doesn't reload the page *(v0.2.1)*.
- **Version history** with line diffs and one-click restore.

> [!NOTE]
> Since v0.2.1 the **Dark** preview applies the email layout's own `@media (prefers-color-scheme: dark)` styles, which dark-mode clients such as Apple Mail use. The **Light** preview stays light even when your system is dark. A custom HTML template without dark styles still falls back to inverted colours. Some clients (Gmail, Outlook) apply their own dark-mode transformations, so check important emails in your actual client.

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
| `images` | `true` if the destination allows remote images |

Common fields by app (all optional; check with `is defined`):

| App | Fields |
|---|---|
| Health notifications *(v0.3.0)* | `app`, `source_name`, `status`, `health_category`, `reason`, `since`, `downtime_minutes`, `previous_status`, `level`, `check`, `failures` (see [Health Notifications](Health-Notifications#event-fields)) |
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
| qBittorrent | `name`, `category`, `tags`, `size_bytes`, `ratio`, `tracker`, `state`, `eta`, `count`, `items`, `app_url` |
| Soulseek (slskd) | `username`, `filename`, `files_count`, `size_bytes`, `count`, `items`, `app_url` |
| JDownloader | `package`, `name`, `files_count`, `size_bytes`, `host`, `count`, `items` |
| Questarr | `game`, `platform`, `year`, `request_user`, `quality`, `size_bytes`, `indexer`, `download_client`, `app_url`, `poster_url` |
| ntfy ingest | `body`, `topic`, `tags`, `priority`, `link` (see [ntfy-compatible Ingest](ntfy-Ingest)) |

### Language restrictions

| Allowed | Not allowed |
|---|---|
| `{% if %}` / `{% elif %}` / `{% else %}` / `{% endif %}` | `set`, `macro`, `call`, `filter`, `with`, `autoescape`, `raw` |
| `{% for %}` / `{% endfor %}` | `include`, `import`, `extends` (no template loader) |
| Expressions `{{ … }}` | `for … recursive`, `*` / `**` operators |

**Filters:** `truncate(length=255, end="…")`, `upper`, `lower`, `default(value, boolean=false)`, `join(sep="")`, `filesizeformat`, `datetimeformat`, `date` (short date such as `9 Mar 2025`, v0.2.0), `severity_color`.
**Tests:** `defined`, `undefined`, `none`.

`trim_blocks` and `lstrip_blocks` are enabled. Each template part is limited to 32 KiB of source and 256 KiB of output; rendering is bounded by a fuel budget and recursion limit.

The engine is MiniJinja **3.1** (since v0.2.1). A test (`sandbox_environment_stays_minimal`) checks that the restrictions above survive engine upgrades. Built-ins such as `safe`, `tojson`, `replace`, `indent`, `range`, `namespace`, `dict`, `debug`, `lipsum` and the `mapping` test must stay unavailable, and auto-escaping, the recursion limit and the whitespace settings must still apply.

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
