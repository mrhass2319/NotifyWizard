# Newsletters

*New in v0.2.0.* A newsletter is a scheduled digest of what was added to your apps in the last period, plus an optional "coming soon" section. The data comes from each app's API, not from webhooks, so nothing is missed when a webhook fails.

![Newsletters list with schedule, sources and the next run time of each newsletter](images/11-newsletters.png)

## How it works

1. At the scheduled time the hub creates a **run** for the period since the previous slot. It adds one job per source to that source's connector config. The job id is `<newsletter id>:<period key>:<source id>`.
2. The connector picks the job up with its config. It reads the app's API (read-only, 120 s timeout) and posts a report to the hub at `POST /connector/v1/newsletter`, retrying with backoff. The connector remembers finished job ids, so a job never runs twice.
3. The hub waits up to **15 minutes** for every report. It then renders the newsletter with whatever arrived, and lists sources that didn't report in the run notes.
4. The hub sends the result to the selected destinations through the normal outbox (retries, deliveries page) and/or as a Resend segment broadcast.

The scheduler ticks every 60 s. If the hub was down at a slot, it catches up as long as it is less than 24 hours late. The hub keeps the last 30 runs per newsletter.

## Supported apps

| App | Sections | API used |
|---|---|---|
| Sonarr | New series, New episodes, Coming soon | `/api/v3/history/since?eventType=downloadFolderImported`, `/api/v3/series`, `/api/v3/calendar` |
| Radarr | New movies, Coming soon | `/api/v3/history/since?eventType=downloadFolderImported&includeMovie=true`, `/api/v3/movie/{id}`, `/api/v3/calendar` |
| Lidarr | New artists, New albums, Coming soon | `/api/v1/history/since?eventType=downloadImported`, `/api/v1/artist`, `/api/v1/calendar` |
| Audiobookshelf | New books, New audiobooks, New podcast episodes | `/api/libraries`, `/api/libraries/{id}/items` (up to 5 pages of 100), `/api/libraries/{id}/recent-episodes` |
| BookOrbit | New books, Requests fulfilled | `/api/v1/books`, falling back to fulfilled `/api/v1/book-requests` |
| Shelfmark | New books, Requests fulfilled | `/api/status` (done/completed/available buckets), falling back to `/api/requests` |
| Questarr *(v0.2.1)* | New games, Games released, Coming soon | `/api/integration/library` (one fetch shared by all three sections) |

**Questarr sections** *(v0.2.1)*:

| Section | Contents |
|---|---|
| New games | Games added to the library in the period (`addedAt`) |
| Games released | Games whose release date falls in the period. Games with release status `delayed` or `tbd` are left out |
| Coming soon | Games whose release date falls in the **look-ahead** window |

Items show platforms and genres (genres also work as category filters), the library status (e.g. *Wanted*, *Owned*), the cover when it is a public `https` URL, and a Steam store link when the game has a Steam app id. The Questarr API key needs the `read` (or `all`) scope. A `requests`-only key can't read the library.

The connector reads the app with the same credentials (API key) as the source's poller, so enter them on the source and keep the connector online. See [API assumptions](Connecting-Apps#api-assumptions) for the parts that haven't been verified against live instances.

## Creating a newsletter

Open **Newsletters → New newsletter**.

![Newsletter form with schedule, per-source sections and category filters, template and delivery options](images/12-newsletter-form.png)

| Field | Notes |
|---|---|
| Name, title, intro, footer | Title up to 200 characters, intro up to 2000, footer up to 1000. |
| Frequency | **Daily**, **Weekly** (pick a weekday) or **Monthly** (day 1–28). The default is weekly on Friday at 18:00. |
| Time and time zone | Hour, minute and an IANA time zone (e.g. `Europe/Berlin`). It is DST-aware. |
| Coming soon | Look ahead 0–31 days in the app calendars. 0 turns the section off. |
| Sources | For each source: **Include**, the sections to show, a filter by **categories / genres / libraries**, and the **max items per section** (1–50). Extra items show as "+N more". *Since v0.3.0* the filter offers **checkboxes** with the values the connector discovered from the app (genres, libraries, download categories and tags; see [Discovery](Connecting-Apps#discovery-and-metadata)). **Other categories** still takes comma-separated values. Matching is case-insensitive, with up to 20 entries; none = all. |
| Details | Choose what each item shows: poster, overview, genres, rating, year, runtime, network, quality, link. |
| Template | Modern (default), Compact, Magazine, Plain, or any custom template. |
| Destinations | Up to 50 destinations. Newsletters go straight to them and are **not** routed through rules. |
| Resend segment broadcast | Optional. Send as a Resend **broadcast** to every subscribed contact of a **segment** (formerly *audience*), using a Resend destination as the sender. *Since v0.3.0* the segment and an optional **topic** are chosen from dropdowns filled from your Resend account. With a topic, only contacts subscribed to it receive the broadcast. With a sending-only key, or for ids not in the list, type the ids instead. Resend handles each contact's unsubscribe link. Newsletters saved with the old `audience_id` keep working. See [Resend](Resend#newsletter-broadcasts). |
| Skip sending when nothing new | Mark the run *skipped* instead of sending an empty digest. |

## Templates

| Template | Look |
|---|---|
| `newsletter.modern` | Poster cards in a two-column grid with app-coloured section headers. On phones it falls back to one column. |
| `newsletter.compact` | A dense list without posters. |
| `newsletter.magazine` | A large featured item followed by a list. |
| `newsletter.plain` | Text first, minimal HTML. |

Long text is truncated so that emails stay small. Each template has its own overview length (about 140–400 characters), titles are capped at 200 characters, at most 6 genres are shown, and each rendered part is capped at 512 KiB.

To customise a template, open it in [Rules and Templates](Rules-and-Templates#template-editor) and press **Customize**. Newsletter templates get a `newsletter` object:

| Variable | Meaning |
|---|---|
| `newsletter.title`, `.intro`, `.footer`, `.period_label` | Text from the form and the covered period |
| `newsletter.total_items` | Item count across all sections |
| `newsletter.show.<detail>` | `true` if a detail (poster, overview, …) is enabled |
| `newsletter.unsubscribe_url` | Unsubscribe link (https only), if any |
| `newsletter.sections[]` | `app`, `app_name`, `source_name`, `label`, `color`, `on_color`, `icon_url`, `monogram`, `total`, `more`, `items[]` |

## Preview, Send now and run history

**Preview** renders the newsletter from the latest run that had data, or from sample data limited to the chosen sections.

![Newsletter preview rendered with the Modern template](images/13-newsletter-preview.png)

**Send now** (Operator role) starts a manual run immediately. The connectors report within a minute or two, then the newsletter is rendered and sent. The run history shows each run's status (collecting, rendering, sent, partial, skipped, failed), item count, notes, the rendered output and the deliveries.

## Privacy

Newsletters may go to people outside your LAN, so posters and links are filtered twice: once on the connector and again on the hub. Only public `https` URLs are kept. The filter drops private/LAN IPs and IP hosts, `.local`/`.lan`-style names, URLs with credentials or explicit ports, and app `/MediaCover` paths. Reports are capped at 100 items per section, and errors are sanitized (see [Troubleshooting](Troubleshooting)).
