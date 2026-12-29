//! Built-in template catalog.
//!
//! Every template degrades gracefully: each field row is wrapped in
//! `{% if event.fields.<name> %}` so missing fields are simply omitted.

use shared_types::{AppKind, EventKind};

use crate::{BuiltinTemplate, TemplateSet};

/// Field names adapters are expected to provide in `NormalizedEvent::fields`.
/// All are optional; templates omit rows for missing fields.
pub mod fields {
    /// FIELDS (generic, any app): `message`, `health_type`, `wiki_url`,
    /// `version_old`, `version_new`, `request_user`, `media_type`, `count`,
    /// `items` (list of strings), `quality`, `size_bytes`, `indexer`,
    /// `download_client`, `app_url`.
    pub const GENERIC: &[&str] = &[
        "message",
        "health_type",
        "wiki_url",
        "version_old",
        "version_new",
        "request_user",
        "media_type",
        "count",
        "items",
        "quality",
        "size_bytes",
        "indexer",
        "download_client",
        "app_url",
    ];
    /// FIELDS (status transitions: HealthIssue / HealthRestored / ApplicationUpdate
    /// produced by NotifyWizard for sources, connectors and destinations):
    /// `app`, `source_name`, `status`, `health_category`, `reason` (sanitized),
    /// `since` (RFC 3339), `downtime_minutes` (restored only), `previous_status`,
    /// `level`, `check`, `failures`, plus generic `message`/`health_type`/`wiki_url`.
    pub const HEALTH: &[&str] = &[
        "app",
        "source_name",
        "status",
        "health_category",
        "reason",
        "since",
        "downtime_minutes",
        "previous_status",
        "level",
        "check",
        "failures",
    ];
    /// FIELDS (sonarr): `series`, `season`, `episode`, `episode_title`, `quality`,
    /// `release_group`, `size_bytes`, `indexer`, `download_client`, `app_url`,
    /// `poster_url`, plus generic `message`/`health_type`/`wiki_url`.
    pub const SONARR: &[&str] = &[
        "series",
        "season",
        "episode",
        "episode_title",
        "quality",
        "release_group",
        "size_bytes",
        "indexer",
        "download_client",
        "app_url",
        "poster_url",
    ];
    /// FIELDS (radarr): `movie`, `year`, `quality`, `release_group`, `size_bytes`,
    /// `indexer`, `download_client`, `app_url`, `poster_url`, plus generic `message`.
    pub const RADARR: &[&str] = &[
        "movie",
        "year",
        "quality",
        "release_group",
        "size_bytes",
        "indexer",
        "download_client",
        "app_url",
        "poster_url",
    ];
    /// FIELDS (lidarr): `artist`, `album`, `track_count`, `quality`, `release_group`,
    /// `size_bytes`, `indexer`, `download_client`, `app_url`, `poster_url`, plus generic `message`.
    pub const LIDARR: &[&str] = &[
        "artist",
        "album",
        "track_count",
        "quality",
        "release_group",
        "size_bytes",
        "indexer",
        "download_client",
        "app_url",
        "poster_url",
    ];
    /// FIELDS (prowlarr): `indexer`, `release_title`, `source_app`, `size_bytes`,
    /// `app_url`, plus generic `message`/`health_type`/`wiki_url`.
    pub const PROWLARR: &[&str] = &["indexer", "release_title", "source_app", "size_bytes", "app_url"];
    /// FIELDS (whisparr_v2 / whisparr_eros): `site`, `quality`, `size_bytes`, `app_url`.
    /// Never artwork; events are marked sensitive.
    pub const WHISPARR: &[&str] = &["site", "quality", "size_bytes", "app_url"];
    /// FIELDS (book_orbit): `book`, `author`, `format`, `request_user`, `app_url`,
    /// `poster_url`, plus generic `message`.
    pub const BOOK_ORBIT: &[&str] = &["book", "author", "format", "request_user", "app_url", "poster_url"];
    /// FIELDS (audiobookshelf): `library`, `book`, `author`, `podcast`,
    /// `episode_title`, `app_url`, `poster_url`, plus generic `message`.
    pub const AUDIOBOOKSHELF: &[&str] =
        &["library", "book", "author", "podcast", "episode_title", "app_url", "poster_url"];
    /// FIELDS (shelfmark): `book`, `author`, `format`, `request_user`, `app_url`,
    /// `poster_url`, plus generic `message`.
    pub const SHELFMARK: &[&str] = &["book", "author", "format", "request_user", "app_url", "poster_url"];
    /// FIELDS (seerr / ombi): `media_title`, `media_type`, `year`, `request_user`,
    /// `issue_type`, `app_url`, `poster_url`, plus generic `message`.
    pub const REQUESTS: &[&str] =
        &["media_title", "media_type", "year", "request_user", "issue_type", "app_url", "poster_url"];
    /// FIELDS (bazarr): `media_title`, `language`, `provider`, `score`, `count`,
    /// `items`, `app_url`.
    pub const BAZARR: &[&str] = &["media_title", "language", "provider", "score", "count", "items", "app_url"];
    /// FIELDS (unpackerr): `name`, `files_count`, `size_bytes`, `elapsed`,
    /// `source_app`, plus generic `message`.
    pub const UNPACKERR: &[&str] = &["name", "files_count", "size_bytes", "elapsed", "source_app"];
    /// FIELDS (recyclarr): `instance`, `cf_created`, `cf_updated`,
    /// `profiles_updated`, plus generic `message`.
    pub const RECYCLARR: &[&str] = &["instance", "cf_created", "cf_updated", "profiles_updated"];
    /// FIELDS (qbittorrent): `name`, `category`, `tags`, `size_bytes`, `ratio`,
    /// `tracker` (host only), `state`, `eta`, `count`, `items`, `app_url`, plus
    /// generic `message`. Never save paths.
    pub const QBITTORRENT: &[&str] =
        &["name", "category", "tags", "size_bytes", "ratio", "tracker", "state", "eta", "count", "items", "app_url"];
    /// FIELDS (slskd): `username`, `filename` (base name only), `files_count`,
    /// `size_bytes`, `count`, `items`, `app_url`, plus generic `message`.
    pub const SLSKD: &[&str] = &["username", "filename", "files_count", "size_bytes", "count", "items", "app_url"];
    /// FIELDS (jdownloader): `package`, `name`, `files_count`, `size_bytes`,
    /// `host`, `count`, `items`, plus generic `message`.
    pub const JDOWNLOADER: &[&str] = &["package", "name", "files_count", "size_bytes", "host", "count", "items"];
    /// FIELDS (questarr): `game`, `platform`, `year`, `request_user`, `quality`,
    /// `size_bytes`, `indexer`, `download_client`, `app_url`, `poster_url`,
    /// `download_title`, `reason`, `release_date`, `status`, plus generic `message`.
    pub const QUESTARR: &[&str] = &[
        "game",
        "platform",
        "year",
        "request_user",
        "quality",
        "size_bytes",
        "indexer",
        "download_client",
        "app_url",
        "poster_url",
        "download_title",
        "reason",
        "release_date",
        "status",
    ];
}

#[derive(Clone, Copy)]
enum Fmt {
    Plain,
    Size,
    Link,
}

#[derive(Clone, Copy)]
struct Row {
    label: &'static str,
    field: &'static str,
    fmt: Fmt,
}

const fn r(label: &'static str, field: &'static str) -> Row {
    Row { label, field, fmt: Fmt::Plain }
}
const fn size(label: &'static str, field: &'static str) -> Row {
    Row { label, field, fmt: Fmt::Size }
}
const fn link(label: &'static str, field: &'static str) -> Row {
    Row { label, field, fmt: Fmt::Link }
}

const DETAILS: Row = r("Details", "message");
const QUALITY: Row = r("Quality", "quality");
const RELEASE_GROUP: Row = r("Release group", "release_group");
const SIZE: Row = size("Size", "size_bytes");
const INDEXER: Row = r("Indexer", "indexer");
const CLIENT: Row = r("Download client", "download_client");

const HEALTH: &[Row] = &[
    DETAILS,
    r("Source", "source_name"),
    r("Status", "status"),
    r("Reason", "reason"),
    r("Since", "since"),
    r("Downtime (minutes)", "downtime_minutes"),
    r("Check", "health_type"),
    link("More info", "wiki_url"),
];
const SONARR_EP: &[Row] = &[
    r("Series", "series"),
    r("Season", "season"),
    r("Episode", "episode"),
    r("Episode title", "episode_title"),
    QUALITY,
    RELEASE_GROUP,
    SIZE,
    INDEXER,
    CLIENT,
    DETAILS,
];
const SONARR_SERIES: &[Row] = &[r("Series", "series"), DETAILS];
const RADARR_MOVIE: &[Row] =
    &[r("Movie", "movie"), r("Year", "year"), QUALITY, RELEASE_GROUP, SIZE, INDEXER, CLIENT, DETAILS];
const RADARR_ADDED: &[Row] = &[r("Movie", "movie"), r("Year", "year"), DETAILS];
const LIDARR_ALBUM: &[Row] = &[
    r("Artist", "artist"),
    r("Album", "album"),
    r("Tracks", "track_count"),
    QUALITY,
    RELEASE_GROUP,
    SIZE,
    INDEXER,
    CLIENT,
    DETAILS,
];
const PROWLARR_GRAB: &[Row] = &[r("Release", "release_title"), INDEXER, r("Requested by", "source_app"), SIZE];
const PROWLARR_INDEXER: &[Row] = &[INDEXER, DETAILS];
const WHISPARR: &[Row] = &[QUALITY, SIZE];
const BOOK: &[Row] =
    &[r("Book", "book"), r("Author", "author"), r("Format", "format"), r("Requested by", "request_user"), DETAILS];
const ABS_PODCAST: &[Row] = &[r("Podcast", "podcast"), r("Episode", "episode_title"), r("Library", "library"), DETAILS];
const ABS_BOOK: &[Row] = &[r("Book", "book"), r("Author", "author"), r("Library", "library"), DETAILS];
const ABS_FAILURE: &[Row] = &[r("Podcast", "podcast"), r("Library", "library"), DETAILS];
const REQUEST: &[Row] = &[
    r("Title", "media_title"),
    r("Type", "media_type"),
    r("Year", "year"),
    r("Requested by", "request_user"),
    DETAILS,
];
const ISSUE: &[Row] = &[
    r("Title", "media_title"),
    r("Type", "media_type"),
    r("Issue", "issue_type"),
    r("Reported by", "request_user"),
    DETAILS,
];
const BAZARR_SUB: &[Row] =
    &[r("Title", "media_title"), r("Language", "language"), r("Provider", "provider"), r("Score", "score")];
const DIGEST: &[Row] = &[r("Count", "count"), DETAILS];
const UNPACKERR: &[Row] = &[
    r("Archive", "name"),
    r("Files", "files_count"),
    SIZE,
    r("Elapsed", "elapsed"),
    r("Source", "source_app"),
    DETAILS,
];
const RECYCLARR: &[Row] = &[
    r("Instance", "instance"),
    r("Custom formats created", "cf_created"),
    r("Custom formats updated", "cf_updated"),
    r("Profiles updated", "profiles_updated"),
    DETAILS,
];
const QBIT: &[Row] = &[
    r("Torrent", "name"),
    r("Category", "category"),
    r("Tags", "tags"),
    SIZE,
    r("Ratio", "ratio"),
    r("Tracker", "tracker"),
    r("State", "state"),
    r("ETA", "eta"),
    DETAILS,
];
const SLSKD_ROWS: &[Row] =
    &[r("File", "filename"), r("From user", "username"), r("Files", "files_count"), SIZE, DETAILS];
const JD_ROWS: &[Row] =
    &[r("Package", "package"), r("File", "name"), r("Files", "files_count"), SIZE, r("Host", "host"), DETAILS];
const QUESTARR_ROWS: &[Row] = &[
    r("Game", "game"),
    r("Platform", "platform"),
    r("Year", "year"),
    QUALITY,
    SIZE,
    INDEXER,
    CLIENT,
    r("Requested by", "request_user"),
    r("Download", "download_title"),
    r("Release date", "release_date"),
    r("Reason", "reason"),
    DETAILS,
];
const GENERIC: &[Row] = &[
    DETAILS,
    r("Check", "health_type"),
    link("More info", "wiki_url"),
    r("Previous version", "version_old"),
    r("New version", "version_new"),
    r("Requested by", "request_user"),
    r("Media type", "media_type"),
    QUALITY,
    SIZE,
    INDEXER,
    CLIENT,
    r("Count", "count"),
];

struct Spec {
    app: AppKind,
    kind: EventKind,
    /// Subject template (jinja) after the `[App]` prefix.
    subject: String,
    rows: &'static [Row],
}

macro_rules! spec {
    ($app:ident, $kind:ident, $subject:expr, $rows:expr) => {
        Spec { app: AppKind::$app, kind: EventKind::$kind, subject: String::from($subject), rows: $rows }
    };
}

const Q: &str = "{% if event.fields.quality %} ({{ event.fields.quality }}){% endif %}";

fn specs() -> Vec<Spec> {
    let s = concat_subject;
    let mut v = vec![
        spec!(Sonarr, Grab, s("Grabbed: ", Q), SONARR_EP),
        spec!(Sonarr, Imported, s("Imported: ", Q), SONARR_EP),
        spec!(Sonarr, Upgraded, s("Upgraded: ", Q), SONARR_EP),
        spec!(Sonarr, ImportComplete, s("Import complete: ", ""), SONARR_EP),
        spec!(Sonarr, HealthIssue, "Health issue: {{ event.title }}", HEALTH),
        spec!(Sonarr, ManualInteractionRequired, s("Manual interaction required: ", ""), SONARR_EP),
        spec!(Sonarr, MediaAdded, s("Series added: ", ""), SONARR_SERIES),
        spec!(Radarr, Grab, s("Grabbed: ", Q), RADARR_MOVIE),
        spec!(Radarr, Imported, s("Imported: ", Q), RADARR_MOVIE),
        spec!(Radarr, Upgraded, s("Upgraded: ", Q), RADARR_MOVIE),
        spec!(Radarr, MediaAdded, s("Movie added: ", ""), RADARR_ADDED),
        spec!(Radarr, ManualInteractionRequired, s("Manual interaction required: ", ""), RADARR_MOVIE),
        spec!(Lidarr, Grab, s("Grabbed: ", Q), LIDARR_ALBUM),
        spec!(Lidarr, Imported, s("Imported: ", Q), LIDARR_ALBUM),
        spec!(Lidarr, ImportFailed, s("Import failed: ", ""), LIDARR_ALBUM),
        spec!(Lidarr, DownloadFailed, s("Download failed: ", ""), LIDARR_ALBUM),
        spec!(Lidarr, Retagged, s("Retagged: ", ""), LIDARR_ALBUM),
        spec!(Prowlarr, Grab, s("Grabbed: ", ""), PROWLARR_GRAB),
        spec!(Prowlarr, IndexerDown, "Indexer down: {{ event.fields.indexer|default(event.title) }}", PROWLARR_INDEXER),
        spec!(Prowlarr, IndexerRecovered, "Indexer recovered: {{ event.fields.indexer|default(event.title) }}", PROWLARR_INDEXER),
        spec!(Prowlarr, HealthIssue, "Health issue: {{ event.title }}", HEALTH),
        spec!(BookOrbit, RequestCreated, s("New request: ", ""), BOOK),
        spec!(BookOrbit, RequestAvailable, s("Now available: ", ""), BOOK),
        spec!(BookOrbit, RequestFailed, s("Request failed: ", ""), BOOK),
        spec!(BookOrbit, BookAdded, s("Book added: ", ""), BOOK),
        spec!(Audiobookshelf, PodcastEpisodeDownloaded, s("New episode: ", ""), ABS_PODCAST),
        spec!(Audiobookshelf, BackupFailed, "Backup failed{% if event.fields.message %}: {{ event.fields.message|truncate(120) }}{% endif %}", &[DETAILS]),
        spec!(Audiobookshelf, BookAdded, s("Book added: ", ""), ABS_BOOK),
        spec!(Audiobookshelf, FeedFailed, s("Feed failed: ", ""), ABS_FAILURE),
        spec!(Shelfmark, RequestCreated, s("New request: ", ""), BOOK),
        spec!(Shelfmark, RequestApproved, s("Request approved: ", ""), BOOK),
        spec!(Shelfmark, RequestDeclined, s("Request declined: ", ""), BOOK),
        spec!(Shelfmark, RequestAvailable, s("Now available: ", ""), BOOK),
        spec!(Shelfmark, DownloadFailed, s("Download failed: ", ""), BOOK),
        spec!(Bazarr, SubtitleDownloaded, "Subtitle downloaded: {{ event.title }}{% if event.fields.language %} ({{ event.fields.language }}){% endif %}", BAZARR_SUB),
        spec!(Bazarr, MissingDigest, "{{ event.fields.count|default('Some') }} missing subtitles", DIGEST),
        spec!(Unpackerr, ExtractionComplete, s("Extracted: ", ""), UNPACKERR),
        spec!(Unpackerr, ExtractionFailed, s("Extraction failed: ", ""), UNPACKERR),
        spec!(Recyclarr, SyncCompleted, "Sync completed{% if event.fields.instance %}: {{ event.fields.instance }}{% endif %}", RECYCLARR),
        spec!(Recyclarr, SyncFailed, "Sync failed{% if event.fields.instance %}: {{ event.fields.instance }}{% endif %}", RECYCLARR),
    ];
    for (app, rows, noun) in [
        (AppKind::Qbittorrent, QBIT, "Torrent"),
        (AppKind::Slskd, SLSKD_ROWS, "Download"),
        (AppKind::Jdownloader, JD_ROWS, "Package"),
    ] {
        for (kind, subject) in [
            (EventKind::DownloadAdded, format!("{noun} added: ")),
            (EventKind::DownloadCompleted, format!("{noun} completed: ")),
            (EventKind::DownloadFailed, format!("{noun} failed: ")),
        ] {
            v.push(Spec { app, kind, subject: s(&subject, ""), rows });
        }
        v.push(Spec {
            app,
            kind: EventKind::QueueStalled,
            subject: "{{ event.fields.count|default('Some') }} stalled downloads".into(),
            rows: DIGEST,
        });
        v.push(Spec {
            app,
            kind: EventKind::HealthIssue,
            subject: "Health issue: {{ event.title }}".into(),
            rows: HEALTH,
        });
    }
    for (kind, verb) in [
        (EventKind::MediaAdded, "Game added: "),
        (EventKind::Grab, "Grabbed: "),
        (EventKind::DownloadAdded, "Download started: "),
        (EventKind::DownloadCompleted, "Downloaded: "),
        (EventKind::Imported, "Imported: "),
        (EventKind::DownloadFailed, "Download failed: "),
        (EventKind::ImportFailed, "Import failed: "),
        (EventKind::RequestAvailable, "Released: "),
        (EventKind::RequestCreated, "New request: "),
        (EventKind::HealthIssue, "Health issue: "),
    ] {
        let rows = if kind == EventKind::HealthIssue { HEALTH } else { QUESTARR_ROWS };
        v.push(Spec { app: AppKind::Questarr, kind, subject: s(verb, ""), rows });
    }
    for app in [AppKind::WhisparrV2, AppKind::WhisparrEros] {
        // Discreet: the subject never contains the title, even when allowed.
        v.push(Spec { app, kind: EventKind::Imported, subject: "New item imported".into(), rows: WHISPARR });
    }
    for app in [AppKind::Seerr, AppKind::Ombi] {
        for (kind, verb) in [
            (EventKind::RequestCreated, "New request: "),
            (EventKind::RequestApproved, "Request approved: "),
            (EventKind::RequestDeclined, "Request declined: "),
            (EventKind::RequestAvailable, "Now available: "),
            (EventKind::RequestFailed, "Request failed: "),
        ] {
            v.push(Spec { app, kind, subject: s(verb, ""), rows: REQUEST });
        }
        v.push(Spec { app, kind: EventKind::IssueReported, subject: s("Issue reported: ", ""), rows: ISSUE });
    }
    v
}

fn concat_subject(verb: &str, suffix: &str) -> String {
    format!("{verb}{{{{ event.title|truncate(120) }}}}{suffix}")
}

fn value_expr(row: &Row) -> String {
    match row.fmt {
        Fmt::Size => format!("event.fields.{}|filesizeformat", row.field),
        Fmt::Plain | Fmt::Link => format!("event.fields.{}", row.field),
    }
}

fn footer_text() -> &'static str {
    "{{ event.app_name }}{% if event.source_name %} ({{ event.source_name }}){% endif %} · {{ event.occurred_at|datetimeformat }}"
}

/// Visual style of a generated template.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Style {
    /// Summary, message, poster + fact panel, item list.
    Card,
    /// Summary, message and item list only.
    Minimal,
    /// One dense line of facts.
    Compact,
}

const P_SUMMARY: &str =
    "{% if event.summary %}\n<p class=\"nw-muted\" style=\"margin:0 0 14px 0;font-size:15px;color:#475569;\">\
{{ event.summary|truncate(300) }}</p>\n{% endif %}\n";
const P_MESSAGE: &str =
    "{% if event.fields.message %}\n<p style=\"margin:0 0 14px 0;\">{{ event.fields.message|truncate(600) }}</p>\n\
{% endif %}\n";
const ITEMS_HTML: &str = "{% if event.fields.items %}\n<ul style=\"margin:14px 0 0 0;padding:0 0 0 20px;\">\n\
{% for item in event.fields.items %}\n{% if loop.index <= 10 %}\n<li style=\"margin:0 0 4px 0;\">{{ item|truncate(160) }}</li>\n\
{% elif loop.index == 11 %}\n<li class=\"nw-muted\" style=\"color:#64748b;\">…and more</li>\n{% endif %}\n{% endfor %}\n</ul>\n{% endif %}\n";
const ITEMS_TEXT: &str =
    "{% if event.fields.items %}\n\n{% for item in event.fields.items %}\n{% if loop.index <= 10 %}\n\
- {{ item|truncate(160) }}\n{% elif loop.index == 11 %}\n- …and more\n{% endif %}\n{% endfor %}\n{% endif %}\n";

fn cell_html(row: &Row) -> String {
    let val = value_expr(row);
    match row.fmt {
        Fmt::Link => format!("<a href=\"{{{{ {val} }}}}\">{{{{ {val}|truncate(60) }}}}</a>"),
        _ => format!("{{{{ {val}|truncate(160) }}}}"),
    }
}

/// Build all four parts from a row list.
fn build_set(subject: &str, rows: &[Row], poster: bool, style: Style) -> TemplateSet {
    let facts: Vec<&Row> = rows.iter().filter(|r| r.field != "message").collect();
    let mut text = String::from("{{ event.title }}\n{% if event.summary %}\n{{ event.summary }}\n{% endif %}\n");
    text.push_str("{% if event.fields.message %}\n\n{{ event.fields.message|truncate(600) }}\n{% endif %}\n\n");
    let mut md = String::from("**{{ event.title }}**\n{% if event.summary %}\n_{{ event.summary }}_\n{% endif %}\n");
    md.push_str("{% if event.fields.message %}\n\n{{ event.fields.message|truncate(600) }}\n{% endif %}\n\n");
    for row in &facts {
        let val = value_expr(row);
        let trunc = if matches!(row.fmt, Fmt::Link) { "" } else { "|truncate(160)" };
        text.push_str(&format!(
            "{{% if event.fields.{} %}}\n{}: {{{{ {val}{trunc} }}}}\n{{% endif %}}\n",
            row.field, row.label
        ));
        md.push_str(&format!(
            "{{% if event.fields.{} %}}\n**{}:** {{{{ {val}{trunc} }}}}\n{{% endif %}}\n",
            row.field, row.label
        ));
    }
    text.push_str(ITEMS_TEXT);
    md.push_str(ITEMS_TEXT);
    text.push_str("{% if event.fields.app_url %}\n\nOpen: {{ event.fields.app_url }}\n{% endif %}\n\n— ");
    text.push_str(footer_text());
    md.push_str(
        "{% if event.fields.app_url %}\n\n[Open in {{ event.app_name }}]({{ event.fields.app_url }})\n{% endif %}\n\n_",
    );
    md.push_str(footer_text());
    md.push('_');

    let mut html = String::from(P_SUMMARY);
    html.push_str(P_MESSAGE);
    let any_fact = facts.iter().map(|r| format!("event.fields.{}", r.field)).collect::<Vec<_>>().join(" or ");
    match style {
        Style::Card if !facts.is_empty() => {
            let poster_cond = if poster { "images and event.fields.poster_url" } else { "false" };
            html.push_str(&format!("{{% if {any_fact} or ({poster_cond}) %}}\n"));
            html.push_str(
                "<table width=\"100%\" cellpadding=\"0\" cellspacing=\"0\" border=\"0\" style=\"width:100%;\"><tr>\n",
            );
            if poster {
                html.push_str(
                    "{% if images and event.fields.poster_url %}\n<td class=\"nw-col\" width=\"112\" valign=\"top\" \
style=\"width:112px;padding:0 16px 12px 0;\"><img src=\"{{ event.fields.poster_url }}\" alt=\"{{ event.title|truncate(80) }}\" \
width=\"112\" style=\"display:block;width:112px;max-width:112px;height:auto;border-radius:8px;\"></td>\n{% endif %}\n",
                );
            }
            html.push_str(
                "<td class=\"nw-col\" valign=\"top\">\n<table class=\"nw-panel\" width=\"100%\" cellpadding=\"0\" \
cellspacing=\"0\" border=\"0\" style=\"width:100%;background-color:#f8fafc;border-radius:10px;\"><tr><td style=\"padding:6px 16px;\">\n\
<table width=\"100%\" cellpadding=\"0\" cellspacing=\"0\" border=\"0\" style=\"width:100%;font-size:14px;\">\n",
            );
            for row in &facts {
                html.push_str(&format!(
                    "{{% if event.fields.{f} %}}\n<tr><td class=\"nw-muted\" style=\"padding:7px 12px 7px 0;font-size:13px;\
color:#64748b;vertical-align:top;white-space:nowrap;\">{label}</td><td style=\"padding:7px 0;font-weight:600;vertical-align:top;\
text-align:right;word-break:break-word;\">{cell}</td></tr>\n{{% endif %}}\n",
                    f = row.field,
                    label = row.label,
                    cell = cell_html(row),
                ));
            }
            html.push_str("</table>\n</td></tr></table>\n</td></tr></table>\n{% endif %}\n");
        }
        Style::Compact if !facts.is_empty() => {
            html.push_str(&format!(
                "{{% if {any_fact} %}}\n<p class=\"nw-muted\" style=\"margin:0;font-size:13px;line-height:1.8;color:#64748b;\">\n"
            ));
            for row in &facts {
                html.push_str(&format!(
                    "{{% if event.fields.{f} %}}\n<span style=\"white-space:nowrap;\">{label}: <strong>{cell}</strong></span>&ensp;\n{{% endif %}}\n",
                    f = row.field,
                    label = row.label,
                    cell = cell_html(row),
                ));
            }
            html.push_str("</p>\n{% endif %}\n");
        }
        _ => {}
    }
    html.push_str(ITEMS_HTML);

    TemplateSet { subject: format!("[{{{{ event.app_name }}}}] {subject}"), text, markdown: Some(md), html: Some(html) }
}

fn is_digest(kind: EventKind) -> bool {
    matches!(kind, EventKind::MissingDigest | EventKind::QueueStalled)
}

/// Generic template for any event kind (`generic.<kind_slug>`).
pub(crate) fn generic(kind: EventKind) -> BuiltinTemplate {
    let label = kind.label();
    let (subject, rows, name) = if is_digest(kind) {
        (
            "{{ event.kind_label }}{% if event.fields.count %} ({{ event.fields.count }}){% endif %}: {{ event.title }}",
            DIGEST,
            format!("Generic digest: {label}"),
        )
    } else if matches!(kind, EventKind::HealthIssue | EventKind::HealthRestored) {
        ("{{ event.kind_label }}: {{ event.title }}", HEALTH, format!("Generic: {label}"))
    } else {
        ("{{ event.kind_label }}: {{ event.title }}", GENERIC, format!("Generic: {label}"))
    };
    BuiltinTemplate {
        key: format!("generic.{}", kind.slug()),
        name,
        app: None,
        kinds: vec![kind],
        set: build_set(subject, rows, false, Style::Card),
    }
}

fn from_spec(spec: &Spec) -> BuiltinTemplate {
    let poster = !spec.app.sensitive_by_default();
    BuiltinTemplate {
        key: format!("{}.{}", spec.app.slug(), spec.kind.slug()),
        name: format!("{}: {}", spec.app.display_name(), spec.kind.label()),
        app: Some(spec.app),
        kinds: vec![spec.kind],
        set: build_set(&spec.subject, spec.rows, poster, Style::Card),
    }
}

pub(crate) fn app_specific(app: AppKind, kind: EventKind) -> Option<BuiltinTemplate> {
    specs().iter().find(|s| s.app == app && s.kind == kind).map(from_spec)
}

pub(crate) fn all() -> Vec<BuiltinTemplate> {
    let mut out: Vec<BuiltinTemplate> = EventKind::ALL.into_iter().map(generic).collect();
    out.extend(specs().iter().map(from_spec));
    out
}

/// Generic starting points for the template editor (`preset.*`).
pub(crate) fn presets() -> Vec<BuiltinTemplate> {
    let subject = "{{ event.kind_label }}: {{ event.title|truncate(120) }}";
    let mk = |key: &str, name: &str, set: TemplateSet| BuiltinTemplate {
        key: format!("preset.{key}"),
        name: name.to_owned(),
        app: None,
        kinds: EventKind::ALL.to_vec(),
        set,
    };
    let plain = TemplateSet {
        subject: format!("[{{{{ event.app_name }}}}] {subject}"),
        text: "{{ event.title }}\n{% if event.summary %}\n{{ event.summary }}\n{% endif %}\n\
{% if event.fields.message %}\n\n{{ event.fields.message|truncate(600) }}\n{% endif %}\n\n— "
            .to_owned()
            + footer_text(),
        markdown: None,
        html: None,
    };
    vec![
        mk("card", "Card: summary, poster and fact panel", build_set(subject, GENERIC, true, Style::Card)),
        mk("minimal", "Minimal: title, summary and message", build_set(subject, GENERIC, false, Style::Minimal)),
        mk("compact", "Compact: one dense line of facts", build_set(subject, GENERIC, false, Style::Compact)),
        mk("plain_text", "Plain text (HTML generated from text)", plain),
    ]
}
