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

const HEALTH: &[Row] = &[DETAILS, r("Check", "health_type"), link("More info", "wiki_url")];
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
    format!("{verb}{{{{ event.title }}}}{suffix}")
}

fn value_expr(row: &Row) -> String {
    match row.fmt {
        Fmt::Size => format!("event.fields.{}|filesizeformat", row.field),
        Fmt::Plain | Fmt::Link => format!("event.fields.{}", row.field),
    }
}

const TD_LABEL: &str = "padding:4px 12px 4px 0;color:#6b7280;vertical-align:top;width:35%;";
const TD_VALUE: &str = "padding:4px 0;color:#111827;vertical-align:top;";

fn footer_text() -> &'static str {
    "{{ event.app_name }}{% if event.source_name %} ({{ event.source_name }}){% endif %} · {{ event.occurred_at|datetimeformat }}"
}

/// Build all four parts from a row list.
fn build_set(subject: &str, rows: &[Row], poster: bool) -> TemplateSet {
    let mut text = String::from("{{ event.title }}\n{% if event.summary %}\n{{ event.summary }}\n{% endif %}\n\n");
    let mut md = String::from("**{{ event.title }}**\n{% if event.summary %}\n{{ event.summary }}\n{% endif %}\n\n");
    let mut html = String::from(
        "<h1 style=\"margin:0 0 8px 0;font-size:20px;line-height:1.3;color:#111827;\">{{ event.title }}</h1>\n\
{% if event.summary %}\n<p style=\"margin:0 0 16px 0;color:#374151;\">{{ event.summary }}</p>\n{% endif %}\n",
    );
    if poster {
        html.push_str(
            "{% if event.fields.poster_url %}\n<p style=\"margin:0 0 16px 0;\"><img src=\"{{ event.fields.poster_url }}\" \
alt=\"{{ event.title }}\" width=\"120\" style=\"max-width:120px;border-radius:4px;\"></p>\n{% endif %}\n",
        );
    }
    html.push_str("<table width=\"100%\" cellpadding=\"0\" cellspacing=\"0\" border=\"0\" style=\"width:100%;font-size:14px;\">\n");
    for row in rows {
        let cond = format!("{{% if event.fields.{} %}}\n", row.field);
        let val = value_expr(row);
        text.push_str(&cond);
        text.push_str(&format!("{}: {{{{ {val} }}}}\n{{% endif %}}\n", row.label));
        md.push_str(&cond);
        md.push_str(&format!("- **{}:** {{{{ {val} }}}}\n{{% endif %}}\n", row.label));
        html.push_str(&cond);
        let cell = match row.fmt {
            Fmt::Link => format!("<a href=\"{{{{ {val} }}}}\" style=\"color:#2563eb;\">{{{{ {val} }}}}</a>"),
            _ => format!("{{{{ {val} }}}}"),
        };
        html.push_str(&format!(
            "<tr><td style=\"{TD_LABEL}\">{}</td><td style=\"{TD_VALUE}\">{cell}</td></tr>\n{{% endif %}}\n",
            row.label
        ));
    }
    html.push_str("</table>\n");

    let items_text = "{% if event.fields.items %}\n\n{% for item in event.fields.items %}\n- {{ item }}\n{% endfor %}\n{% endif %}\n";
    text.push_str(items_text);
    md.push_str(items_text);
    html.push_str(
        "{% if event.fields.items %}\n<ul style=\"margin:12px 0 0 0;padding:0 0 0 20px;\">\n{% for item in event.fields.items %}\n\
<li>{{ item }}</li>\n{% endfor %}\n</ul>\n{% endif %}\n",
    );

    text.push_str("{% if event.fields.app_url %}\n\nOpen: {{ event.fields.app_url }}\n{% endif %}\n\n-- \n");
    text.push_str(footer_text());
    md.push_str(
        "{% if event.fields.app_url %}\n\n[Open in {{ event.app_name }}]({{ event.fields.app_url }})\n{% endif %}\n\n_",
    );
    md.push_str(footer_text());
    md.push('_');
    html.push_str(
        "{% if event.fields.app_url %}\n<p style=\"margin:20px 0 0 0;\"><a href=\"{{ event.fields.app_url }}\" \
style=\"display:inline-block;padding:10px 16px;background-color:{{ event.severity|severity_color }};color:#ffffff;\
text-decoration:none;border-radius:6px;font-weight:bold;\">Open in {{ event.app_name }}</a></p>\n{% endif %}\n",
    );
    html.push_str("<p style=\"margin:20px 0 0 0;font-size:12px;color:#6b7280;\">");
    html.push_str(footer_text());
    html.push_str("</p>\n");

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
    } else {
        ("{{ event.kind_label }}: {{ event.title }}", GENERIC, format!("Generic: {label}"))
    };
    BuiltinTemplate {
        key: format!("generic.{}", kind.slug()),
        name,
        app: None,
        kinds: vec![kind],
        set: build_set(subject, rows, false),
    }
}

fn from_spec(spec: &Spec) -> BuiltinTemplate {
    let poster = !spec.app.sensitive_by_default();
    BuiltinTemplate {
        key: format!("{}.{}", spec.app.slug(), spec.kind.slug()),
        name: format!("{}: {}", spec.app.display_name(), spec.kind.label()),
        app: Some(spec.app),
        kinds: vec![spec.kind],
        set: build_set(&spec.subject, spec.rows, poster),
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
