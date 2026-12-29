#![allow(clippy::unwrap_used)]

use super::*;
use std::time::{Duration, Instant};

fn ctx() -> RenderContext {
    RenderContext { brand: "Acme Media".into(), source_name: "Living room".into(), ..Default::default() }
}

fn event_with_title(title: &str) -> NormalizedEvent {
    let mut e = sample_event(AppKind::Sonarr, EventKind::Imported);
    e.title = title.into();
    e
}

/// Contents of every real tag (`<...>`) in serialized HTML.
fn tags(html: &str) -> Vec<&str> {
    html.split('<').skip(1).filter_map(|t| t.split_once('>').map(|(inner, _)| inner)).collect()
}

fn set(html: &str) -> TemplateSet {
    TemplateSet { subject: "s".into(), text: "t".into(), markdown: None, html: Some(html.into()) }
}

#[test]
fn xss_in_title_is_escaped() {
    let payload = "<script>alert(1)</script>\" onerror=\"alert(2)";
    let e = event_with_title(payload);
    let tpl = builtin_for(AppKind::Sonarr, EventKind::Imported);
    let mut c = ctx();
    c.allow_remote_images = true;
    let out = render(&tpl.set, &e, &c).unwrap();
    let html = out.html.unwrap();
    assert!(!html.contains("<script"), "{html}");
    assert!(tags(&html).iter().all(|t| !t.contains("onerror=\"alert")), "{html}");
    assert!(html.contains("&lt;script&gt;"));
    // Custom template with the title in an attribute.
    let out = render(&set("<a href=\"https://x.example\" title=\"{{ event.title }}\">{{ event.title }}</a>"), &e, &c)
        .unwrap();
    let html = out.html.unwrap();
    assert!(!html.contains("<script"), "{html}");
    assert!(tags(&html).iter().all(|t| !t.contains("onerror=\"alert")), "{html}");
    // Text part is not escaped (plain text).
    assert!(out.text == "t");
}

#[test]
fn template_cannot_bypass_escaping_or_inject_scripts() {
    let e = event_with_title("x");
    for (src, bad) in [
        ("<script>alert(1)</script><p>ok</p>", "<script"),
        ("<img src=x onerror=alert(1)>", "onerror"),
        ("<a href=\"javascript:alert(1)\">x</a>", "javascript:"),
        ("<a href=\"data:text/html,hi\">x</a>", "data:"),
        ("<iframe src=\"https://evil.example\"></iframe>", "iframe"),
        ("<form action=\"https://evil.example\"><input name=a></form>", "<form"),
        ("<svg onload=alert(1)><circle/></svg>", "svg"),
        ("<p onclick=\"x()\">a</p>", "onclick"),
        // The trusted layout has its own `<style>`; the user's must be dropped.
        ("<style>body{background:url(x)}</style>", "url(x)"),
    ] {
        let html = render(&set(src), &e, &ctx()).unwrap().html.unwrap();
        assert!(!html.contains(bad), "{src} -> {html}");
    }
    for src in [
        "{% autoescape false %}{{ event.title }}{% endautoescape %}",
        "{% set x = 1 %}",
        "{% macro m() %}{% endmacro %}",
        "{% raw %}{% endraw %}",
        "{{ 'x' * 100000000 }}",
        "{% include 'x' %}",
    ] {
        assert!(matches!(validate(&set(src)), Err(TemplateError::Syntax { part: "html", .. })), "{src}");
    }
    // `*` inside a string literal is fine.
    assert!(validate(&set("{{ '*' }} * {# * #}")).is_ok());
}

#[test]
fn style_allowlist() {
    let s = sanitize_html(
        "<p style=\"color: red; position: fixed; background-color:#fff; background: url(https://e.x/a.png); font-size: 12px; \
         width: expression(alert(1)); padding-left: 4px; border-image: x; margin:0 /* c */\">a</p>",
        false,
    );
    assert!(s.contains("color:red"), "{s}");
    assert!(s.contains("background-color:#fff"), "{s}");
    assert!(s.contains("font-size:12px"), "{s}");
    assert!(s.contains("padding-left:4px"), "{s}");
    for bad in ["position", "url(", "expression", "border-image", "/*", "margin"] {
        assert!(!s.contains(bad), "{bad} in {s}");
    }
    let s = sanitize_html("<p style=\"position:absolute\">a</p>", false);
    assert_eq!(s, "<p>a</p>");
    let s = sanitize_html("<p style=\"color:\\72 ed\">a</p>", false);
    assert_eq!(s, "<p>a</p>");
}

#[test]
fn link_schemes() {
    let s = sanitize_html(
        "<a href=\"https://ok.example/a\">1</a><a href=\"http://ok.example\">2</a><a href=\"mailto:a@b.example\">3</a>\
         <a href=\"javascript:alert(1)\">4</a><a href=\"vbscript:x\">5</a><a href=\"/relative\">6</a><a href=\"ftp://x\">7</a>",
        false,
    );
    assert!(s.contains("href=\"https://ok.example/a\""));
    assert!(s.contains("href=\"http://ok.example\""));
    assert!(s.contains("href=\"mailto:a@b.example\""));
    assert!(s.contains("rel=\"noopener noreferrer\""));
    for bad in ["javascript", "vbscript", "/relative", "ftp:"] {
        assert!(!s.contains(bad), "{bad} in {s}");
    }
}

#[test]
fn remote_images_toggle() {
    let src = "<img src=\"https://img.example/a.png\" alt=\"a\" width=\"10\"><img src=\"http://img.example/b.png\"><img src=\"data:image/png;base64,AAAA\">";
    let off = sanitize_html(src, false);
    assert!(!off.contains("<img"), "{off}");
    let on = sanitize_html(src, true);
    assert!(on.contains("src=\"https://img.example/a.png\""), "{on}");
    assert!(!on.contains("http://img.example") && !on.contains("data:"), "{on}");

    let e = sample_event(AppKind::Radarr, EventKind::Imported);
    let tpl = builtin_for(AppKind::Radarr, EventKind::Imported);
    let mut c = ctx();
    assert!(!render(&tpl.set, &e, &c).unwrap().html.unwrap().contains("<img"));
    c.allow_remote_images = true;
    assert!(render(&tpl.set, &e, &c).unwrap().html.unwrap().contains("<img src=\"https://image.tmdb.org"));
}

#[test]
fn fuel_exhaustion_returns_error() {
    let mut e = event_with_title("x");
    e.fields.insert("items".into(), serde_json::json!((0..100).collect::<Vec<_>>()));
    let src = "{% for a in event.fields.items %}{% for b in event.fields.items %}{% for c in event.fields.items %}{% for d in event.fields.items %}x{% endfor %}{% endfor %}{% endfor %}{% endfor %}";
    let t = TemplateSet { subject: "s".into(), text: src.into(), markdown: None, html: None };
    let start = Instant::now();
    let err = render(&t, &e, &ctx()).unwrap_err();
    assert!(matches!(err, TemplateError::Render { part: "text", .. }), "{err:?}");
    assert!(start.elapsed() < Duration::from_secs(5));
}

/// Guards the sandbox against new engine defaults (e.g. after a MiniJinja
/// upgrade): no built-in filters/tests/globals, recursion limit and
/// whitespace settings still applied.
#[test]
fn sandbox_environment_stays_minimal() {
    let e = event_with_title("<b>x</b>");
    for src in [
        "{{ event.title|safe }}",
        "{{ event.title|e }}",
        "{{ event.title|tojson }}",
        "{{ event.title|replace('a', 'b') }}",
        "{{ event.title|indent(1000000) }}",
        "{{ range(10) }}",
        "{{ namespace() }}",
        "{{ dict(a=1) }}",
        "{{ debug() }}",
        "{{ lipsum() }}",
        "{% if event is mapping %}x{% endif %}",
    ] {
        let t = set(src);
        assert!(matches!(render(&t, &e, &ctx()), Err(TemplateError::Render { part: "html", .. })), "{src}");
    }
    let html = render(&set("<p>{{ event.title }}</p>"), &e, &ctx()).unwrap().html.unwrap();
    assert!(html.contains("&lt;b&gt;x&lt;/b&gt;") && !html.contains("<b>x"), "{html}");

    let nested = |depth: usize| TemplateSet {
        subject: "s".into(),
        text: format!("{}x{}", "{% for a in [1] %}".repeat(depth), "{% endfor %}".repeat(depth)),
        ..Default::default()
    };
    assert_eq!(render(&nested(8), &e, &ctx()).unwrap().text, "x");
    let err = render(&nested(RECURSION_LIMIT + 8), &e, &ctx()).unwrap_err();
    assert!(matches!(&err, TemplateError::Render { message, .. } if message.contains("recursion")), "{err:?}");

    let t =
        TemplateSet { subject: "s".into(), text: "{% if true %}\n  a\n  {% endif %}\nb".into(), ..Default::default() };
    assert_eq!(render(&t, &e, &ctx()).unwrap().text, "  a\nb");
}

#[test]
fn output_limit_enforced() {
    let mut e = event_with_title(&"y".repeat(10_000));
    e.fields.insert("items".into(), serde_json::json!((0..40).collect::<Vec<_>>()));
    let src = "{% for a in event.fields.items %}{{ event.title }}{% endfor %}";
    let t = TemplateSet { subject: "s".into(), text: src.into(), markdown: None, html: None };
    assert_eq!(render(&t, &e, &ctx()).unwrap_err(), TemplateError::TooLarge { part: "text" });
    let big = TemplateSet { subject: "x".repeat(MAX_TEMPLATE_LEN + 1), ..Default::default() };
    assert_eq!(validate(&big), Err(TemplateError::TooLarge { part: "subject" }));
}

#[test]
fn sensitive_redaction() {
    let e = sample_event(AppKind::WhisparrV2, EventKind::Imported);
    assert!(e.sensitive);
    let t = TemplateSet {
        subject: "{{ event.title }}".into(),
        text: "{{ event.title }}|{{ event.summary }}|{{ event.fields.site }}|{{ event.fields|length }}".into(),
        markdown: None,
        html: None,
    };
    let t = TemplateSet { text: t.text.replace("|{{ event.fields|length }}", ""), ..t };
    let out = render(&t, &e, &ctx()).unwrap();
    assert_eq!(out.subject, "[redacted]");
    assert_eq!(out.text, "[redacted]|Imported (Whisparr v2)|");
    let allowed = RenderContext { allow_sensitive: true, ..ctx() };
    let out = render(&t, &e, &allowed).unwrap();
    assert!(out.text.starts_with("Example Site"));

    // Built-in discreet template: no title in subject even when allowed.
    let tpl = builtin_for(AppKind::WhisparrEros, EventKind::Imported);
    assert_eq!(tpl.key, "whisparr_eros.imported");
    let e = sample_event(AppKind::WhisparrEros, EventKind::Imported);
    for c in [ctx(), allowed] {
        let out = render(&tpl.set, &e, &c).unwrap();
        assert_eq!(out.subject, "[Whisparr Eros] New item imported");
        assert!(!out.html.unwrap().contains("<img"));
    }
    let out = render(&tpl.set, &e, &ctx()).unwrap();
    assert!(!out.text.contains("Sample Scene") && !out.html.unwrap().contains("Sample Scene"));
}

#[test]
fn filters() {
    let e = event_with_title("Hello World");
    let t = TemplateSet {
        subject: "s".into(),
        text: "{{ event.title|truncate(8) }}|{{ event.title|upper }}|{{ event.title|lower }}|{{ event.fields.nope|default('d') }}|\
{{ ['a','b']|join(', ') }}|{{ 1536|filesizeformat }}|{{ 512|filesizeformat }}|{{ '2024-05-01T10:20:30+02:00'|datetimeformat }}|\
{{ 'failure'|severity_color }}|{% if event.fields.nope is undefined %}u{% endif %}|{{ event.fields.nope.deeper }}"
            .into(),
        markdown: None,
        html: None,
    };
    let out = render(&t, &e, &ctx()).unwrap();
    assert_eq!(out.text, "Hello W…|HELLO WORLD|hello world|d|a, b|1.5 KB|512 B|2024-05-01 08:20 UTC|#dc2626|u|");
}

#[test]
fn subject_is_single_line_and_capped() {
    let e = event_with_title(&format!("a\r\nBcc: evil@example.com\n{}", "z".repeat(500)));
    let out = render(&builtin_for(AppKind::Sonarr, EventKind::Grab).set, &e, &ctx()).unwrap();
    assert!(!out.subject.contains('\r') && !out.subject.contains('\n'));
    assert!(out.subject.chars().count() <= MAX_SUBJECT_CHARS);
}

#[test]
fn html_generated_from_markdown_or_text() {
    let e = event_with_title("T <b>");
    let md = TemplateSet {
        subject: "s".into(),
        text: "t".into(),
        markdown: Some(
            "**{{ event.title }}** <script>x()</script> [l](javascript:alert(1)) [ok](https://ok.example)".into(),
        ),
        html: None,
    };
    let html = render(&md, &e, &ctx()).unwrap().html.unwrap();
    assert!(html.contains("<strong>"), "{html}");
    assert!(!html.contains("<script") && !html.contains("javascript:") && !html.contains("<b>"), "{html}");
    assert!(html.contains("href=\"https://ok.example\""));
    let txt =
        TemplateSet { subject: "s".into(), text: "line1 {{ event.title }}\nline2".into(), markdown: None, html: None };
    let html = render(&txt, &e, &ctx()).unwrap().html.unwrap();
    assert!(html.contains("line1 T &lt;b&gt;<br>"), "{html}");
    assert!(html.contains("Sent by NotifyWizard") && html.contains("Acme Media"));
}

#[test]
fn catalog_is_complete_and_valid() {
    let catalog = builtin_catalog();
    let mut keys = std::collections::HashSet::new();
    for t in &catalog {
        assert!(keys.insert(t.key.clone()), "duplicate key {}", t.key);
        validate(&t.set).unwrap_or_else(|e| panic!("{}: {e}", t.key));
        assert!(t.set.markdown.is_some() && t.set.html.is_some());
    }
    for kind in EventKind::ALL {
        assert!(keys.contains(&format!("generic.{}", kind.slug())));
    }
    for key in [
        "sonarr.media_added",
        "prowlarr.indexer_down",
        "ombi.issue_reported",
        "seerr.request_failed",
        "recyclarr.sync_failed",
        "bazarr.missing_digest",
        "whisparr_v2.imported",
    ] {
        assert!(keys.contains(key), "{key}");
    }
    assert_eq!(builtin_for(AppKind::Sonarr, EventKind::Imported).key, "sonarr.imported");
    assert_eq!(builtin_for(AppKind::Sonarr, EventKind::Renamed).key, "generic.renamed");
}

#[test]
fn every_builtin_renders_for_every_app_and_kind() {
    for app in AppKind::ALL {
        for kind in EventKind::ALL {
            let tpl = builtin_for(app, kind);
            let e = sample_event(app, kind);
            assert_eq!(e.sensitive, app.sensitive_by_default());
            for allow in [false, true] {
                let c = RenderContext { allow_sensitive: allow, allow_remote_images: allow, ..ctx() };
                let out = render(&tpl.set, &e, &c).unwrap_or_else(|err| panic!("{} {app:?}/{kind:?}: {err}", tpl.key));
                assert!(!out.subject.is_empty() && !out.subject.contains(['\r', '\n']));
                for part in [&out.subject, &out.text, out.markdown.as_ref().unwrap(), out.html.as_ref().unwrap()] {
                    assert!(!part.contains("{{") && !part.contains("{%"), "{}: {part}", tpl.key);
                }
                if !e.sensitive || allow {
                    assert!(out.text.contains(&e.title), "{}: {}", tpl.key, out.text);
                } else {
                    assert!(!out.text.contains(&e.title));
                }
            }
        }
    }
    // Every catalog entry (including generic ones for apps that have specific ones).
    for t in builtin_catalog() {
        let app = t.app.unwrap_or(AppKind::Sonarr);
        let mut e = sample_event(app, t.kinds[0]);
        render(&t.set, &e, &ctx()).unwrap();
        e.fields.clear();
        let out = render(&t.set, &e, &ctx()).unwrap();
        assert!(!out.text.contains("None") && !out.text.contains("undefined"), "{}: {}", t.key, out.text);
    }
}

#[test]
fn every_app_has_a_brand_and_icon() {
    let hex = |s: &str| s.len() == 7 && s.starts_with('#') && s[1..].bytes().all(|b| b.is_ascii_hexdigit());
    for app in AppKind::ALL {
        let b = brand(app);
        assert!(hex(b.color) && hex(b.on_color), "{app:?}");
        assert!(!b.monogram.is_empty() && b.monogram.chars().count() <= 2, "{app:?}");
        assert_eq!(b.icon_path, format!("/static/icons/{}.svg", app.slug()));
        assert!(ICON_SLUGS.contains(&app.slug()), "{app:?}");
        assert!(b.icon_url.is_empty() || b.icon_url.starts_with("https://cdn.jsdelivr.net/"), "{app:?}");
    }
    assert_eq!(brand(AppKind::Radarr).color, "#ffc230");
}

#[test]
fn icon_files_exist_and_are_safe() {
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../hub/ui/icons");
    for slug in ICON_SLUGS {
        let svg = std::fs::read_to_string(dir.join(format!("{slug}.svg"))).unwrap();
        assert!(svg.len() < 64 * 1024, "{slug}");
        assert!(svg.trim_start().starts_with("<svg"), "{slug}");
        let lower = svg.to_ascii_lowercase();
        for bad in ["<script", "foreignobject", "javascript:", "href=\"http", "<style", "<image", "@import"] {
            assert!(!lower.contains(bad), "{slug}: {bad}");
        }
        for tag in tags(&lower) {
            assert!(tag.split_whitespace().all(|a| !a.starts_with("on")), "{slug}: {tag}");
        }
    }
}

#[test]
fn class_allowlist_and_new_css() {
    let s =
        sanitize_html("<div class=\"nw-muted evil nw-col\" style=\"white-space:nowrap;position:fixed\">a</div>", false);
    assert!(s.contains("class=\"nw-muted nw-col\""), "{s}");
    assert!(s.contains("white-space:nowrap") && !s.contains("position"), "{s}");
    let s = sanitize_html("<p class=\"x y\">a</p>", false);
    assert_eq!(s, "<p>a</p>");
}

#[test]
fn layout_is_modern_and_safe() {
    let mut e = sample_event(AppKind::Radarr, EventKind::Imported);
    let tpl = builtin_for(AppKind::Radarr, EventKind::Imported);
    let html = render(&tpl.set, &e, &ctx()).unwrap().html.unwrap();
    assert!(html.contains("<meta name=\"color-scheme\" content=\"light dark\">"));
    assert!(html.contains("prefers-color-scheme: dark"));
    assert!(html.contains("#ffc230"), "brand accent");
    assert!(html.contains("href=\"https://radarr.example.com/movie/693134\""), "https CTA");
    assert!(!html.contains("<img"), "no icon without remote images");
    let c = RenderContext { allow_remote_images: true, ..ctx() };
    let html = render(&tpl.set, &e, &c).unwrap().html.unwrap();
    assert!(html.contains("<img src=\"https://cdn.jsdelivr.net/gh/homarr-labs/dashboard-icons/png/radarr.png\""));
    // Non-https app URLs never become a CTA button.
    e.fields.insert("app_url".into(), serde_json::json!("http://192.168.1.2:7878/"));
    let html = render(&tpl.set, &e, &ctx()).unwrap().html.unwrap();
    assert!(!html.contains("class=\"nw-btn\""), "{html}");
}

#[test]
fn new_app_templates_exist() {
    let keys: std::collections::HashSet<String> = builtin_catalog().into_iter().map(|t| t.key).collect();
    for key in [
        "qbittorrent.download_completed",
        "qbittorrent.queue_stalled",
        "slskd.download_failed",
        "jdownloader.health_issue",
        "questarr.grab",
        "questarr.download_completed",
        "generic.download_added",
        "generic.download_completed",
    ] {
        assert!(keys.contains(key), "{key}");
    }
    let e = sample_event(AppKind::Qbittorrent, EventKind::DownloadCompleted);
    let out = render(&builtin_for(e.app, e.kind).set, &e, &ctx()).unwrap();
    assert!(out.subject.starts_with("[qBittorrent] Torrent completed: Dune.Part.Two"), "{}", out.subject);
    assert!(out.text.contains("Ratio: 1.24"), "{}", out.text);
}

#[test]
fn style_presets_render() {
    let presets = style_presets();
    let keys: Vec<&str> = presets.iter().map(|p| p.key.as_str()).collect();
    assert_eq!(keys, ["preset.card", "preset.minimal", "preset.compact", "preset.plain_text"]);
    let e = sample_event(AppKind::Sonarr, EventKind::Grab);
    for p in &presets {
        let out = render(&p.set, &e, &ctx()).unwrap_or_else(|err| panic!("{}: {err}", p.key));
        assert!(out.text.contains("Severance"), "{}", p.key);
        assert!(!out.html.unwrap().contains("{{"));
    }
}

#[test]
fn date_filter() {
    let t = TemplateSet {
        subject: "s".into(),
        text: "{{ '2025-03-09T23:30:00-02:00'|date }}|{{ 'x'|date }}".into(),
        ..Default::default()
    };
    assert_eq!(render(&t, &event_with_title("x"), &ctx()).unwrap().text, "11 Mar 2025|x".replace("11", "10"));
}

fn nl_ctx(images: bool) -> RenderContext {
    RenderContext { allow_remote_images: images, ..ctx() }
}

#[test]
fn newsletter_builtins_render_sample() {
    let builtins = newsletter_builtins();
    let keys: Vec<&str> = builtins.iter().map(|b| b.key.as_str()).collect();
    assert_eq!(keys, ["newsletter.modern", "newsletter.compact", "newsletter.magazine", "newsletter.plain"]);
    let n = sample_newsletter();
    assert!(n.sections.len() >= 5);
    for b in &builtins {
        validate(&b.set).unwrap();
        for images in [false, true] {
            let out = render_newsletter(&b.set, &n, &nl_ctx(images)).unwrap_or_else(|e| panic!("{}: {e}", b.key));
            let html = out.html.unwrap();
            let md = out.markdown.unwrap();
            assert!(out.subject.starts_with("What's new on the server · Week of"), "{}", out.subject);
            for part in [&out.text, &md, &html] {
                assert!(!part.contains("{{") && !part.contains("{%"), "{}", b.key);
                for title in ["Severance", "Dune: Part Two", "The Way of Kings", "Piranesi", "Brat"] {
                    assert!(part.contains(title), "{} missing {title}", b.key);
                }
                // Questarr games: status on every item, release date in "Games released".
                assert!(part.contains("Hollow Knight: Silksong") && part.contains("Owned"), "{}", b.key);
                assert!(part.contains("Clair Obscur") && part.contains("Wanted"), "{}", b.key);
                assert!(part.contains("New games") && part.contains("Games released"), "{}", b.key);
            }
            assert!(out.text.contains("…and 4 more"), "{}: {}", b.key, out.text);
            assert!(html.contains("…and 4 more"));
            assert!(html.contains("#35c5f4") && html.contains("#ffc230"), "{}: {html}", b.key);
            assert!(html.contains("#1f3b5c"), "{}: Questarr brand colour", b.key);
            assert!(html.contains("prefers-color-scheme: dark"));
            assert!(html.contains("href=\"https://notify.example.com/unsubscribe/sample\""));
            // The plain style is text-first and never shows images.
            assert_eq!(html.contains("<img"), images && b.key != "newsletter.plain", "{}", b.key);
            if images && !["newsletter.compact", "newsletter.plain"].contains(&b.key.as_str()) {
                assert!(html.contains("covers.openlibrary.org"), "{}", b.key);
            }
            if b.key == "newsletter.compact" {
                assert!(!html.contains("covers.openlibrary.org"));
            }
        }
    }
}

#[test]
fn newsletter_respects_details_and_sanitizes_items() {
    let set = newsletter_builtins().remove(0).set;
    let mut n = sample_newsletter();
    n.details = vec!["year".into()];
    let item = &mut n.sections[0].items[0];
    item.title = "<script>alert(1)</script>".into();
    item.link = Some("javascript:alert(1)".into());
    item.poster_url = Some("http://insecure.example/p.jpg".into());
    item.overview = Some("o".repeat(5000));
    let out = render_newsletter(&set, &n, &nl_ctx(true)).unwrap();
    let html = out.html.unwrap();
    assert!(!html.contains("<script") && html.contains("&lt;script&gt;"));
    assert!(!html.contains("javascript:") && !html.contains("insecure.example"));
    assert!(!html.contains("<img src=\"https://image.tmdb"), "posters not requested");
    assert!(!html.contains("Mark leads a team") && !out.text.contains("Mark leads a team"), "overview not requested");
    assert!(!html.contains("themoviedb.org"), "links not requested");
    assert!(html.contains("(2024)"), "year requested");
    // Overviews are capped even when requested.
    n.details.push("overview".into());
    let out = render_newsletter(&set, &n, &nl_ctx(false)).unwrap();
    assert!(!out.text.contains(&"o".repeat(401)));
}

#[test]
fn newsletter_huge_input_is_bounded() {
    let mut n = sample_newsletter();
    let proto = n.sections[0].clone();
    let mut big = proto.items[0].clone();
    big.overview = Some("word ".repeat(200));
    big.title = "T".repeat(1000);
    n.sections =
        (0..40).map(|_| NewsletterSectionView { items: vec![big.clone(); 200], total: 500, ..proto.clone() }).collect();
    let start = Instant::now();
    for b in newsletter_builtins() {
        let out = render_newsletter(&b.set, &n, &nl_ctx(true)).unwrap_or_else(|e| panic!("{}: {e}", b.key));
        let html = out.html.unwrap();
        assert!(html.len() <= MAX_NEWSLETTER_OUTPUT_LEN, "{}", b.key);
        assert!(!html.contains(&"T".repeat(201)));
        assert!(html.contains("more"));
    }
    assert!(start.elapsed() < Duration::from_secs(20));
    // Empty newsletter still renders.
    let empty = NewsletterContext { title: "Empty".into(), ..Default::default() };
    let out = render_newsletter(&newsletter_builtins()[0].set, &empty, &ctx()).unwrap();
    assert!(out.text.contains("Nothing new"));
}
