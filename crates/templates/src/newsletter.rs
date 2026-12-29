//! Newsletters: built-in styles, rendering and sample data.

use chrono::{Duration, TimeZone, Utc};
use serde_json::{json, Value as Json};
use shared_types::{AppKind, NewsletterDetail, NewsletterItem, NewsletterSection};

use crate::{
    brand, build_env_with_fuel, clean_subject, layout, markdown_to_html, render_part_limited, sanitize_html,
    text_to_html, BuiltinTemplate, NewsletterContext, NewsletterSectionView, RenderContext, Rendered, TemplateError,
    TemplateSet, MAX_NEWSLETTER_OUTPUT_LEN, NEWSLETTER_FUEL, PART_HTML, PART_MARKDOWN, PART_SUBJECT, PART_TEXT,
};

const MAX_SECTIONS: usize = 24;
const MAX_ITEMS: usize = 50;
const MAX_TITLE: usize = 200;
const MAX_OVERVIEW: usize = 400;
const MAX_SHORT: usize = 120;
const MAX_GENRES: usize = 6;

/// Trim, drop control characters, cap at `max` chars (with an ellipsis).
fn clip(s: &str, max: usize) -> String {
    let flat: String = s.trim().chars().map(|c| if c.is_control() { ' ' } else { c }).collect();
    if flat.chars().count() <= max {
        return flat;
    }
    let mut out: String = flat.chars().take(max.saturating_sub(1)).collect();
    out.push('…');
    out
}

fn opt_clip(s: Option<&String>, max: usize) -> Json {
    match s.map(|s| clip(s, max)) {
        Some(s) if !s.is_empty() => Json::String(s),
        _ => Json::Null,
    }
}

fn https(s: Option<&String>) -> Json {
    s.and_then(|u| brand::safe_https(u)).map_or(Json::Null, |u| Json::String(u.to_owned()))
}

struct Show {
    poster: bool,
    overview: bool,
    genres: bool,
    rating: bool,
    year: bool,
    runtime: bool,
    network: bool,
    quality: bool,
    link: bool,
}

fn item_json(i: &NewsletterItem, show: &Show) -> Json {
    let rating = i.rating.filter(|r| r.is_finite() && (0.0..=10.0).contains(r)).map(|r| format!("{r:.1}"));
    let genres: Vec<String> = if show.genres {
        i.genres.iter().take(MAX_GENRES).map(|g| clip(g, 40)).filter(|g| !g.is_empty()).collect()
    } else {
        Vec::new()
    };
    json!({
        "title": clip(&i.title, MAX_TITLE),
        "subtitle": opt_clip(i.subtitle.as_ref(), MAX_TITLE),
        "year": if show.year { json!(i.year) } else { Json::Null },
        "overview": if show.overview { opt_clip(i.overview.as_ref(), MAX_OVERVIEW) } else { Json::Null },
        "genres": genres,
        "rating": if show.rating { json!(rating) } else { Json::Null },
        "runtime_minutes": if show.runtime { json!(i.runtime_minutes.filter(|m| *m > 0)) } else { Json::Null },
        "network": if show.network { opt_clip(i.network.as_ref(), MAX_SHORT) } else { Json::Null },
        "quality": if show.quality { opt_clip(i.quality.as_ref(), MAX_SHORT) } else { Json::Null },
        "poster_url": if show.poster { https(i.poster_url.as_ref()) } else { Json::Null },
        "link": if show.link { https(i.link.as_ref()) } else { Json::Null },
        "date": i.date.map(|d| d.to_rfc3339_opts(chrono::SecondsFormat::Secs, true)),
        "count": i.count,
        "status": opt_clip(i.status.as_ref(), 40),
    })
}

fn dated_section(slug: &str) -> bool {
    [NewsletterSection::ComingSoon, NewsletterSection::GamesReleased].iter().any(|s| s.slug() == slug)
}

fn section_json(s: &NewsletterSectionView, show: &Show, images: bool, max_items: usize) -> Json {
    let b = s.app.map(brand::of);
    let color =
        if brand::is_hex_color(&s.color) { s.color.clone() } else { b.map_or(brand::NEUTRAL, |b| b.color).to_owned() };
    let on_color = b.map_or("#ffffff", |b| b.on_color);
    let icon_url = if images {
        brand::safe_https(&s.icon_url).or_else(|| b.and_then(|b| brand::safe_https(b.icon_url))).unwrap_or_default()
    } else {
        ""
    };
    let items: Vec<Json> = s.items.iter().take(max_items).map(|i| item_json(i, show)).collect();
    let shown = u32::try_from(items.len()).unwrap_or(u32::MAX);
    let total = s.total.max(shown).max(shown.saturating_add(s.more));
    let app_name =
        if s.app_name.trim().is_empty() { b.map_or("", |b| b.name).to_owned() } else { clip(&s.app_name, 80) };
    json!({
        "app": s.app.map(AppKind::slug),
        "app_name": app_name,
        "source_name": clip(&s.source_name, 80),
        "section": clip(&s.section, 40),
        // Sections whose item date is a release/air date worth showing next to the item.
        "dated": dated_section(&s.section),
        "label": clip(&s.label, 80),
        "color": color,
        "on_color": on_color,
        "icon_url": icon_url,
        "monogram": b.map_or("•", |b| b.monogram),
        "items": items,
        "total": total,
        "more": total - shown,
    })
}

fn vars(n: &NewsletterContext, ctx: &RenderContext, max_items: usize) -> minijinja::Value {
    let has = |d: NewsletterDetail| n.details.iter().any(|s| *s == d.slug());
    let show = Show {
        poster: has(NewsletterDetail::Poster) && ctx.allow_remote_images,
        overview: has(NewsletterDetail::Overview),
        genres: has(NewsletterDetail::Genres),
        rating: has(NewsletterDetail::Rating),
        year: has(NewsletterDetail::Year),
        runtime: has(NewsletterDetail::Runtime),
        network: has(NewsletterDetail::Network),
        quality: has(NewsletterDetail::Quality),
        link: has(NewsletterDetail::Link),
    };
    let sections: Vec<Json> = n
        .sections
        .iter()
        .filter(|s| !s.items.is_empty())
        .take(MAX_SECTIONS)
        .map(|s| section_json(s, &show, ctx.allow_remote_images, max_items))
        .collect();
    let details: Vec<String> =
        NewsletterDetail::ALL.into_iter().map(NewsletterDetail::slug).filter(|d| n.details.contains(d)).collect();
    let brand = if ctx.brand.trim().is_empty() { "NotifyWizard" } else { ctx.brand.as_str() };
    crate::to_value(json!({
        "newsletter": {
            "title": clip(&n.title, MAX_TITLE),
            "intro": clip(&n.intro, 2000),
            "period_label": clip(&n.period_label, MAX_SHORT),
            "sections": sections,
            "total_items": n.total_items,
            "footer": clip(&n.footer, 1000),
            "details": details,
            "show": {
                "poster": show.poster,
                "overview": show.overview,
                "genres": show.genres,
                "rating": show.rating,
                "year": show.year,
                "runtime": show.runtime,
                "network": show.network,
                "quality": show.quality,
                "link": show.link,
            },
            "unsubscribe_url": https(n.unsubscribe_url.as_ref()),
        },
        "brand": brand,
    }))
}

/// Item caps tried in order: very large newsletters degrade to fewer items per
/// section ("and N more") instead of failing on the output/fuel limits.
const ITEM_CAPS: [usize; 3] = [MAX_ITEMS, 12, 4];

fn is_budget_error(e: &TemplateError) -> bool {
    match e {
        TemplateError::TooLarge { .. } => true,
        TemplateError::Render { message, .. } => message.contains("fuel"),
        TemplateError::Syntax { .. } => false,
    }
}

pub(crate) fn render(set: &TemplateSet, n: &NewsletterContext, ctx: &RenderContext) -> Result<Rendered, TemplateError> {
    let mut last = None;
    for cap in ITEM_CAPS {
        match render_with(set, n, ctx, cap) {
            Err(e) if is_budget_error(&e) => last = Some(e),
            other => return other,
        }
    }
    Err(last.unwrap_or(TemplateError::TooLarge { part: PART_HTML }))
}

fn render_with(
    set: &TemplateSet,
    n: &NewsletterContext,
    ctx: &RenderContext,
    max_items: usize,
) -> Result<Rendered, TemplateError> {
    let env = build_env_with_fuel(set, NEWSLETTER_FUEL)?;
    let v = vars(n, ctx, max_items);
    let limit = MAX_NEWSLETTER_OUTPUT_LEN;
    let subject = clean_subject(&render_part_limited(&env, PART_SUBJECT, &v, limit)?);
    let text = render_part_limited(&env, PART_TEXT, &v, limit)?;
    let markdown = match set.markdown {
        Some(_) => Some(render_part_limited(&env, PART_MARKDOWN, &v, limit)?),
        None => None,
    };
    let body = if set.html.is_some() {
        sanitize_html(&render_part_limited(&env, PART_HTML, &v, limit)?, ctx.allow_remote_images)
    } else if let Some(md) = &markdown {
        markdown_to_html(md, ctx.allow_remote_images)
    } else {
        text_to_html(&text)
    };
    if body.len() > limit {
        return Err(TemplateError::TooLarge { part: PART_HTML });
    }
    let brand_name = if ctx.brand.trim().is_empty() { "NotifyWizard" } else { ctx.brand.as_str() };
    let monogram: String =
        brand_name.chars().find(|c| c.is_alphanumeric()).map_or("N".into(), |c| c.to_uppercase().collect());
    let title = clip(&n.title, MAX_TITLE);
    let title = if title.is_empty() { format!("{brand_name} newsletter") } else { title };
    let period = clip(&n.period_label, MAX_SHORT);
    let pill = format!("{} new", n.total_items);
    let footer = [clip(&n.footer, 1000), format!("{brand_name} newsletter")];
    let unsubscribe = n.unsubscribe_url.as_deref().and_then(brand::safe_https);
    let html = layout::document(&layout::Doc {
        subject: &subject,
        preheader: &clip(&n.intro, 140),
        accent: brand::NEUTRAL,
        icon: layout::Icon::Chip(&monogram, brand::NEUTRAL, "#ffffff"),
        eyebrow: brand_name,
        eyebrow_sub: "Newsletter",
        pill: (n.total_items > 0).then_some((pill.as_str(), brand::NEUTRAL)),
        title: &title,
        subtitle: &period,
        body: &body,
        cta: None,
        footer_lines: &footer,
        unsubscribe,
    });
    if html.len() > limit {
        return Err(TemplateError::TooLarge { part: PART_HTML });
    }
    Ok(Rendered { subject, text, markdown, html: Some(html) })
}

// ---- built-in styles -----------------------------------------------------------

const SUBJECT: &str =
    "{{ newsletter.title|default(brand ~ ' newsletter', true) }}{% if newsletter.period_label %} · {{ newsletter.period_label }}{% endif %}";

const INTRO: &str = "{% if newsletter.intro %}\n<p style=\"margin:0 0 8px 0;font-size:15px;line-height:1.6;\">\
{{ newsletter.intro }}</p>\n{% endif %}\n{% if not newsletter.sections %}\n<p class=\"nw-muted\" style=\"margin:8px 0;color:#64748b;\">\
Nothing new this time.</p>\n{% endif %}\n";

const SECTION_HEAD: &str = "<table width=\"100%\" cellpadding=\"0\" cellspacing=\"0\" border=\"0\" style=\"width:100%;\
margin:0 0 10px 0;border-bottom:2px solid {{ s.color }};\"><tr>\n\
<td width=\"44\" valign=\"middle\" style=\"width:44px;padding:22px 12px 10px 0;\">\n\
{% if s.icon_url %}\n<img src=\"{{ s.icon_url }}\" width=\"32\" height=\"32\" alt=\"\" style=\"display:block;width:32px;height:32px;border-radius:8px;\">\n\
{% else %}\n<table cellpadding=\"0\" cellspacing=\"0\" border=\"0\"><tr><td class=\"nw-keep\" width=\"32\" height=\"32\" align=\"center\" \
style=\"width:32px;height:32px;background-color:{{ s.color }};color:{{ s.on_color }};border-radius:8px;font-size:12px;font-weight:700;\
line-height:32px;\">{{ s.monogram }}</td></tr></table>\n{% endif %}\n</td>\n\
<td valign=\"middle\" style=\"padding:22px 0 10px 0;\"><h2 style=\"margin:0;font-size:18px;line-height:1.3;\">{{ s.label }}</h2>\n\
<div class=\"nw-muted\" style=\"font-size:13px;color:#64748b;\">{{ s.app_name }}{% if s.source_name %} · {{ s.source_name }}{% endif %} · \
{{ s.total }} {% if s.total == 1 %}item{% else %}items{% endif %}</div></td>\n</tr></table>\n";

const MORE: &str = "{% if s.more %}\n<p class=\"nw-muted\" style=\"margin:4px 0 0 0;font-size:13px;color:#64748b;\">\
…and {{ s.more }} more</p>\n{% endif %}\n";

const TITLE: &str = "{% if i.link %}<a href=\"{{ i.link }}\" style=\"text-decoration:none;\">{{ i.title }}</a>{% else %}{{ i.title }}{% endif %}\
{% if i.year %} <span class=\"nw-muted\" style=\"font-weight:400;color:#64748b;\">({{ i.year }})</span>{% endif %}";

const SUBTITLE: &str =
    "{% if i.subtitle %}\n<div class=\"nw-muted\" style=\"margin:2px 0 0 0;font-size:13px;color:#64748b;\">\
{{ i.subtitle }}{% if i.count and i.count > 1 %} · {{ i.count }} new{% endif %}</div>\n{% endif %}\n";

const META: &str = "{% if i.rating or i.runtime_minutes or i.network or i.quality or i.genres or i.status or (s.dated and i.date) %}\n\
<div class=\"nw-muted\" style=\"margin:6px 0 0 0;font-size:12px;color:#64748b;\">\
{% if s.dated and i.date %}<strong>{{ i.date|date }}</strong>&ensp;{% endif %}\
{% if i.status %}<strong>{{ i.status }}</strong>&ensp;{% endif %}\
{% if i.rating %}★ {{ i.rating }}&ensp;{% endif %}{% if i.runtime_minutes %}{{ i.runtime_minutes }} min&ensp;{% endif %}\
{% if i.network %}{{ i.network }}&ensp;{% endif %}{% if i.quality %}{{ i.quality }}&ensp;{% endif %}\
{% if i.genres %}{{ i.genres|join(', ') }}{% endif %}</div>\n{% endif %}\n";

fn modern_html() -> String {
    format!(
        "{INTRO}{{% for s in newsletter.sections %}}\n{SECTION_HEAD}\
<table width=\"100%\" cellpadding=\"0\" cellspacing=\"0\" border=\"0\" style=\"width:100%;\"><tr>\n\
{{% for i in s.items %}}\n\
<td class=\"nw-col\" width=\"50%\" valign=\"top\" style=\"width:50%;padding:0 4px 10px 4px;\">\n\
<table class=\"nw-panel\" width=\"100%\" cellpadding=\"0\" cellspacing=\"0\" border=\"0\" style=\"width:100%;background-color:#f8fafc;\
border-radius:12px;border-top:3px solid {{{{ s.color }}}};\"><tr><td style=\"padding:12px;\">\n\
{{% if i.poster_url %}}\n<img src=\"{{{{ i.poster_url }}}}\" alt=\"{{{{ i.title }}}}\" width=\"240\" style=\"display:block;width:100%;\
max-width:240px;height:auto;border-radius:8px;margin:0 0 10px 0;\">\n{{% endif %}}\n\
<div style=\"font-size:15px;font-weight:700;line-height:1.35;\">{TITLE}</div>\n{SUBTITLE}{META}\
{{% if i.overview %}}\n<p style=\"margin:8px 0 0 0;font-size:13px;line-height:1.5;\">{{{{ i.overview|truncate(220) }}}}</p>\n{{% endif %}}\n\
</td></tr></table>\n</td>\n\
{{% if loop.index % 2 == 0 and not loop.last %}}\n</tr><tr>\n{{% endif %}}\n\
{{% if loop.last and loop.index % 2 == 1 %}}\n<td class=\"nw-col\" width=\"50%\" style=\"width:50%;\">&nbsp;</td>\n{{% endif %}}\n\
{{% endfor %}}\n</tr></table>\n{MORE}{{% endfor %}}\n"
    )
}

fn compact_html() -> String {
    format!(
        "{INTRO}{{% for s in newsletter.sections %}}\n{SECTION_HEAD}\
<table width=\"100%\" cellpadding=\"0\" cellspacing=\"0\" border=\"0\" style=\"width:100%;font-size:14px;\">\n\
{{% for i in s.items %}}\n<tr><td class=\"nw-border\" valign=\"top\" style=\"padding:8px 0;border-bottom:1px solid #e2e8f0;\">\
<strong>{TITLE}</strong>{{% if i.subtitle %}} <span class=\"nw-muted\" style=\"color:#64748b;\">— {{{{ i.subtitle }}}}</span>{{% endif %}}\
{{% if i.quality %}} <span class=\"nw-muted\" style=\"font-size:12px;color:#64748b;\">· {{{{ i.quality }}}}</span>{{% endif %}}\
{{% if i.status %}} <span class=\"nw-muted\" style=\"font-size:12px;color:#64748b;\">· {{{{ i.status }}}}</span>{{% endif %}}</td>\n\
<td class=\"nw-muted nw-border\" align=\"right\" valign=\"top\" style=\"padding:8px 0 8px 12px;border-bottom:1px solid #e2e8f0;\
font-size:12px;color:#64748b;white-space:nowrap;\">{{% if i.date %}}{{{{ i.date|date }}}}{{% endif %}}</td></tr>\n\
{{% endfor %}}\n</table>\n{MORE}{{% endfor %}}\n"
    )
}

fn magazine_html() -> String {
    format!(
        "{INTRO}{{% for s in newsletter.sections %}}\n{SECTION_HEAD}\
{{% for i in s.items %}}\n{{% if loop.first %}}\n\
<table class=\"nw-panel\" width=\"100%\" cellpadding=\"0\" cellspacing=\"0\" border=\"0\" style=\"width:100%;background-color:#f8fafc;\
border-radius:12px;border-left:4px solid {{{{ s.color }}}};\"><tr>\n\
{{% if i.poster_url %}}\n<td class=\"nw-col\" width=\"180\" valign=\"top\" style=\"width:180px;padding:16px 0 16px 16px;\">\
<img src=\"{{{{ i.poster_url }}}}\" alt=\"{{{{ i.title }}}}\" width=\"180\" style=\"display:block;width:180px;max-width:100%;height:auto;\
border-radius:8px;\"></td>\n{{% endif %}}\n\
<td class=\"nw-col\" valign=\"top\" style=\"padding:16px 18px;\">\
<div class=\"nw-muted\" style=\"font-size:11px;font-weight:700;letter-spacing:0.08em;text-transform:uppercase;color:#64748b;\">Featured</div>\n\
<div style=\"margin:4px 0 0 0;font-size:20px;font-weight:700;line-height:1.3;\">{TITLE}</div>\n{SUBTITLE}{META}\
{{% if i.overview %}}\n<p style=\"margin:10px 0 0 0;font-size:14px;line-height:1.55;\">{{{{ i.overview|truncate(400) }}}}</p>\n{{% endif %}}\n\
</td></tr></table>\n\
{{% else %}}\n\
<table width=\"100%\" cellpadding=\"0\" cellspacing=\"0\" border=\"0\" style=\"width:100%;\"><tr>\n\
{{% if i.poster_url %}}\n<td width=\"56\" valign=\"top\" style=\"width:56px;padding:12px 12px 12px 0;\"><img src=\"{{{{ i.poster_url }}}}\" \
alt=\"\" width=\"56\" style=\"display:block;width:56px;height:auto;border-radius:6px;\"></td>\n{{% endif %}}\n\
<td class=\"nw-border\" valign=\"top\" style=\"padding:12px 0;border-bottom:1px solid #e2e8f0;\">\
<div style=\"font-size:15px;font-weight:700;\">{TITLE}</div>\n{SUBTITLE}{META}\
{{% if i.overview %}}\n<p style=\"margin:6px 0 0 0;font-size:13px;line-height:1.5;\">{{{{ i.overview|truncate(140) }}}}</p>\n{{% endif %}}\n\
</td></tr></table>\n{{% endif %}}\n{{% endfor %}}\n{MORE}{{% endfor %}}\n"
    )
}

fn plain_html() -> String {
    format!(
        "{INTRO}{{% for s in newsletter.sections %}}\n\
<h2 style=\"margin:24px 0 8px 0;padding:0 0 4px 0;font-size:17px;border-bottom:2px solid {{{{ s.color }}}};\">{{{{ s.label }}}} \
<span class=\"nw-muted\" style=\"font-size:13px;font-weight:400;color:#64748b;\">· {{{{ s.app_name }}}}\
{{% if s.source_name %}} ({{{{ s.source_name }}}}){{% endif %}}</span></h2>\n\
<ul style=\"margin:0;padding:0 0 0 20px;\">\n{{% for i in s.items %}}\n<li style=\"margin:0 0 8px 0;\"><strong>{TITLE}</strong>\
{{% if i.subtitle %}} — {{{{ i.subtitle }}}}{{% endif %}}\
{{% if s.dated and i.date %}} · {{{{ i.date|date }}}}{{% endif %}}{{% if i.status %}} · {{{{ i.status }}}}{{% endif %}}\
{{% if i.overview %}}<br><span class=\"nw-muted\" style=\"font-size:13px;color:#64748b;\">{{{{ i.overview|truncate(160) }}}}</span>{{% endif %}}\
</li>\n{{% endfor %}}\n</ul>\n{MORE}{{% endfor %}}\n"
    )
}

// `trim_blocks` drops the first newline after a block tag, so "\n\n" after a
// tag yields exactly one newline and "\n" yields none.
const TEXT: &str = "{{ newsletter.title|default(brand ~ ' newsletter', true) }}\n\
{% if newsletter.period_label %}{{ newsletter.period_label }}\n{% endif %}\
{% if newsletter.intro %}\n\n{{ newsletter.intro }}\n{% endif %}\
{% for s in newsletter.sections %}\n\n\
== {{ s.label }} · {{ s.app_name }}{% if s.source_name %} ({{ s.source_name }}){% endif %} ==\n\
{% for i in s.items %}\
- {{ i.title }}{% if i.year %} ({{ i.year }}){% endif %}{% if i.subtitle %} — {{ i.subtitle }}{% endif %}\
{% if s.dated and i.date %} · {{ i.date|date }}{% endif %}{% if i.status %} · {{ i.status }}{% endif %}\n\n\
{% if i.overview %}  {{ i.overview|truncate(200) }}\n{% endif %}\
{% if i.link %}  {{ i.link }}\n{% endif %}\
{% endfor %}\
{% if s.more %}  …and {{ s.more }} more\n{% endif %}\
{% endfor %}\
{% if not newsletter.sections %}\n\nNothing new this time.\n{% endif %}\
{% if newsletter.footer or newsletter.unsubscribe_url %}\n\n{% endif %}\
{% if newsletter.footer %}{{ newsletter.footer }}\n{% endif %}\
{% if newsletter.unsubscribe_url %}Unsubscribe: {{ newsletter.unsubscribe_url }}\n{% endif %}";

const MARKDOWN: &str = "**{{ newsletter.title|default(brand ~ ' newsletter', true) }}**\n\
{% if newsletter.period_label %}_{{ newsletter.period_label }}_\n{% endif %}\
{% if newsletter.intro %}\n\n{{ newsletter.intro }}\n{% endif %}\
{% for s in newsletter.sections %}\n\n\
**{{ s.label }}** · {{ s.app_name }}{% if s.source_name %} ({{ s.source_name }}){% endif %}\n\n\
{% for i in s.items %}\
- {% if i.link %}[{{ i.title }}]({{ i.link }}){% else %}**{{ i.title }}**{% endif %}{% if i.year %} ({{ i.year }}){% endif %}\
{% if i.subtitle %} — {{ i.subtitle }}{% endif %}{% if s.dated and i.date %} · {{ i.date|date }}{% endif %}{% if i.status %} · {{ i.status }}{% endif %}\n\n\
{% if i.overview %}  {{ i.overview|truncate(160) }}\n{% endif %}\
{% endfor %}\
{% if s.more %}- _…and {{ s.more }} more_\n{% endif %}\
{% endfor %}\
{% if not newsletter.sections %}\n\n_Nothing new this time._\n{% endif %}\
{% if newsletter.footer %}\n\n_{{ newsletter.footer }}_\n{% endif %}";

pub(crate) fn builtins() -> Vec<BuiltinTemplate> {
    let mk = |key: &str, name: &str, html: String| BuiltinTemplate {
        key: format!("newsletter.{key}"),
        name: name.to_owned(),
        app: None,
        kinds: Vec::new(),
        set: TemplateSet {
            subject: SUBJECT.to_owned(),
            text: TEXT.to_owned(),
            markdown: Some(MARKDOWN.to_owned()),
            html: Some(html),
        },
    };
    vec![
        mk("modern", "Modern: poster cards in a two-column grid", modern_html()),
        mk("compact", "Compact: dense list without posters", compact_html()),
        mk("magazine", "Magazine: large featured item and a list", magazine_html()),
        mk("plain", "Plain: text-first", plain_html()),
    ]
}

// ---- sample --------------------------------------------------------------------

struct S {
    title: &'static str,
    subtitle: Option<&'static str>,
    year: Option<i32>,
    overview: &'static str,
    genres: &'static [&'static str],
    rating: Option<f32>,
    runtime: Option<u32>,
    network: Option<&'static str>,
    quality: Option<&'static str>,
    poster: &'static str,
    link: &'static str,
    days_ago: i64,
    status: Option<&'static str>,
}

const fn s(title: &'static str, year: i32, overview: &'static str, poster: &'static str, link: &'static str) -> S {
    S {
        title,
        subtitle: None,
        year: Some(year),
        overview,
        genres: &[],
        rating: None,
        runtime: None,
        network: None,
        quality: None,
        poster,
        link,
        days_ago: 1,
        status: None,
    }
}

fn item(x: &S, now: chrono::DateTime<Utc>) -> NewsletterItem {
    NewsletterItem {
        title: x.title.into(),
        subtitle: x.subtitle.map(Into::into),
        year: x.year,
        overview: (!x.overview.is_empty()).then(|| x.overview.into()),
        genres: x.genres.iter().map(|g| (*g).to_owned()).collect(),
        rating: x.rating,
        runtime_minutes: x.runtime,
        network: x.network.map(Into::into),
        quality: x.quality.map(Into::into),
        poster_url: (!x.poster.is_empty()).then(|| x.poster.into()),
        link: (!x.link.is_empty()).then(|| x.link.into()),
        date: Some(now - Duration::days(x.days_ago)),
        count: None,
        status: x.status.map(Into::into),
    }
}

fn view(app: AppKind, section: NewsletterSection, items: Vec<NewsletterItem>, total: u32) -> NewsletterSectionView {
    let b = brand::of(app);
    let shown = u32::try_from(items.len()).unwrap_or(u32::MAX);
    NewsletterSectionView {
        app: Some(app),
        app_name: app.display_name().into(),
        source_name: "Home server".into(),
        section: section.slug(),
        label: section.label().into(),
        color: b.color.into(),
        icon_url: b.icon_url.into(),
        items,
        total,
        more: total.saturating_sub(shown),
    }
}

pub(crate) fn sample() -> NewsletterContext {
    let now = Utc.with_ymd_and_hms(2025, 3, 9, 18, 0, 0).single().unwrap_or_else(Utc::now);
    let episodes = [
        S {
            subtitle: Some("S02E08 · Sweet Vitriol"),
            genres: &["Drama", "Mystery", "Sci-Fi"],
            rating: Some(8.7),
            runtime: Some(52),
            network: Some("Apple TV+"),
            quality: Some("WEBDL-1080p"),
            ..s(
                "Severance",
                2022,
                "Mark leads a team of office workers whose memories have been surgically divided between their work and personal lives.",
                "https://artworks.thetvdb.com/banners/v4/series/371980/posters/sample.jpg",
                "https://www.thetvdb.com/series/severance",
            )
        },
        S {
            subtitle: Some("S01E07 · Abyss of Fire"),
            genres: &["Drama", "History"],
            rating: Some(8.6),
            runtime: Some(58),
            network: Some("FX"),
            quality: Some("WEBDL-2160p"),
            days_ago: 3,
            ..s(
                "Shōgun",
                2024,
                "When a mysterious European ship is found marooned in a nearby fishing village, Lord Yoshii Toranaga discovers secrets that could tip the scales of power.",
                "https://image.tmdb.org/t/p/w342/sample-shogun.jpg",
                "https://www.themoviedb.org/tv/126308",
            )
        },
        S {
            subtitle: Some("S03E01 · Tomorrow"),
            genres: &["Comedy", "Drama"],
            network: Some("FX"),
            quality: Some("WEBDL-1080p"),
            days_ago: 5,
            ..s(
                "The Bear",
                2022,
                "A young chef from the fine-dining world returns to Chicago to run his family's sandwich shop.",
                "https://image.tmdb.org/t/p/w342/sample-bear.jpg",
                "https://www.themoviedb.org/tv/136315",
            )
        },
    ];
    let movies = [
        S {
            genres: &["Science Fiction", "Adventure"],
            rating: Some(8.2),
            runtime: Some(167),
            quality: Some("Bluray-2160p"),
            ..s(
                "Dune: Part Two",
                2024,
                "Follow the mythic journey of Paul Atreides as he unites with Chani and the Fremen while on a path of revenge against the conspirators who destroyed his family.",
                "https://image.tmdb.org/t/p/w342/sample-dune.jpg",
                "https://www.themoviedb.org/movie/693134",
            )
        },
        S {
            genres: &["Action", "Science Fiction"],
            rating: Some(7.6),
            runtime: Some(148),
            quality: Some("WEBDL-2160p"),
            days_ago: 4,
            ..s(
                "Furiosa: A Mad Max Saga",
                2024,
                "As the world fell, young Furiosa is snatched from the Green Place of Many Mothers and falls into the hands of a great Biker Horde.",
                "https://image.tmdb.org/t/p/w342/sample-furiosa.jpg",
                "https://www.themoviedb.org/movie/786892",
            )
        },
    ];
    let albums = [S {
        subtitle: Some("Album · 15 tracks"),
        genres: &["Pop", "Electronic"],
        quality: Some("FLAC"),
        days_ago: 2,
        ..s(
            "Charli xcx – Brat",
            2024,
            "",
            "https://coverartarchive.org/release-group/sample-brat/front-250.jpg",
            "https://musicbrainz.org/release-group/sample-brat",
        )
    }];
    let audiobooks = [
        S {
            subtitle: Some("Brandon Sanderson · narrated by Michael Kramer & Kate Reading"),
            genres: &["Fantasy"],
            runtime: Some(2734),
            ..s(
                "The Way of Kings",
                2010,
                "Roshar is a world of stone and storms. Uncanny tempests of incredible power sweep across the rocky terrain so frequently that they have shaped ecology and civilization alike.",
                "https://covers.openlibrary.org/b/isbn/9780765326355-M.jpg",
                "https://openlibrary.org/isbn/9780765326355",
            )
        },
        S {
            subtitle: Some("Andy Weir · narrated by Ray Porter"),
            genres: &["Science Fiction"],
            runtime: Some(970),
            days_ago: 6,
            ..s(
                "Project Hail Mary",
                2021,
                "Ryland Grace is the sole survivor on a desperate, last-chance mission—and if he fails, humanity and the earth itself will perish.",
                "https://covers.openlibrary.org/b/isbn/9780593135204-M.jpg",
                "https://openlibrary.org/isbn/9780593135204",
            )
        },
    ];
    let books = [S {
        subtitle: Some("Susanna Clarke · EPUB"),
        genres: &["Fantasy"],
        days_ago: 2,
        ..s(
            "Piranesi",
            2020,
            "Piranesi has always lived in the House. In the House there are endless corridors and halls lined with thousands upon thousands of statues.",
            "https://covers.openlibrary.org/b/isbn/9781635575637-M.jpg",
            "https://openlibrary.org/isbn/9781635575637",
        )
    }];
    let coming = [S {
        subtitle: Some("S02E09 · Cold Harbor"),
        network: Some("Apple TV+"),
        days_ago: -5,
        ..s("Severance", 2022, "", "https://artworks.thetvdb.com/banners/v4/series/371980/posters/sample.jpg", "")
    }];
    let games = [S {
        subtitle: Some("PC, Nintendo Switch · Action, Platform"),
        genres: &["Action", "Platform"],
        status: Some("Owned"),
        days_ago: 2,
        ..s("Hollow Knight: Silksong", 2025, "", "https://images.igdb.com/igdb/image/upload/t_cover_big/sample.jpg", "")
    }];
    let released = [S {
        subtitle: Some("PC, PlayStation 5 · Role-playing (RPG)"),
        genres: &["Role-playing (RPG)"],
        status: Some("Wanted"),
        days_ago: 3,
        ..s(
            "Clair Obscur: Expedition 33",
            2025,
            "",
            "https://images.igdb.com/igdb/image/upload/t_cover_big/sample-e33.jpg",
            "",
        )
    }];
    let to = |v: &[S]| v.iter().map(|x| item(x, now)).collect::<Vec<_>>();
    let sections = vec![
        view(AppKind::Sonarr, NewsletterSection::NewEpisodes, to(&episodes), 7),
        view(AppKind::Radarr, NewsletterSection::NewMovies, to(&movies), 2),
        view(AppKind::Lidarr, NewsletterSection::NewAlbums, to(&albums), 1),
        view(AppKind::Audiobookshelf, NewsletterSection::NewAudiobooks, to(&audiobooks), 2),
        view(AppKind::BookOrbit, NewsletterSection::NewBooks, to(&books), 1),
        view(AppKind::Questarr, NewsletterSection::NewGames, to(&games), 1),
        view(AppKind::Questarr, NewsletterSection::GamesReleased, to(&released), 1),
        view(AppKind::Sonarr, NewsletterSection::ComingSoon, to(&coming), 1),
    ];
    let total_items =
        sections.iter().filter(|s| s.section != NewsletterSection::ComingSoon.slug()).map(|s| s.total).sum();
    NewsletterContext {
        title: "What's new on the server".into(),
        intro: "Here's everything that arrived this week. Grab some popcorn!".into(),
        period_label: "Week of 3 – 9 March 2025".into(),
        sections,
        total_items,
        footer: "You receive this because you're on the family media list.".into(),
        details: NewsletterDetail::ALL.into_iter().map(NewsletterDetail::slug).collect(),
        unsubscribe_url: Some("https://notify.example.com/unsubscribe/sample".into()),
    }
}
