//! HTML sanitization (ammonia) with a CSS property allowlist for `style`.

use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
use std::sync::LazyLock;

const BASE_TAGS: &[&str] = &[
    "a",
    "abbr",
    "b",
    "blockquote",
    "br",
    "caption",
    "code",
    "col",
    "colgroup",
    "dd",
    "del",
    "div",
    "dl",
    "dt",
    "em",
    "h1",
    "h2",
    "h3",
    "h4",
    "h5",
    "h6",
    "hr",
    "i",
    "ins",
    "kbd",
    "li",
    "mark",
    "ol",
    "p",
    "pre",
    "q",
    "s",
    "small",
    "span",
    "strike",
    "strong",
    "sub",
    "sup",
    "table",
    "tbody",
    "td",
    "tfoot",
    "th",
    "thead",
    "tr",
    "u",
    "ul",
];

/// Elements removed together with their content.
const CLEAN_CONTENT_TAGS: &[&str] = &[
    "script", "style", "iframe", "frame", "frameset", "object", "embed", "applet", "svg", "math", "noscript",
    "template", "textarea", "select", "button", "title",
];

const GENERIC_ATTRS: &[&str] = &["style", "class", "title", "align", "lang", "dir"];

/// Class names user templates may use. They only select rules from the
/// trusted email layout's `<style>` block (dark mode / mobile stacking).
pub(crate) const CLASSES: &[&str] = &["nw-muted", "nw-panel", "nw-border", "nw-col", "nw-keep", "nw-btn", "nw-hide-sm"];

const EXACT_CSS_PROPS: &[&str] = &[
    "color",
    "background-color",
    "text-align",
    "text-decoration",
    "width",
    "max-width",
    "height",
    "line-height",
    "display",
    "vertical-align",
    "border-radius",
    "border-collapse",
    "white-space",
    "word-break",
    "overflow-wrap",
    "letter-spacing",
    "text-transform",
    "min-width",
    "max-height",
];

const FORBIDDEN_CSS: &[&str] = &["url(", "expression", "javascript:", "vbscript:", "@import", "\\", "<", "/*", "image"];

fn css_prop_allowed(p: &str) -> bool {
    if !p.bytes().all(|b| b.is_ascii_lowercase() || b == b'-') {
        return false;
    }
    EXACT_CSS_PROPS.contains(&p)
        || p == "font"
        || p.starts_with("font-")
        || p == "padding"
        || p.starts_with("padding-")
        || p == "margin"
        || p.starts_with("margin-")
        || ((p == "border" || p.starts_with("border-")) && !p.starts_with("border-image"))
}

/// Keep only allowlisted class names.
pub(crate) fn filter_class(value: &str) -> Option<String> {
    let kept: Vec<&str> = value.split_ascii_whitespace().filter(|c| CLASSES.contains(c)).take(8).collect();
    (!kept.is_empty()).then(|| kept.join(" "))
}

/// Keep only allowlisted CSS declarations with safe values.
pub(crate) fn filter_style(value: &str) -> Option<String> {
    let mut kept = Vec::new();
    for decl in value.split(';') {
        let Some((prop, val)) = decl.split_once(':') else { continue };
        let prop = prop.trim().to_ascii_lowercase();
        let val = val.trim();
        if val.is_empty() || !css_prop_allowed(&prop) {
            continue;
        }
        let lower = val.to_ascii_lowercase();
        if FORBIDDEN_CSS.iter().any(|f| lower.contains(f))
            || val.chars().any(|c| c.is_control() || matches!(c, '{' | '}' | '>'))
        {
            continue;
        }
        kept.push(format!("{prop}:{val}"));
    }
    (!kept.is_empty()).then(|| kept.join(";"))
}

fn builder(allow_remote_images: bool) -> ammonia::Builder<'static> {
    let mut tags: HashSet<&'static str> = BASE_TAGS.iter().copied().collect();
    let mut tag_attrs: HashMap<&'static str, HashSet<&'static str>> = HashMap::new();
    tag_attrs.insert("a", ["href", "title"].into_iter().collect());
    tag_attrs.insert("table", ["width", "cellpadding", "cellspacing", "border"].into_iter().collect());
    tag_attrs.insert("td", ["width", "height", "colspan", "rowspan", "valign"].into_iter().collect());
    tag_attrs.insert("th", ["width", "height", "colspan", "rowspan", "valign", "scope"].into_iter().collect());
    tag_attrs.insert("col", ["span", "width"].into_iter().collect());
    tag_attrs.insert("ol", ["start"].into_iter().collect());
    if allow_remote_images {
        tags.insert("img");
        tag_attrs.insert("img", ["src", "alt", "width", "height"].into_iter().collect());
    }

    let mut b = ammonia::Builder::empty();
    b.tags(tags)
        .clean_content_tags(CLEAN_CONTENT_TAGS.iter().copied().collect())
        .generic_attributes(GENERIC_ATTRS.iter().copied().collect())
        .generic_attribute_prefixes(HashSet::new())
        .tag_attributes(tag_attrs)
        .url_schemes(["http", "https", "mailto"].into_iter().collect())
        .url_relative(ammonia::UrlRelative::Deny)
        .link_rel(Some("noopener noreferrer"))
        .strip_comments(true)
        .id_prefix(None)
        .attribute_filter(move |element, attribute, value| match (element, attribute) {
            (_, "style") => filter_style(value).map(Cow::Owned),
            (_, "class") => filter_class(value).map(Cow::Owned),
            ("img", "src") => {
                let ok = allow_remote_images
                    && value.trim_start().get(..8).is_some_and(|p| p.eq_ignore_ascii_case("https://"));
                ok.then_some(Cow::Borrowed(value))
            }
            _ => Some(Cow::Borrowed(value)),
        });
    b
}

static WITH_IMAGES: LazyLock<ammonia::Builder<'static>> = LazyLock::new(|| builder(true));
static WITHOUT_IMAGES: LazyLock<ammonia::Builder<'static>> = LazyLock::new(|| builder(false));

pub(crate) fn sanitize(html: &str, allow_remote_images: bool) -> String {
    let b = if allow_remote_images { &*WITH_IMAGES } else { &*WITHOUT_IMAGES };
    b.clean(html).to_string()
}
