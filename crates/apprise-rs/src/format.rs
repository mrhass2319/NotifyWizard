//! Body format conversion (text ⇄ markdown ⇄ html), escaping and truncation.

use std::collections::HashSet;

use crate::{BodyFormat, Message};

/// Escape text for inclusion in HTML/XML.
pub fn escape_html(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(c),
        }
    }
    out
}

/// Plain text → HTML (escaped, newlines become `<br/>`).
pub fn text_to_html(text: &str) -> String {
    escape_html(text).replace("\r\n", "\n").replace('\n', "<br/>")
}

/// Markdown → HTML (CommonMark + tables/strikethrough). Raw HTML is passed
/// through; callers must sanitize before sending to HTML-rendering services.
pub fn markdown_to_html(md: &str) -> String {
    use pulldown_cmark::{html, Options, Parser};
    let mut opts = Options::empty();
    opts.insert(Options::ENABLE_TABLES);
    opts.insert(Options::ENABLE_STRIKETHROUGH);
    let mut out = String::with_capacity(md.len() * 3 / 2);
    html::push_html(&mut out, Parser::new_ext(md, opts));
    out.trim_end().to_string()
}

const BLOCK_TAGS: &[&str] = &[
    "p",
    "div",
    "li",
    "tr",
    "h1",
    "h2",
    "h3",
    "h4",
    "h5",
    "h6",
    "blockquote",
    "pre",
    "ul",
    "ol",
    "table",
    "section",
    "article",
    "header",
    "footer",
];

/// Insert newlines where block-level tags (not in `keep`) end, so stripping
/// tags preserves line structure.
fn block_newlines(html: &str, keep: &HashSet<&str>) -> String {
    let mut out = String::with_capacity(html.len() + 16);
    let mut rest = html;
    while let Some(idx) = rest.find('<') {
        out.push_str(&rest[..idx]);
        let tag_src = &rest[idx + 1..];
        let closing = tag_src.starts_with('/');
        let name: String = tag_src
            .trim_start_matches('/')
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric())
            .collect::<String>()
            .to_ascii_lowercase();
        if !keep.contains(name.as_str()) && ((name == "br") || (closing && BLOCK_TAGS.contains(&name.as_str()))) {
            out.push('\n');
        }
        out.push('<');
        rest = tag_src;
    }
    out.push_str(rest);
    out
}

fn unescape_entities(s: &str) -> String {
    s.replace("&nbsp;", " ")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&#39;", "'")
        .replace("&#x27;", "'")
        .replace("&amp;", "&")
}

fn collapse_blank_lines(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut blank_run = 0;
    for line in s.lines() {
        let line = line.trim_end();
        if line.is_empty() {
            blank_run += 1;
            if blank_run > 1 {
                continue;
            }
        } else {
            blank_run = 0;
        }
        out.push_str(line);
        out.push('\n');
    }
    out.trim().to_string()
}

/// HTML → plain text: strips all tags (dropping script/style content) and
/// decodes entities.
pub fn html_to_text(html: &str) -> String {
    let pre = block_newlines(html, &HashSet::new());
    let cleaned = ammonia::Builder::default().tags(HashSet::new()).clean(&pre).to_string();
    collapse_blank_lines(&unescape_entities(&cleaned))
}

/// Sanitize HTML with ammonia's safe defaults.
pub fn sanitize_html(html: &str) -> String {
    ammonia::Builder::default().link_rel(Some("noopener noreferrer")).clean(html).to_string()
}

/// HTML and plain-text parts for an email. Trusted HTML documents (see
/// [`crate::Message::trusted_html`]) are kept verbatim so layout and inline
/// CSS survive; everything else goes through [`sanitize_html`].
pub(crate) fn email_parts(msg: &crate::Message) -> (String, String) {
    if msg.trusted_html && msg.format == BodyFormat::Html {
        let text = msg.alt_text.clone().unwrap_or_else(|| html_to_text(&msg.body));
        return (msg.body.clone(), text);
    }
    let html = sanitize_html(&convert(&msg.body, msg.format, BodyFormat::Html));
    let text = msg.alt_text.clone().unwrap_or_else(|| convert(&msg.body, msg.format, BodyFormat::Text));
    (html, text)
}

/// Restrict HTML to a small tag set (e.g. Telegram/Pushover), converting block
/// tags into newlines.
pub fn restrict_html(html: &str, allowed: &[&'static str]) -> String {
    let keep: HashSet<&str> = allowed.iter().copied().collect();
    let pre = block_newlines(html, &keep);
    let mut attrs = std::collections::HashMap::new();
    if keep.contains("a") {
        attrs.insert("a", ["href"].into_iter().collect::<HashSet<_>>());
    }
    let cleaned = ammonia::Builder::default()
        .tags(keep)
        .tag_attributes(attrs)
        .generic_attributes(HashSet::new())
        .link_rel(None)
        .clean(&pre)
        .to_string();
    collapse_blank_lines(&cleaned.replace("&nbsp;", " "))
}

/// Convert `body` from one format to another.
pub fn convert(body: &str, from: BodyFormat, to: BodyFormat) -> String {
    match (from, to) {
        (a, b) if a == b => body.to_string(),
        (BodyFormat::Text, BodyFormat::Markdown) => body.to_string(),
        (BodyFormat::Text, BodyFormat::Html) => text_to_html(body),
        (BodyFormat::Markdown, BodyFormat::Html) => markdown_to_html(body),
        (BodyFormat::Markdown, BodyFormat::Text) => html_to_text(&markdown_to_html(body)),
        (BodyFormat::Html, _) => html_to_text(body),
        _ => body.to_string(),
    }
}

/// Truncate to at most `max_chars` characters on a char boundary, appending
/// `…` when truncated.
pub fn truncate(s: &str, max_chars: usize) -> String {
    if s.chars().count() <= max_chars {
        return s.to_string();
    }
    if max_chars == 0 {
        return String::new();
    }
    let mut out: String = s.chars().take(max_chars - 1).collect();
    out.push('…');
    out
}

/// Body converted to `to`, optionally truncated.
pub(crate) fn body_as(msg: &Message, to: BodyFormat, max: Option<usize>) -> String {
    let b = convert(&msg.body, msg.format, to);
    match max {
        Some(m) => truncate(&b, m),
        None => b,
    }
}

/// Title as plain text (titles are never rendered as markup).
pub(crate) fn title_text(msg: &Message) -> String {
    match msg.format {
        BodyFormat::Html => html_to_text(&msg.title),
        _ => msg.title.trim().to_string(),
    }
}

/// Merge title into body for services without a title field (Apprise
/// `title_maxlen = 0` behaviour).
pub(crate) fn merged(msg: &Message, to: BodyFormat, max: Option<usize>) -> String {
    let title = title_text(msg);
    let body = convert(&msg.body, msg.format, to);
    let out = if title.is_empty() {
        body
    } else {
        match to {
            BodyFormat::Text => format!("{title}\r\n{body}"),
            BodyFormat::Markdown => format!("**{title}**\r\n{body}"),
            BodyFormat::Html => format!("<b>{}</b><br/>{body}", escape_html(&title)),
        }
    };
    match max {
        Some(m) => truncate(&out, m),
        None => out,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn markdown_html_text_roundtrip() {
        let html = markdown_to_html("# Hi\n\n**bold** <script>x</script>");
        assert!(html.contains("<h1>Hi</h1>"));
        assert!(html.contains("<strong>bold</strong>"));
        let text = html_to_text("<p>a &amp; b</p><script>alert(1)</script><p>c<br>d</p>");
        assert_eq!(text, "a & b\nc\nd");
        assert_eq!(convert("x < y", BodyFormat::Text, BodyFormat::Html), "x &lt; y");
        assert_eq!(convert("**a**", BodyFormat::Markdown, BodyFormat::Text), "a");
    }

    #[test]
    fn restrict_keeps_only_allowed() {
        let out = restrict_html(
            "<h1>T</h1><p><b>x</b> <a href=\"https://e.x\" onclick=\"y\">l</a><img src=x></p>",
            &["b", "a"],
        );
        assert_eq!(out, "T\n<b>x</b> <a href=\"https://e.x\">l</a>");
    }

    #[test]
    fn truncates_on_char_boundary() {
        assert_eq!(truncate("héllo wörld", 5), "héll…");
        assert_eq!(truncate("🎉🎉🎉", 2), "🎉…");
        assert_eq!(truncate("abc", 3), "abc");
        assert_eq!(truncate("abc", 0), "");
    }

    #[test]
    fn email_parts_keep_trusted_documents_and_sanitize_the_rest() {
        let doc = "<!doctype html><html><head><style>.x{color:red}</style></head>\
                   <body><table width=\"600\" style=\"background-color:#111\"><tr><td>Hi</td></tr></table></body></html>";
        let trusted = crate::Message {
            body: doc.into(),
            format: BodyFormat::Html,
            trusted_html: true,
            alt_text: Some("Hi (text)".into()),
            ..Default::default()
        };
        assert_eq!(email_parts(&trusted), (doc.to_string(), "Hi (text)".to_string()));

        // Same body without the flag: strict sanitizer strips layout and CSS.
        let untrusted = crate::Message { trusted_html: false, alt_text: None, ..trusted.clone() };
        let (html, text) = email_parts(&untrusted);
        assert!(!html.contains("<style") && !html.contains("style=") && !html.contains("width="), "{html}");
        assert!(html.contains("Hi") && text.contains("Hi"));

        // The flag only applies to HTML bodies.
        let md = crate::Message { body: "<script>x</script>**b**".into(), format: BodyFormat::Markdown, ..trusted };
        assert!(!email_parts(&md).0.contains("<script"));
    }
}
