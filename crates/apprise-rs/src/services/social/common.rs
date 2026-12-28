//! Helpers shared by the social batch.

use std::sync::Mutex;
use std::time::{Duration, Instant};

use secrecy::SecretString;

use super::super::*;
use crate::transport::{HttpRequest, HttpResponse};
use crate::url::AppriseUrl;
use crate::{Outcome, Transport};

/// Apprise `is_phone_no`: digits plus `+()-.` separators, 10-14 digits.
pub(super) fn phone(s: &str) -> Option<String> {
    if s.is_empty() || !s.chars().all(|c| c.is_ascii_digit() || matches!(c, '+' | '(' | ')' | '-' | '.')) {
        return None;
    }
    let digits: String = s.chars().filter(char::is_ascii_digit).collect();
    (10..=14).contains(&digits.len()).then_some(digits)
}

/// Case-insensitive ASCII prefix test (never panics on char boundaries).
pub(super) fn starts_ci(s: &str, prefix: &str) -> bool {
    s.get(..prefix.len()).is_some_and(|p| p.eq_ignore_ascii_case(prefix))
}

/// Conservative e-mail address check.
pub(super) fn is_email(s: &str) -> bool {
    let Some((local, domain)) = s.split_once('@') else { return false };
    !local.is_empty()
        && local.len() <= 64
        && local.chars().all(|c| c.is_ascii_alphanumeric() || "!#$%&'*+-/=?^_`{|}~.".contains(c))
        && domain.contains('.')
        && crate::url::validate_hostname(domain).is_ok()
}

/// Apprise `parse_choice`: first option starting with the (lowercase) value.
pub(super) fn choice(v: &str, opts: &[&'static str]) -> Option<&'static str> {
    let v = v.trim().to_ascii_lowercase();
    if v.is_empty() {
        return None;
    }
    opts.iter().copied().find(|o| o.starts_with(&v))
}

/// Validate an opaque secret (no whitespace/control/URL-structure chars).
pub(super) fn opaque(v: Option<&str>, field: &'static str, max: usize) -> Result<String, ParseError> {
    token(v, field, 1..=max, token_char)
}

/// Collect targets from the path plus `to=` aliases.
pub(super) fn targets(u: &AppriseUrl, path: &[String]) -> Vec<String> {
    path.iter().cloned().chain(u.get_list("to")).collect()
}

const FORBIDDEN_HEADERS: &[&str] = &[
    "host",
    "content-length",
    "transfer-encoding",
    "connection",
    "upgrade",
    "te",
    "trailer",
    "keep-alive",
    "proxy-authorization",
    "proxy-connection",
    "expect",
];

/// Validate `+Header=value` URL overrides.
pub(super) fn custom_headers(u: &AppriseUrl) -> Result<Vec<(String, SecretString)>, ParseError> {
    let mut out = Vec::new();
    for (k, v) in &u.headers {
        let name_ok = !k.is_empty()
            && k.len() <= 128
            && k.chars().all(|c| c.is_ascii_alphanumeric() || "!#$%&'*+-.^_`|~".contains(c));
        if !name_ok || FORBIDDEN_HEADERS.contains(&k.to_ascii_lowercase().as_str()) {
            return Err(invalid("header", format!("header `{k}` is not allowed")));
        }
        if v.len() > 4096 || v.chars().any(char::is_control) {
            return Err(invalid("header", format!("invalid value for header `{k}`")));
        }
        out.push((k.clone(), secret(v.clone())));
    }
    Ok(out)
}

/// Execute and accept only if `check` approves a successful response body.
pub(super) async fn send_checked(
    transport: &Transport,
    req: HttpRequest,
    check: impl FnOnce(&HttpResponse) -> Result<Option<String>, ()>,
) -> Outcome {
    match transport.execute(req).await {
        Ok(resp) if resp.ok() => match check(&resp) {
            Ok(id) => Outcome::Accepted { provider_id: id },
            Err(()) => Outcome::Rejected { reason: format!("provider rejected message: {}", resp.snippet()) },
        },
        Ok(resp) => resp.outcome(None),
        Err(o) => o,
    }
}

/// Run sends sequentially and combine their outcomes.
pub(super) async fn each<T, F, Fut>(items: &[T], f: F) -> Outcome
where
    F: Fn(&T) -> Fut,
    Fut: std::future::Future<Output = Outcome>,
{
    let mut out = Vec::with_capacity(items.len());
    for i in items {
        out.push(f(i).await);
    }
    combine(out)
}

/// Cached bearer token with expiry.
#[derive(Default)]
pub(super) struct TokenCache(Mutex<Option<(SecretString, Instant)>>);

impl TokenCache {
    pub(super) fn get(&self) -> Option<String> {
        let g = self.0.lock().ok()?;
        g.as_ref().filter(|(_, until)| Instant::now() < *until).map(|(t, _)| expose(t).to_string())
    }

    pub(super) fn set(&self, tok: &str, ttl: Duration) {
        if let Ok(mut g) = self.0.lock() {
            *g = Some((secret(tok), Instant::now() + ttl));
        }
    }

    pub(super) fn clear(&self) {
        if let Ok(mut g) = self.0.lock() {
            *g = None;
        }
    }
}

/// Body for WhatsApp-style services (title merged; markdown → WhatsApp dialect).
pub(super) fn whatsapp_body(msg: &crate::Message, max: Option<usize>) -> String {
    use crate::{format::merged, BodyFormat};
    if msg.format == BodyFormat::Markdown {
        let md = whatsapp_md(&merged(msg, BodyFormat::Markdown, None));
        match max {
            Some(m) => crate::format::truncate(&md, m),
            None => md,
        }
    } else {
        merged(msg, BodyFormat::Text, max)
    }
}

/// WhatsApp chat targets shared by Whapi/WAHA: `xxx@domain` chat ids,
/// group ids (`@g.us` appended) and phone numbers (`phone_suffix` appended).
pub(super) fn wa_target(t: &str, phone_suffix: &str) -> Option<String> {
    if let Some((id, dom)) = t.split_once('@') {
        let ok = !id.is_empty()
            && id.chars().all(|c| c.is_ascii_graphic() && !matches!(c, '/' | '@' | '?' | '#' | '%' | '&' | '\\'))
            && !dom.is_empty()
            && dom.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '.' || c.is_ascii_uppercase());
        return ok.then(|| t.to_string());
    }
    let digits = |s: &str, n: usize| s.len() >= n && s.chars().all(|c| c.is_ascii_digit());
    let group = digits(t, 16) || t.split_once('-').is_some_and(|(a, b)| digits(a, 10) && digits(b, 10));
    if group {
        return Some(format!("{t}@g.us"));
    }
    phone(t).map(|p| format!("{p}{phone_suffix}"))
}

/// CommonMark → WhatsApp formatting (`*bold*`, `_italic_`, `~strike~`,
/// ```` ```code``` ````, links as `text (url)`).
pub(super) fn whatsapp_md(md: &str) -> String {
    use pulldown_cmark::{Event, Options, Parser, Tag, TagEnd};
    let mut out = String::with_capacity(md.len());
    let mut links: Vec<(String, usize)> = Vec::new();
    let mut lists: Vec<Option<u64>> = Vec::new();
    for ev in Parser::new_ext(md, Options::ENABLE_STRIKETHROUGH) {
        match ev {
            Event::Text(t) | Event::Html(t) | Event::InlineHtml(t) => out.push_str(&t),
            Event::Code(c) => {
                out.push_str("```");
                out.push_str(&c);
                out.push_str("```");
            }
            Event::SoftBreak | Event::HardBreak => out.push('\n'),
            Event::Rule => out.push_str("\n---\n"),
            Event::Start(Tag::Strong) | Event::End(TagEnd::Strong) => out.push('*'),
            Event::Start(Tag::Emphasis) | Event::End(TagEnd::Emphasis) => out.push('_'),
            Event::Start(Tag::Strikethrough) | Event::End(TagEnd::Strikethrough) => out.push('~'),
            Event::Start(Tag::Heading { .. }) => out.push('*'),
            Event::End(TagEnd::Heading(_)) => out.push_str("*\n"),
            Event::End(TagEnd::Paragraph) => out.push('\n'),
            Event::Start(Tag::CodeBlock(_)) => out.push_str("```\n"),
            Event::End(TagEnd::CodeBlock) => out.push_str("```\n"),
            Event::Start(Tag::List(start)) => lists.push(start),
            Event::End(TagEnd::List(_)) => {
                lists.pop();
            }
            Event::Start(Tag::Item) => {
                if let Some(Some(n)) = lists.last_mut() {
                    out.push_str(&format!("{n}. "));
                    *n += 1;
                } else {
                    out.push_str("- ");
                }
            }
            Event::End(TagEnd::Item) => {
                if !out.ends_with('\n') {
                    out.push('\n');
                }
            }
            Event::Start(Tag::Link { dest_url, .. }) => links.push((dest_url.to_string(), out.len())),
            Event::End(TagEnd::Link) => {
                if let Some((url, at)) = links.pop() {
                    let url = url.replace(')', "%29");
                    if out.len() > at {
                        out.push_str(&format!(" ({url})"));
                    } else {
                        out.push_str(&url);
                    }
                }
            }
            _ => {}
        }
    }
    out.trim_end().to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn helpers() {
        assert_eq!(phone("+1 (555)").as_deref(), None);
        assert_eq!(phone("+1(555)123-4567").as_deref(), Some("15551234567"));
        assert!(phone("123").is_none());
        assert!(is_email("a.b@example.com"));
        assert!(!is_email("a@b"));
        assert_eq!(choice("crit", &["low", "critical"]), Some("critical"));
        assert_eq!(
            whatsapp_md("# T\n\n**b** *i* ~~s~~ `c` [l](https://x.y/a)"),
            "*T*\n*b* _i_ ~s~ ```c``` l (https://x.y/a)"
        );
    }
}
