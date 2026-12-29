//! Trusted email document layout (not sanitized; every dynamic value is
//! escaped here). Table based, 600px max, responsive and dark-mode aware.
//!
//! The `<style>` block only references `nw-*` classes; the sanitizer lets user
//! templates use the same allowlisted class names (see `sanitize::CLASSES`).

use crate::escape_html;

const FONT: &str = "font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,Helvetica,Arial,sans-serif;";

/// Head CSS. Kept free of constructs Gmail rejects (no `:root`, no attribute selectors).
const HEAD_STYLE: &str = "\
body{margin:0;padding:0;-webkit-text-size-adjust:100%;-ms-text-size-adjust:100%;}\
table{border-collapse:collapse;}\
img{border:0;outline:none;text-decoration:none;-ms-interpolation-mode:bicubic;}\
a{color:#4f46e5;}\
@media only screen and (max-width:620px){\
.nw-wrap{padding:12px 6px !important;}\
.nw-pad{padding-left:18px !important;padding-right:18px !important;}\
.nw-col{display:block !important;width:100% !important;box-sizing:border-box;}\
.nw-hide-sm{display:none !important;}\
}\
@media (prefers-color-scheme: dark){\
.nw-outer{background-color:#0b1020 !important;}\
.nw-card{background-color:#141a2a !important;border-color:#263046 !important;color:#e5e7eb !important;}\
.nw-card h1,.nw-card h2,.nw-card h3,.nw-card p,.nw-card li,.nw-card td:not(.nw-keep){color:#e5e7eb !important;}\
.nw-card .nw-muted,.nw-card td.nw-muted,.nw-card p.nw-muted{color:#9aa4b8 !important;}\
.nw-card a:not(.nw-btn){color:#a5b4fc !important;}\
.nw-panel{background-color:#1b2236 !important;}\
.nw-border{border-color:#263046 !important;}\
.nw-foot{color:#7c869b !important;}\
}";

pub(crate) enum Icon<'a> {
    /// Remote https image (only when remote images are allowed).
    Image(&'a str),
    /// Monogram chip: text, background, foreground.
    Chip(&'a str, &'a str, &'a str),
}

pub(crate) struct Doc<'a> {
    pub subject: &'a str,
    /// Hidden inbox preview text.
    pub preheader: &'a str,
    pub accent: &'a str,
    pub icon: Icon<'a>,
    /// Small line next to the icon (e.g. app · source).
    pub eyebrow: &'a str,
    pub eyebrow_sub: &'a str,
    /// Severity / kind pill: label, colour.
    pub pill: Option<(&'a str, &'a str)>,
    pub title: &'a str,
    pub subtitle: &'a str,
    /// Already sanitized HTML.
    pub body: &'a str,
    /// CTA: https url, label, background, foreground.
    pub cta: Option<(&'a str, &'a str, &'a str, &'a str)>,
    pub footer_lines: &'a [String],
    /// https unsubscribe link.
    pub unsubscribe: Option<&'a str>,
}

fn icon_cell(icon: &Icon<'_>) -> String {
    match icon {
        Icon::Image(url) => format!(
            "<td width=\"40\" valign=\"middle\" style=\"width:40px;padding:0 12px 0 0;\">\
<img src=\"{}\" width=\"40\" height=\"40\" alt=\"\" style=\"display:block;width:40px;height:40px;border-radius:10px;\"></td>",
            escape_html(url)
        ),
        Icon::Chip(text, bg, fg) => format!(
            "<td width=\"52\" valign=\"middle\" style=\"width:52px;padding:0 12px 0 0;\">\
<table role=\"presentation\" cellpadding=\"0\" cellspacing=\"0\" border=\"0\"><tr>\
<td class=\"nw-keep\" width=\"40\" height=\"40\" align=\"center\" valign=\"middle\" style=\"width:40px;height:40px;\
background-color:{bg};color:{fg};border-radius:10px;{FONT}font-size:15px;font-weight:700;line-height:40px;\">{}</td>\
</tr></table></td>",
            escape_html(text),
            bg = escape_html(bg),
            fg = escape_html(fg),
        ),
    }
}

pub(crate) fn document(d: &Doc<'_>) -> String {
    let mut out = String::with_capacity(d.body.len() + 6 * 1024);
    let accent = escape_html(d.accent);
    out.push_str("<!DOCTYPE html>\n<html lang=\"en\"><head><meta charset=\"utf-8\">");
    out.push_str("<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">");
    out.push_str("<meta name=\"x-apple-disable-message-reformatting\">");
    out.push_str("<meta name=\"color-scheme\" content=\"light dark\">");
    out.push_str("<meta name=\"supported-color-schemes\" content=\"light dark\">");
    out.push_str(&format!("<title>{}</title>\n<style>{HEAD_STYLE}</style></head>\n", escape_html(d.subject)));
    out.push_str("<body class=\"nw-outer\" style=\"margin:0;padding:0;background-color:#eef2f7;\">\n");
    if !d.preheader.is_empty() {
        out.push_str(&format!(
            "<div style=\"display:none;max-height:0;overflow:hidden;opacity:0;font-size:1px;line-height:1px;\">{}</div>\n",
            escape_html(d.preheader)
        ));
    }
    out.push_str(
        "<table role=\"presentation\" class=\"nw-outer\" width=\"100%\" cellpadding=\"0\" cellspacing=\"0\" border=\"0\" \
style=\"width:100%;background-color:#eef2f7;\"><tr><td class=\"nw-wrap\" align=\"center\" style=\"padding:28px 12px;\">\n",
    );
    out.push_str(
        "<table role=\"presentation\" class=\"nw-card\" width=\"600\" cellpadding=\"0\" cellspacing=\"0\" border=\"0\" \
style=\"width:100%;max-width:600px;background-color:#ffffff;border:1px solid #e2e8f0;border-radius:14px;color:#0f172a;\">\n",
    );
    // Accent bar.
    out.push_str(&format!(
        "<tr><td class=\"nw-keep\" height=\"6\" style=\"height:6px;background-color:{accent};border-radius:14px 14px 0 0;\
font-size:0;line-height:0;\">&nbsp;</td></tr>\n"
    ));
    // Header: icon, eyebrow, pill.
    out.push_str(&format!(
        "<tr><td class=\"nw-pad\" style=\"padding:22px 32px 0 32px;\">\
<table role=\"presentation\" width=\"100%\" cellpadding=\"0\" cellspacing=\"0\" border=\"0\" style=\"width:100%;\"><tr>{}\
<td valign=\"middle\" style=\"{FONT}\"><div style=\"font-size:15px;font-weight:700;line-height:1.3;color:#0f172a;\">{}</div>",
        icon_cell(&d.icon),
        escape_html(d.eyebrow)
    ));
    if !d.eyebrow_sub.is_empty() {
        out.push_str(&format!(
            "<div class=\"nw-muted\" style=\"font-size:13px;line-height:1.4;color:#64748b;\">{}</div>",
            escape_html(d.eyebrow_sub)
        ));
    }
    out.push_str("</td>");
    if let Some((label, color)) = d.pill {
        out.push_str(&format!(
            "<td align=\"right\" valign=\"middle\" style=\"{FONT}\"><span style=\"display:inline-block;padding:4px 10px;\
border-radius:999px;background-color:{};color:#ffffff;font-size:11px;font-weight:700;letter-spacing:0.06em;\
text-transform:uppercase;white-space:nowrap;\">{}</span></td>",
            escape_html(color),
            escape_html(label)
        ));
    }
    out.push_str("</tr></table></td></tr>\n");
    // Title.
    out.push_str(&format!(
        "<tr><td class=\"nw-pad\" style=\"padding:18px 32px 0 32px;{FONT}\"><h1 style=\"margin:0;font-size:22px;\
line-height:1.3;font-weight:700;color:#0f172a;word-break:break-word;\">{}</h1>",
        escape_html(d.title)
    ));
    if !d.subtitle.is_empty() {
        out.push_str(&format!(
            "<p class=\"nw-muted\" style=\"margin:4px 0 0 0;font-size:14px;color:#64748b;\">{}</p>",
            escape_html(d.subtitle)
        ));
    }
    out.push_str("</td></tr>\n");
    // Body card.
    out.push_str(&format!(
        "<tr><td class=\"nw-pad\" style=\"padding:16px 32px 8px 32px;{FONT}font-size:15px;line-height:1.55;color:#0f172a;\
word-break:break-word;\">\n{}\n</td></tr>\n",
        d.body
    ));
    if let Some((url, label, bg, fg)) = d.cta {
        out.push_str(&format!(
            "<tr><td class=\"nw-pad\" style=\"padding:12px 32px 4px 32px;{FONT}\"><table role=\"presentation\" cellpadding=\"0\" \
cellspacing=\"0\" border=\"0\"><tr><td class=\"nw-keep\" style=\"border-radius:8px;background-color:{bg};\">\
<a class=\"nw-btn\" href=\"{}\" target=\"_blank\" rel=\"noopener noreferrer\" style=\"display:inline-block;padding:11px 20px;\
font-size:14px;font-weight:700;color:{fg};text-decoration:none;border-radius:8px;\">{}</a></td></tr></table></td></tr>\n",
            escape_html(url),
            escape_html(label),
            bg = escape_html(bg),
            fg = escape_html(fg),
        ));
    }
    // Footer.
    out.push_str(&format!(
        "<tr><td class=\"nw-pad\" style=\"padding:20px 32px 24px 32px;{FONT}\"><table role=\"presentation\" width=\"100%\" \
cellpadding=\"0\" cellspacing=\"0\" border=\"0\" style=\"width:100%;\"><tr><td class=\"nw-muted nw-border\" \
style=\"padding:16px 0 0 0;border-top:1px solid #e2e8f0;font-size:12px;line-height:1.6;color:#64748b;\">"
    ));
    for line in d.footer_lines.iter().filter(|l| !l.trim().is_empty()) {
        out.push_str(&escape_html(line));
        out.push_str("<br>");
    }
    if let Some(url) = d.unsubscribe {
        out.push_str(&format!(
            "<a href=\"{}\" target=\"_blank\" rel=\"noopener noreferrer\" style=\"color:#64748b;\">Unsubscribe</a><br>",
            escape_html(url)
        ));
    }
    out.push_str("</td></tr></table></td></tr>\n</table>\n");
    out.push_str(&format!(
        "<p class=\"nw-foot\" style=\"margin:14px 0 0 0;{FONT}font-size:11px;color:#94a3b8;\">Sent by NotifyWizard</p>\n"
    ));
    out.push_str("</td></tr></table>\n</body></html>\n");
    out
}
