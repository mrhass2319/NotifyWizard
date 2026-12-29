//! User-supplied notification templates (minijinja + markdown + HTML sanitizer)
//! rendered against a sample event.
#![no_main]

use libfuzzer_sys::fuzz_target;
use shared_types::{AppKind, EventKind};

fuzz_target!(|data: &[u8]| {
    let s = String::from_utf8_lossy(data);
    // Parts separated by NUL: subject, text, markdown, html.
    let mut parts = s.split('\0').map(str::to_owned);
    let set = templates::TemplateSet {
        subject: parts.next().unwrap_or_default(),
        text: parts.next().unwrap_or_default(),
        markdown: parts.next(),
        html: parts.next(),
    };
    if templates::validate(&set).is_err() {
        return;
    }
    let seed = data.first().copied().unwrap_or(0);
    let app = AppKind::ALL[usize::from(seed & 0x3f) % AppKind::ALL.len()];
    let event = templates::sample_event(app, EventKind::Imported);
    let ctx = templates::RenderContext {
        brand: "NotifyWizard".into(),
        allow_sensitive: seed & 0x40 != 0,
        allow_remote_images: seed & 0x80 != 0,
        source_name: "fuzz".into(),
    };
    let _ = templates::render(&set, &event, &ctx);
});
