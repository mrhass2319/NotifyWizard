//! ntfy-compatible ingest helpers: topic validation, priority, tags, booleans
//! and RFC 2047 header decoding.
#![no_main]

use adapters::ntfy;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let s = String::from_utf8_lossy(data);
    let _ = ntfy::valid_topic(&s);
    if let Some(p) = ntfy::parse_priority(&s) {
        assert!((1..=5).contains(&p));
    }
    for t in ntfy::parse_tags(&s) {
        assert!(!t.is_empty());
    }
    let _ = ntfy::parse_bool(&s);
    let _ = ntfy::decode_header(&s);
});
