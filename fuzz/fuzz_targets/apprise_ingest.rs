//! Apprise API ingest payload parser (JSON, form, multipart) with an
//! attacker-controlled content type and body.
#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    // First line = Content-Type header, rest = body.
    let (ct, body) = match data.iter().position(|&b| b == b'\n') {
        Some(i) => (&data[..i], &data[i + 1..]),
        None => (&b"application/json"[..], data),
    };
    let ct = String::from_utf8_lossy(ct);
    let _ = apprise_rs::ingest::parse_payload(&ct, body);
});
