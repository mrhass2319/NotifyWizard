//! Apprise notification URL parsing (`AppriseUrl::parse` via the public
//! `apprise_rs::parse`, which dispatches to every compiled-in service).
#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(s) = std::str::from_utf8(data) {
        if let Ok(n) = apprise_rs::parse(s) {
            let _ = n.target_hosts();
        }
    }
});
