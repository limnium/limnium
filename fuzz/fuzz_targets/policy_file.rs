#![no_main]
//! `policy.json` documents (#200).
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let text = String::from_utf8_lossy(data);
    let _ = limnium_core::untrusted::policy_source_count(&text);
});
