#![no_main]
//! HTTP status lines, headers, and chunked bodies from untrusted servers (#200).
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = limnium_core::untrusted::http_status_and_headers(data);
    let _ = limnium_core::untrusted::http_chunked_body_len(data);
});
