#![no_main]
//! WebDAV `PROPFIND` multistatus XML bodies from untrusted servers (#200).
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let body = String::from_utf8_lossy(data);
    let _ = limnium_core::untrusted::webdav_multistatus_entries(&body);
});
