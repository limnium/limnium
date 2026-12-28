#![no_main]
//! WebDAV `PROPFIND` request bodies reaching the read-only WebDAV bridge (#200).
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = limnium_core::untrusted::webdav_propfind_props(data);
});
