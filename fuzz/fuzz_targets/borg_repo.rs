#![no_main]
//! Borg 1.x repository parsing surfaces attached read-only (#205):
//! manifest/archive/item msgpack streams, encrypted key blobs, and chunk
//! decompression.
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = limnium_core::untrusted::borg_untrusted_parsers(data);
});
