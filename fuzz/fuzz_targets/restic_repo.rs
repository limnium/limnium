#![no_main]
//! Restic repository JSON surfaces attached read-only (#205): tree,
//! snapshot, index, and key-file parsers.
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = limnium_core::untrusted::restic_untrusted_parsers(data);
});
