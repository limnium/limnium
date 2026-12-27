#![no_main]
//! `catalog.anchor.json` documents, including offsite copies (#200).
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = limnium_core::untrusted::catalog_anchor_snapshots(data);
});
