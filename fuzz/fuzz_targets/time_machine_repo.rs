#![no_main]
//! Time Machine backup parsing surfaces attached read-only (#205 phase 3):
//! XML/binary plists, snapshot names, HFS+ volume headers, B-tree nodes,
//! and catalog records.
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = limnium_core::untrusted::time_machine_untrusted_parsers(data);
});
