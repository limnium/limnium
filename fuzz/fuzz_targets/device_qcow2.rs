#![no_main]
//! QCOW2 disk-image parser surface (#251): header, L1/L2 tables,
//! compression descriptors, and bounded cluster reads.
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = limnium_core::untrusted::device_qcow2_probe(data);
});
