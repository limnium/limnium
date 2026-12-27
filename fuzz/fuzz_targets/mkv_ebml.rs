#![no_main]
//! Matroska/EBML track headers read during perceptual hashing (#200).
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = limnium_core::untrusted::matroska_track_count(data);
});
