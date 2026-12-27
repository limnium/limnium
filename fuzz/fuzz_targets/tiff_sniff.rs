#![no_main]
//! TIFF/BigTIFF magic and headers sniffed during perceptual hashing (#200).
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = limnium_core::untrusted::image_format_recognized(data);
    let _ = limnium_core::duplicates::perceptual_hash_bytes(data, "tiff");
});
