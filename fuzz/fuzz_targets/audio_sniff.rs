#![no_main]
//! Audio container sniffing and fingerprinting (#200).
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let extension = limnium_core::untrusted::audio_extension(data).unwrap_or("mp3");
    let _ = limnium_core::untrusted::audio_fingerprint(data, extension);
});
