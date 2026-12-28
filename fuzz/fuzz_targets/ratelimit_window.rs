#![no_main]
//! Bandwidth pause-window texts (`limnium schedule --pause-window`) (#200).
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let text = String::from_utf8_lossy(data);
    let _ = limnium_core::untrusted::pause_window(&text);
});
