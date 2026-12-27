#![no_main]
//! SSH identification lines and `KEXINIT` payloads from untrusted servers (#200).
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = limnium_core::untrusted::ssh_version_line(data);
    let _ = limnium_core::untrusted::ssh_kexinit_algorithm_count(data);
});
