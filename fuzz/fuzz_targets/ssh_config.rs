#![no_main]
//! `~/.ssh/config` files parsed by the SFTP provider (#200).
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let text = String::from_utf8_lossy(data);
    let _ = limnium_core::untrusted::ssh_config_host_count(&text);
});
