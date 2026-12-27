#![no_main]
//! SFTP packet frames, `STATUS` bodies, and `NAME` entries (#200). The
//! raw input is wrapped into a frame so the length-prefixed decoder is
//! always exercised alongside the body parsers.
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Ok(length) = u32::try_from(data.len().saturating_add(1)) else {
        return;
    };
    let mut frame = length.to_be_bytes().to_vec();
    frame.push(101);
    frame.extend_from_slice(data);
    let _ = limnium_core::untrusted::sftp_packet_type(&frame);
    let _ = limnium_core::untrusted::sftp_status_body_len(data);
    let _ = limnium_core::untrusted::sftp_name_entries(data);
});
