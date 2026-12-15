//! Windows named-pipe transport for limniumd IPC (#55): the server
//! accept loop and the client connect, mirroring the Unix-socket
//! semantics in `ipc.rs` over `\\.\pipe\limnium-<vault-hash>`.
//!
//! Why not tokio: the protocol is one JSON line in, one reply line
//! out, one blocking call at a time — a synchronous byte pipe serves
//! it exactly, and this stays `std`-shaped with one `#[cfg(windows)]`
//! dependency instead of an async runtime (issue #55 allows "a sync
//! alternative").
//!
//! Daemon model: this thread loops `CreateNamedPipeW` →
//! `ConnectNamedPipe` (blocking) and hands each connected instance to
//! a handler thread, exactly like the Unix accept loop. Instances are
//! unlimited, so concurrent clients never trip `ERROR_PIPE_BUSY` for
//! more than a moment; the client still waits politely when it does.
//!
//! Unsafe: every Win32 call below is `unsafe` and individually
//! justified with a SAFETY comment. The workspace denies `unsafe_code`
//! globally and expects exactly this shape — audited, targeted,
//! commented platform code (see `Cargo.toml` [workspace.lints.rust]).

#![allow(unsafe_code)]

use std::io::{Read, Write};
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};

use windows::core::PCWSTR;
use windows::Win32::Foundation::{
    ERROR_BROKEN_PIPE, ERROR_NO_DATA, ERROR_PIPE_BUSY, ERROR_PIPE_CONNECTED, GENERIC_READ,
    GENERIC_WRITE, HANDLE, INVALID_HANDLE_VALUE, WIN32_ERROR,
};
use windows::Win32::Storage::FileSystem::{
    CreateFileW, ReadFile, WriteFile, FILE_FLAGS_AND_ATTRIBUTES, FILE_SHARE_MODE, OPEN_EXISTING,
    PIPE_ACCESS_DUPLEX,
};
use windows::Win32::System::Pipes::{
    ConnectNamedPipe, CreateNamedPipeW, WaitNamedPipeW, PIPE_READMODE_BYTE, PIPE_TYPE_BYTE,
    PIPE_UNLIMITED_INSTANCES, PIPE_WAIT,
};

/// Byte buffer sizes for pipe instances (both directions).
const PIPE_BUFFER_BYTES: u32 = 4096;

/// One duplex connection: the daemon side of a pipe instance or the
/// client side of `CreateFileW` on the pipe. Dropping it closes the
/// handle (`OwnedHandle`) and retires the pipe instance.
pub(crate) struct PipeStream(OwnedHandle);

impl PipeStream {
    fn handle(&self) -> HANDLE {
        // SAFETY: `OwnedHandle` guards a valid open handle for the
        // struct's whole lifetime; this only borrows it for a call.
        HANDLE(self.0.as_raw_handle())
    }
}

impl Read for PipeStream {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let mut read: u32 = 0;
        // SAFETY: `buf` is valid for writes of its own length and
        // `read` is a valid out-pointer; `handle()` is an open handle.
        let result = unsafe {
            ReadFile(
                self.handle(),
                Some(&mut buf[..]),
                Some(core::ptr::addr_of_mut!(read)),
                None,
            )
        };
        match result {
            // A closed peer surfaces as ERROR_BROKEN_PIPE (duplex byte
            // mode); report clean EOF so line readers end naturally.
            Err(e) if is_win32(&e, ERROR_BROKEN_PIPE) || is_win32(&e, ERROR_NO_DATA) => Ok(0),
            Err(e) => Err(os_error(&e)),
            Ok(()) => Ok(read as usize),
        }
    }
}

impl Write for PipeStream {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let mut written: u32 = 0;
        // SAFETY: `buf` is valid for reads of its own length and
        // `written` is a valid out-pointer; `handle()` is open.
        let result = unsafe {
            WriteFile(
                self.handle(),
                Some(buf),
                Some(core::ptr::addr_of_mut!(written)),
                None,
            )
        };
        match result {
            Err(e) => Err(os_error(&e)),
            Ok(()) => Ok(written as usize),
        }
    }

    /// Byte-mode pipes deliver `WriteFile` bytes immediately; there is
    /// no user-space buffer to flush.
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Server accept loop: create pipe instances for `vault_dir`'s pipe
/// name forever, hand each connected one to `on_connection` (which
/// owns it from that point), and stop when `stop` is set between
/// connections. Mirrors `UnixListener::bind` + `accept` semantics.
pub(crate) fn serve<F>(
    vault_dir: &Path,
    stop: &AtomicBool,
    mut on_connection: F,
) -> std::io::Result<()>
where
    F: FnMut(PipeStream),
{
    let wide = to_wide(&crate::ipc::pipe_name(vault_dir));
    loop {
        if stop.load(Ordering::Relaxed) {
            return Ok(());
        }
        // SAFETY: `wide` is a NUL-terminated UTF-16 buffer valid for
        // the call; the security attributes are deliberately null —
        // the default descriptor lets the creating user's session
        // connect, which is exactly the local-IPC trust model.
        let handle = unsafe {
            CreateNamedPipeW(
                PCWSTR(wide.as_ptr()),
                PIPE_ACCESS_DUPLEX,
                PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
                PIPE_UNLIMITED_INSTANCES,
                PIPE_BUFFER_BYTES,
                PIPE_BUFFER_BYTES,
                0,
                None,
            )
        };
        if handle == INVALID_HANDLE_VALUE || handle.is_invalid() {
            return Err(std::io::Error::last_os_error());
        }
        // Blocks until a client connects. ERROR_PIPE_CONNECTED means a
        // client connected before this call — that client is already
        // served, not an error.
        // SAFETY: `handle` is the instance created above and no other
        // thread touches it yet.
        let connected = unsafe { ConnectNamedPipe(handle, None) };
        if let Err(e) = connected {
            if !is_win32(&e, ERROR_PIPE_CONNECTED) {
                let err = os_error(&e);
                // SAFETY: `handle` is still solely owned here; it is
                // closed (retiring the instance) and not reused.
                unsafe { drop(OwnedHandle::from_raw_handle(handle.0)) };
                return Err(err);
            }
        }
        // SAFETY: `handle` is a live pipe instance from
        // `CreateNamedPipeW`; ownership moves wholly into `PipeStream`
        // (the server loop never touches it again).
        let stream = PipeStream(unsafe { OwnedHandle::from_raw_handle(handle.0) });
        on_connection(stream);
    }
}

/// Client connect: open the pipe by name, waiting out transient
/// `ERROR_PIPE_BUSY` while every instance is busy (the daemon creates
/// the next instance momentarily). `ERROR_FILE_NOT_FOUND` propagates —
/// that is "daemon not running", same as Unix `connect` failing.
pub(crate) fn connect(name: &str) -> std::io::Result<PipeStream> {
    let wide = to_wide(name);
    let mut busy_rounds = 0u32;
    loop {
        // SAFETY: `wide` is a NUL-terminated UTF-16 pipe path; share
        // mode 0 (exclusive) is required for pipe clients.
        let opened = unsafe {
            CreateFileW(
                PCWSTR(wide.as_ptr()),
                (GENERIC_READ | GENERIC_WRITE).0,
                FILE_SHARE_MODE(0),
                None,
                OPEN_EXISTING,
                FILE_FLAGS_AND_ATTRIBUTES(0),
                HANDLE::default(),
            )
        };
        match opened {
            Ok(handle) => {
                // SAFETY: a fresh owned handle from a successful
                // `CreateFileW`; ownership moves wholly into `PipeStream`.
                return Ok(PipeStream(unsafe {
                    OwnedHandle::from_raw_handle(handle.0)
                }));
            }
            Err(e) if is_win32(&e, ERROR_PIPE_BUSY) => {
                busy_rounds += 1;
                if busy_rounds > 500 {
                    return Err(os_error(&e));
                }
                // SAFETY: `wide` is valid for the call. A `false` return
                // means the wait timed out — retry the open regardless.
                unsafe {
                    let _ = WaitNamedPipeW(PCWSTR(wide.as_ptr()), 0);
                }
            }
            Err(e) => return Err(os_error(&e)),
        }
    }
}

/// UTF-16 + NUL, the string form every Win32 path/name call wants.
fn to_wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain(std::iter::once(0)).collect()
}

/// `windows` crate errors carry the failure as `HRESULT`; recover the
/// underlying Win32 code so `io::Error` kinds (`NotFound`,
/// `PermissionDenied`, …) behave like their Unix counterparts.
fn os_error(e: &windows::core::Error) -> std::io::Error {
    std::io::Error::from_raw_os_error(e.code().0 & 0xFFFF)
}

/// Whether the `HRESULT` inside `e` carries this Win32 code
/// (`0x8007xxxx` is the `FACILITY_WIN32` wrapper of code `xxxx`).
fn is_win32(e: &windows::core::Error, code: WIN32_ERROR) -> bool {
    e.code().0 == (0x8007_0000u32 | code.0) as i32
}
