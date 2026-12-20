//! Minimal pure-Rust SSH agent client (`ssh-agent` protocol) for the
//! SFTP provider's optional `agent: true` authentication.
//!
//! Speaks the OpenSSH agent protocol over a Unix domain socket named
//! by `SSH_AUTH_SOCK` (or an explicit socket path) on Unix, or over the
//! Windows named pipe `\\.\pipe\openssh-ssh-agent` (or `SSH_AUTH_SOCK` /
//! an explicit pipe path when set):
//! `SSH_AGENTC_REQUEST_IDENTITIES` (11) /
//! `SSH_AGENT_IDENTITIES_ANSWER` (12), and `SSH_AGENTC_SIGN_REQUEST`
//! (13) / `SSH_AGENT_SIGN_RESPONSE` (14). Every reply is length-bounded
//! and parsed with the shared bounds-checked wire reader. Only key blobs
//! and signatures are handled here; private key material never leaves
//! the agent, and nothing is logged.
//!
//! On Windows, the named-pipe client uses the audited `unsafe` Win32
//! FFI below (`CreateFileW` / `ReadFile` / `WriteFile`,
//! `FILE_FLAG_OVERLAPPED` + `WaitForSingleObject` for bounded I/O) with
//! a `SAFETY` comment on every call, matching the workspace's narrow
//! platform-FFI policy. Other platforms return a clear configuration
//! error.

use std::time::Duration;

use crate::ssh::SshError;
#[cfg(any(unix, windows, test))]
use crate::wire::WireReader;
#[cfg(any(unix, windows))]
use crate::wire::WireWriter;

/// Default Windows OpenSSH agent named pipe.
#[cfg(any(windows, test))]
const DEFAULT_WINDOWS_AGENT_PIPE: &str = r"\\.\pipe\openssh-ssh-agent";

#[cfg(any(unix, windows, test))]
const MAX_AGENT_PACKET: usize = 256 * 1024;
#[cfg(any(unix, windows, test))]
const MAX_AGENT_IDENTITIES: usize = 256;
#[cfg(any(unix, windows, test))]
const MAX_AGENT_KEY_BLOB: usize = 64 * 1024;
#[cfg(any(unix, windows, test))]
const MAX_AGENT_SIGNATURE: usize = 64 * 1024;

#[cfg(any(unix, windows, test))]
const AGENT_FAILURE: u8 = 5;
#[cfg(any(unix, windows, test))]
const AGENT_REQUEST_IDENTITIES: u8 = 11;
#[cfg(any(unix, windows, test))]
const AGENT_IDENTITIES_ANSWER: u8 = 12;
#[cfg(any(unix, windows, test))]
const AGENT_SIGN_REQUEST: u8 = 13;
#[cfg(any(unix, windows, test))]
const AGENT_SIGN_RESPONSE: u8 = 14;

/// One public-key identity advertised by the agent.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct AgentIdentity {
    pub(crate) blob: Vec<u8>,
}

#[cfg(unix)]
type AgentStream = std::os::unix::net::UnixStream;

#[cfg(windows)]
type AgentStream = windows_pipe::AgentPipeStream;

#[cfg(any(unix, windows))]
pub(crate) struct SshAgent {
    stream: AgentStream,
}

#[cfg(not(any(unix, windows)))]
#[allow(dead_code)]
pub(crate) struct SshAgent {
    _private: (),
}

#[cfg(any(unix, windows, test))]
#[allow(clippy::needless_pass_by_value)]
fn wire_agent(err: String) -> SshError {
    SshError::Protocol(format!("ssh-agent wire: {err}"))
}

/// Length-prefix one agent protocol message.
#[cfg(any(unix, windows, test))]
pub(crate) fn encode_agent_frame(message: &[u8]) -> Result<Vec<u8>, SshError> {
    if message.is_empty() {
        return Err(SshError::Protocol("ssh-agent request is empty".to_string()));
    }
    if message.len() > MAX_AGENT_PACKET {
        return Err(SshError::Protocol(
            "ssh-agent request exceeds the size limit".to_string(),
        ));
    }
    let len = u32::try_from(message.len())
        .map_err(|_| SshError::Protocol("ssh-agent request length overflow".to_string()))?;
    let mut frame = Vec::with_capacity(4 + message.len());
    frame.extend_from_slice(&len.to_be_bytes());
    frame.extend_from_slice(message);
    Ok(frame)
}

/// Validate a 4-byte agent reply length header against the packet bound.
#[cfg(any(unix, windows, test))]
pub(crate) fn parse_agent_reply_len(header: [u8; 4]) -> Result<usize, SshError> {
    let reply_len = u32::from_be_bytes(header) as usize;
    if reply_len == 0 || reply_len > MAX_AGENT_PACKET {
        return Err(SshError::Protocol(format!(
            "ssh-agent reply length {reply_len} outside bounds"
        )));
    }
    Ok(reply_len)
}

#[cfg(any(unix, windows, test))]
fn parse_identities_answer(reply: &[u8]) -> Result<Vec<AgentIdentity>, SshError> {
    match reply.first().copied() {
        Some(AGENT_IDENTITIES_ANSWER) => {
            let mut reader = WireReader::new(&reply[1..]);
            let count = reader.u32().map_err(wire_agent)? as usize;
            if count > MAX_AGENT_IDENTITIES {
                return Err(SshError::Protocol(
                    "ssh-agent identity count exceeds the bound".to_string(),
                ));
            }
            let mut identities = Vec::with_capacity(count);
            for _ in 0..count {
                let blob = reader.string().map_err(wire_agent)?;
                if blob.is_empty() || blob.len() > MAX_AGENT_KEY_BLOB {
                    return Err(SshError::Protocol(
                        "ssh-agent identity blob length outside bounds".to_string(),
                    ));
                }
                let _comment = reader.string().map_err(wire_agent)?;
                identities.push(AgentIdentity {
                    blob: blob.to_vec(),
                });
            }
            reader.finish().map_err(wire_agent)?;
            Ok(identities)
        }
        Some(AGENT_FAILURE) => Err(SshError::Auth(
            "ssh-agent refused to list identities".to_string(),
        )),
        Some(other) => Err(SshError::Protocol(format!(
            "unexpected ssh-agent response type {other}"
        ))),
        None => Err(SshError::Protocol("empty ssh-agent reply".to_string())),
    }
}

#[cfg(any(unix, windows, test))]
fn parse_sign_response(reply: &[u8]) -> Result<Vec<u8>, SshError> {
    match reply.first().copied() {
        Some(AGENT_SIGN_RESPONSE) => {
            let mut reader = WireReader::new(&reply[1..]);
            let signature = reader.string().map_err(wire_agent)?;
            if signature.is_empty() || signature.len() > MAX_AGENT_SIGNATURE {
                return Err(SshError::Protocol(
                    "ssh-agent signature length outside bounds".to_string(),
                ));
            }
            reader.finish().map_err(wire_agent)?;
            Ok(signature.to_vec())
        }
        Some(AGENT_FAILURE) => Err(SshError::Auth(
            "ssh-agent refused to sign with the selected key".to_string(),
        )),
        Some(other) => Err(SshError::Protocol(format!(
            "unexpected ssh-agent response type {other}"
        ))),
        None => Err(SshError::Protocol("empty ssh-agent reply".to_string())),
    }
}

/// Resolve the Windows named-pipe path for the ssh-agent: an explicit
/// `socket` wins, then a non-empty `SSH_AUTH_SOCK`, then the default
/// OpenSSH agent pipe (`\\.\pipe\openssh-ssh-agent`).
#[cfg(any(windows, test))]
fn resolve_windows_pipe_path(
    socket: Option<&str>,
    ssh_auth_sock: Option<&str>,
) -> Result<String, SshError> {
    if let Some(path) = socket {
        if path.trim().is_empty() {
            return Err(SshError::Config(
                "ssh-agent socket path is empty".to_string(),
            ));
        }
        return Ok(path.to_string());
    }
    match ssh_auth_sock {
        Some(value) if !value.is_empty() => Ok(value.to_string()),
        _ => Ok(DEFAULT_WINDOWS_AGENT_PIPE.to_string()),
    }
}

impl SshAgent {
    /// Connect to the agent at `socket` (or `SSH_AUTH_SOCK` when `None`;
    /// on Windows the default is `\\.\pipe\openssh-ssh-agent` when
    /// neither is set). `timeout` bounds blocking reads/writes on the
    /// socket/pipe.
    pub(crate) fn connect(socket: Option<&str>, timeout: Duration) -> Result<Self, SshError> {
        #[cfg(unix)]
        {
            let path = match socket {
                Some(path) => {
                    if path.trim().is_empty() {
                        return Err(SshError::Config(
                            "ssh-agent socket path is empty".to_string(),
                        ));
                    }
                    path.to_string()
                }
                None => std::env::var("SSH_AUTH_SOCK")
                    .ok()
                    .filter(|value| !value.is_empty())
                    .ok_or_else(|| {
                        SshError::Config(
                            "ssh-agent authentication is enabled but SSH_AUTH_SOCK is not set"
                                .to_string(),
                        )
                    })?,
            };
            let stream = std::os::unix::net::UnixStream::connect(&path).map_err(|error| {
                SshError::Auth(format!("ssh-agent connection to `{path}` failed: {error}"))
            })?;
            stream
                .set_read_timeout(Some(timeout))
                .map_err(SshError::Transport)?;
            stream
                .set_write_timeout(Some(timeout))
                .map_err(SshError::Transport)?;
            Ok(Self { stream })
        }
        #[cfg(windows)]
        {
            let env_socket = std::env::var("SSH_AUTH_SOCK").ok();
            let path = resolve_windows_pipe_path(socket, env_socket.as_deref())?;
            let stream =
                windows_pipe::AgentPipeStream::connect(&path, timeout).map_err(|error| {
                    SshError::Auth(format!("ssh-agent connection to `{path}` failed: {error}"))
                })?;
            Ok(Self { stream })
        }
        #[cfg(not(any(unix, windows)))]
        {
            let _ = (socket, timeout);
            Err(SshError::Config(
                "ssh-agent authentication is supported on Unix (SSH_AUTH_SOCK) and Windows \
                 (\\\\.\\pipe\\openssh-ssh-agent) only"
                    .to_string(),
            ))
        }
    }

    #[cfg(any(unix, windows))]
    fn exchange(&mut self, message: &[u8]) -> Result<Vec<u8>, SshError> {
        use std::io::{Read, Write};
        let frame = encode_agent_frame(message)?;
        self.stream.write_all(&frame).map_err(SshError::Transport)?;
        self.stream.flush().map_err(SshError::Transport)?;
        let mut header = [0u8; 4];
        self.stream
            .read_exact(&mut header)
            .map_err(SshError::Transport)?;
        let reply_len = parse_agent_reply_len(header)?;
        let mut body = vec![0u8; reply_len];
        self.stream
            .read_exact(&mut body)
            .map_err(SshError::Transport)?;
        Ok(body)
    }

    /// List public-key identities from the agent.
    #[cfg(any(unix, windows))]
    pub(crate) fn list_identities(&mut self) -> Result<Vec<AgentIdentity>, SshError> {
        let reply = self.exchange(&[AGENT_REQUEST_IDENTITIES])?;
        parse_identities_answer(&reply)
    }

    /// Ask the agent to sign `data` with the key identified by
    /// `key_blob`. `flags` selects RSA SHA-2 (`SSH_AGENT_RSA_SHA2_256 =
    /// 0x02`, `SSH_AGENT_RSA_SHA2_512 = 0x04`). Returns the SSH signature
    /// blob (`string algorithm || string signature`).
    #[cfg(any(unix, windows))]
    pub(crate) fn sign(
        &mut self,
        key_blob: &[u8],
        data: &[u8],
        flags: u32,
    ) -> Result<Vec<u8>, SshError> {
        let mut message = WireWriter::new();
        message.u8(AGENT_SIGN_REQUEST);
        message.string(key_blob);
        message.string(data);
        message.u32(flags);
        let reply = self.exchange(message.as_slice())?;
        parse_sign_response(&reply)
    }

    #[cfg(not(any(unix, windows)))]
    #[allow(clippy::unused_self)]
    pub(crate) fn list_identities(&mut self) -> Result<Vec<AgentIdentity>, SshError> {
        Err(SshError::Config(
            "ssh-agent authentication is supported on Unix and Windows only".to_string(),
        ))
    }

    #[cfg(not(any(unix, windows)))]
    #[allow(clippy::unused_self)]
    pub(crate) fn sign(
        &mut self,
        _key_blob: &[u8],
        _data: &[u8],
        _flags: u32,
    ) -> Result<Vec<u8>, SshError> {
        Err(SshError::Config(
            "ssh-agent authentication is supported on Unix and Windows only".to_string(),
        ))
    }
}

/// Audited Windows named-pipe client for the OpenSSH ssh-agent pipe.
///
/// Every `unsafe` operation is a narrow Win32 call with a `SAFETY`
/// comment; the workspace denies `unsafe_code` globally and permits
/// only this targeted, audited platform shape (same policy as
/// `limnium-cli/src/pipe.rs`). Reads and writes use overlapped I/O so
/// each operation is bounded by the configured timeout; a timed-out
/// request is cancelled and awaited before its `OVERLAPPED` leaves the
/// stack.
#[cfg(windows)]
#[allow(unsafe_code)]
mod windows_pipe {
    use std::io::{self, Read, Write};
    use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
    use std::time::{Duration, Instant};

    use windows::core::PCWSTR;
    use windows::Win32::Foundation::{
        ERROR_BROKEN_PIPE, ERROR_IO_PENDING, ERROR_NO_DATA, ERROR_PIPE_BUSY, GENERIC_READ,
        GENERIC_WRITE, HANDLE, WAIT_OBJECT_0, WAIT_TIMEOUT, WIN32_ERROR,
    };
    use windows::Win32::Storage::FileSystem::{
        CreateFileW, ReadFile, WriteFile, FILE_FLAG_OVERLAPPED, FILE_SHARE_MODE, OPEN_EXISTING,
    };
    use windows::Win32::System::Pipes::WaitNamedPipeW;
    use windows::Win32::System::Threading::{CreateEventW, ResetEvent, WaitForSingleObject};
    use windows::Win32::System::IO::{CancelIoEx, GetOverlappedResult, OVERLAPPED};

    pub(crate) struct AgentPipeStream {
        handle: OwnedHandle,
        event: OwnedHandle,
        timeout_ms: u32,
    }

    impl AgentPipeStream {
        pub(crate) fn connect(name: &str, timeout: Duration) -> io::Result<Self> {
            let wide = to_wide(name);
            let timeout_ms = u32::try_from(timeout.as_millis())
                .unwrap_or(u32::MAX)
                .max(1);
            let deadline = Instant::now().checked_add(timeout);
            loop {
                // SAFETY: `wide` is a NUL-terminated UTF-16 buffer valid
                // for this call; share mode 0 and OPEN_EXISTING are
                // required for named-pipe clients, and FILE_FLAG_OVERLAPPED
                // enables the bounded waits below.
                let opened = unsafe {
                    CreateFileW(
                        PCWSTR(wide.as_ptr()),
                        (GENERIC_READ | GENERIC_WRITE).0,
                        FILE_SHARE_MODE(0),
                        None,
                        OPEN_EXISTING,
                        FILE_FLAG_OVERLAPPED,
                        HANDLE::default(),
                    )
                };
                match opened {
                    Ok(handle) => {
                        // SAFETY: a fresh handle from a successful
                        // CreateFileW; OwnedHandle takes ownership and
                        // closes it via CloseHandle on drop.
                        let handle = unsafe { OwnedHandle::from_raw_handle(handle.0) };
                        // SAFETY: null attributes/name are valid; this
                        // creates an unnamed manual-reset event.
                        let event = unsafe { CreateEventW(None, true, false, None) }
                            .map_err(|error| os_error(&error))?;
                        // SAFETY: a fresh event handle; ownership moves
                        // into OwnedHandle (CloseHandle on drop).
                        let event = unsafe { OwnedHandle::from_raw_handle(event.0) };
                        return Ok(Self {
                            handle,
                            event,
                            timeout_ms,
                        });
                    }
                    Err(error) if is_win32(&error, ERROR_PIPE_BUSY) => {
                        let Some(deadline) = deadline else {
                            return Err(os_error(&error));
                        };
                        let remaining = deadline.saturating_duration_since(Instant::now());
                        if remaining.is_zero() {
                            return Err(os_error(&error));
                        }
                        let wait_ms = u32::try_from(remaining.as_millis())
                            .unwrap_or(u32::MAX)
                            .max(1);
                        // SAFETY: `wide` is a NUL-terminated UTF-16 pipe
                        // path valid for the call.
                        let waited = unsafe { WaitNamedPipeW(PCWSTR(wide.as_ptr()), wait_ms) };
                        if !waited.as_bool() {
                            return Err(io::Error::last_os_error());
                        }
                    }
                    Err(error) => return Err(os_error(&error)),
                }
            }
        }

        fn handle(&self) -> HANDLE {
            // SAFETY: `OwnedHandle` guards a valid open handle for this
            // struct's whole lifetime; this only borrows it for a call.
            HANDLE(self.handle.as_raw_handle())
        }

        fn event(&self) -> HANDLE {
            // SAFETY: `OwnedHandle` guards a valid event handle for this
            // struct's whole lifetime; this only borrows it for a call.
            HANDLE(self.event.as_raw_handle())
        }

        fn overlapped_io<F>(&self, operation: F) -> io::Result<usize>
        where
            F: FnOnce(HANDLE, *mut u32, *mut OVERLAPPED) -> windows::core::Result<()>,
        {
            let mut overlapped = OVERLAPPED {
                hEvent: self.event(),
                ..OVERLAPPED::default()
            };
            // SAFETY: `self.event()` is an owned valid manual-reset event.
            // Resetting it ensures a stale signal from a previous
            // cancelled request can never wake this wait.
            unsafe {
                ResetEvent(self.event()).map_err(|error| os_error(&error))?;
            }
            let mut transferred: u32 = 0;
            // SAFETY: the caller's closure wraps a single ReadFile or
            // WriteFile call over a buffer that is valid for this
            // function; `overlapped` is a stack local that outlives any
            // pending I/O because we always wait/cancel before returning;
            // the handle is open and overlapped-capable.
            let result = operation(
                self.handle(),
                core::ptr::addr_of_mut!(transferred),
                &raw mut overlapped,
            );
            match result {
                Ok(()) => Ok(transferred as usize),
                Err(error) if is_win32(&error, ERROR_IO_PENDING) => {
                    // SAFETY: `self.event()` is a valid owned event handle
                    // also stored in `overlapped.hEvent`.
                    let wait = unsafe { WaitForSingleObject(self.event(), self.timeout_ms) };
                    if wait == WAIT_OBJECT_0 {
                        let mut completed: u32 = 0;
                        // SAFETY: I/O completed (event signaled); the
                        // OVERLAPPED is still live and `completed` is a
                        // valid out-pointer.
                        let finished = unsafe {
                            GetOverlappedResult(
                                self.handle(),
                                &raw const overlapped,
                                core::ptr::addr_of_mut!(completed),
                                false,
                            )
                        };
                        match finished {
                            Ok(()) => Ok(completed as usize),
                            Err(error) if is_broken_pipe(&error) => Ok(0),
                            Err(error) => Err(os_error(&error)),
                        }
                    } else {
                        let timed_out = wait == WAIT_TIMEOUT;
                        // SAFETY: the request is still pending; cancel it,
                        // then wait for cancellation completion so the
                        // stack `overlapped` is no longer referenced after
                        // this function returns.
                        unsafe {
                            let _ = CancelIoEx(self.handle(), Some(&raw const overlapped));
                        }
                        let mut ignored: u32 = 0;
                        // SAFETY: the OVERLAPPED is still live; bWait=true
                        // blocks until the cancelled request completes.
                        unsafe {
                            let _ = GetOverlappedResult(
                                self.handle(),
                                &raw const overlapped,
                                core::ptr::addr_of_mut!(ignored),
                                true,
                            );
                        }
                        if timed_out {
                            Err(io::Error::new(
                                io::ErrorKind::TimedOut,
                                "ssh-agent named pipe operation timed out",
                            ))
                        } else {
                            Err(io::Error::last_os_error())
                        }
                    }
                }
                Err(error) if is_broken_pipe(&error) => Ok(0),
                Err(error) => Err(os_error(&error)),
            }
        }
    }

    impl Read for AgentPipeStream {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            if buf.is_empty() {
                return Ok(0);
            }
            self.overlapped_io(|handle, transferred, overlapped| {
                // SAFETY: `buf` is valid for writes of its length for the
                // whole call; `transferred` and `overlapped` are valid
                // out-pointers; `handle` is open.
                unsafe {
                    ReadFile(
                        handle,
                        Some(&mut buf[..]),
                        Some(transferred),
                        Some(overlapped),
                    )
                }
            })
        }
    }

    impl Write for AgentPipeStream {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            if buf.is_empty() {
                return Ok(0);
            }
            self.overlapped_io(|handle, transferred, overlapped| {
                // SAFETY: `buf` is valid for reads of its length for the
                // whole call; `transferred` and `overlapped` are valid
                // out-pointers; `handle` is open.
                unsafe { WriteFile(handle, Some(buf), Some(transferred), Some(overlapped)) }
            })
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    fn is_win32(error: &windows::core::Error, code: WIN32_ERROR) -> bool {
        error.code().0 == (0x8007_0000u32 | code.0) as i32
    }

    fn is_broken_pipe(error: &windows::core::Error) -> bool {
        is_win32(error, ERROR_BROKEN_PIPE) || is_win32(error, ERROR_NO_DATA)
    }

    fn os_error(error: &windows::core::Error) -> io::Error {
        io::Error::from_raw_os_error(error.code().0 & 0xFFFF)
    }

    fn to_wide(text: &str) -> Vec<u16> {
        text.encode_utf16().chain(std::iter::once(0)).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn agent_frame_and_reply_bounds_roundtrip() {
        let frame = encode_agent_frame(&[AGENT_REQUEST_IDENTITIES]).expect("frame");
        assert_eq!(&frame[..4], &[0, 0, 0, 1], "4-byte big-endian length");
        assert_eq!(&frame[4..], &[AGENT_REQUEST_IDENTITIES]);
        assert!(
            encode_agent_frame(&[]).is_err(),
            "empty agent requests are refused"
        );
        assert!(
            encode_agent_frame(&vec![0u8; MAX_AGENT_PACKET + 1]).is_err(),
            "oversized agent requests are refused"
        );
        assert_eq!(parse_agent_reply_len(4u32.to_be_bytes()).expect("len"), 4);
        assert!(
            parse_agent_reply_len(0u32.to_be_bytes()).is_err(),
            "zero-length replies are refused"
        );
        assert!(
            parse_agent_reply_len(
                u32::try_from(MAX_AGENT_PACKET + 1)
                    .expect("len")
                    .to_be_bytes()
            )
            .is_err(),
            "oversized replies are refused"
        );
    }

    #[test]
    fn windows_pipe_path_precedence() {
        assert_eq!(
            resolve_windows_pipe_path(None, None).expect("default pipe"),
            r"\\.\pipe\openssh-ssh-agent",
            "default Windows agent pipe"
        );
        assert_eq!(
            resolve_windows_pipe_path(None, Some("")).expect("empty env ignored"),
            r"\\.\pipe\openssh-ssh-agent",
            "empty SSH_AUTH_SOCK falls back to the default pipe"
        );
        assert_eq!(
            resolve_windows_pipe_path(None, Some(r"\\.\pipe\ssh-custom")).expect("env pipe"),
            r"\\.\pipe\ssh-custom",
            "SSH_AUTH_SOCK overrides the default pipe"
        );
        assert_eq!(
            resolve_windows_pipe_path(Some(r"\\.\pipe\explicit"), Some(r"\\.\pipe\ssh-custom"))
                .expect("explicit pipe"),
            r"\\.\pipe\explicit",
            "explicit agent_socket wins over SSH_AUTH_SOCK"
        );
        let error = resolve_windows_pipe_path(Some("  "), Some(r"\\.\pipe\ssh-custom"))
            .expect_err("blank explicit path refused");
        assert!(error.to_string().contains("empty"), "{error}");
    }

    #[test]
    fn agent_identity_and_signature_replies_parse_bounded() {
        let reply = vec![
            AGENT_IDENTITIES_ANSWER,
            0,
            0,
            0,
            1,
            0,
            0,
            0,
            3,
            b'k',
            b'e',
            b'y',
            0,
            0,
            0,
            1,
            b'c',
        ];
        let identities = parse_identities_answer(&reply).expect("identities");
        assert_eq!(
            identities,
            vec![AgentIdentity {
                blob: b"key".to_vec()
            }],
            "identity blob and comment parse"
        );
        let error = parse_identities_answer(&[AGENT_FAILURE]).expect_err("agent failure");
        assert!(error.to_string().contains("refused"), "{error}");
        let huge = vec![AGENT_IDENTITIES_ANSWER, 0, 1, 0, 0];
        assert!(
            parse_identities_answer(&huge).is_err(),
            "identity count bound enforced"
        );
        let truncated = vec![AGENT_IDENTITIES_ANSWER, 0, 0, 0, 1];
        assert!(
            parse_identities_answer(&truncated).is_err(),
            "truncated identity reply rejected"
        );

        let reply = vec![AGENT_SIGN_RESPONSE, 0, 0, 0, 3, b's', b'i', b'g'];
        assert_eq!(
            parse_sign_response(&reply).expect("signature"),
            b"sig".to_vec(),
            "signature reply parses"
        );
        let mut trailing = reply;
        trailing.push(0);
        assert!(
            parse_sign_response(&trailing).is_err(),
            "trailing reply bytes rejected"
        );
        let empty = vec![AGENT_SIGN_RESPONSE, 0, 0, 0, 0];
        assert!(
            parse_sign_response(&empty).is_err(),
            "empty signature rejected"
        );
        assert!(parse_sign_response(&[]).is_err(), "empty reply rejected");
        assert!(
            parse_sign_response(&[9, 0, 0, 0, 0]).is_err(),
            "unexpected response type rejected"
        );
    }
}
