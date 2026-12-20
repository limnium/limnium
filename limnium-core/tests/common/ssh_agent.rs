//! Local mock `ssh-agent` server for authentication tests (Unix only).
//!
//! Speaks the OpenSSH agent protocol subset used by the SFTP client:
//! `SSH_AGENTC_REQUEST_IDENTITIES`/`SSH_AGENT_IDENTITIES_ANSWER` and
//! `SSH_AGENTC_SIGN_REQUEST`/`SSH_AGENT_SIGN_RESPONSE`. Signs with a
//! single Ed25519 test key and advertises optional extra identities so
//! tests can verify unsupported keys are skipped. Bound to a unique
//! `/tmp` Unix socket; never touches the real agent.

#![allow(dead_code)]

use std::io::{Read, Write};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::Duration;

use ed25519_dalek::{Signer, SigningKey};

const AGENT_FAILURE: u8 = 5;
const AGENT_REQUEST_IDENTITIES: u8 = 11;
const AGENT_IDENTITIES_ANSWER: u8 = 12;
const AGENT_SIGN_REQUEST: u8 = 13;
const AGENT_SIGN_RESPONSE: u8 = 14;
const MAX_AGENT_PACKET: usize = 256 * 1024;

pub fn ed25519_blob(signing: &SigningKey) -> Vec<u8> {
    let public = signing.verifying_key().to_bytes();
    let mut blob = Vec::with_capacity(4 + 11 + 4 + 32);
    blob.extend_from_slice(&11u32.to_be_bytes());
    blob.extend_from_slice(b"ssh-ed25519");
    blob.extend_from_slice(&32u32.to_be_bytes());
    blob.extend_from_slice(&public);
    blob
}

pub struct MockSshAgent {
    path: PathBuf,
    shutdown: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
    sign_count: Arc<AtomicU64>,
}

impl MockSshAgent {
    /// Start a mock agent in a unique `/tmp` socket. `extra_identities`
    /// are advertised before the signing key's identity.
    pub fn start(signing: SigningKey, extra_identities: Vec<Vec<u8>>) -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let n = NEXT.fetch_add(1, Ordering::Relaxed);
        let path = PathBuf::from(format!(
            "/tmp/limnium-agent-{}-{n}.sock",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&path);
        let listener = UnixListener::bind(&path).expect("bind mock ssh-agent");
        listener
            .set_nonblocking(true)
            .expect("nonblocking mock agent");
        let mut identities = extra_identities;
        let primary = ed25519_blob(&signing);
        identities.push(primary);
        let identities = Arc::new(identities);
        let shutdown = Arc::new(AtomicBool::new(false));
        let sign_count = Arc::new(AtomicU64::new(0));
        let thread_shutdown = Arc::clone(&shutdown);
        let thread_count = Arc::clone(&sign_count);
        let thread = thread::spawn(move || {
            while !thread_shutdown.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((stream, _)) => {
                        let _ = stream.set_nonblocking(false);
                        let signing = signing.clone();
                        let identities = Arc::clone(&identities);
                        let sign_count = Arc::clone(&thread_count);
                        thread::spawn(move || {
                            let _ = handle_connection(stream, &signing, &identities, &sign_count);
                        });
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        });
        Self {
            path,
            shutdown,
            thread: Some(thread),
            sign_count,
        }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn socket_path(&self) -> String {
        self.path.to_string_lossy().to_string()
    }

    pub fn sign_count(&self) -> u64 {
        self.sign_count.load(Ordering::Relaxed)
    }
}

impl Drop for MockSshAgent {
    fn drop(&mut self) {
        self.shutdown.store(true, Ordering::Relaxed);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
        let _ = std::fs::remove_file(&self.path);
    }
}

fn read_u32(data: &[u8], pos: &mut usize) -> Result<u32, String> {
    let end = pos
        .checked_add(4)
        .filter(|end| *end <= data.len())
        .ok_or("short field")?;
    let value = u32::from_be_bytes([data[*pos], data[*pos + 1], data[*pos + 2], data[*pos + 3]]);
    *pos = end;
    Ok(value)
}

fn read_string<'a>(data: &'a [u8], pos: &mut usize) -> Result<&'a [u8], String> {
    let len = read_u32(data, pos)? as usize;
    let end = pos
        .checked_add(len)
        .filter(|end| *end <= data.len())
        .ok_or("short string")?;
    let slice = &data[*pos..end];
    *pos = end;
    Ok(slice)
}

fn push_string(out: &mut Vec<u8>, value: &[u8]) {
    out.extend_from_slice(&u32::try_from(value.len()).unwrap_or(u32::MAX).to_be_bytes());
    out.extend_from_slice(value);
}

fn handle_connection(
    mut stream: UnixStream,
    signing: &SigningKey,
    identities: &[Vec<u8>],
    sign_count: &AtomicU64,
) -> Result<(), String> {
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .map_err(|error| error.to_string())?;
    stream
        .set_write_timeout(Some(Duration::from_secs(5)))
        .map_err(|error| error.to_string())?;
    loop {
        let mut header = [0u8; 4];
        if stream.read_exact(&mut header).is_err() {
            return Ok(());
        }
        let len = u32::from_be_bytes(header) as usize;
        if len == 0 || len > MAX_AGENT_PACKET {
            return Err(format!("bad agent message length {len}"));
        }
        let mut message = vec![0u8; len];
        stream
            .read_exact(&mut message)
            .map_err(|error| error.to_string())?;
        let reply = handle_message(&message, signing, identities, sign_count);
        let reply_len = u32::try_from(reply.len()).map_err(|_| "reply too large".to_string())?;
        stream
            .write_all(&reply_len.to_be_bytes())
            .map_err(|error| error.to_string())?;
        stream
            .write_all(&reply)
            .map_err(|error| error.to_string())?;
        stream.flush().map_err(|error| error.to_string())?;
    }
}

fn cert_matches_ed25519_key(blob: &[u8], public: &[u8; 32]) -> bool {
    let mut pos = 0usize;
    let Ok(key_type) = read_string(blob, &mut pos) else {
        return false;
    };
    if key_type != b"ssh-ed25519-cert-v01@openssh.com" {
        return false;
    }
    if read_string(blob, &mut pos).is_err() {
        return false;
    }
    matches!(read_string(blob, &mut pos), Ok(key) if key == public)
}

fn handle_message(
    message: &[u8],
    signing: &SigningKey,
    identities: &[Vec<u8>],
    sign_count: &AtomicU64,
) -> Vec<u8> {
    let Some(kind) = message.first().copied() else {
        return vec![AGENT_FAILURE];
    };
    match kind {
        AGENT_REQUEST_IDENTITIES => {
            let mut reply = vec![AGENT_IDENTITIES_ANSWER];
            reply.extend_from_slice(
                &u32::try_from(identities.len())
                    .unwrap_or(u32::MAX)
                    .to_be_bytes(),
            );
            for blob in identities {
                push_string(&mut reply, blob);
                push_string(&mut reply, b"mock identity");
            }
            reply
        }
        AGENT_SIGN_REQUEST => {
            let mut pos = 1usize;
            let Ok(key_blob) = read_string(message, &mut pos) else {
                return vec![AGENT_FAILURE];
            };
            let Ok(data) = read_string(message, &mut pos) else {
                return vec![AGENT_FAILURE];
            };
            let Ok(_flags) = read_u32(message, &mut pos) else {
                return vec![AGENT_FAILURE];
            };
            let primary = ed25519_blob(signing);
            let public = signing.verifying_key().to_bytes();
            if key_blob != primary.as_slice() && !cert_matches_ed25519_key(key_blob, &public) {
                return vec![AGENT_FAILURE];
            }
            let signature: ed25519_dalek::Signature = signing.sign(data);
            let mut sig_blob = Vec::new();
            push_string(&mut sig_blob, b"ssh-ed25519");
            push_string(&mut sig_blob, &signature.to_bytes());
            let mut reply = vec![AGENT_SIGN_RESPONSE];
            push_string(&mut reply, &sig_blob);
            sign_count.fetch_add(1, Ordering::Relaxed);
            reply
        }
        _ => vec![AGENT_FAILURE],
    }
}
