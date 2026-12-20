//! Minimal pure-Rust SSH agent client (`ssh-agent` protocol) for the
//! SFTP provider's optional `agent: true` authentication.
//!
//! Speaks the OpenSSH agent protocol over the Unix domain socket named
//! by `SSH_AUTH_SOCK` (or an explicit socket path):
//! `SSH_AGENTC_REQUEST_IDENTITIES` (11) /
//! `SSH_AGENT_IDENTITIES_ANSWER` (12), and `SSH_AGENTC_SIGN_REQUEST`
//! (13) / `SSH_AGENT_SIGN_RESPONSE` (14). Every reply is length-bounded
//! and parsed with the shared bounds-checked wire reader. Only key blobs
//! and signatures are handled here; private key material never leaves
//! the agent, and nothing is logged.
//!
//! Unix only: on other platforms `connect` returns a clear configuration
//! error (Windows' `\\.\pipe\openssh-ssh-agent` named pipe is not
//! implemented, as std has no safe named-pipe client).

use std::time::Duration;

use crate::ssh::SshError;
#[cfg(unix)]
use crate::wire::{WireReader, WireWriter};

#[cfg(unix)]
const MAX_AGENT_PACKET: usize = 256 * 1024;
#[cfg(unix)]
const MAX_AGENT_IDENTITIES: usize = 256;
#[cfg(unix)]
const MAX_AGENT_KEY_BLOB: usize = 64 * 1024;
#[cfg(unix)]
const MAX_AGENT_SIGNATURE: usize = 64 * 1024;

#[cfg(unix)]
const AGENT_FAILURE: u8 = 5;
#[cfg(unix)]
const AGENT_REQUEST_IDENTITIES: u8 = 11;
#[cfg(unix)]
const AGENT_IDENTITIES_ANSWER: u8 = 12;
#[cfg(unix)]
const AGENT_SIGN_REQUEST: u8 = 13;
#[cfg(unix)]
const AGENT_SIGN_RESPONSE: u8 = 14;

/// One public-key identity advertised by the agent.
#[derive(Clone)]
pub(crate) struct AgentIdentity {
    pub(crate) blob: Vec<u8>,
}

#[cfg(unix)]
pub(crate) struct SshAgent {
    stream: std::os::unix::net::UnixStream,
}

#[cfg(not(unix))]
#[allow(dead_code)]
pub(crate) struct SshAgent {
    _private: (),
}

#[cfg(unix)]
#[allow(clippy::needless_pass_by_value)]
fn wire_agent(err: String) -> SshError {
    SshError::Protocol(format!("ssh-agent wire: {err}"))
}

impl SshAgent {
    /// Connect to the agent at `socket` (or `SSH_AUTH_SOCK` when `None`).
    /// `timeout` bounds blocking reads/writes on the socket.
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
        #[cfg(not(unix))]
        {
            let _ = (socket, timeout);
            Err(SshError::Config(
                "ssh-agent authentication is supported on Unix via SSH_AUTH_SOCK only \
                 (Windows named pipes are not implemented)"
                    .to_string(),
            ))
        }
    }

    #[cfg(unix)]
    fn exchange(&mut self, message: &[u8]) -> Result<Vec<u8>, SshError> {
        use std::io::{Read, Write};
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
        self.stream.write_all(&frame).map_err(SshError::Transport)?;
        self.stream.flush().map_err(SshError::Transport)?;
        let mut header = [0u8; 4];
        self.stream
            .read_exact(&mut header)
            .map_err(SshError::Transport)?;
        let reply_len = u32::from_be_bytes(header) as usize;
        if reply_len == 0 || reply_len > MAX_AGENT_PACKET {
            return Err(SshError::Protocol(format!(
                "ssh-agent reply length {reply_len} outside bounds"
            )));
        }
        let mut body = vec![0u8; reply_len];
        self.stream
            .read_exact(&mut body)
            .map_err(SshError::Transport)?;
        Ok(body)
    }

    /// List public-key identities from the agent.
    #[cfg(unix)]
    pub(crate) fn list_identities(&mut self) -> Result<Vec<AgentIdentity>, SshError> {
        let reply = self.exchange(&[AGENT_REQUEST_IDENTITIES])?;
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

    /// Ask the agent to sign `data` with the key identified by
    /// `key_blob`. `flags` selects RSA SHA-2 (`SSH_AGENT_RSA_SHA2_256 =
    /// 0x02`, `SSH_AGENT_RSA_SHA2_512 = 0x04`). Returns the SSH signature
    /// blob (`string algorithm || string signature`).
    #[cfg(unix)]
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

    #[cfg(not(unix))]
    #[allow(clippy::unused_self)]
    pub(crate) fn list_identities(&mut self) -> Result<Vec<AgentIdentity>, SshError> {
        Err(SshError::Config(
            "ssh-agent authentication is supported on Unix only".to_string(),
        ))
    }

    #[cfg(not(unix))]
    #[allow(clippy::unused_self)]
    pub(crate) fn sign(
        &mut self,
        _key_blob: &[u8],
        _data: &[u8],
        _flags: u32,
    ) -> Result<Vec<u8>, SshError> {
        Err(SshError::Config(
            "ssh-agent authentication is supported on Unix only".to_string(),
        ))
    }
}
