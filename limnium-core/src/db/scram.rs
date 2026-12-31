//! SCRAM-SHA-256 client (RFC 5802 / RFC 7677) shared by the PostgreSQL
//! and MongoDB wire clients (#302). Pure Rust: PBKDF2-HMAC-SHA256 via
//! `pbkdf2`, HMAC via `hmac`, SHA-256 via `sha2`.
//!
//! The client verifies the server signature (`v=`) in the
//! server-final message; a mismatch fails the connection.

use base64::Engine as _;
use hmac::{Hmac, Mac as _};
use pbkdf2::pbkdf2_hmac;
use sha2::{Digest as _, Sha256};

use crate::error::{Result, VaultError};

type HmacSha256 = Hmac<Sha256>;

/// SCRAM-SHA-256 client state for one authentication exchange.
pub(crate) struct ScramClient {
    password: String,
    client_nonce: String,
    client_first_bare: String,
    server_signature: Option<String>,
}

impl ScramClient {
    /// Start a SCRAM-SHA-256 exchange.
    pub(crate) fn new(username: &str, password: &str) -> Result<Self> {
        let nonce = super::wire::hex(&super::wire::random_bytes(18)?);
        let escaped_user = username.replace('=', "=3D").replace(',', "=2C");
        let client_first_bare = format!("n={escaped_user},r={nonce}");
        Ok(Self {
            password: password.to_string(),
            client_nonce: nonce,
            client_first_bare,
            server_signature: None,
        })
    }

    /// `n,,n=<user>,r=<nonce>` (no channel binding).
    #[must_use]
    pub(crate) fn client_first_message(&self) -> String {
        format!("n,,{}", self.client_first_bare)
    }

    /// Process the server-first message and produce the client-final
    /// message (`c=biws,r=<nonce>,p=<proof>`).
    pub(crate) fn client_final_message(&mut self, server_first: &str) -> Result<String> {
        let mut nonce = None;
        let mut salt = None;
        let mut iterations = None;
        for part in server_first.split(',') {
            if let Some(value) = part.strip_prefix("r=") {
                nonce = Some(value.to_string());
            } else if let Some(value) = part.strip_prefix("s=") {
                salt = Some(value.to_string());
            } else if let Some(value) = part.strip_prefix("i=") {
                iterations = value.parse::<u32>().ok();
            }
        }
        let server_nonce = nonce
            .ok_or_else(|| VaultError::Corrupt("scram: server-first missing nonce".to_string()))?;
        if !server_nonce.starts_with(&self.client_nonce) {
            return Err(VaultError::Corrupt(
                "scram: server nonce does not extend the client nonce".to_string(),
            ));
        }
        let salt_bytes = base64::engine::general_purpose::STANDARD
            .decode(salt.ok_or_else(|| {
                VaultError::Corrupt("scram: server-first missing salt".to_string())
            })?)
            .map_err(|error| VaultError::Corrupt(format!("scram: salt: {error}")))?;
        let iterations = iterations.ok_or_else(|| {
            VaultError::Corrupt("scram: server-first missing iteration count".to_string())
        })?;
        if iterations == 0 || iterations > 10_000_000 {
            return Err(VaultError::Corrupt(format!(
                "scram: iteration count out of range: {iterations}"
            )));
        }
        let mut salted = [0u8; 32];
        pbkdf2_hmac::<Sha256>(
            self.password.as_bytes(),
            &salt_bytes,
            iterations,
            &mut salted,
        );
        let client_key = hmac_sha256(&salted, b"Client Key")?;
        let stored_key = Sha256::digest(&client_key);
        let client_final_without_proof = format!("c=biws,r={server_nonce}");
        let auth_message = format!(
            "{},{},{}",
            self.client_first_bare, server_first, client_final_without_proof
        );
        let client_signature = hmac_sha256(stored_key.as_slice(), auth_message.as_bytes())?;
        let proof: Vec<u8> = client_key
            .iter()
            .zip(client_signature.iter())
            .map(|(a, b)| a ^ b)
            .collect();
        let server_key = hmac_sha256(&salted, b"Server Key")?;
        self.server_signature = Some(
            base64::engine::general_purpose::STANDARD
                .encode(hmac_sha256(&server_key, auth_message.as_bytes())?),
        );
        Ok(format!(
            "{client_final_without_proof},p={}",
            base64::engine::general_purpose::STANDARD.encode(proof)
        ))
    }

    /// Verify the server-final message (`v=<signature>`).
    pub(crate) fn verify_server_final(&self, server_final: &str) -> Result<()> {
        let expected = self.server_signature.as_deref().ok_or_else(|| {
            VaultError::Corrupt("scram: server-final before client-final".to_string())
        })?;
        let mut signature = None;
        for part in server_final.split(',') {
            if let Some(value) = part.strip_prefix("v=") {
                signature = Some(value);
            } else if part.starts_with("e=") {
                return Err(VaultError::Corrupt(format!(
                    "scram: authentication failed: {server_final}"
                )));
            }
        }
        if signature != Some(expected) {
            return Err(VaultError::Corrupt(
                "scram: server signature mismatch".to_string(),
            ));
        }
        Ok(())
    }
}

fn hmac_sha256(key: &[u8], data: &[u8]) -> Result<Vec<u8>> {
    let mut mac = HmacSha256::new_from_slice(key)
        .map_err(|error| VaultError::Corrupt(format!("scram: hmac: {error}")))?;
    mac.update(data);
    Ok(mac.finalize().into_bytes().to_vec())
}
