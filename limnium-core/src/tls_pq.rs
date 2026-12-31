//! Pure-Rust hybrid `X25519MLKEM768` TLS key exchange (#292).
//!
//! `rustls-rustcrypto` 0.1.0-pre.0 ships only the classical KX groups
//! (`X25519`, `secp256r1`, `secp384r1`). The product's TLS stack is
//! pure Rust (no `aws-lc-rs`/`ring`), so this module implements the IANA
//! `X25519MLKEM768` group (`0x11ec`, `draft-ietf-tls-ecdhe-mlkem`) as a
//! [`rustls::crypto::SupportedKxGroup`] on top of the same pure-Rust
//! `fips203` ML-KEM-768 and `x25519-dalek` crates the engine's key wrap
//! already uses:
//!
//! * client key share: `ML-KEM-768 encapsulation key (1184) || X25519 public key (32)`
//! * server key share: `ML-KEM-768 ciphertext (1088) || X25519 public key (32)`
//! * shared secret: `ML-KEM-768 shared secret (32) || X25519 shared secret (32)`
//!
//! The hybrid group keeps the classical X25519 component available as
//! rustls's `hybrid_component`, so a `HybridPreferred` peer can still
//! complete an X25519 handshake with a classical-only peer, while a
//! `HybridRequired` peer offers only `X25519MLKEM768` and fails the
//! handshake closed instead of downgrading.
//!
//! Negotiation policy ([`TlsKxPolicy`]) is opt-in:
//!
//! * `compat` (default) — unchanged classical groups (`X25519`,
//!   `secp256r1`, `secp384r1`).
//! * `hybrid-preferred` — `X25519MLKEM768` first, classical fallback.
//! * `hybrid-required` — `X25519MLKEM768` only; a peer that cannot
//!   negotiate the hybrid group is refused (fail closed).

use std::fmt;

use fips203::ml_kem_768;
use fips203::traits::{Decaps, Encaps, KeyGen, SerDes};
use rand_core::{OsRng, RngCore};
use rustls::crypto::{ActiveKeyExchange, CompletedKeyExchange, SharedSecret, SupportedKxGroup};
use rustls::{Error, NamedGroup, PeerMisbehaved, ProtocolVersion};
use serde::{Deserialize, Serialize};
use x25519_dalek::{PublicKey as X25519Public, StaticSecret as X25519Secret};

use crate::error::{Result, VaultError};

/// Environment variable selecting the TLS key-exchange policy
/// (`compat`, `hybrid-preferred`, `hybrid-required`).
pub const TLS_KX_POLICY_ENV: &str = "LIMNIUM_TLS_KX";
/// ML-KEM-768 encapsulation key length.
pub const MLKEM768_ENCAPS_KEY_LEN: usize = ml_kem_768::EK_LEN;
/// ML-KEM-768 ciphertext length.
pub const MLKEM768_CIPHERTEXT_LEN: usize = ml_kem_768::CT_LEN;
/// X25519 public key length.
pub const X25519_KEY_LEN: usize = 32;
/// Hybrid client key share length: ML-KEM-768 encapsulation key +
/// X25519 public key.
pub const X25519MLKEM768_CLIENT_SHARE_LEN: usize = MLKEM768_ENCAPS_KEY_LEN + X25519_KEY_LEN;
/// Hybrid server key share length: ML-KEM-768 ciphertext + X25519
/// public key.
pub const X25519MLKEM768_SERVER_SHARE_LEN: usize = MLKEM768_CIPHERTEXT_LEN + X25519_KEY_LEN;
/// Hybrid shared-secret length: ML-KEM-768 secret + X25519 secret.
pub const X25519MLKEM768_SECRET_LEN: usize = 32 + 32;

const INVALID_KEY_SHARE: Error = Error::PeerMisbehaved(PeerMisbehaved::InvalidKeyShare);

/// TLS key-exchange negotiation policy (#292).
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum TlsKxPolicy {
    /// Classical groups only (the default; unchanged behavior).
    #[default]
    Compat,
    /// Offer `X25519MLKEM768` first with classical fallback.
    HybridPreferred,
    /// Require `X25519MLKEM768`; fail closed if the peer cannot
    /// negotiate it (no downgrade).
    HybridRequired,
}

impl TlsKxPolicy {
    /// Stable CLI / config name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Compat => "compat",
            Self::HybridPreferred => "hybrid-preferred",
            Self::HybridRequired => "hybrid-required",
        }
    }

    /// Parse a policy name.
    ///
    /// # Errors
    ///
    /// Returns [`VaultError::Corrupt`] for an unknown policy name.
    pub fn parse(value: &str) -> Result<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "" | "compat" | "classical" | "default" => Ok(Self::Compat),
            "hybrid-preferred" | "preferred" | "pq" | "hybrid" => Ok(Self::HybridPreferred),
            "hybrid-required" | "required" | "enforce-minimum" | "pq-only" => {
                Ok(Self::HybridRequired)
            }
            other => Err(VaultError::Corrupt(format!(
                "unknown TLS key-exchange policy `{other}` (expected compat, hybrid-preferred, or hybrid-required)"
            ))),
        }
    }

    /// Parse an optional config value, honoring the `LIMNIUM_TLS_KX`
    /// environment override. The environment value wins only when
    /// `explicit` is `None`.
    ///
    /// # Errors
    ///
    /// Returns [`VaultError::Corrupt`] for an unknown policy name.
    pub fn resolve(explicit: Option<&str>) -> Result<Self> {
        if let Some(value) = explicit {
            return Self::parse(value);
        }
        match std::env::var(TLS_KX_POLICY_ENV) {
            Ok(value) if !value.trim().is_empty() => Self::parse(&value),
            _ => Ok(Self::Compat),
        }
    }

    /// Whether the hybrid group is offered at all.
    #[must_use]
    pub const fn offers_hybrid(self) -> bool {
        !matches!(self, Self::Compat)
    }

    /// Whether a classical-only negotiation must be refused.
    #[must_use]
    pub const fn requires_hybrid(self) -> bool {
        matches!(self, Self::HybridRequired)
    }

    /// Name of the negotiated group required by this policy, when any.
    #[must_use]
    pub const fn required_group(self) -> Option<NamedGroup> {
        match self {
            Self::HybridRequired => Some(NamedGroup::X25519MLKEM768),
            Self::Compat | Self::HybridPreferred => None,
        }
    }
}

/// Pure-Rust `X25519MLKEM768` key exchange group.
#[derive(Debug)]
pub struct X25519MlKem768;

/// The single static instance offered to rustls providers.
pub static X25519_MLKEM768: X25519MlKem768 = X25519MlKem768;

impl SupportedKxGroup for X25519MlKem768 {
    fn name(&self) -> NamedGroup {
        NamedGroup::X25519MLKEM768
    }

    fn ffdhe_group(&self) -> Option<rustls::ffdhe_groups::FfdheGroup<'static>> {
        None
    }

    fn usable_for_version(&self, version: ProtocolVersion) -> bool {
        version == ProtocolVersion::TLSv1_3
    }

    fn start(&self) -> std::result::Result<Box<dyn ActiveKeyExchange>, Error> {
        let mut rng = OsRng;
        let (encaps, decaps) = ml_kem_768::KG::try_keygen_with_rng(&mut rng)
            .map_err(|_| Error::General("ML-KEM-768 keygen failed".into()))?;
        let encaps_bytes = encaps.into_bytes();
        let mut x25519_seed = [0u8; X25519_KEY_LEN];
        rng.try_fill_bytes(&mut x25519_seed)
            .map_err(|_| Error::General("X25519 ephemeral keygen failed".into()))?;
        let x25519_secret = X25519Secret::from(x25519_seed);
        let x25519_public = X25519Public::from(&x25519_secret);
        let mut pub_key = Vec::with_capacity(X25519MLKEM768_CLIENT_SHARE_LEN);
        pub_key.extend_from_slice(&encaps_bytes);
        pub_key.extend_from_slice(x25519_public.as_bytes());
        Ok(Box::new(ActiveClient {
            decaps,
            x25519_secret,
            x25519_public: *x25519_public.as_bytes(),
            pub_key,
        }))
    }

    fn start_and_complete(
        &self,
        client_share: &[u8],
    ) -> std::result::Result<CompletedKeyExchange, Error> {
        if client_share.len() != X25519MLKEM768_CLIENT_SHARE_LEN {
            return Err(INVALID_KEY_SHARE);
        }
        let ek: [u8; MLKEM768_ENCAPS_KEY_LEN] = client_share[..MLKEM768_ENCAPS_KEY_LEN]
            .try_into()
            .map_err(|_| INVALID_KEY_SHARE)?;
        let client_x25519: [u8; X25519_KEY_LEN] = client_share[MLKEM768_ENCAPS_KEY_LEN..]
            .try_into()
            .map_err(|_| INVALID_KEY_SHARE)?;
        let ek = ml_kem_768::EncapsKey::try_from_bytes(ek).map_err(|_| INVALID_KEY_SHARE)?;
        let mut rng = OsRng;
        let (pq_secret, ciphertext) = ek
            .try_encaps_with_rng(&mut rng)
            .map_err(|_| INVALID_KEY_SHARE)?;
        let ciphertext_bytes = ciphertext.into_bytes();
        let mut x25519_seed = [0u8; X25519_KEY_LEN];
        rng.try_fill_bytes(&mut x25519_seed)
            .map_err(|_| Error::General("X25519 ephemeral keygen failed".into()))?;
        let x25519_secret = X25519Secret::from(x25519_seed);
        let x25519_public = X25519Public::from(&x25519_secret);
        let classical_secret = x25519_secret.diffie_hellman(&X25519Public::from(client_x25519));
        let mut pub_key = Vec::with_capacity(X25519MLKEM768_SERVER_SHARE_LEN);
        pub_key.extend_from_slice(&ciphertext_bytes);
        pub_key.extend_from_slice(x25519_public.as_bytes());
        let mut secret = [0u8; X25519MLKEM768_SECRET_LEN];
        secret[..32].copy_from_slice(&pq_secret.into_bytes());
        secret[32..].copy_from_slice(classical_secret.as_bytes());
        Ok(CompletedKeyExchange {
            group: NamedGroup::X25519MLKEM768,
            pub_key,
            secret: SharedSecret::from(secret.as_slice()),
        })
    }
}

struct ActiveClient {
    decaps: ml_kem_768::DecapsKey,
    x25519_secret: X25519Secret,
    x25519_public: [u8; X25519_KEY_LEN],
    pub_key: Vec<u8>,
}

impl fmt::Debug for ActiveClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ActiveClient")
            .field("group", &NamedGroup::X25519MLKEM768)
            .finish_non_exhaustive()
    }
}

impl ActiveKeyExchange for ActiveClient {
    fn complete(self: Box<Self>, peer_pub_key: &[u8]) -> std::result::Result<SharedSecret, Error> {
        if peer_pub_key.len() != X25519MLKEM768_SERVER_SHARE_LEN {
            return Err(INVALID_KEY_SHARE);
        }
        let ct: [u8; MLKEM768_CIPHERTEXT_LEN] = peer_pub_key[..MLKEM768_CIPHERTEXT_LEN]
            .try_into()
            .map_err(|_| INVALID_KEY_SHARE)?;
        let server_x25519: [u8; X25519_KEY_LEN] = peer_pub_key[MLKEM768_CIPHERTEXT_LEN..]
            .try_into()
            .map_err(|_| INVALID_KEY_SHARE)?;
        let ct = ml_kem_768::CipherText::try_from_bytes(ct).map_err(|_| INVALID_KEY_SHARE)?;
        let pq_secret = self.decaps.try_decaps(&ct).map_err(|_| INVALID_KEY_SHARE)?;
        let classical_secret = self
            .x25519_secret
            .diffie_hellman(&X25519Public::from(server_x25519));
        let mut secret = [0u8; X25519MLKEM768_SECRET_LEN];
        secret[..32].copy_from_slice(&pq_secret.into_bytes());
        secret[32..].copy_from_slice(classical_secret.as_bytes());
        Ok(SharedSecret::from(secret.as_slice()))
    }

    fn pub_key(&self) -> &[u8] {
        &self.pub_key
    }

    fn group(&self) -> NamedGroup {
        NamedGroup::X25519MLKEM768
    }

    fn hybrid_component(&self) -> Option<(NamedGroup, &[u8])> {
        Some((NamedGroup::X25519, &self.x25519_public))
    }

    fn complete_hybrid_component(
        self: Box<Self>,
        peer_pub_key: &[u8],
    ) -> std::result::Result<SharedSecret, Error> {
        let peer: [u8; X25519_KEY_LEN] = peer_pub_key.try_into().map_err(|_| INVALID_KEY_SHARE)?;
        let secret = self.x25519_secret.diffie_hellman(&X25519Public::from(peer));
        Ok(SharedSecret::from(secret.as_bytes().as_slice()))
    }
}

/// Build the pure-Rust rustls [`CryptoProvider`](rustls::crypto::CryptoProvider)
/// for `policy`: the `RustCrypto` cipher suites and signature
/// verification algorithms with the KX group list selected by the
/// policy.
#[must_use]
pub fn provider_for_policy(policy: TlsKxPolicy) -> rustls::crypto::CryptoProvider {
    let mut provider = rustls_rustcrypto::provider();
    match policy {
        TlsKxPolicy::Compat => {}
        TlsKxPolicy::HybridPreferred => {
            let mut groups: Vec<&'static dyn SupportedKxGroup> =
                Vec::with_capacity(provider.kx_groups.len() + 1);
            groups.push(&X25519_MLKEM768);
            groups.extend(provider.kx_groups.iter().copied());
            provider.kx_groups = groups;
        }
        TlsKxPolicy::HybridRequired => {
            provider.kx_groups = vec![&X25519_MLKEM768];
        }
    }
    provider
}

/// Names of the KX groups offered by `provider`, in deterministic order.
#[must_use]
pub fn kx_group_names(provider: &rustls::crypto::CryptoProvider) -> Vec<String> {
    provider
        .kx_groups
        .iter()
        .map(|group| format!("{:?}", group.name()))
        .collect()
}

/// Human-readable name of the group negotiated on a TLS connection.
///
/// # Errors
///
/// Returns [`VaultError::Corrupt`] when no key exchange has been
/// negotiated (the handshake did not complete).
pub fn negotiated_group_name(conn: &rustls::CommonState) -> Result<String> {
    conn.negotiated_key_exchange_group()
        .map(|group| format!("{:?}", group.name()))
        .ok_or_else(|| {
            VaultError::Corrupt("TLS handshake did not negotiate a key exchange group".into())
        })
}

/// Enforce `policy`'s minimum on a completed TLS connection: a
/// `hybrid-required` policy refuses any connection that did not
/// negotiate `X25519MLKEM768` (fail closed on downgrade).
///
/// # Errors
///
/// Returns [`VaultError::Corrupt`] naming the negotiated group when the
/// policy minimum is not met.
pub fn enforce_negotiated_policy(
    conn: &rustls::CommonState,
    policy: TlsKxPolicy,
) -> Result<String> {
    let negotiated = negotiated_group_name(conn)?;
    if let Some(required) = policy.required_group() {
        let required_name = format!("{required:?}");
        if negotiated != required_name {
            return Err(VaultError::Corrupt(format!(
                "TLS key-exchange downgrade refused: policy `{}` requires {required_name}, peer negotiated {negotiated}",
                policy.as_str()
            )));
        }
    }
    Ok(negotiated)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    #[test]
    fn hybrid_group_roundtrips_between_two_peers() {
        let client = X25519_MLKEM768.start().expect("client start");
        let share = client.pub_key().to_vec();
        assert_eq!(share.len(), X25519MLKEM768_CLIENT_SHARE_LEN);
        let server = X25519_MLKEM768
            .start_and_complete(&share)
            .expect("server complete");
        assert_eq!(server.pub_key.len(), X25519MLKEM768_SERVER_SHARE_LEN);
        assert_eq!(
            server.secret.secret_bytes().len(),
            X25519MLKEM768_SECRET_LEN
        );
        let client_secret = client.complete(&server.pub_key).expect("client complete");
        assert_eq!(client_secret.secret_bytes(), server.secret.secret_bytes());
    }

    #[test]
    fn malformed_shares_are_rejected() {
        assert!(X25519_MLKEM768.start_and_complete(&[0u8; 10]).is_err());
        let client = X25519_MLKEM768.start().expect("client start");
        assert!(client.complete(&[0u8; 10]).is_err());
    }

    #[test]
    fn policy_provider_groups() {
        let compat = provider_for_policy(TlsKxPolicy::Compat);
        assert!(!kx_group_names(&compat).contains(&"X25519MLKEM768".to_string()));
        let preferred = provider_for_policy(TlsKxPolicy::HybridPreferred);
        let names = kx_group_names(&preferred);
        assert_eq!(names.first().map(String::as_str), Some("X25519MLKEM768"));
        assert!(names.contains(&"X25519".to_string()));
        let required = provider_for_policy(TlsKxPolicy::HybridRequired);
        assert_eq!(
            kx_group_names(&required),
            vec!["X25519MLKEM768".to_string()]
        );
        assert_eq!(
            TlsKxPolicy::parse("hybrid-required").expect("parse"),
            TlsKxPolicy::HybridRequired
        );
        assert!(TlsKxPolicy::parse("bogus").is_err());
    }

    /// Real rustls handshake (no network socket) between a
    /// `hybrid-required` client and server.
    #[allow(clippy::items_after_statements)]
    fn edge_handshake(
        client_policy: TlsKxPolicy,
        server_policy: TlsKxPolicy,
        cert_der: &[u8],
        key_der: &[u8],
    ) -> std::result::Result<(String, String), String> {
        let server_provider = Arc::new(provider_for_policy(server_policy));
        let client_provider = Arc::new(provider_for_policy(client_policy));
        // Build deterministic self-signed cert/key via an Ed25519 key.
        let cert = rustls::pki_types::CertificateDer::from(cert_der.to_vec());
        let key = rustls::pki_types::PrivateKeyDer::Pkcs8(
            rustls::pki_types::PrivatePkcs8KeyDer::from(key_der.to_vec()),
        );
        let server_config =
            rustls::ServerConfig::builder_with_provider(Arc::clone(&server_provider))
                .with_safe_default_protocol_versions()
                .map_err(|e| format!("server versions: {e}"))?
                .with_no_client_auth()
                .with_single_cert(vec![cert], key)
                .map_err(|e| format!("server cert: {e}"))?;
        #[derive(Debug)]
        struct NoVerify(Arc<rustls::crypto::CryptoProvider>);
        impl rustls::client::danger::ServerCertVerifier for NoVerify {
            fn verify_server_cert(
                &self,
                _end_entity: &rustls::pki_types::CertificateDer<'_>,
                _intermediates: &[rustls::pki_types::CertificateDer<'_>],
                _server_name: &rustls::pki_types::ServerName<'_>,
                _ocsp_response: &[u8],
                _now: rustls::pki_types::UnixTime,
            ) -> std::result::Result<rustls::client::danger::ServerCertVerified, rustls::Error>
            {
                Ok(rustls::client::danger::ServerCertVerified::assertion())
            }
            fn verify_tls12_signature(
                &self,
                _message: &[u8],
                _cert: &rustls::pki_types::CertificateDer<'_>,
                _dss: &rustls::DigitallySignedStruct,
            ) -> std::result::Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error>
            {
                Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
            }
            fn verify_tls13_signature(
                &self,
                message: &[u8],
                cert: &rustls::pki_types::CertificateDer<'_>,
                dss: &rustls::DigitallySignedStruct,
            ) -> std::result::Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error>
            {
                let _ = (message, cert, dss);
                Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
            }
            fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
                self.0.signature_verification_algorithms.supported_schemes()
            }
        }
        let client_config =
            rustls::ClientConfig::builder_with_provider(Arc::clone(&client_provider))
                .with_safe_default_protocol_versions()
                .map_err(|e| format!("client versions: {e}"))?
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(NoVerify(Arc::clone(&client_provider))))
                .with_no_client_auth();
        let server = rustls::ServerConnection::new(Arc::new(server_config))
            .map_err(|e| format!("server conn: {e}"))?;
        let server_name = rustls::pki_types::ServerName::try_from("localhost").expect("name");
        let client = rustls::ClientConnection::new(Arc::new(client_config), server_name)
            .map_err(|e| format!("client conn: {e}"))?;
        let mut server = rustls::Connection::Server(server);
        let mut client = rustls::Connection::Client(client);
        for _ in 0..32 {
            if !client.is_handshaking() && !server.is_handshaking() {
                let client_group = negotiated_group_name(&client).map_err(|e| e.to_string())?;
                let server_group = negotiated_group_name(&server).map_err(|e| e.to_string())?;
                // Enforce policy checks like the product paths do.
                enforce_negotiated_policy(&client, client_policy).map_err(|e| e.to_string())?;
                enforce_negotiated_policy(&server, server_policy).map_err(|e| e.to_string())?;
                return Ok((client_group, server_group));
            }
            pump_connection(&mut client, &mut server)?;
            pump_connection(&mut server, &mut client)?;
        }
        Err("handshake did not complete".to_string())
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn rustls_negotiates_hybrid_and_refuses_downgrade() {
        // Generate a self-signed Ed25519 certificate/key in pure Rust
        // (rcgen is not a dependency; use the new repo test helper).
        let (cert_der, key_der) = test_certificate();
        let (client_group, _) = edge_handshake(
            TlsKxPolicy::HybridPreferred,
            TlsKxPolicy::HybridPreferred,
            &cert_der,
            &key_der,
        )
        .expect("hybrid handshake");
        assert_eq!(client_group, "X25519MLKEM768");
        // Required on the client against a classical-only server fails.
        let err = edge_handshake(
            TlsKxPolicy::HybridRequired,
            TlsKxPolicy::Compat,
            &cert_der,
            &key_der,
        )
        .expect_err("downgrade refused");
        assert!(
            err.contains("InvalidKeyShare")
                || err.contains("no common")
                || err.contains("downgrade")
                || err.contains("peer"),
            "{err}"
        );
        // Preferred client against classical-only server falls back.
        let (client_group, _) = edge_handshake(
            TlsKxPolicy::HybridPreferred,
            TlsKxPolicy::Compat,
            &cert_der,
            &key_der,
        )
        .expect("classical fallback");
        assert_ne!(client_group, "X25519MLKEM768");
        assert!(
            matches!(client_group.as_str(), "X25519" | "secp256r1" | "secp384r1"),
            "{client_group}"
        );
    }

    fn pump_connection(
        from: &mut rustls::Connection,
        to: &mut rustls::Connection,
    ) -> std::result::Result<(), String> {
        let mut flight = Vec::new();
        while from.wants_write() {
            let _ = from.write_tls(&mut flight);
        }
        if flight.is_empty() {
            return Ok(());
        }
        let mut cursor = std::io::Cursor::new(flight);
        let _ = to.read_tls(&mut cursor);
        to.process_new_packets()
            .map_err(|e| format!("packets: {e}"))?;
        Ok(())
    }

    fn test_certificate() -> (Vec<u8>, Vec<u8>) {
        (
            include_bytes!("../tests/fixtures/tls/leaf.der").to_vec(),
            include_bytes!("../tests/fixtures/tls/leaf-key.der").to_vec(),
        )
    }
}
