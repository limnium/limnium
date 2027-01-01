//! `limnium` — the CLI client. Works standalone (direct vault
//! access) or as a client of `limniumd` when the daemon is running.

use std::io::{BufRead as _, Read as _, Write as _};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::{CommandFactory, FromArgMatches, Parser, Subcommand, ValueEnum};
use limnium_cli::config::{self, DaemonConfig};
use limnium_cli::fmtutil::fmt_bytes;
use limnium_cli::i18n::{self, keys as i18n_keys, Locale};
use limnium_cli::ipc::{self, Request};
use limnium_core::duplicates::{ChunkSizes, DuplicateOptions, DuplicatePolicy, DuplicateReport};
use limnium_core::space::{CleanupCandidate, CleanupPlan, ReclaimOptions, ScanOptions};
use limnium_core::vaultkeys::{
    parse_recipient_key, RecipientIdentity, SigningIdentity, VaultKeyStore,
};
use limnium_core::{
    anomaly, policy as policy_engine, worm, FidelityMode, PathRule, RestoreOptions,
    RetentionPolicy, RetrievalTier, ScrubMode, ScrubOptions, SnapshotOptions, TierConfig, Vault,
    VaultConfig, WarmBackSelect,
};

#[derive(Parser)]
#[command(
    name = "limnium",
    version,
    about = "Limnium — the place of the lake: backup and multi-tier access",
    after_help = "Run `limniumd` to schedule snapshots automatically."
)]
struct Cli {
    /// Vault directory (default: `~/.limnium/vault`, or `$LIMNIUM_VAULT`).
    #[arg(long, global = true, env = "LIMNIUM_VAULT")]
    vault: Option<PathBuf>,

    /// Machine-readable JSON output.
    #[arg(long, global = true)]
    json: bool,

    /// Prefer the running daemon over direct vault access.
    #[arg(long, global = true)]
    daemon: bool,

    /// X25519 recipient identity file unlocking an encrypted vault
    /// (`--identity` / `$LIMNIUM_IDENTITY`).
    #[arg(long, global = true, env = "LIMNIUM_IDENTITY")]
    identity: Option<PathBuf>,

    /// Interface language (BCP-47 tag, e.g. `de`, `zh-Hans`); overrides `$LIMNIUM_LOCALE`.
    #[arg(long, global = true)]
    locale: Option<String>,

    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Clone, Subcommand)]
enum ConsolidateAction {
    /// Find exact duplicates and near-duplicate clusters across snapshots (pure read).
    Analyze {
        /// Restrict to these snapshot sequence numbers (default: all).
        #[arg(long = "seq")]
        seqs: Vec<u64>,
        /// Minimum Jaccard drop-overlap threshold for near-duplicate clusters.
        #[arg(long, default_value_t = 0.25)]
        min_jaccard: f64,
    },
    /// Recover original paths for a recovered snapshot from oracle snapshots.
    Reconstruct {
        /// The recovered snapshot (untrusted names/mtimes).
        recovered: u64,
        /// Oracle snapshots in priority order (e.g. Time Machine first).
        #[arg(long = "oracle")]
        oracles: Vec<u64>,
        /// Minimum Jaccard drop-overlap for near-duplicate matches.
        #[arg(long, default_value_t = 0.25)]
        min_jaccard: f64,
    },
    /// Merge snapshots into a clean staging tree with a decision report.
    Merge {
        /// Restrict to these snapshot sequence numbers (default: all).
        #[arg(long = "seq")]
        seqs: Vec<u64>,
        /// Conflict policy for near-duplicate clusters.
        #[arg(long, default_value = "newest-wins")]
        policy: String,
        /// Destination staging directory.
        #[arg(long)]
        to: PathBuf,
        /// Minimum Jaccard drop-overlap for near-duplicate clusters.
        #[arg(long, default_value_t = 0.25)]
        min_jaccard: f64,
    },
}

#[derive(Clone, Subcommand)]
enum ParityAction {
    /// Create Reed-Solomon `.ec` parity sidecars for every slab.
    Create {
        /// Data shards per slab.
        #[arg(long, default_value_t = 4)]
        k: u8,
        /// Parity shards per slab (recoverable shard losses).
        #[arg(long, default_value_t = 2)]
        m: u8,
        /// Re-encode sidecars that already exist.
        #[arg(long)]
        force: bool,
    },
    /// Regenerate parity after a loss: `--from data` re-encodes missing
    /// or damaged `.ec` sidecars from the healthy slab
    /// (parity-from-data); `--from parity` reconstructs damaged slabs
    /// from the `.ec` sidecar shards (parity-from-parity).
    Regenerate {
        /// `data` (parity-from-data) or `parity` (parity-from-parity).
        #[arg(long, default_value = "data")]
        from: String,
        /// Data shards per slab (used with --from data).
        #[arg(long, default_value_t = 4)]
        k: u8,
        /// Parity shards per slab (used with --from data).
        #[arg(long, default_value_t = 2)]
        m: u8,
        /// Re-encode sidecars that already exist (used with --from data).
        #[arg(long)]
        force: bool,
    },
}

#[derive(Clone, Subcommand)]
enum RedundancyAction {
    /// Define the redundancy topology, providers, and placement plan
    /// (`<vault>/redundancy.json`).
    Set {
        /// `mirror` | `stripe-parity` | `tiered` | `three-two-one`.
        #[arg(long)]
        topology: String,
        /// Provider specs `name:domain:media[:local][:object-lock]`.
        #[arg(long = "providers", value_delimiter = ',')]
        providers: Vec<String>,
        /// Distinct replicas (mirror).
        #[arg(long)]
        replicas: Option<usize>,
        /// Data shards per slab (stripe-parity).
        #[arg(long)]
        k: Option<u8>,
        /// Parity shards per slab (stripe-parity).
        #[arg(long)]
        m: Option<u8>,
        /// Hot provider name (tiered).
        #[arg(long)]
        hot: Option<String>,
        /// Cold-archive provider name (tiered).
        #[arg(long)]
        cold: Option<String>,
        /// Snapshot-manifest object lock: `none` | `governance` | `compliance`.
        #[arg(long = "object-lock", default_value = "none")]
        object_lock: String,
        /// Object-lock retention window in days.
        #[arg(long = "lock-days", default_value_t = 0)]
        lock_days: u32,
    },
    /// Audit the vault's slabs against the configured topology.
    Audit,
    /// Restore plan assuming one or more providers are lost.
    RestorePlan {
        /// Failed provider names (repeatable).
        #[arg(long = "failed")]
        failed: Vec<String>,
    },
}

/// S3-compatible transport options shared by `provider add`, `provider
/// setup` (#89).
#[derive(Clone, Debug, Default, clap::Args)]
struct S3AddArgs {
    /// S3-compatible endpoint URL (`http://` or `https://` host[:port]:
    /// AWS S3, B2, R2, `MinIO`, Ceph RGW, Garage).
    #[arg(long = "s3-endpoint")]
    endpoint: Option<String>,
    /// Bucket name (required with `--s3-endpoint`).
    #[arg(long)]
    bucket: Option<String>,
    /// Signing region (default `us-east-1`).
    #[arg(long)]
    region: Option<String>,
    /// Key prefix inside the bucket (e.g. `limnium/slabs/`).
    #[arg(long)]
    prefix: Option<String>,
    /// Credential reference (`env:VAR`, `file:PATH`, or
    /// `keychain:SERVICE/ACCOUNT`) or bare environment variable holding the
    /// access key id (default `AWS_ACCESS_KEY_ID`).
    #[arg(long = "access-key-env")]
    access_key_env: Option<String>,
    /// Credential reference (`env:VAR`, `file:PATH`, or
    /// `keychain:SERVICE/ACCOUNT`) or bare environment variable holding the
    /// secret access key (default `AWS_SECRET_ACCESS_KEY`).
    #[arg(long = "secret-key-env")]
    secret_key_env: Option<String>,
    /// Credential reference (`env:VAR`, `file:PATH`, or
    /// `keychain:SERVICE/ACCOUNT`) or environment variable holding a session
    /// token.
    #[arg(long = "session-token-env")]
    session_token_env: Option<String>,
    /// AWS-style INI credentials file (only the path is stored).
    #[arg(long = "credentials-file")]
    credentials_file: Option<PathBuf>,
    /// Profile inside `--credentials-file` (default `default`/`AWS_PROFILE`).
    #[arg(long = "credentials-profile")]
    credentials_profile: Option<String>,
    /// S3 storage class for PUTs (`STANDARD`, `GLACIER_IR`, `GLACIER`,
    /// `DEEP_ARCHIVE`).
    #[arg(long = "s3-object-class")]
    object_class: Option<String>,
    /// Attempts per request for retryable failures (default 3).
    #[arg(long = "max-attempts")]
    max_attempts: Option<u32>,
    /// Base retry delay in milliseconds (default 200).
    #[arg(long = "retry-delay-ms")]
    retry_delay_ms: Option<u64>,
    /// Objects at or above this size use multipart upload.
    #[arg(long = "multipart-threshold")]
    multipart_threshold: Option<u64>,
    /// Multipart part size in bytes.
    #[arg(long = "part-size")]
    part_size: Option<u64>,
    /// `HeadObject` restore polls per read for archive classes (default 1).
    #[arg(long = "restore-poll-attempts")]
    restore_poll_attempts: Option<u32>,
    /// Delay between archive restore polls in milliseconds.
    #[arg(long = "restore-poll-interval-ms")]
    restore_poll_interval_ms: Option<u64>,
}

/// Google Cloud Storage native JSON API transport options shared by
/// `provider add`, `provider setup` (#206).
#[derive(Clone, Debug, Default, clap::Args)]
#[allow(clippy::struct_field_names)]
struct GcsAddArgs {
    /// GCS JSON API endpoint (default `https://storage.googleapis.com`,
    /// or a fake-gcs-server emulator base URL).
    #[arg(long = "gcs-endpoint")]
    gcs_endpoint: Option<String>,
    /// GCS bucket name (selects the native GCS transport).
    #[arg(long = "gcs-bucket")]
    gcs_bucket: Option<String>,
    /// GCP project id used when creating the bucket.
    #[arg(long = "gcs-project")]
    gcs_project: Option<String>,
    /// Key prefix inside the bucket (e.g. `limnium/slabs/`).
    #[arg(long = "gcs-prefix")]
    gcs_prefix: Option<String>,
    /// GCS storage class for uploads (`STANDARD`, `NEARLINE`,
    /// `COLDLINE`, `ARCHIVE`).
    #[arg(long = "gcs-storage-class")]
    gcs_storage_class: Option<String>,
    /// Credential reference (`env:VAR`, `file:PATH`, or
    /// `keychain:SERVICE/ACCOUNT`) holding service-account or
    /// external-account JSON (default `env:GOOGLE_APPLICATION_CREDENTIALS`).
    #[arg(long = "gcs-credentials-ref")]
    gcs_credentials_ref: Option<String>,
    /// Subject-token reference for external-account (workload identity)
    /// token exchange.
    #[arg(long = "gcs-subject-token-ref")]
    gcs_subject_token_ref: Option<String>,
    /// Service-account token endpoint override.
    #[arg(long = "gcs-token-url")]
    gcs_token_url: Option<String>,
    /// Security Token Service endpoint override.
    #[arg(long = "gcs-sts-url")]
    gcs_sts_url: Option<String>,
    /// Attempts per request for retryable failures (default 3).
    #[arg(long = "gcs-max-attempts")]
    gcs_max_attempts: Option<u32>,
    /// Base retry delay in milliseconds (default 200).
    #[arg(long = "gcs-retry-delay-ms")]
    gcs_retry_delay_ms: Option<u64>,
    /// Objects at or above this size use resumable uploads.
    #[arg(long = "gcs-resumable-threshold")]
    gcs_resumable_threshold: Option<u64>,
    /// Resumable upload chunk size in bytes.
    #[arg(long = "gcs-chunk-size")]
    gcs_chunk_size: Option<u64>,
}

/// Azure Blob Storage native REST transport options shared by `provider
/// add`, `provider setup` (#206).
#[derive(Clone, Debug, Default, clap::Args)]
#[allow(clippy::struct_field_names)]
struct AzureAddArgs {
    /// Azure storage account name.
    #[arg(long = "azure-account")]
    azure_account: Option<String>,
    /// Azure container name (selects the native Azure Blob transport).
    #[arg(long = "azure-container")]
    azure_container: Option<String>,
    /// Blob service endpoint (default
    /// `https://{account}.blob.core.windows.net`, or an Azurite endpoint).
    #[arg(long = "azure-endpoint")]
    azure_endpoint: Option<String>,
    /// Blob-name prefix inside the container (e.g. `limnium/slabs/`).
    #[arg(long = "azure-prefix")]
    azure_prefix: Option<String>,
    /// Azure access tier for uploads (`Hot`, `Cool`, `Cold`, `Archive`).
    #[arg(long = "azure-storage-class")]
    azure_storage_class: Option<String>,
    /// Authentication mode: `oauth2` (default) or `sas`.
    #[arg(long = "azure-auth")]
    azure_auth: Option<String>,
    /// Entra ID tenant id (`OAuth2` mode).
    #[arg(long = "azure-tenant-id")]
    azure_tenant_id: Option<String>,
    /// Entra ID application (client) id (`OAuth2` mode).
    #[arg(long = "azure-client-id")]
    azure_client_id: Option<String>,
    /// Credential reference holding the client secret (`OAuth2` mode).
    #[arg(long = "azure-client-secret-ref")]
    azure_client_secret_ref: Option<String>,
    /// Credential reference holding the SAS query string (SAS mode).
    #[arg(long = "azure-sas-ref")]
    azure_sas_ref: Option<String>,
    /// `OAuth2` token endpoint override.
    #[arg(long = "azure-token-url")]
    azure_token_url: Option<String>,
    /// Attempts per request for retryable failures (default 3).
    #[arg(long = "azure-max-attempts")]
    azure_max_attempts: Option<u32>,
    /// Base retry delay in milliseconds (default 200).
    #[arg(long = "azure-retry-delay-ms")]
    azure_retry_delay_ms: Option<u64>,
    /// Objects at or above this size use block staging.
    #[arg(long = "azure-block-threshold")]
    azure_block_threshold: Option<u64>,
    /// Block size in bytes for staged uploads.
    #[arg(long = "azure-block-size")]
    azure_block_size: Option<u64>,
}

/// `WebDAV` provider transport options shared by `provider add`, `provider
/// setup` (#105).
#[derive(Clone, Debug, Default, clap::Args)]
#[allow(clippy::struct_field_names)]
struct WebDavAddArgs {
    /// `WebDAV` endpoint base URL (`http://` or `https://`
    /// host[:port][/dav]).
    #[arg(long = "webdav-url")]
    webdav_url: Option<String>,
    /// Key prefix inside the `WebDAV` collection (e.g. `limnium/slabs/`).
    #[arg(long = "webdav-prefix")]
    webdav_prefix: Option<String>,
    /// Credential reference (`env:VAR`, `file:PATH`, or
    /// `keychain:SERVICE/ACCOUNT`) or bare environment variable holding the
    /// `WebDAV` user name (default `WEBDAV_USERNAME`).
    #[arg(long = "webdav-username-env")]
    webdav_username_env: Option<String>,
    /// Credential reference (`env:VAR`, `file:PATH`, or
    /// `keychain:SERVICE/ACCOUNT`) or bare environment variable holding the
    /// `WebDAV` password (default `WEBDAV_PASSWORD`).
    #[arg(long = "webdav-password-env")]
    webdav_password_env: Option<String>,
    /// INI credentials file with `[profile]` username/password keys
    /// (only the path is stored).
    #[arg(long = "webdav-credentials-file")]
    webdav_credentials_file: Option<PathBuf>,
    /// Profile inside `--webdav-credentials-file`
    /// (default `default`/`WEBDAV_PROFILE`).
    #[arg(long = "webdav-credentials-profile")]
    webdav_credentials_profile: Option<String>,
    /// Attempts per request for retryable failures (default 3).
    #[arg(long = "webdav-max-attempts")]
    webdav_max_attempts: Option<u32>,
    /// Base retry delay in milliseconds (default 200).
    #[arg(long = "webdav-retry-delay-ms")]
    webdav_retry_delay_ms: Option<u64>,
}

/// SFTP/SSH provider transport options shared by `provider add`,
/// `provider setup` (#105).
#[derive(Clone, Debug, Default, clap::Args)]
#[allow(clippy::struct_field_names)]
struct SftpAddArgs {
    /// SFTP host name or IP address (enables the SFTP transport).
    #[arg(long = "sftp-host")]
    sftp_host: Option<String>,
    /// SSH port (default 22).
    #[arg(long = "sftp-port")]
    sftp_port: Option<u16>,
    /// SSH user name.
    #[arg(long = "sftp-username")]
    sftp_username: Option<String>,
    /// Password reference (`env:VAR`, `file:PATH`, or
    /// `keychain:SERVICE/ACCOUNT`; never a raw password). Also answers
    /// keyboard-interactive prompts when the server offers that method
    /// instead of plain password auth.
    #[arg(long = "sftp-password-ref")]
    sftp_password_ref: Option<String>,
    /// OpenSSH private key reference (`env:VAR`, `file:PATH`, or
    /// `keychain:SERVICE/ACCOUNT`) for `ssh-ed25519`,
    /// `ecdsa-sha2-nistp256`/`nistp384`, or `ssh-rsa` (rsa-sha2-256/512
    /// signatures).
    #[arg(long = "sftp-key-ref")]
    sftp_key_ref: Option<String>,
    /// Passphrase reference for an encrypted private key (`env:VAR`,
    /// `file:PATH`, or `keychain:SERVICE/ACCOUNT`).
    #[arg(long = "sftp-key-passphrase-ref")]
    sftp_key_passphrase_ref: Option<String>,
    /// OpenSSH user-certificate public file reference (`env:VAR`,
    /// `file:PATH`, or `keychain:SERVICE/ACCOUNT`) paired with
    /// `--sftp-key-ref`; sent as the publickey certificate.
    #[arg(long = "sftp-key-cert-ref")]
    sftp_key_cert_ref: Option<String>,
    /// Remote directory prefix (e.g. `/srv/limnium/slabs`).
    #[arg(long = "sftp-prefix")]
    sftp_prefix: Option<String>,
    /// Expected host key fingerprint (`SHA256:<base64>`; any supported key type).
    #[arg(long = "sftp-host-key-fingerprint")]
    sftp_host_key_fingerprint: Option<String>,
    /// `known_hosts` entry reference (`env:VAR`, `file:PATH`, or
    /// `keychain:SERVICE/ACCOUNT`; plain, hashed `|1|...`, wildcard,
    /// negated, and `@revoked` entries).
    #[arg(long = "sftp-known-hosts-ref")]
    sftp_known_hosts_ref: Option<String>,
    /// Connect/read/write timeout in milliseconds (default 30000).
    #[arg(long = "sftp-timeout-ms")]
    sftp_timeout_ms: Option<u64>,
    /// Attempts per operation for retryable failures (default 3).
    #[arg(long = "sftp-max-attempts")]
    sftp_max_attempts: Option<u32>,
    /// Base retry delay in milliseconds (default 200).
    #[arg(long = "sftp-retry-delay-ms")]
    sftp_retry_delay_ms: Option<u64>,
    /// OpenSSH client config file (`ssh_config` subset: `Host` patterns,
    /// `Match` criteria `all`/`host`/`originalhost`/`user`, `HostName`,
    /// `Port`, `User`, `IdentityFile`, `ProxyJump`, `Include`;
    /// `ProxyCommand` is unsupported).
    #[arg(long = "sftp-config")]
    sftp_config: Option<PathBuf>,
    /// Host alias in `--sftp-config` (resolves `HostName`/`Port`/`User`/
    /// `IdentityFile`/`ProxyJump`; enables SFTP without `--sftp-host`).
    #[arg(long = "sftp-host-alias")]
    sftp_host_alias: Option<String>,
    /// Comma-separated `ProxyJump` hops (`[user@]host[:port]`; config
    /// aliases resolve through `--sftp-config`; `none` disables).
    #[arg(long = "sftp-proxy-jump")]
    sftp_proxy_jump: Option<String>,
    /// Authenticate with keys from a local ssh-agent (`SSH_AUTH_SOCK`
    /// on Unix; `\\.\pipe\openssh-ssh-agent` or `SSH_AUTH_SOCK` on
    /// Windows).
    #[arg(long = "sftp-agent")]
    sftp_agent: bool,
    /// Explicit ssh-agent socket/pipe path (implies `--sftp-agent`).
    #[arg(long = "sftp-agent-socket")]
    sftp_agent_socket: Option<String>,
}

/// SMB2/3 provider transport options shared by `provider add`,
/// `provider setup` (wave 19).
#[derive(Clone, Debug, Default, clap::Args)]
#[allow(clippy::struct_field_names)]
struct SmbAddArgs {
    /// SMB host name or IP address (enables the SMB transport).
    #[arg(long = "smb-host")]
    smb_host: Option<String>,
    /// SMB port (default 445).
    #[arg(long = "smb-port")]
    smb_port: Option<u16>,
    /// SMB share name (e.g. `backups`).
    #[arg(long = "smb-share")]
    smb_share: Option<String>,
    /// SMB account user name (a named account signs the session).
    #[arg(long = "smb-username")]
    smb_username: Option<String>,
    /// Password reference (`env:VAR`, `file:PATH`, or
    /// `keychain:SERVICE/ACCOUNT`; never a raw password).
    #[arg(long = "smb-password-ref")]
    smb_password_ref: Option<String>,
    /// Optional NetBIOS/NT domain for NTLM authentication.
    #[arg(long = "smb-domain")]
    smb_domain: Option<String>,
    /// Share-relative directory prefix (e.g. `limnium/slabs`; empty means
    /// the share root).
    #[arg(long = "smb-prefix")]
    smb_prefix: Option<String>,
    /// Refuse a guest/anonymous (unsigned) session (default true; pass
    /// `--smb-require-signing false` to allow an unsigned session).
    #[arg(
        long = "smb-require-signing",
        default_value_t = true,
        action = clap::ArgAction::Set
    )]
    smb_require_signing: bool,
    /// Require SMB 3 encryption on the negotiated share/session (default
    /// false: encryption follows what the server offers).
    #[arg(long = "smb-require-encryption")]
    smb_require_encryption: bool,
    /// Connect/response timeout in milliseconds (default 30000).
    #[arg(long = "smb-timeout-ms")]
    smb_timeout_ms: Option<u64>,
    /// Attempts per operation for retryable failures (default 3).
    #[arg(long = "smb-max-attempts")]
    smb_max_attempts: Option<u32>,
    /// Base retry delay in milliseconds (default 200).
    #[arg(long = "smb-retry-delay-ms")]
    smb_retry_delay_ms: Option<u64>,
}

/// Consumer OAuth provider transport options shared by `provider add`,
/// `provider setup` (#105).
#[derive(Clone, Debug, Default, clap::Args)]
#[allow(clippy::struct_field_names)]
struct OAuthAddArgs {
    /// Dropbox token reference (`file:PATH` JSON token file; create with
    /// `limnium provider oauth dropbox`).
    #[arg(long = "dropbox-token-ref")]
    dropbox_token_ref: Option<String>,
    /// Google Drive token reference (`file:PATH`).
    #[arg(long = "google-drive-token-ref")]
    google_drive_token_ref: Option<String>,
    /// `OneDrive` token reference (`file:PATH`).
    #[arg(long = "onedrive-token-ref")]
    onedrive_token_ref: Option<String>,
    /// OAuth client id stored for refresh-token exchange.
    #[arg(long = "oauth-client-id")]
    client_id: Option<String>,
    /// OAuth client-secret reference (`env:VAR`, `file:PATH`, or
    /// `keychain:SERVICE/ACCOUNT`).
    #[arg(long = "oauth-client-secret-ref")]
    client_secret_ref: Option<String>,
    /// Key prefix / folder for the consumer provider.
    #[arg(long = "oauth-prefix")]
    oauth_prefix: Option<String>,
    /// OAuth token endpoint override (tests/self-hosted proxies).
    #[arg(long = "oauth-token-url")]
    token_url: Option<String>,
    /// Dropbox API base override (default <https://api.dropboxapi.com>).
    #[arg(long = "dropbox-api-base")]
    dropbox_api_base: Option<String>,
    /// Dropbox content base override (default <https://content.dropboxapi.com>).
    #[arg(long = "dropbox-content-base")]
    dropbox_content_base: Option<String>,
    /// Google Drive API base override.
    #[arg(long = "google-drive-base")]
    google_drive_base: Option<String>,
    /// Google Drive upload base override.
    #[arg(long = "google-drive-upload-base")]
    google_drive_upload_base: Option<String>,
    /// Google Drive folder id to place objects in.
    #[arg(long = "google-drive-folder-id")]
    google_drive_folder_id: Option<String>,
    /// `OneDrive` Graph base override.
    #[arg(long = "onedrive-graph-base")]
    onedrive_graph_base: Option<String>,
}

/// Client TLS options shared by `serve` clients (`agent`, remote
/// `restore`, `target add`, HTTP provider endpoints).
#[derive(Clone, Debug, Default, clap::Args)]
#[allow(clippy::struct_field_names)]
struct TlsClientArgs {
    /// PEM file with CA certificate(s) trusted in addition to the OS
    /// trust store for `https://` endpoints (private/enterprise CA).
    #[arg(long = "tls-ca", value_name = "PEM")]
    tls_ca: Option<PathBuf>,
    /// PEM client certificate chain (leaf first) presented for mTLS on
    /// `https://` endpoints; must be paired with `--tls-client-key`.
    #[arg(long = "tls-client-cert", value_name = "PEM")]
    tls_client_cert: Option<PathBuf>,
    /// PEM private key (`PKCS#8`/`PKCS#1`/`SEC1`) matching
    /// `--tls-client-cert`; keep it owner-only (`0600`).
    #[arg(long = "tls-client-key", value_name = "PEM")]
    tls_client_key: Option<PathBuf>,
}

impl TlsClientArgs {
    fn to_options(&self) -> limnium_core::http::ClientTlsOptions {
        limnium_core::http::ClientTlsOptions {
            ca_file: self.tls_ca.clone(),
            client_cert: self.tls_client_cert.clone(),
            client_key: self.tls_client_key.clone(),
            kx_policy: None,
        }
    }

    fn is_set(&self) -> bool {
        self.tls_ca.is_some() || self.tls_client_cert.is_some() || self.tls_client_key.is_some()
    }
}

/// Network-first remote read controls (#271), shared by `sync`. Defaults
/// come from `vault.toml` `[remote]`; any flag given here overrides the
/// configured value for this invocation.
#[derive(Clone, Debug, Default, clap::Args)]
struct RemoteReadArgs {
    /// Persistent remote slab cache directory. Defaults to `vault.toml`
    /// `[remote] cache_dir` (`<vault>/hydration/remote`).
    #[arg(long = "cache-dir")]
    cache_dir: Option<PathBuf>,
    /// Disable the persistent remote slab disk cache for this run.
    #[arg(long = "no-cache", conflicts_with = "cache_dir")]
    no_cache: bool,
    /// Byte cap for the persistent remote slab cache (e.g. `64MiB`).
    #[arg(long = "cache-max-bytes")]
    cache_max_bytes: Option<String>,
    /// Readahead frames prefetched after each remote read (0 disables).
    #[arg(long = "remote-prefetch-frames")]
    remote_prefetch_frames: Option<usize>,
    /// Attempts per locator for a transient failure before failover.
    #[arg(long = "max-attempts-per-locator")]
    max_attempts_per_locator: Option<usize>,
    /// Per-request byte budget for remote slab reads (e.g. `64MiB`).
    #[arg(long = "max-fetch-bytes")]
    max_fetch_bytes: Option<String>,
    /// Lifetime byte budget for remote slab reads (e.g. `1GiB`).
    #[arg(long = "max-total-bytes")]
    max_total_bytes: Option<String>,
    /// Signing region for `s3://` remote locators (overrides
    /// `AWS_REGION` / `AWS_DEFAULT_REGION`).
    #[arg(long = "s3-region")]
    s3_region: Option<String>,
    /// Endpoint URL for `s3://` remote locators (overrides
    /// `AWS_ENDPOINT_URL_S3` / `AWS_ENDPOINT_URL`).
    #[arg(long = "s3-endpoint")]
    s3_endpoint: Option<String>,
    /// AWS-style INI credentials file for `s3://` remote locators
    /// (path only — never pass secret values; credentials come from the
    /// standard `AWS_ACCESS_KEY_ID` / `AWS_SECRET_ACCESS_KEY` /
    /// `AWS_SESSION_TOKEN` environment variables or this file).
    #[arg(long = "s3-credentials-file")]
    s3_credentials_file: Option<String>,
    /// Profile inside `--s3-credentials-file` (default `default`, or
    /// `AWS_PROFILE`).
    #[arg(long = "s3-credentials-profile")]
    s3_profile: Option<String>,
}

impl RemoteReadArgs {
    fn is_set(&self) -> bool {
        self.cache_dir.is_some()
            || self.no_cache
            || self.cache_max_bytes.is_some()
            || self.remote_prefetch_frames.is_some()
            || self.max_attempts_per_locator.is_some()
            || self.max_fetch_bytes.is_some()
            || self.max_total_bytes.is_some()
            || self.s3_region.is_some()
            || self.s3_endpoint.is_some()
            || self.s3_credentials_file.is_some()
            || self.s3_profile.is_some()
    }

    fn apply(
        &self,
        config: &mut limnium_core::RemoteReadConfig,
    ) -> Result<(), limnium_core::VaultError> {
        let parse = |flag: &str, text: &str| -> Result<u64, limnium_core::VaultError> {
            limnium_core::cost::parse_size(text)
                .map_err(|error| limnium_core::VaultError::InvalidInput(format!("{flag}: {error}")))
        };
        if self.no_cache {
            config.cache_dir = None;
        }
        if let Some(dir) = &self.cache_dir {
            config.cache_dir = Some(dir.clone());
        }
        if let Some(text) = &self.cache_max_bytes {
            config.cache_max_bytes = parse("--cache-max-bytes", text)?;
        }
        if let Some(frames) = self.remote_prefetch_frames {
            config.remote_prefetch_frames = frames;
        }
        if let Some(attempts) = self.max_attempts_per_locator {
            config.max_attempts_per_locator = attempts;
        }
        if let Some(text) = &self.max_fetch_bytes {
            let bytes = parse("--max-fetch-bytes", text)?;
            config.max_fetch_bytes = usize::try_from(bytes).map_err(|_| {
                limnium_core::VaultError::InvalidInput(format!(
                    "--max-fetch-bytes: {bytes} exceeds usize"
                ))
            })?;
        }
        if let Some(text) = &self.max_total_bytes {
            config.max_total_bytes = parse("--max-total-bytes", text)?;
        }
        let option = |text: &str| {
            let trimmed = text.trim();
            (!trimmed.is_empty()).then(|| trimmed.to_string())
        };
        if let Some(region) = &self.s3_region {
            config.s3_region = option(region);
        }
        if let Some(endpoint) = &self.s3_endpoint {
            config.s3_endpoint = option(endpoint);
        }
        if let Some(file) = &self.s3_credentials_file {
            let trimmed = file.trim();
            config.s3_credentials_file = (!trimmed.is_empty()).then(|| PathBuf::from(trimmed));
        }
        if let Some(profile) = &self.s3_profile {
            config.s3_profile = option(profile);
        }
        config.validate()
    }
}

#[derive(Clone, Subcommand)]
enum ProviderAction {
    /// Add or replace a provider endpoint in `<vault>/providers.json`.
    Add {
        /// Provider id matching a price-book row (`b2`, `r2`, custom).
        #[arg(long)]
        id: String,
        /// HTTP(S) range endpoint base URL (`<base_url>/<name>`).
        #[arg(long)]
        url: Option<String>,
        /// Local directory object-store root (`<root>/<name>`).
        #[arg(long)]
        dir: Option<PathBuf>,
        /// Tie-break latency in milliseconds (default 0).
        #[arg(long)]
        latency_ms: Option<u32>,
        /// Routing storage-class override (`hot` | `warm` | `cold`).
        #[arg(long)]
        storage_class: Option<String>,
        /// Allow cold/archive replicas in routed reads.
        #[arg(long)]
        allow_archive: bool,
        #[command(flatten)]
        s3: S3AddArgs,
        #[command(flatten)]
        gcs: GcsAddArgs,
        #[command(flatten)]
        azure: AzureAddArgs,
        #[command(flatten)]
        webdav: WebDavAddArgs,
        #[command(flatten)]
        oauth: OAuthAddArgs,
        #[command(flatten)]
        sftp: SftpAddArgs,
        #[command(flatten)]
        smb: SmbAddArgs,
        #[command(flatten)]
        tls: TlsClientArgs,
    },
    /// Run an OAuth 2.0 authorization flow and write a token file (0600,
    /// atomic) for a consumer provider (#105).
    #[command(name = "oauth")]
    OAuth {
        /// Consumer provider: `dropbox`, `google-drive`, or `onedrive`.
        provider: String,
        /// OAuth client id.
        #[arg(long)]
        client_id: String,
        /// Client-secret reference (`env:VAR`, `file:PATH`, or
        /// `keychain:SERVICE/ACCOUNT`), optional.
        #[arg(long = "client-secret-ref")]
        client_secret_ref: Option<String>,
        /// Token file path to write (0600, atomic).
        #[arg(long = "token-file")]
        token_file: Option<PathBuf>,
        /// Token reference `file:PATH` (alternative to --token-file).
        #[arg(long = "token-ref")]
        token_ref: Option<String>,
        /// `device-code` (default) or `loopback`.
        #[arg(long, default_value = "device-code")]
        flow: String,
        /// OAuth scope override.
        #[arg(long)]
        scope: Option<String>,
        /// OAuth token endpoint override.
        #[arg(long = "token-url")]
        token_url: Option<String>,
        /// OAuth device-code endpoint override.
        #[arg(long = "device-url")]
        device_url: Option<String>,
        /// OAuth authorization URL override (loopback flow).
        #[arg(long = "auth-url")]
        auth_url: Option<String>,
        /// Maximum seconds to wait for device authorization / loopback
        /// callback (default 600).
        #[arg(long = "max-wait-secs")]
        max_wait_secs: Option<u64>,
    },
    /// List configured providers, read counters, and the egress ledger.
    List,
    /// Remove a provider endpoint from `<vault>/providers.json`.
    Remove {
        /// Provider id from providers.json.
        #[arg(long)]
        id: String,
    },
    /// Copy every slab to the listed providers and write provider
    /// replica locators into the vault index.
    Place {
        /// Provider ids to place replicas on (repeatable or comma-separated).
        #[arg(long = "providers", value_delimiter = ',')]
        providers: Vec<String>,
    },
    /// Test connectivity and credentials for a configured provider (#90).
    Test {
        /// Provider id from providers.json.
        #[arg(long)]
        id: String,
        /// Round-trip a tiny probe object (PUT + HEAD + DELETE).
        #[arg(long)]
        write_probe: bool,
    },
    /// Validate the bucket/key layout, optionally creating the bucket (#90).
    Bootstrap {
        /// Provider id from providers.json.
        #[arg(long)]
        id: String,
        /// Create the bucket/directory when it does not exist.
        #[arg(long)]
        create_bucket: bool,
    },
    /// Upload/sync missing slabs with cost preview, dry-run, progress,
    /// resume, and a failure report (#90).
    Sync {
        /// Provider ids to sync to (repeatable or comma-separated;
        /// default: every configured provider).
        #[arg(long = "providers", value_delimiter = ',')]
        providers: Vec<String>,
        /// Preview planned uploads and projected cost; upload nothing.
        #[arg(long)]
        dry_run: bool,
        /// Disable remote listing/resume (force upload of unrecorded slabs).
        #[arg(long = "no-resume")]
        no_resume: bool,
        /// Allow syncing slabs to a retrieval-class (cold) provider.
        #[arg(long)]
        allow_archive: bool,
        /// Cap uploads for this run (rerun to continue).
        #[arg(long)]
        max_objects: Option<usize>,
        /// Optional upload rate limit in bytes per second.
        #[arg(long = "bytes-per-second")]
        bytes_per_second: Option<u64>,
    },
    /// One-command onboarding: add endpoint, test connection, bootstrap
    /// bucket/layout, initial sync, optional schedule (#90).
    Setup {
        /// Provider id matching a price-book row (`b2`, `r2`, custom).
        #[arg(long)]
        id: String,
        /// Local directory object-store root.
        #[arg(long)]
        dir: Option<PathBuf>,
        /// HTTP(S) range endpoint base URL.
        #[arg(long)]
        url: Option<String>,
        /// Tie-break latency in milliseconds (default 0).
        #[arg(long)]
        latency_ms: Option<u32>,
        /// Routing storage-class override (`hot` | `warm` | `cold`).
        #[arg(long)]
        storage_class: Option<String>,
        #[command(flatten)]
        s3: S3AddArgs,
        #[command(flatten)]
        gcs: GcsAddArgs,
        #[command(flatten)]
        azure: AzureAddArgs,
        #[command(flatten)]
        webdav: WebDavAddArgs,
        #[command(flatten)]
        oauth: OAuthAddArgs,
        #[command(flatten)]
        sftp: SftpAddArgs,
        #[command(flatten)]
        smb: SmbAddArgs,
        #[command(flatten)]
        tls: TlsClientArgs,
        /// Create the bucket if it does not exist.
        #[arg(long)]
        create_bucket: bool,
        /// Skip the connection test.
        #[arg(long)]
        no_test: bool,
        /// Skip the initial sync.
        #[arg(long)]
        no_sync: bool,
        /// Round-trip a probe object during the connection test.
        #[arg(long)]
        write_probe: bool,
        /// Preview only: perform no uploads.
        #[arg(long)]
        dry_run: bool,
        /// Disable remote listing/resume during the initial sync.
        #[arg(long = "no-resume")]
        no_resume: bool,
        /// Enable scheduled cloud sync in daemon.json for this provider.
        #[arg(long)]
        schedule: bool,
        /// Allow syncing slabs to a retrieval-class (cold) provider.
        #[arg(long)]
        allow_archive: bool,
        /// Cap uploads for the initial sync.
        #[arg(long)]
        max_objects: Option<usize>,
        /// Optional upload rate limit in bytes per second.
        #[arg(long = "bytes-per-second")]
        bytes_per_second: Option<u64>,
    },
}

#[derive(Clone, Subcommand)]
#[allow(clippy::large_enum_variant)]
enum SourceAction {
    /// Add or replace a `SaaS` backup source in `<vault>/sources.json` (#219, #300):
    /// Google Workspace (Drive/Gmail/Calendar/Contacts/Chat/Admin),
    /// Microsoft 365 (OneDrive/Outlook/Exchange/SharePoint/Teams/Entra),
    /// Nextcloud, Salesforce, `ServiceNow`, Slack, Box, Dropbox,
    /// Jira, Confluence, GitHub, or GitLab.
    Add {
        /// Source id (`[A-Za-z0-9._-]`; state lives in `<vault>/sources/<id>/`).
        #[arg(long)]
        id: String,
        /// `google-workspace`, `microsoft-365`, or `nextcloud`.
        #[arg(long)]
        kind: String,
        /// Service subset (comma-separated or repeatable): Google
        /// `drive,gmail,calendar`; Microsoft `onedrive,outlook`; Nextcloud
        /// `webdav`. Empty = every default service for the kind.
        #[arg(long, value_delimiter = ',')]
        services: Vec<String>,
        /// OAuth token reference (`file:PATH` or
        /// `keychain:SERVICE/ACCOUNT`), required for Google/Microsoft.
        #[arg(long = "token-ref")]
        token_ref: Option<String>,
        /// OAuth client id stored for refresh-token exchange.
        #[arg(long = "client-id")]
        client_id: Option<String>,
        /// OAuth client-secret reference (`env:VAR`, `file:PATH`, or
        /// `keychain:SERVICE/ACCOUNT`).
        #[arg(long = "client-secret-ref")]
        client_secret_ref: Option<String>,
        /// OAuth token endpoint override.
        #[arg(long = "token-url")]
        token_url: Option<String>,
        /// Google Drive API base override.
        #[arg(long = "drive-base")]
        drive_base: Option<String>,
        /// Gmail API base override.
        #[arg(long = "gmail-base")]
        gmail_base: Option<String>,
        /// Google Calendar API base override.
        #[arg(long = "calendar-base")]
        calendar_base: Option<String>,
        /// Calendar ids to sync (comma-separated; default `primary`).
        #[arg(long, value_delimiter = ',')]
        calendars: Vec<String>,
        /// Microsoft Graph API base override.
        #[arg(long = "graph-base")]
        graph_base: Option<String>,
        /// Outlook mail folders to sync (comma-separated; default `inbox`).
        #[arg(long = "mail-folders", value_delimiter = ',')]
        mail_folders: Vec<String>,
        /// Nextcloud base URL (`https://cloud.example.com`).
        #[arg(long)]
        endpoint: Option<String>,
        /// Nextcloud user name.
        #[arg(long)]
        username: Option<String>,
        /// Nextcloud share-scoped app password reference; must be
        /// `keychain:SERVICE/ACCOUNT`.
        #[arg(long = "app-password-ref")]
        app_password_ref: Option<String>,
        /// Nextcloud remote folder to mirror (default `/`).
        #[arg(long = "remote-path")]
        remote_path: Option<String>,
        /// Google People (Contacts) API base override.
        #[arg(long = "people-base")]
        people_base: Option<String>,
        /// Google Chat API base override.
        #[arg(long = "chat-base")]
        chat_base: Option<String>,
        /// Google Admin SDK Directory API base override.
        #[arg(long = "admin-base")]
        admin_base: Option<String>,
        /// Enterprise connector API base override (API root, e.g.
        /// `https://acme.atlassian.net/rest/api/3`).
        #[arg(long = "api-base")]
        api_base: Option<String>,
        /// Keychain-only API token / personal-access-token reference
        /// (`keychain:SERVICE/ACCOUNT`) for GitHub and GitLab.
        #[arg(long = "credential-ref")]
        credential_ref: Option<String>,
        /// Provider site/instance host or URL (Salesforce, `ServiceNow`,
        /// Jira, Confluence).
        #[arg(long)]
        site: Option<String>,
        /// Organization/group name (GitHub org, GitLab group).
        #[arg(long)]
        organization: Option<String>,
        /// Repository filter (repeatable; `owner/repo` for GitHub,
        /// `group/project` for GitLab).
        #[arg(long = "repository", value_delimiter = ',')]
        repositories: Vec<String>,
        /// Project/space keys to sync (Jira/Confluence; comma-separated).
        #[arg(long = "project", value_delimiter = ',')]
        projects: Vec<String>,
        /// Objects/tables to sync (Salesforce objects, `ServiceNow` tables).
        #[arg(long = "table", value_delimiter = ',')]
        tables: Vec<String>,
        /// Channels to sync (Slack ids or names; comma-separated).
        #[arg(long = "channel", value_delimiter = ',')]
        channels: Vec<String>,
        /// Optional daemon cadence for scheduled source sync (seconds).
        #[arg(long = "sync-every-secs")]
        sync_every_secs: Option<u64>,
        /// Nextcloud chunk size for ranged reads in bytes (default 1 MiB).
        #[arg(long = "chunk-bytes")]
        chunk_bytes: Option<u64>,
        /// Attempts per request for retryable failures (default 3).
        #[arg(long = "max-attempts")]
        max_attempts: Option<u32>,
        /// Base retry delay in milliseconds (default 200).
        #[arg(long = "retry-delay-ms")]
        retry_delay_ms: Option<u64>,
        /// Per-request timeout in seconds (default 30).
        #[arg(long = "timeout-secs")]
        timeout_secs: Option<u64>,
        /// Cap for a server `Retry-After` delay in milliseconds (default 60000).
        #[arg(long = "max-retry-after-ms")]
        max_retry_after_ms: Option<u64>,
    },
    /// List configured `SaaS` backup sources and their state.
    List,
    /// Remove a `SaaS` backup source from `<vault>/sources.json`.
    Remove {
        /// Source id from sources.json.
        #[arg(long)]
        id: String,
    },
    /// Sync one (or every configured) `SaaS` backup source into the vault.
    Sync {
        /// Source id (default: every configured source).
        #[arg(long)]
        id: Option<String>,
        /// Snapshot tag override (default `source:<id>`).
        #[arg(long)]
        tag: Option<String>,
    },
    /// Show configured sources and their resumable cursor/tombstone state.
    Status {
        /// Source id (default: all configured sources).
        #[arg(long)]
        id: Option<String>,
    },
    /// Export a source snapshot to provider-native open formats
    /// (`native`, `eml`, `ics`, `json`, `csv`) with a conflict report.
    Export {
        /// Source id from sources.json.
        #[arg(long)]
        id: String,
        /// Destination directory.
        #[arg(long)]
        to: PathBuf,
        /// Export format: `native`, `eml`, `ics`, `json`, or `csv`.
        #[arg(long, default_value = "native")]
        format: String,
        /// Report planned writes/conflicts without touching the destination.
        #[arg(long = "dry-run")]
        dry_run: bool,
        /// Replace conflicting destination files (default: report and skip).
        #[arg(long)]
        overwrite: bool,
        /// Export this snapshot sequence instead of the latest source snapshot.
        #[arg(long)]
        snapshot: Option<u64>,
    },
    /// Verify mirror files, tracked item state, tombstones, and the
    /// latest source snapshot agree.
    Verify {
        /// Source id from sources.json.
        #[arg(long)]
        id: String,
    },
    /// Estimate monthly storage cost for one source's mirror bytes.
    Cost {
        /// Source id from sources.json.
        #[arg(long)]
        id: String,
    },
}

#[derive(Clone, Subcommand)]
#[allow(clippy::large_enum_variant)]
enum WorkloadAction {
    /// Add or replace a workload endpoint in `<vault>/workloads.json` (#301):
    /// AWS, Azure, GCP, `VMware`, Proxmox VE, Hyper-V, KVM/libvirt, or Kubernetes.
    Add {
        /// Workload id (`[A-Za-z0-9._-]`; state lives in `<vault>/workloads/<id>/`).
        #[arg(long)]
        id: String,
        /// `aws`, `azure`, `gcp`, `vmware`, `proxmox`, `hyper-v`, `libvirt`, or `kubernetes`.
        #[arg(long)]
        kind: String,
        /// Keychain-only bearer credential reference (`keychain:SERVICE/ACCOUNT`).
        #[arg(long = "credential-ref")]
        credential_ref: Option<String>,
        /// Provider adapter / cluster API base URL.
        #[arg(long = "api-base")]
        api_base: Option<String>,
        /// Region, resource group, project, or Proxmox node.
        #[arg(long)]
        scope: Option<String>,
        /// Kubernetes namespace to protect.
        #[arg(long)]
        namespace: Option<String>,
        /// Local image directory (Hyper-V / KVM-libvirt).
        #[arg(long = "root-path")]
        root_path: Option<String>,
        /// Restrict discovery to these item ids/names (repeatable).
        #[arg(long = "include")]
        include: Vec<String>,
        /// Pre-quiesce hook command (repeatable; runs before the snapshot).
        #[arg(long = "pre-hook")]
        pre_hook: Vec<String>,
        /// Post-backup hook command (repeatable; always runs after the attempt).
        #[arg(long = "post-hook")]
        post_hook: Vec<String>,
        /// Post-failure hook command (repeatable; runs after a failed snapshot).
        #[arg(long = "post-failure-hook")]
        post_failure_hook: Vec<String>,
        /// Export hook command (repeatable; e.g. Cloud SQL/`BigQuery`/Snowflake exports).
        #[arg(long = "export-hook")]
        export_hook: Vec<String>,
        /// Per-hook timeout in seconds (default 120).
        #[arg(long = "hook-timeout-secs")]
        hook_timeout_secs: Option<u64>,
        /// `abort` or `continue` when a pre-quiesce hook fails (default abort).
        #[arg(long = "on-pre-failure")]
        on_pre_failure: Option<String>,
        /// Attempts per request for retryable failures (default 3).
        #[arg(long = "max-attempts")]
        max_attempts: Option<u32>,
        /// Base retry delay in milliseconds (default 200).
        #[arg(long = "retry-delay-ms")]
        retry_delay_ms: Option<u64>,
        /// Per-request timeout in seconds (default 30).
        #[arg(long = "timeout-secs")]
        timeout_secs: Option<u64>,
        /// Cap for a server `Retry-After` delay in milliseconds (default 60000).
        #[arg(long = "max-retry-after-ms")]
        max_retry_after_ms: Option<u64>,
    },
    /// List configured workload endpoints and backup state.
    List,
    /// Remove a workload endpoint from `<vault>/workloads.json`.
    Remove {
        /// Workload id from workloads.json.
        #[arg(long)]
        id: String,
    },
    /// Discover the provider inventory and sizes for a workload endpoint.
    Inventory {
        /// Workload id from workloads.json.
        #[arg(long)]
        id: String,
    },
    /// Show the monthly storage-cost preview without calling snapshot APIs.
    Preview {
        /// Workload id from workloads.json.
        #[arg(long)]
        id: String,
    },
    /// Back up a workload into the vault (preview-only unless `--confirm`).
    Backup {
        /// Workload id from workloads.json.
        #[arg(long)]
        id: String,
        /// Confirm provider snapshot/export calls (otherwise preview only).
        #[arg(long)]
        confirm: bool,
        /// Explicitly request preview only.
        #[arg(long = "preview-only")]
        preview_only: bool,
        /// Snapshot tag override (default `workload:<id>`).
        #[arg(long)]
        tag: Option<String>,
    },
    /// Restore/export the latest workload backup as raw/QCOW2/VMDK/VHDX
    /// images (and optionally apply Kubernetes manifests to the namespace).
    Restore {
        /// Workload id from workloads.json.
        #[arg(long)]
        id: String,
        /// Destination directory.
        #[arg(long)]
        to: PathBuf,
        /// Image format: `raw`, `qcow2`, `vmdk`, or `vhdx`.
        #[arg(long, default_value = "raw")]
        format: String,
        /// Replace existing destination files.
        #[arg(long)]
        overwrite: bool,
        /// Apply restored Kubernetes manifests + PVC data to the namespace.
        #[arg(long)]
        apply: bool,
    },
    /// Export the latest workload backup into a directory without applying
    /// to a cluster (same formats as `restore`).
    Export {
        /// Workload id from workloads.json.
        #[arg(long)]
        id: String,
        /// Destination directory.
        #[arg(long)]
        to: PathBuf,
        /// Image format: `raw`, `qcow2`, `vmdk`, or `vhdx`.
        #[arg(long, default_value = "raw")]
        format: String,
        /// Replace existing destination files.
        #[arg(long)]
        overwrite: bool,
    },
    /// Verify recorded workload snapshots and item paths exist in the vault.
    Verify {
        /// Workload id from workloads.json.
        #[arg(long)]
        id: String,
    },
    /// Show configured workload endpoints and state.
    Status {
        /// Workload id (default: all configured endpoints).
        #[arg(long)]
        id: Option<String>,
    },
}

#[derive(Clone, Subcommand)]
#[allow(clippy::large_enum_variant)]
enum DbAction {
    /// Add or replace a database backup source in `<vault>/db.json` (#302):
    /// PostgreSQL, MySQL/MariaDB, SQL Server (TDS), MongoDB, or Redis.
    Add {
        /// Source id (`[A-Za-z0-9._-]`; state lives in `<vault>/db/<id>/`).
        #[arg(long)]
        id: String,
        /// `postgres`, `mysql`, `mariadb`, `sqlserver`, `mongodb`, or `redis`.
        #[arg(long)]
        engine: String,
        /// Host name or IP address.
        #[arg(long, default_value = "127.0.0.1")]
        host: String,
        /// TCP port (default: the engine's standard port).
        #[arg(long)]
        port: Option<u16>,
        /// Database name.
        #[arg(long)]
        database: Option<String>,
        /// User name.
        #[arg(long)]
        username: Option<String>,
        /// Password reference (`env:VAR`, `file:PATH`, or
        /// `keychain:SERVICE/ACCOUNT`); raw passwords are refused.
        #[arg(long = "password-ref")]
        password_ref: Option<String>,
        /// TLS mode: `disable`, `prefer`, `require`, `verify-ca`, `verify-full`.
        #[arg(long = "tls-mode", default_value = "disable")]
        tls_mode: String,
        /// PEM CA certificate(s) for TLS verification.
        #[arg(long = "tls-ca", value_name = "PEM")]
        tls_ca: Option<PathBuf>,
        /// PEM client certificate chain for mTLS.
        #[arg(long = "tls-client-cert", value_name = "PEM")]
        tls_client_cert: Option<PathBuf>,
        /// PEM private key matching `--tls-client-cert`.
        #[arg(long = "tls-client-key", value_name = "PEM")]
        tls_client_key: Option<PathBuf>,
        /// Certificate host name override (when connecting by IP).
        #[arg(long = "tls-server-name")]
        tls_server_name: Option<String>,
        /// Backup cadence in seconds (used by `db backup --due` and the daemon).
        #[arg(long = "schedule-secs")]
        schedule_secs: Option<u64>,
        /// Base backups kept in the mirror (default 8).
        #[arg(long = "keep-base")]
        keep_base: Option<usize>,
        /// Log segments kept in the mirror (default 256).
        #[arg(long = "keep-logs")]
        keep_logs: Option<usize>,
        /// Maximum log-segment age in days, 0 = no age limit (default 30).
        #[arg(long = "keep-log-days")]
        keep_log_days: Option<u64>,
        /// Per-operation timeout in seconds (default 30).
        #[arg(long = "timeout-secs")]
        timeout_secs: Option<u64>,
        /// PostgreSQL logical replication slot name (informational).
        #[arg(long = "replication-slot")]
        replication_slot: Option<String>,
        /// PostgreSQL WAL segment size in bytes for archive naming.
        #[arg(long = "wal-segment-bytes")]
        wal_segment_bytes: Option<u64>,
        /// MySQL/MariaDB: skip `FLUSH TABLES WITH READ LOCK` (`InnoDB`
        /// consistent snapshot only).
        #[arg(long = "no-lock-tables")]
        no_lock_tables: bool,
        /// MySQL/MariaDB schema to dump (default: the database).
        #[arg(long)]
        schema: Option<String>,
        /// MySQL/MariaDB replication client server id (default 1001).
        #[arg(long = "server-id")]
        server_id: Option<u32>,
        /// MongoDB `find`/`getMore` batch size (default 1000).
        #[arg(long = "oplog-batch")]
        oplog_batch: Option<usize>,
        /// MongoDB authentication database (default `admin`).
        #[arg(long = "auth-source")]
        auth_source: Option<String>,
        /// Redis database index to `SELECT` (default 0).
        #[arg(long = "redis-db")]
        redis_db: Option<u32>,
        /// SQL Server server-side directory for `BACKUP ... TO DISK`.
        #[arg(long = "backup-dir")]
        backup_dir: Option<String>,
    },
    /// List configured database sources, backups, and archived log segments.
    List {
        /// Source id (default: all configured sources).
        #[arg(long)]
        id: Option<String>,
    },
    /// Show a database source's state, checkpoint, schedule, and audit tail.
    Status {
        /// Source id (default: all configured sources).
        #[arg(long)]
        id: Option<String>,
    },
    /// Remove a database source from `<vault>/db.json` (state files are kept).
    Remove {
        /// Source id from db.json.
        #[arg(long)]
        id: String,
    },
    /// Back up a database source: full/logical base, differential, or
    /// incremental log archive (WAL/binlog/oplog/replication stream).
    Backup {
        /// Source id (required unless `--due`).
        #[arg(long)]
        id: Option<String>,
        /// `auto` (full if no base exists, else log), `full`, `snapshot`
        /// (logical SQL/JSON dump), `differential`, or `log`.
        #[arg(long, default_value = "auto")]
        kind: String,
        /// Snapshot tag override (default `db:<id>`).
        #[arg(long)]
        tag: Option<String>,
        /// Estimate projected bytes and cost only; write nothing.
        #[arg(long)]
        dry_run: bool,
        /// Bound the number of log records/events archived in this run
        /// (resumable streams; checkpoint persisted).
        #[arg(long = "max-log-records")]
        max_log_records: Option<usize>,
        /// Back up every scheduled source that is due now.
        #[arg(long)]
        due: bool,
    },
    /// Restore a database base backup into `--to` (add `--target-time` /
    /// `--target-lsn` for point-in-time recovery).
    Restore {
        /// Source id.
        #[arg(long)]
        id: String,
        /// Base backup id (default: latest base backup).
        #[arg(long)]
        backup: Option<String>,
        /// Destination directory for the restored artifacts.
        #[arg(long)]
        to: PathBuf,
        /// PITR target time (unix ms or RFC 3339 UTC).
        #[arg(long = "target-time")]
        target_time: Option<String>,
        /// PITR target PostgreSQL LSN (`X/Y`).
        #[arg(long = "target-lsn")]
        target_lsn: Option<String>,
        /// Overwrite existing files in `--to`.
        #[arg(long)]
        overwrite: bool,
        /// Plan and verify only; do not write to `--to`.
        #[arg(long)]
        dry_run: bool,
    },
    /// Point-in-time recovery: restore the base backup plus archived log
    /// segments up to `--target-time` (or `--target-lsn`).
    Pitr {
        /// Source id.
        #[arg(long)]
        id: String,
        /// Target time (unix ms or RFC 3339 UTC, e.g. 2026-12-31T12:00:00Z).
        #[arg(long = "target-time")]
        target_time: Option<String>,
        /// Target PostgreSQL LSN (`X/Y`).
        #[arg(long = "target-lsn")]
        target_lsn: Option<String>,
        /// Base backup id (default: latest base backup).
        #[arg(long)]
        backup: Option<String>,
        /// Destination directory for the recovery bundle.
        #[arg(long)]
        to: PathBuf,
        /// Overwrite existing files in `--to`.
        #[arg(long)]
        overwrite: bool,
        /// Plan and verify only; do not write to `--to`.
        #[arg(long)]
        dry_run: bool,
    },
    /// Verify archived base files and log segment checksums, optionally
    /// followed by a vault restore drill on the latest database snapshot.
    Verify {
        /// Source id (default: all configured sources).
        #[arg(long)]
        id: Option<String>,
        /// Run a vault restore drill on the latest database snapshot.
        #[arg(long)]
        drill: bool,
        /// Drill sample count (default 8).
        #[arg(long, default_value_t = 8)]
        sample: usize,
        /// Drill deterministic selection seed (default 42).
        #[arg(long, default_value_t = 42)]
        seed: u64,
    },
}

#[derive(Clone, Copy, Debug, ValueEnum)]
enum FidelityArg {
    Report,
    Strict,
}

#[derive(Clone, Copy, Debug, ValueEnum)]
enum KindArg {
    File,
    Dir,
}

impl FidelityArg {
    fn into_mode(self) -> FidelityMode {
        match self {
            Self::Report => FidelityMode::Report,
            Self::Strict => FidelityMode::Strict,
        }
    }
}

#[derive(Clone, Subcommand)]
enum KeyAction {
    /// Generate a recipient identity; prints its public key (X25519
    /// by default, hybrid MLKEM768-X25519 with `--pq`).
    Generate {
        /// Write the identity (including secret key) to this file.
        #[arg(long)]
        out: Option<PathBuf>,
        /// Generate a post-quantum hybrid MLKEM768-X25519 identity.
        #[arg(long)]
        pq: bool,
        /// Generate a CNSA 2.0 ML-KEM-1024 identity (#292).
        #[arg(long)]
        cnsa2: bool,
    },
    /// Generate a manifest-signing identity (Ed25519 PKCS#8 PEM by
    /// default; ML-DSA-65 with `--ml-dsa`).
    GenerateSigning {
        /// Write the signing identity PEM to this file.
        #[arg(long)]
        out: Option<PathBuf>,
        /// Generate an ML-DSA-65 (FIPS 204) signing identity for the
        /// opt-in ML-DSA manifest profile (#218).
        #[arg(long = "ml-dsa")]
        ml_dsa: bool,
        /// Generate a CNSA 2.0 ML-DSA-87 (FIPS 204, category 5) signing
        /// identity (#292).
        #[arg(long = "ml-dsa-87")]
        ml_dsa_87: bool,
    },
    /// Wrap the vault master key to another recipient.
    Add {
        /// Recipient public key (hex, optional `x25519:` prefix).
        #[arg(long)]
        recipient: String,
    },
    /// Remove a recipient and rotate the master key (envelopes only).
    Remove {
        /// Recipient public key to remove.
        #[arg(long)]
        recipient: String,
    },
    /// Unwrap the vault master key with a recipient identity.
    Unwrap {
        /// Write the master key hex to this file (0600) instead of printing.
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// List recipients and envelope metadata (never key material).
    List,
    /// Split the vault master key into threshold recovery shares (Shamir over GF(256)).
    Split {
        /// Minimum shares required to recover the master key.
        #[arg(long)]
        threshold: u8,
        /// Total number of shares to generate.
        #[arg(long)]
        shares: u8,
        /// Also write each share to `DIR/share-<index>.txt` (owner-only).
        #[arg(long)]
        out_dir: Option<PathBuf>,
    },
    /// Reconstruct the vault master key from threshold shares and wrap it to a new recipient identity.
    Recover {
        /// Recovery share token (repeatable).
        #[arg(long = "share")]
        share: Vec<String>,
        /// File containing one share token per line (repeatable).
        #[arg(long = "share-file")]
        share_files: Vec<PathBuf>,
        /// Write a newly generated recipient identity here (owner-only) and wrap the recovered key to it.
        #[arg(long)]
        out: PathBuf,
        /// Generate a hybrid MLKEM768-X25519 recipient identity for the
        /// recovered vault (writes a v2 hybrid `vault.key` when every
        /// surviving recipient is hybrid).
        #[arg(long)]
        pq: bool,
    },
    /// Rotate recipient envelopes. `--pq` re-wraps every recipient with
    /// hybrid X25519 + ML-KEM-768 envelopes in a version-2 `vault.key`
    /// (pass `--recipient <mlkem768-x25519:hex>` for each recipient;
    /// old X25519 readers fail with a clean version error).
    Rotate {
        /// Rotate to hybrid X25519 + ML-KEM-768 (MLKEM768-X25519) envelopes.
        #[arg(long)]
        pq: bool,
        /// Hybrid recipient public key (`mlkem768-x25519:<hex>` or bare
        /// 1216-byte hex; repeatable). Required for a classical-only vault.
        #[arg(long = "recipient")]
        recipients: Vec<String>,
        /// Rotate to the CNSA 2.0 profile (#292): ML-KEM-1024 version-4
        /// `vault.key` envelopes (HKDF-SHA-384 + AES-256-GCM), rewrapping
        /// drop envelopes too (pass `--recipient <ml-kem-1024:hex>` for
        /// each recipient; old readers fail with a clean version error).
        #[arg(long)]
        cnsa2: bool,
    },
    /// Toggle per-drop key envelopes for new snapshots (#201): drops
    /// sealed this way can be cryptographically erased individually
    /// (`limnium erase --drops <ids>`). Existing envelopes stay readable.
    PerDrop {
        /// Stop sealing new snapshots with per-drop envelopes (existing
        /// `.lkey` envelopes are kept so their drops stay readable).
        #[arg(long)]
        disable: bool,
    },
    /// Seal (or roll back) path-confidential metadata (#253): wrap
    /// `snapshots/*.lim` and `catalog.json` in AEAD envelopes keyed
    /// from the vault master key. Crash-safe and resumable.
    SealMetadata {
        /// Report what would change without writing anything.
        #[arg(long)]
        dry_run: bool,
        /// Decrypt sealed metadata back to plaintext (rollback).
        #[arg(long)]
        rollback: bool,
    },
    /// Bind the vault master key to a non-exportable hardware key (#204):
    /// re-wraps `vault.key` to the hardware-derived recipient (Secure
    /// Enclave on macOS, CNG platform TPM on Windows, TPM 2.0 on Linux)
    /// and removes the software recipients.
    Bind {
        /// Hardware key custody provider.
        #[arg(long = "to", value_enum)]
        to: CustodyProviderArg,
    },
    /// Release hardware custody and re-wrap the master key to a software
    /// recipient identity (`--identity`).
    Unbind,
    /// Report key custody (software or hardware) and exportability.
    Status,
    /// Rotate the bound external/hardware custody key to a new backend
    /// version (#293) and rewrap `vault.key` to the new public key.
    RotateCustody,
    /// Show or set the custody policy: require external custody for
    /// vault unlock and/or manifest signing (#293).
    Policy {
        #[command(subcommand)]
        action: KeyPolicyAction,
    },
    /// Bind, show, or remove an external ML-DSA-87 signing key held by
    /// a KMS (#293). The private key never enters Limnium; verification
    /// works offline against the pinned public key.
    Signer {
        #[command(subcommand)]
        action: KeySignerAction,
    },
}

#[derive(Clone, Subcommand)]
enum KeyPolicyAction {
    /// Show the active custody policy.
    Show,
    /// Set the custody policy flags.
    Set {
        /// Require external/hardware key custody for vault unlock and
        /// rotation; software identities are refused.
        #[arg(long)]
        require_external: bool,
        /// Require the bound external KMS signing key for manifests;
        /// file-based signing keys and unsigned snapshots are refused.
        #[arg(long = "require-external-signing")]
        require_external_signing: bool,
    },
    /// Clear the custody policy (allow software custody again).
    Clear,
}

#[derive(Clone, Subcommand)]
enum KeySignerAction {
    /// Show the bound external signer descriptor (public data only).
    Show,
    /// Bind (creating if absent) an ML-DSA-87 signing key in the KMS.
    Bind {
        /// External KMS provider.
        #[arg(long = "to", value_enum)]
        to: CustodyProviderArg,
    },
    /// Remove the external signer binding (pinned public key remains).
    Unbind,
}

#[derive(Clone, Copy, Debug, ValueEnum)]
enum CustodyProviderArg {
    /// macOS Secure Enclave P-256 key.
    Enclave,
    /// Windows CNG persisted TPM key (Microsoft Platform Crypto Provider).
    Cng,
    /// Linux TPM 2.0 ECC P-256 key over /dev/tpmrm0.
    Tpm,
    /// PKCS#11 HSM token (e.g. `SoftHSM` in tests).
    Pkcs11,
    /// KMIP 2.x key server.
    Kmip,
    /// AWS KMS (`ECC_NIST_P256` key agreement).
    AwsKms,
    /// Azure Key Vault EC key.
    AzureKv,
    /// Azure Key Vault Managed HSM (`EC-HSM`).
    AzureHsm,
    /// Google Cloud KMS EC P-256 key.
    GcpKms,
    /// `HashiCorp` Vault Transit ECDH key.
    VaultTransit,
}

#[derive(Clone, Subcommand)]
enum CryptoAction {
    /// Secret-free cryptographic inventory: envelope version, recipients,
    /// signers, signature schemes, drop envelopes, custody, recovery, and
    /// TLS settings.
    Inventory,
    /// Report gaps and remediation commands towards a crypto profile
    /// (`classical`, `transition`, or `cnsa2`).
    MigratePlan {
        /// Target profile.
        #[arg(long, value_enum)]
        to: CryptoProfileArg,
    },
    /// Apply the in-place migration to a crypto profile (CNSA 2.0:
    /// ML-KEM-1024 v4 envelopes + drop envelopes; master key unchanged).
    Migrate {
        /// Target profile.
        #[arg(long, value_enum)]
        to: CryptoProfileArg,
        /// ML-KEM-1024 recipient public key (`ml-kem-1024:<hex>` or bare
        /// hex; repeatable). Required when the vault is not yet on v4.
        #[arg(long = "recipient")]
        recipients: Vec<String>,
    },
    /// Show or set the vault crypto-agility profile policy (fail-closed
    /// downgrade rejection).
    Profile {
        #[command(subcommand)]
        action: CryptoProfileAction,
    },
}

#[derive(Clone, Subcommand)]
enum CryptoProfileAction {
    /// Show the active crypto profile.
    Show,
    /// Set the crypto profile (`classical`, `transition`, `cnsa2`).
    Set {
        /// Profile name.
        #[arg(value_enum)]
        profile: CryptoProfileArg,
    },
}

#[derive(Clone, Copy, Debug, ValueEnum)]
enum CryptoProfileArg {
    /// Baseline: classical X25519 envelopes, Ed25519 manifests.
    Classical,
    /// NIST IR 8547 transition: post-quantum key establishment required.
    Transition,
    /// CNSA 2.0: ML-KEM-1024 envelopes, ML-DSA-87 signatures.
    Cnsa2,
}

impl CryptoProfileArg {
    fn into_profile(self) -> limnium_core::crypto_agility::CryptoProfile {
        match self {
            Self::Classical => limnium_core::crypto_agility::CryptoProfile::Classical,
            Self::Transition => limnium_core::crypto_agility::CryptoProfile::Transition,
            Self::Cnsa2 => limnium_core::crypto_agility::CryptoProfile::Cnsa2,
        }
    }
}

impl CustodyProviderArg {
    fn into_provider(self) -> limnium_core::keycustody::HardwareProvider {
        use limnium_core::keycustody::HardwareProvider as P;
        match self {
            Self::Enclave => P::Enclave,
            Self::Cng => P::Cng,
            Self::Tpm => P::Tpm,
            Self::Pkcs11 => P::Pkcs11,
            Self::Kmip => P::Kmip,
            Self::AwsKms => P::AwsKms,
            Self::AzureKv => P::AzureKv,
            Self::AzureHsm => P::AzureHsm,
            Self::GcpKms => P::GcpKms,
            Self::VaultTransit => P::VaultTransit,
        }
    }
}

#[derive(Clone, Subcommand)]
enum ServeSubcommand {
    /// Manage scoped, expiring share tokens (#250).
    Token {
        #[command(subcommand)]
        action: ServeTokenAction,
    },
}

#[derive(Clone, Subcommand)]
enum ServeTokenAction {
    /// Create a scoped share token; prints the bearer secret once.
    Add {
        /// Unique token label (1-64 characters of [A-Za-z0-9._-]).
        #[arg(long)]
        label: String,
        /// Allow write routes (`PUT /slabs`, `PUT /manifests`).
        #[arg(long)]
        write: bool,
        /// Allow the mobile companion to approve/deny pending actions (#305).
        #[arg(long)]
        approve: bool,
        /// Snapshot sequence number allowed (repeatable; omit for all snapshots).
        #[arg(long = "snapshot")]
        snapshots: Vec<u64>,
        /// Restrict to this snapshot-relative path prefix.
        #[arg(long = "path-prefix")]
        path_prefix: Option<String>,
        /// Expire the token this many hours from now.
        #[arg(long = "expires-in-hours")]
        expires_in_hours: Option<u64>,
    },
    /// List share token metadata (never secrets or hashes).
    List,
    /// Revoke a share token by label.
    Revoke {
        /// Token label to revoke.
        #[arg(long)]
        label: String,
    },
}

#[derive(Clone, Copy, Subcommand)]
enum DaemonAction {
    /// Install and start the service (launchd on macOS, systemd on Linux, SCM on Windows).
    Install,
    /// Stop and remove the service.
    Uninstall,
    /// Report whether the service is installed and loaded.
    Status,
}

#[derive(Clone, Copy, Subcommand)]
enum CacheAction {
    /// Delete every cached hydration range and its backing files.
    Purge,
    /// Report hydration cache location, capacity, entry count, and bytes.
    Status,
}

#[derive(Clone, Subcommand)]
enum ExportAction {
    /// Write a sparsebundle-shaped bundle of slab bands (Info.plist,
    /// bands/, bands.json, token) into DIR.
    Sparsebundle {
        /// Destination `.sparsebundle` directory (must not exist or be empty).
        #[arg(long)]
        out: PathBuf,
    },
    /// Mark a detachable volume as a Limnium export disk (#209): writes
    /// `limnium-export-id`, the marker every export command requires so
    /// the wrong disk can never be mistaken for the offsite one.
    Init {
        #[arg(long, value_name = "DIR")]
        to: PathBuf,
    },
    /// Write an air-gap export set (checksummed vault copy, README,
    /// recovery kit, manifest) onto the marked volume and optionally
    /// rotate older sets (#209).
    #[command(alias = "one-shot")]
    Run {
        #[arg(long, value_name = "DIR")]
        to: PathBuf,
        /// Keep the newest N complete sets on the volume after this
        /// export (`0` or omitted: never rotate).
        #[arg(long)]
        rotate: Option<u32>,
        /// Restore verification of the finished set: `sample` (default),
        /// `full`, or `none`.
        #[arg(long, default_value = "sample")]
        verify: String,
    },
    /// Verify a set on the marked volume: SHA-256 checksums and a
    /// restore verification of the exported vault copy (#209).
    Verify {
        #[arg(long, value_name = "DIR")]
        to: PathBuf,
        /// Verify this set instead of the newest complete one.
        #[arg(long)]
        set: Option<String>,
        /// Restore verification strength: `sample` (default), `full`, or
        /// `none` (checksums only).
        #[arg(long, default_value = "sample")]
        verify: String,
    },
    /// List the export sets on the marked volume (#209).
    List {
        #[arg(long, value_name = "DIR")]
        to: PathBuf,
    },
    /// Serve a snapshot as a read-only NBD block device (#252): the
    /// on-the-fly GPT + EROFS image over TCP or a Unix socket.
    Nbd {
        /// Snapshot sequence number to export.
        #[arg(long, value_name = "ID")]
        snapshot: u64,
        /// Listen address: `host:port` for TCP (e.g. `127.0.0.1:10809`)
        /// or `unix:/path` for a Unix-domain socket.
        #[arg(long, value_name = "ADDR")]
        listen: String,
        /// Credential reference for the TCP bearer token
        /// (`env:VAR`, `file:PATH`, or `keychain:SERVICE/ACCOUNT`):
        /// clients must send `Bearer <token>\n` before the NBD handshake.
        #[arg(long = "auth-token-ref", value_name = "REF")]
        auth_token_ref: Option<String>,
        /// Refuse reads requiring a retrieval tier above this ceiling
        /// (`hot` | `warm` | `cold` | `deep`).
        #[arg(long = "max-retrieval-tier", value_name = "TIER")]
        max_retrieval_tier: Option<String>,
        /// Dry-run cost gate: refuse reads of slabs above the hot tier
        /// and report the projected retrieval cost.
        #[arg(long = "dry-run")]
        dry_run: bool,
    },
    /// Write NBD/iSCSI client connection scripts for a `limnium export nbd`
    /// listener (#305). No bearer token is embedded; auth-protected servers
    /// use the generated `nbd_auth_proxy.py` with `$LIMNIUM_NBD_TOKEN`.
    NbdScripts {
        /// Snapshot sequence number referenced by the scripts.
        #[arg(long, value_name = "ID")]
        snapshot: u64,
        /// NBD listener address that `limnium export nbd` serves
        /// (`host:port` or `unix:/path`).
        #[arg(long, value_name = "ADDR")]
        listen: String,
        /// Destination directory for the script bundle.
        #[arg(long)]
        out: PathBuf,
        /// The NBD server requires a bearer token preamble (adds the Python
        /// auth relay; the token is read from `$LIMNIUM_NBD_TOKEN` at run time).
        #[arg(long = "auth-token-ref", value_name = "REF")]
        auth_token_ref: Option<String>,
        /// Replace an existing non-empty output directory.
        #[arg(long)]
        overwrite: bool,
    },
    /// Export a snapshot as a verified `BagIt` 1.0 preservation bag
    /// (RFC 8493), optionally with RO-Crate 1.1 metadata (#327).
    Bagit {
        /// Snapshot sequence number to export.
        #[arg(long, value_name = "SEQ")]
        snapshot: u64,
        /// Destination directory (new or empty).
        #[arg(long, value_name = "DIR")]
        to: PathBuf,
        /// Also write a RO-Crate 1.1 `ro-crate-metadata.json` tag file.
        #[arg(long)]
        rocrate: bool,
        /// `Source-Organization` bag-info value (default `Limnium`).
        #[arg(long = "source-org")]
        source_org: Option<String>,
        /// Contact tag value: `Name <email>` or a plain name.
        #[arg(long)]
        contact: Option<String>,
        /// `External-Description` bag-info value.
        #[arg(long)]
        description: Option<String>,
    },
    /// Verify a `BagIt` 1.0 bag: manifest and tag-manifest hashes,
    /// Payload-Oxum, missing/extra payload files, symlinks, and
    /// RO-Crate metadata when present. Exits non-zero on failure.
    BagitVerify {
        /// Bag directory to verify.
        #[arg(long, value_name = "DIR")]
        dir: PathBuf,
    },
}

#[derive(Clone, Copy, Subcommand)]
enum TierAction {
    /// Show the tier transition schedule, proposed transitions, and
    /// monthly cost projection (read-only).
    Plan,
    /// Plan tier transitions with projected transfer/storage costs;
    /// nothing is transferred unless `--execute` is passed.
    Apply {
        /// Execute the transitions: copy slabs to the target provider,
        /// verify the read-back hash, update placement and tier state,
        /// then remove local hot copies once targets are durable.
        #[arg(long)]
        execute: bool,
        /// Print the transfer/storage cost projection without mutating
        /// (the default when `--execute` is absent).
        #[arg(long, conflicts_with = "execute")]
        dry_run: bool,
        /// Keep the local hot copy after a verified target transfer.
        #[arg(long, requires = "execute")]
        keep_hot_copy: bool,
    },
}

#[derive(Clone, Subcommand)]
enum PolicyAction {
    /// Show the resolved policy (source, sections, guardrails, forecast,
    /// and maintenance status).
    Show {
        /// Projection horizon in years.
        #[arg(long, default_value_t = 3)]
        years: u32,
        /// Annual net growth in stored bytes (e.g. `100GB`).
        #[arg(long, default_value = "0")]
        growth: String,
        /// Representative annual restore volume (e.g. `100GB`).
        #[arg(long, default_value = "0")]
        restore: String,
    },
    /// Validate `<vault>/policy.json` (or the migrated legacy config).
    Validate,
    /// Explain the resolved policy and project its effects over N years.
    Explain {
        /// Projection horizon in years.
        #[arg(long, default_value_t = 3)]
        years: u32,
        /// Annual net growth in stored bytes (e.g. `100GB`).
        #[arg(long, default_value = "0")]
        growth: String,
        /// Representative annual restore volume (e.g. `100GB`).
        #[arg(long, default_value = "0")]
        restore: String,
    },
    /// Dry-run what-if projection: stored bytes, monthly cost, restore
    /// cost/RTO, retention epochs, and guardrail checks.
    Plan {
        /// Projection horizon in years.
        #[arg(long, default_value_t = 3)]
        years: u32,
        /// Annual net growth in stored bytes (e.g. `100GB`).
        #[arg(long, default_value = "0")]
        growth: String,
        /// Representative annual restore volume (e.g. `100GB`).
        #[arg(long, default_value = "0")]
        restore: String,
        /// Fail when a guardrail (cost cap / restore approval) is breached.
        #[arg(long)]
        enforce: bool,
    },
    /// Validate guardrails and apply the policy to the vault/daemon
    /// configs (`daemon.json`, `vault.toml`, `tier.json`, `cost.json`,
    /// `redundancy.json`, `policy.json`).
    Apply {
        /// Compute the mapped config changes without writing anything.
        #[arg(long)]
        dry_run: bool,
        /// Apply this policy document instead of the resolved policy
        /// (persisted to `policy.json`).
        #[arg(long)]
        file: Option<PathBuf>,
    },
    /// Reload `<vault>/policy.json` from disk (daemon) or re-resolve it.
    Reload,
    /// Run due policy maintenance actions now (tier transitions, cloud
    /// sync, retention/prune, scrub, audit, restore drill, provider
    /// health, anomaly scan).
    Run {
        /// Preview due actions without mutating the vault or state.
        #[arg(long)]
        dry_run: bool,
        /// Ignore cadence and evaluate every enabled action now.
        #[arg(long)]
        force: bool,
        /// Execute destructive actions even when
        /// `guardrails.dry_run_destructive` is true.
        #[arg(long)]
        confirm_destructive: bool,
        /// Evaluate due actions at this unix-ms timestamp (tests/forecast).
        #[arg(long)]
        now_ms: Option<u64>,
    },
    /// Migrate existing daemon/tier/cost/redundancy configs into
    /// `<vault>/policy.json` (prints only unless `--write`).
    Migrate {
        /// Write policy.json (refuses to overwrite an existing policy).
        #[arg(long)]
        write: bool,
    },
}

#[derive(clap::Args, Clone, Debug)]
struct AnomaliesArgs {
    /// Do not write holds (report what would be pinned).
    #[arg(long)]
    dry_run: bool,
    /// Scan without pinning pre-incident snapshots.
    #[arg(long)]
    no_pin: bool,
    /// Override anomaly thresholds with a JSON file.
    #[arg(long)]
    thresholds: Option<PathBuf>,
    /// Scan a restored directory for suspicious artifacts instead of the vault.
    #[arg(long)]
    scan: Option<PathBuf>,
    /// After scanning, restore the recommended clean recovery point to
    /// DIR and scan the restored tree (safe restore).
    #[arg(long = "restore-to")]
    restore_to: Option<PathBuf>,
    /// Overwrite existing files during `--restore-to`.
    #[arg(long)]
    overwrite: bool,
}

#[derive(Clone, Debug, Subcommand)]
enum HoldAction {
    /// List snapshot sequence numbers under legal hold.
    List,
    /// Place legal holds on snapshot sequence numbers.
    Add {
        /// Snapshot sequence numbers (positional, comma-separated).
        #[arg(value_delimiter = ',')]
        seqs: Vec<u64>,
        /// Snapshot sequence numbers (repeatable / comma-separated).
        #[arg(long = "seq", value_delimiter = ',')]
        seq_opts: Vec<u64>,
        /// Report what would change without writing `daemon.json`.
        #[arg(long)]
        dry_run: bool,
    },
    /// Release legal holds from snapshot sequence numbers.
    Remove {
        /// Snapshot sequence numbers (positional, comma-separated).
        #[arg(value_delimiter = ',')]
        seqs: Vec<u64>,
        /// Snapshot sequence numbers (repeatable / comma-separated).
        #[arg(long = "seq", value_delimiter = ',')]
        seq_opts: Vec<u64>,
        /// Report what would change without writing `daemon.json`.
        #[arg(long)]
        dry_run: bool,
    },
    /// Reconcile provider-side S3 Object Lock legal holds with the current
    /// snapshot legal holds (direct-only vault admin operation).
    SyncProviders {
        /// Provider ids to reconcile (repeatable; default: every Object
        /// Lock-eligible S3 provider).
        #[arg(long = "provider")]
        providers: Vec<String>,
        /// Plan only: zero network calls, no state writes.
        #[arg(long)]
        dry_run: bool,
    },
}

#[derive(Clone, Debug, Subcommand)]
enum WormAction {
    /// Verify the WORM ledger audit chain (hash chain + signatures).
    Verify {
        /// Require every audit entry to carry a valid signature.
        #[arg(long)]
        require_signature: bool,
        /// Signing identity whose key must have signed the entries.
        #[arg(long)]
        signing_key: Option<PathBuf>,
    },
    /// Audit the resolved WORM policy, ledger records, and audit chain.
    Audit,
    /// Upload snapshot manifests (`snapshots/<manifest>`) to Object
    /// Lock-eligible S3 providers and lock them with the WORM policy.
    SyncManifests {
        /// Provider ids to sync manifests to (repeatable; default: every
        /// Object Lock-eligible S3 provider).
        #[arg(long = "provider")]
        providers: Vec<String>,
        /// Plan only: zero network calls, no uploads.
        #[arg(long)]
        dry_run: bool,
    },
}

#[derive(Clone, Debug, Subcommand)]
enum AnchorAction {
    /// Show the local catalog anchor (`<vault>/catalog.anchor.json`).
    Show,
    /// Sign the current catalog head with the Ed25519 signing identity
    /// and refresh the local anchor.
    Sign {
        /// Ed25519 signing identity (PKCS#8 PEM); defaults to the vault's
        /// configured signing key (daemon.json / policy).
        #[arg(long, env = "LIMNIUM_SIGNING_KEY")]
        signing_key: Option<PathBuf>,
        /// Also write a copy of the signed anchor here for offsite storage.
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// Verify a catalog anchor signature against the pinned signers and
    /// compare it with the live catalog (rollback detection).
    Verify {
        /// Verify this anchor file instead of the local
        /// `<vault>/catalog.anchor.json` (e.g. an offsite copy).
        #[arg(long)]
        file: Option<PathBuf>,
        /// Also check the stored witness receipts against a transparency
        /// witness (#216): a witness URL (`http://`/`https://`) or a
        /// witness data directory.
        #[arg(long, value_name = "DIR_OR_URL")]
        witness: Option<String>,
        /// Pin the witness Ed25519 public key (hex) for `--witness`.
        #[arg(long = "witness-key", value_name = "HEX")]
        witness_key: Option<String>,
    },
    /// Record the current anchor digest in an external transparency
    /// witness and store its signed receipt (#216).
    Witness {
        /// Witness server URL (`http://` or `https://`).
        #[arg(long, conflicts_with = "dir")]
        url: Option<String>,
        /// Append directly to a witness data directory (local/offline
        /// witness; sync it to a second host).
        #[arg(long, conflicts_with = "url")]
        dir: Option<PathBuf>,
    },
}

#[derive(Clone, Subcommand)]
enum LegacyAction {
    /// Create a threshold legacy kit containing the recovery bundle,
    /// M-of-N key shares, plain-language instructions, a manifest and
    /// checksums. Requires the vault recipient identity (global
    /// `--identity`) on encrypted vaults; hardware-custody vaults use their
    /// bound custody key.
    Create {
        /// Destination kit directory (new, empty, a previous legacy kit, or
        /// any directory with --force; unrelated files are never deleted).
        #[arg(long)]
        out: PathBuf,
        /// Threshold M: shares required to recover.
        #[arg(long)]
        threshold: u8,
        /// Total shares N to generate.
        #[arg(long)]
        shares: u8,
        /// Directory containing the `limnium` and `limniumd` binaries for
        /// the recovery bundle (default: the current executable's directory).
        #[arg(long = "bin-dir")]
        bin_dir: Option<PathBuf>,
        /// Allow writing into a non-empty directory that is not a previous
        /// legacy kit.
        #[arg(long)]
        force: bool,
        /// Optional human label (e.g. `family-2027`).
        #[arg(long)]
        label: Option<String>,
    },
    /// Verify a legacy kit: recovery bundle, manifest and file hashes,
    /// share count/shape/permissions, and checksums. Exits non-zero on
    /// failure. Never prints share contents.
    Verify {
        /// Legacy kit directory to verify.
        #[arg(long)]
        dir: PathBuf,
    },
}

#[derive(Clone, Subcommand)]
enum CustodyAction {
    /// Build a chain-of-custody report for a snapshot: snapshot identity
    /// and manifest root, complete listing digest, legal-hold, WORM,
    /// catalog-anchor and witness context, and an optional verified
    /// storage-anchor proof bound to the snapshot root. Sign with `--sign`.
    Report {
        /// Snapshot sequence number.
        snapshot: u64,
        /// Write the JSON report here (default: print to stdout).
        #[arg(long)]
        out: Option<PathBuf>,
        /// Also render the report as Markdown here.
        #[arg(long)]
        markdown: Option<PathBuf>,
        /// Operator case identifier (e.g. `case-2027-001`).
        #[arg(long = "case-id")]
        case_id: Option<String>,
        /// Redacted free-form note.
        #[arg(long)]
        note: Option<String>,
        /// Existing storage-anchor proof file (JSON or `.ots`) to verify
        /// against the snapshot root and bind into the report.
        #[arg(long = "storage-anchor")]
        storage_anchor: Option<PathBuf>,
        /// Sign the report with the vault signing identity and pin the
        /// signer in `keys/signers.json`.
        #[arg(long)]
        sign: bool,
        /// Signing identity (PKCS#8 PEM); defaults to the vault's
        /// configured signing key.
        #[arg(long, env = "LIMNIUM_SIGNING_KEY")]
        signing_key: Option<PathBuf>,
    },
    /// Verify a custody report's digest and signature, and confirm the
    /// snapshot seq/root still match the live vault. Exits non-zero on
    /// failure.
    Verify {
        /// Report file written by `limnium custody report` / `seal`.
        report: PathBuf,
    },
    /// Emit a selective-disclosure proof for a snapshot file, optionally
    /// bound to a custody report. The written file is a standard proof
    /// document (`limnium prove-verify` verifies it directly).
    Proof {
        /// Snapshot sequence number.
        snapshot: u64,
        /// File path inside the snapshot.
        path: String,
        /// Predicate to prove (`size<=N`, `hash-prefix=<hex>`; repeatable).
        #[arg(long = "predicate")]
        predicate: Vec<String>,
        /// `BLAKE3(content)` hex for slice-backed files with hash predicates.
        #[arg(long = "content-hash")]
        content_hash: Option<String>,
        /// Custody report whose root/seq the proof must match; its
        /// `report_blake3` is embedded as the case binding.
        #[arg(long = "case-report")]
        case_report: Option<PathBuf>,
        /// Case identifier to embed (default: the case report's case id).
        #[arg(long = "case-id")]
        case_id: Option<String>,
        /// Write the proof document here (JSON).
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// Sealed evidence flow: optionally pin a legal hold, write a pending
    /// OpenTimestamps-compatible storage-anchor proof, and build/sign the
    /// custody report binding it.
    Seal {
        /// Snapshot sequence number.
        snapshot: u64,
        /// Pin a legal hold on the snapshot (`daemon.json` `retention.hold`).
        #[arg(long)]
        hold: bool,
        /// Write a pending storage-anchor proof for the snapshot manifest
        /// root here (JSON) and bind it into the report.
        #[arg(long = "anchor-out")]
        anchor_out: Option<PathBuf>,
        /// Write the JSON report here (default: print to stdout).
        #[arg(long)]
        out: Option<PathBuf>,
        /// Also render the report as Markdown here.
        #[arg(long)]
        markdown: Option<PathBuf>,
        /// Operator case identifier (e.g. `case-2027-001`).
        #[arg(long = "case-id")]
        case_id: Option<String>,
        /// Redacted free-form note.
        #[arg(long)]
        note: Option<String>,
        /// Sign the report with the vault signing identity and pin the
        /// signer in `keys/signers.json`.
        #[arg(long)]
        sign: bool,
        /// Signing identity (PKCS#8 PEM); defaults to the vault's
        /// configured signing key.
        #[arg(long, env = "LIMNIUM_SIGNING_KEY")]
        signing_key: Option<PathBuf>,
    },
}

#[derive(Clone, Debug, Subcommand)]
enum ComplianceAction {
    /// Build the report from the vault's evidence and write it as JSON,
    /// optionally also as Markdown and PDF, signed with the vault's
    /// Ed25519 identity (`--sign`).
    Report {
        /// Reporting period: days (`90`, `90d`), weeks (`12w`), or years
        /// (`2y`); default 90 days.
        #[arg(long, default_value = "90d")]
        period: String,
        /// Write the JSON report here (default:
        /// `<vault>/compliance-report.json`).
        #[arg(long)]
        out: Option<PathBuf>,
        /// Also render the report as Markdown here.
        #[arg(long)]
        markdown: Option<PathBuf>,
        /// Also render the report as PDF here (requires a build with the
        /// `pdf` feature).
        #[arg(long)]
        pdf: Option<PathBuf>,
        /// Sign the report with the Ed25519 signing identity and pin the
        /// signer in `keys/signers.json`.
        #[arg(long)]
        sign: bool,
        /// Ed25519 signing identity (PKCS#8 PEM); defaults to the vault's
        /// configured signing key (daemon.json / policy).
        #[arg(long, env = "LIMNIUM_SIGNING_KEY")]
        signing_key: Option<PathBuf>,
    },
    /// Verify a report's signature and recompute the summary from the
    /// vault, flagging drift since the report was generated.
    Verify {
        /// Report file written by `limnium compliance report`.
        report: PathBuf,
    },
    /// Build a signed, verifiable compliance evidence pack for a
    /// framework (`iso27001`, `soc2`, `nis2`, `dora`, `gdpr`,
    /// `eu-ai-act`) from the vault's evidence, with explicit gaps and
    /// attestations (#295).
    Pack {
        /// Framework id: `iso27001`, `soc2`, `nis2`, `dora`, `gdpr`, or
        /// `eu-ai-act`.
        #[arg(long)]
        framework: String,
        /// Reporting period: days (`90`, `90d`), weeks (`12w`), or years
        /// (`2y`); default 90 days.
        #[arg(long, default_value = "90d")]
        period: String,
        /// Write the JSON bundle here (default:
        /// `<vault>/compliance-pack-<framework>.json`).
        #[arg(long)]
        out: Option<PathBuf>,
        /// Also render the pack as Markdown here.
        #[arg(long)]
        markdown: Option<PathBuf>,
        /// Also render the pack as PDF here (requires a build with the
        /// `pdf` feature).
        #[arg(long)]
        pdf: Option<PathBuf>,
        /// Sign the bundle with the Ed25519 signing identity and pin the
        /// signer in `keys/signers.json`.
        #[arg(long)]
        sign: bool,
        /// Ed25519 signing identity (PKCS#8 PEM); defaults to the vault's
        /// configured signing key (daemon.json / policy).
        #[arg(long, env = "LIMNIUM_SIGNING_KEY")]
        signing_key: Option<PathBuf>,
        /// Fixed report time in Unix milliseconds (for deterministic
        /// bundles; default: now).
        #[arg(long, value_name = "MS")]
        at: Option<u64>,
    },
    /// Verify a compliance evidence pack's digest and signature offline,
    /// or against a vault (adds signer pinning and drift detection).
    VerifyPack {
        /// Bundle file written by `limnium compliance pack`.
        bundle: PathBuf,
    },
}

#[derive(Clone, Debug, Default, clap::Args)]
struct DsrQueryArgs {
    /// Text to match: case-insensitive substring; `*`/`?` globs for
    /// filenames/paths; literal substring for --content.
    query: String,
    /// Snapshot source path prefix or glob.
    #[arg(long)]
    source: Option<String>,
    /// Exact snapshot tag.
    #[arg(long)]
    tag: Option<String>,
    /// First snapshot sequence number to include (inclusive).
    #[arg(long = "from")]
    from: Option<u64>,
    /// Last snapshot sequence number to include (inclusive).
    #[arg(long = "to")]
    to: Option<u64>,
    /// Earliest snapshot creation time: unix ms or `YYYY-MM-DD`.
    #[arg(long)]
    since: Option<String>,
    /// Latest snapshot creation time: unix ms or `YYYY-MM-DD`.
    #[arg(long)]
    until: Option<String>,
    /// Minimum entry size (e.g. 1KB, 4MiB).
    #[arg(long)]
    min_size: Option<String>,
    /// Maximum entry size (e.g. 10MB).
    #[arg(long)]
    max_size: Option<String>,
    /// Entry kind: `file` or `dir`.
    #[arg(long, value_enum)]
    kind: Option<KindArg>,
    /// Extension filter without the dot (e.g. `pdf`, `md`).
    #[arg(long)]
    extension: Option<String>,
    /// Snapshot path prefix or glob (e.g. `docs` or `*.rs`).
    #[arg(long)]
    path: Option<String>,
    /// Also match file content (bounded payload prefixes; local only).
    #[arg(long)]
    content: bool,
    /// Include paths matching the default secret exclusions in content
    /// search.
    #[arg(long)]
    include_secrets: bool,
    /// Exclude paths matching this prefix or glob (repeatable).
    #[arg(long = "exclude")]
    exclude: Vec<String>,
    /// Maximum results returned (default 10000 for export/delete).
    #[arg(long)]
    limit: Option<usize>,
    /// Maximum payload prefix read per file for --content (default 1MiB).
    #[arg(long)]
    content_max_file_bytes: Option<String>,
    /// Total payload budget for --content (default 64MiB).
    #[arg(long)]
    content_budget: Option<String>,
}

#[derive(Clone, Debug, Subcommand)]
enum DsrAction {
    /// Search snapshots for a data-subject request and record the query
    /// digest and hit summary in the DSR ledger (#295).
    Search {
        #[command(flatten)]
        query: DsrQueryArgs,
    },
    /// Export matching files (or metadata only) to a directory outside
    /// the vault, with a manifest and DSR ledger entry (#295).
    Export {
        #[command(flatten)]
        query: DsrQueryArgs,
        /// Destination directory (must be outside the vault).
        #[arg(long = "dest", value_name = "DIR")]
        dest: PathBuf,
        /// Export metadata only (no file contents).
        #[arg(long)]
        metadata_only: bool,
        /// Show the cost/impact preview without writing anything.
        #[arg(long)]
        dry_run: bool,
    },
    /// Plan (dry-run) or execute cryptographic erasure of data matching
    /// a request; legal holds refuse by default (#295).
    Delete {
        #[command(flatten)]
        query: DsrQueryArgs,
        /// Exact plan id from the read-only plan to execute.
        #[arg(long)]
        confirm: Option<String>,
        /// Override a legal hold (requires --justification; recorded in
        /// the decision report and ledger).
        #[arg(long)]
        override_legal_hold: bool,
        /// Justification recorded with a legal-hold override.
        #[arg(long)]
        justification: Option<String>,
    },
    /// Verify the DSR ledger hash chain.
    Verify,
}

#[derive(Clone, Debug, Subcommand)]
enum ResidencyAction {
    /// Validate and install a residency policy JSON file.
    Apply {
        /// Residency policy JSON file.
        policy: PathBuf,
    },
    /// Show the active residency policy and its digest.
    Show,
    /// Evaluate (and record) one provider operation against the policy.
    Check {
        /// Provider id (as in `providers.json`).
        provider: String,
        /// Operation direction: `read` or `write` (default write).
        #[arg(long, default_value = "write")]
        direction: String,
        /// Source path/identifier the data comes from.
        #[arg(long)]
        source: Option<String>,
        /// Operation size in bytes.
        #[arg(long, default_value_t = 0)]
        bytes: u64,
        /// Evaluate without appending an egress-ledger entry.
        #[arg(long)]
        dry_run: bool,
        /// Exit non-zero when the operation is refused.
        #[arg(long)]
        strict: bool,
    },
    /// Residency report: policy, provider regions, egress ledger, denials.
    Report {
        /// Write the JSON report here (default: print only).
        #[arg(long)]
        out: Option<PathBuf>,
        /// Also render the report as Markdown here.
        #[arg(long)]
        markdown: Option<PathBuf>,
    },
    /// Verify the egress ledger hash chain.
    Verify,
}

#[derive(Clone, Debug, Subcommand)]
enum DeviceAction {
    /// Inspect a local iOS/iPadOS backup directory (no vault needed).
    Inspect {
        /// Finder/iTunes-style backup directory (Info.plist, Manifest.plist,
        /// hashed xx/... tree).
        backup_dir: PathBuf,
    },
    /// Snapshot an iOS/iPadOS backup directory into the vault and validate
    /// the imported content restores byte-for-byte.
    Import {
        backup_dir: PathBuf,
        /// Snapshot tag (default: ios-backup).
        #[arg(long, default_value = "ios-backup")]
        tag: String,
        /// Restore verification: `sample` (default), `full`, or `none`.
        #[arg(long, default_value = "sample")]
        verify: String,
        /// Files sampled when --verify sample.
        #[arg(long, default_value_t = 8)]
        sample: usize,
        /// Deterministic sample seed.
        #[arg(long, default_value_t = 42)]
        seed: u64,
        /// Parent directory for the verification scratch restore.
        #[arg(long)]
        scratch_dir: Option<PathBuf>,
    },
    /// Verify a device snapshot restores cleanly (sampled file restore with
    /// BLAKE3 content and metadata checks).
    Verify {
        /// Snapshot sequence number (default: latest).
        seq: Option<u64>,
        /// Files sampled from the snapshot (default: 8).
        #[arg(long, default_value_t = 8)]
        sample: usize,
        /// Verify every file instead of a sample.
        #[arg(long)]
        full: bool,
        /// Deterministic sample seed.
        #[arg(long, default_value_t = 42)]
        seed: u64,
        /// Parent directory for the scratch restore.
        #[arg(long)]
        scratch_dir: Option<PathBuf>,
    },
}

#[derive(Clone, Debug, Subcommand)]
enum DiskAction {
    /// Back up a raw block device/image or a qcow2 disk image into the vault (#251).
    Backup {
        /// Source raw image, block device, or qcow2 image.
        #[arg(long)]
        source: PathBuf,
        /// Snapshot tag (default: disk).
        #[arg(long, default_value = "disk")]
        tag: String,
        /// Source format: auto, raw, or qcow2.
        #[arg(long, default_value = "auto")]
        format: String,
        /// Optional changed-region bitmap (JSON) for incremental backups.
        #[arg(long)]
        changed_bitmap: Option<PathBuf>,
    },
    /// Restore a device snapshot to a raw image file or block device.
    Restore {
        /// Snapshot sequence number.
        seq: u64,
        /// Destination raw image file or block device.
        #[arg(long)]
        to: PathBuf,
        /// Replace an existing regular file.
        #[arg(long)]
        overwrite: bool,
        /// Explicitly allow writing to a block device (required for
        /// device nodes and `/dev/...` paths).
        #[arg(long)]
        confirm_block_device: bool,
    },
    /// Export a device snapshot preserving its original partition table (raw or qcow2).
    Export {
        /// Snapshot sequence number.
        seq: u64,
        /// Destination image file.
        #[arg(long)]
        to: PathBuf,
        /// Export format: raw or qcow2.
        #[arg(long, default_value = "raw")]
        format: String,
        /// Replace an existing regular file.
        #[arg(long)]
        overwrite: bool,
    },
    /// Show the device metadata recorded for a snapshot.
    Info {
        /// Snapshot sequence number.
        seq: u64,
    },
}

#[derive(Clone, Debug, Subcommand)]
enum PhotosAction {
    /// Inspect a `.photoslibrary` package (no vault needed).
    Inspect {
        /// Path to the `.photoslibrary` package.
        path: PathBuf,
    },
    /// Snapshot a `.photoslibrary` package into the vault (`photos` tag).
    Backup {
        /// Path to the `.photoslibrary` package.
        path: PathBuf,
        /// Snapshot tag (default: photos).
        #[arg(long, default_value = "photos")]
        tag: String,
    },
    /// Restore a Photos library snapshot (or only its originals/ subtree).
    Export {
        /// Snapshot sequence number.
        seq: u64,
        /// Destination directory.
        #[arg(long)]
        dest: PathBuf,
        /// Restore only the originals/ subtree.
        #[arg(long)]
        originals_only: bool,
        /// Replace existing files at the destination.
        #[arg(long)]
        overwrite: bool,
    },
}

#[derive(Clone, Subcommand)]
enum SpaceAction {
    /// Scan a live directory or volume (symlinks are never followed;
    /// hardlinks are accounted once). Permission-denied paths are
    /// reported with a deterministic `privilege_hint` (re-run with
    /// sudo/Administrator for protected locations; no escalation is
    /// attempted automatically). The scan is read-only either way.
    Scan {
        /// Directory or volume root to scan.
        path: PathBuf,
        /// Tree nesting depth in the report (0 = root aggregates only).
        #[arg(long)]
        summary_depth: Option<usize>,
        /// Size of the largest-files and top-directory rollups.
        #[arg(long, default_value_t = 20)]
        top: usize,
        /// Maximum directory depth to descend.
        #[arg(long)]
        max_depth: Option<usize>,
        /// Maximum filesystem entries to visit (bounded scan).
        #[arg(long)]
        max_entries: Option<usize>,
        /// Write the JSON scan report to FILE (atomic replace) in addition
        /// to the normal output. Used by the app's opt-in privileged scan
        /// (`--json-out` is the only way root-run helpers hand results back).
        #[arg(long = "json-out", value_name = "FILE")]
        json_out: Option<PathBuf>,
    },
    /// Snapshot history from the vault: per-snapshot growth and
    /// per-source totals.
    History {
        /// Only snapshots whose source path contains this substring.
        #[arg(long)]
        source: Option<String>,
        /// Show only the newest N matching rows.
        #[arg(long)]
        limit: Option<usize>,
    },
    /// Time-travel diff between two snapshots: what grew, what
    /// disappeared, folder deltas, and the largest files.
    Diff {
        /// Older snapshot.
        from: u64,
        /// Newer snapshot.
        to: u64,
        /// Restrict to this subtree.
        #[arg(long)]
        path: Option<String>,
        /// Size of the top growth/removal/folder rollups.
        #[arg(long, default_value_t = 20)]
        top: usize,
    },
    /// Scan a snapshot's manifest tree into the same usage-report shape
    /// as a live scan (manifest-only, zero slab reads).
    Snapshot {
        /// Snapshot sequence number (default: latest).
        #[arg(long)]
        seq: Option<u64>,
        #[arg(long)]
        summary_depth: Option<usize>,
        #[arg(long, default_value_t = 20)]
        top: usize,
    },
    /// Unified view: live scan (optional) + vault sizes + snapshot
    /// history + dedup savings.
    Overview {
        /// Live directory to include in the unified view.
        #[arg(long)]
        path: Option<PathBuf>,
        #[arg(long)]
        summary_depth: Option<usize>,
        #[arg(long, default_value_t = 20)]
        top: usize,
    },
    /// Discover well-known local Photos/Music libraries under a home
    /// directory (read-only; directories that exist only).
    Libraries {
        /// Home directory to probe (default: `$HOME` / `%USERPROFILE%`).
        #[arg(long)]
        home: Option<PathBuf>,
    },
    /// Smart junk discovery: cache/temp/log directories and files, stale
    /// installers, old large files, and empty files/directories under
    /// explicit roots. Read-only; optionally write a safe cleanup plan.
    /// Permission-denied paths are reported with a deterministic
    /// `privilege_hint` (re-run with sudo/Administrator; no escalation
    /// is attempted automatically).
    Junk {
        /// Directory root to scan (repeatable; required; symlinks are
        /// never followed).
        #[arg(long = "path", value_name = "DIR")]
        paths: Vec<PathBuf>,
        /// Minimum age in days for age-gated categories (installers, old
        /// large files); 0 disables the age gate.
        #[arg(long, default_value_t = limnium_core::junk::DEFAULT_MIN_AGE_DAYS)]
        min_age_days: u64,
        /// Large-file threshold (e.g. `100MB`, `1GiB`; default 100 MiB).
        #[arg(long)]
        large_bytes: Option<String>,
        /// Maximum filesystem entries to visit (bounded scan).
        #[arg(long)]
        max_entries: Option<usize>,
        /// Maximum directory depth to descend.
        #[arg(long)]
        max_depth: Option<usize>,
        /// Restrict to these categories (repeatable or comma-separated:
        /// cache, temp, logs, installer, `old_large`, empty).
        #[arg(long = "category", value_delimiter = ',')]
        categories: Vec<String>,
        /// Skip hidden files and directories (names starting with `.`).
        #[arg(long)]
        no_hidden: bool,
        /// Build a safe cleanup plan for the discovered candidate files
        /// and write its JSON atomically here (requires exactly one
        /// --path). Nothing is moved or deleted.
        #[arg(long)]
        plan_out: Option<PathBuf>,
        /// Snapshot the root into the vault before building the plan
        /// (requires --plan-out).
        #[arg(long)]
        backup: bool,
        /// Tag for the pre-cleanup snapshot.
        #[arg(long, default_value = "pre-cleanup")]
        tag: String,
        /// Override the clock (unix ms) for deterministic scans.
        #[arg(long)]
        now_ms: Option<u64>,
    },
}

#[derive(Clone, Subcommand)]
enum ReclaimAction {
    /// Simulate reclaim: preview the retention policy, cleanup
    /// candidates, tier schedule, cost delta, and disk-fill forecast.
    /// Always read-only.
    Simulate {
        #[command(flatten)]
        policy: PolicyArgs,
        /// Tier policy hot horizon in days (default: vault config). Must
        /// be paired with --warm-days.
        #[arg(long)]
        hot_days: Option<u32>,
        /// Tier policy warm horizon in days (default: vault config).
        #[arg(long)]
        warm_days: Option<u32>,
        /// Root that candidate paths are relative to and must stay inside.
        #[arg(long)]
        source: Option<PathBuf>,
        /// Candidate file to include in the cleanup projection (repeatable).
        #[arg(long = "candidate")]
        candidates: Vec<String>,
        /// File listing candidate paths (one per line; `#` comments).
        #[arg(long)]
        candidates_file: Option<PathBuf>,
        /// Free bytes on the volume for the "disk fills in N days"
        /// forecast (e.g. `50GB`).
        #[arg(long)]
        free: Option<String>,
        /// Volume capacity, reported alongside the forecast.
        #[arg(long)]
        capacity: Option<String>,
        /// Most recent snapshots per source used for the growth rate.
        #[arg(long)]
        growth_window: Option<usize>,
        /// Override the clock (unix ms) for deterministic projections.
        #[arg(long)]
        now_ms: Option<u64>,
        /// Accepted for explicitness; simulation is always a dry run and
        /// never applies changes.
        #[arg(long)]
        dry_run: bool,
    },
    /// Build a safe cleanup plan from explicit candidates; optionally
    /// snapshot the source into the vault first. Never deletes or moves
    /// files.
    Cleanup {
        /// Directory that contains (and confines) every candidate.
        #[arg(long)]
        source: PathBuf,
        /// Candidate file to plan for Trash (absolute or source-relative;
        /// repeatable).
        #[arg(long = "candidate")]
        candidates: Vec<String>,
        /// File listing candidate paths (one per line; `#` comments).
        #[arg(long)]
        candidates_file: Option<PathBuf>,
        /// Reason recorded for every candidate (default: selected cleanup
        /// candidate).
        #[arg(long)]
        reason: Option<String>,
        /// Snapshot the source into the vault before listing files.
        #[arg(long)]
        backup: bool,
        /// Tag for the pre-cleanup snapshot.
        #[arg(long, default_value = "pre-cleanup")]
        tag: String,
        /// Write the cleanup plan JSON to this file.
        #[arg(long)]
        out: Option<PathBuf>,
        /// Build the plan without creating the backup snapshot.
        #[arg(long)]
        dry_run: bool,
    },
    /// Execute a reviewed cleanup plan by moving the listed files to
    /// Trash. Requires --confirm <plan-id>; nothing is deleted.
    Execute {
        /// Cleanup plan JSON written by `reclaim cleanup` / `duplicates
        /// cleanup`.
        #[arg(long)]
        plan: PathBuf,
        /// Must equal the plan's `plan_id`.
        #[arg(long)]
        confirm: Option<String>,
        /// Trash directory (default: platform Trash).
        #[arg(long)]
        trash_dir: Option<PathBuf>,
        /// Validate and report the moves without touching files.
        #[arg(long)]
        dry_run: bool,
    },
    /// Restore a plan's vault backup snapshot into a directory
    /// (vault-backed undo).
    Undo {
        /// Cleanup plan JSON carrying a `backup_seq`.
        #[arg(long)]
        plan: PathBuf,
        /// Destination directory for the restored backup.
        #[arg(long)]
        to: PathBuf,
        /// Restore only this subtree or file.
        #[arg(long)]
        path: Option<String>,
        /// Replace existing files at the destination.
        #[arg(long)]
        overwrite: bool,
    },
}

#[derive(Clone, Subcommand)]
enum DuplicatesAction {
    /// Scan live directories and/or vault snapshots for exact, near,
    /// and perceptual duplicates.
    Scan {
        #[command(flatten)]
        args: DuplicatesScanArgs,
    },
    /// Build a safe cleanup plan from exact-duplicate losers. Similar
    /// clusters stay review-only; never deletes or moves files.
    Cleanup {
        #[command(flatten)]
        scan: DuplicatesScanArgs,
        /// Which live copy to keep in each exact cluster.
        #[arg(long, default_value = "newest-wins")]
        policy: String,
        /// Snapshot the source directory into the vault before listing
        /// files (requires exactly one --path).
        #[arg(long)]
        backup: bool,
        /// Tag for the pre-cleanup snapshot.
        #[arg(long, default_value = "pre-cleanup")]
        tag: String,
        /// Write the cleanup plan JSON here.
        #[arg(long)]
        out: Option<PathBuf>,
        /// Build the plan without creating the backup snapshot.
        #[arg(long)]
        dry_run: bool,
    },
    /// Run one recurring duplicates monitor tick from `daemon.json`
    /// (`<vault>/duplicates-monitor.json` records the state; never
    /// deletes files).
    Monitor {
        /// Scan now even when the configured interval has not elapsed.
        #[arg(long)]
        force: bool,
        /// Override the clock (unix milliseconds; tests and scripting).
        #[arg(long)]
        now_ms: Option<u64>,
    },
}

#[allow(clippy::struct_excessive_bools)]
#[derive(clap::Args, Clone, Debug)]
struct DuplicatesScanArgs {
    /// Live directories to scan (repeatable; symlinks are never followed).
    #[arg(long = "path", value_name = "DIR")]
    paths: Vec<PathBuf>,
    /// Analyze vault snapshots (all, or the --seq set) instead of live paths.
    #[arg(long)]
    from_snapshots: bool,
    /// Also include vault snapshot files (cross live + snapshot clusters).
    #[arg(long)]
    include_snapshots: bool,
    /// Snapshot sequence numbers (default: all snapshots when snapshots
    /// are scanned).
    #[arg(long = "seq")]
    seqs: Vec<u64>,
    /// Minimum Jaccard chunk overlap for near-duplicate clusters.
    #[arg(long, default_value_t = 0.25)]
    min_jaccard: f64,
    /// `FastCDC` average chunk size in KiB (default 256; min=avg/4, max=avg*4).
    #[arg(long)]
    chunk_kb: Option<u32>,
    /// Ignore files below this size (e.g. `4KB`).
    #[arg(long)]
    min_size: Option<String>,
    /// Ignore files above this size (e.g. `2GB`).
    #[arg(long)]
    max_size: Option<String>,
    /// Only include these extensions (repeatable or comma-separated).
    #[arg(long = "extension", value_delimiter = ',')]
    extensions: Vec<String>,
    /// Disable pure-Rust perceptual clustering (images: PNG/JPEG/BMP/PNM/WebP/GIF/TIFF+palette/HEIC/HEIF/AVIF stills and sequences; AV1/HEVC/VP9/H.264 video keyframes in MP4/MOV/MKV/WebM; audio: WAV/MP3/FLAC/OGG/OPUS/M4A/AAC/ALAC/AIFF/AIFC/CAF/ADPCM/MKA/MKV/WebM).
    #[arg(long)]
    no_perceptual: bool,
    /// Maximum combined aHash+dHash Hamming distance (of 128 bits).
    #[arg(long, default_value_t = 24)]
    perceptual_distance: u32,
    /// Stop after this many files (bounded scan).
    #[arg(long)]
    max_files: Option<usize>,
    /// Open the vault in shared multi-host mode when reading snapshots.
    #[arg(long)]
    multi_host: bool,
    /// Show only exact-duplicate clusters (similar clusters stay in the
    /// summary counts but are omitted from the arrays).
    #[arg(long)]
    only_exact: bool,
    /// Truncate each cluster list in output JSON to this many clusters.
    #[arg(long)]
    top_clusters: Option<usize>,
}

#[derive(Clone, Subcommand)]
enum AiAction {
    /// Show or set the opt-in AI provider configuration (`<vault>/ai.json`).
    Config {
        /// Full OpenAI-compatible chat-completions URL (e.g. `http://127.0.0.1:11434/v1/chat/completions`).
        #[arg(long)]
        endpoint: Option<String>,
        /// Model name sent in completions requests.
        #[arg(long)]
        model: Option<String>,
        /// Environment variable holding the API key (stored as `env:VAR`; the value is never persisted or printed).
        #[arg(long = "key-env")]
        key_env: Option<String>,
        /// File holding the API key (stored as `file:PATH`; the value is never persisted or printed).
        #[arg(long = "key-file")]
        key_file: Option<PathBuf>,
        /// Credential reference holding the API key (`env:VAR`, `file:PATH`, or
        /// `keychain:SERVICE/ACCOUNT`; the value is never persisted or printed).
        #[arg(long = "key-ref")]
        key_ref: Option<String>,
        /// Clear the stored API key reference.
        #[arg(long = "clear-key")]
        clear_key: bool,
        /// Maximum output tokens per completion (1..=32768).
        #[arg(long = "max-output-tokens")]
        max_output_tokens: Option<u32>,
        /// Request timeout in seconds (1..=600).
        #[arg(long = "timeout-secs")]
        timeout_secs: Option<u64>,
        /// Input price per million prompt tokens (USD) for cost estimates.
        #[arg(long = "input-cost-per-million")]
        input_cost_per_million: Option<f64>,
        /// Output price per million completion tokens (USD) for cost estimates.
        #[arg(long = "output-cost-per-million")]
        output_cost_per_million: Option<f64>,
        /// Allow plain http:// to a non-loopback host (trusted LAN model server).
        #[arg(long = "allow-insecure-http")]
        allow_insecure_http: bool,
        /// Refuse plain http:// to non-loopback hosts (the default).
        #[arg(long = "no-allow-insecure-http")]
        no_allow_insecure_http: bool,
        /// Enable the `response_format: json_object` hint for structured calls (the default).
        #[arg(long = "json-mode")]
        json_mode: bool,
        /// Disable the `response_format: json_object` hint for structured calls.
        #[arg(long = "no-json-mode")]
        no_json_mode: bool,
        /// Maximum model requests per command invocation (1..=8).
        #[arg(long = "max-requests-per-call")]
        max_requests_per_call: Option<u32>,
    },
    /// Send a tiny deterministic JSON connectivity request to the configured endpoint.
    Test {
        /// Print the redacted request preview without sending anything.
        #[arg(long)]
        dry_run: bool,
    },
    /// Read-only Q&A using deterministic vault/space metadata context (never file contents).
    Ask {
        /// Question text (words are joined with spaces; max 8000 characters).
        #[arg(required = true)]
        question: Vec<String>,
        /// Print the redacted request preview without sending anything.
        #[arg(long)]
        dry_run: bool,
        /// Include vault status and latest-snapshot summary context.
        #[arg(long)]
        context: bool,
        /// Include a space-scan summary of this directory (metadata only).
        #[arg(long)]
        path: Option<PathBuf>,
        /// Stream response deltas as they arrive (direct mode or over daemon IPC).
        #[arg(long)]
        stream: bool,
        /// Allow the bounded read-only metadata tools (live calls need `max_requests_per_call` >= 2).
        #[arg(long)]
        tools: bool,
        /// JSON array of prior {question, answer} turns for scripted follow-ups.
        #[arg(long = "history-file", value_name = "FILE")]
        history_file: Option<PathBuf>,
    },
    /// Interactive multi-turn read-only Q&A reading questions line by line from stdin
    /// (`/clear` resets history; `/exit` or `/quit` ends the session).
    Chat {
        /// Include vault status and latest-snapshot summary context in each turn.
        #[arg(long = "include-vault", alias = "context")]
        include_vault: bool,
        /// Include a space-scan summary of this directory (metadata only).
        #[arg(long)]
        path: Option<PathBuf>,
        /// Print the redacted request preview for each turn without sending anything.
        #[arg(long)]
        dry_run: bool,
        /// Stream response deltas as they arrive (direct mode or over daemon IPC).
        #[arg(long)]
        stream: bool,
        /// Allow the bounded read-only metadata tools (live calls need `max_requests_per_call` >= 2).
        #[arg(long)]
        tools: bool,
    },
    /// Advisory duplicate-cluster review with the configured model (never deletes or moves files).
    Duplicates {
        /// Live directory to scan (repeatable; symlinks are never followed).
        #[arg(long = "path", value_name = "DIR")]
        paths: Vec<PathBuf>,
        /// Analyze vault snapshots (all, or the --seq set) instead of live paths.
        #[arg(long)]
        from_snapshots: bool,
        /// Also include vault snapshot files (cross live + snapshot clusters).
        #[arg(long)]
        include_snapshots: bool,
        /// Snapshot sequence numbers (default: all snapshots when snapshots
        /// are scanned).
        #[arg(long = "seq")]
        seqs: Vec<u64>,
        /// Ignore files below this size (e.g. `4KB`).
        #[arg(long = "min-size")]
        min_size: Option<String>,
        /// Disable pure-Rust perceptual clustering.
        #[arg(long)]
        no_perceptual: bool,
        /// Maximum clusters sent to the model (default 25).
        #[arg(long = "max-clusters")]
        max_clusters: Option<usize>,
        /// Print the redacted request preview without sending anything.
        #[arg(long)]
        dry_run: bool,
        /// Write the review report JSON here (atomic replace).
        #[arg(long = "review-out")]
        review_out: Option<PathBuf>,
    },
    /// Plan, apply, and undo model-proposed folder moves under one root.
    Organize {
        #[command(subcommand)]
        action: OrganizeAction,
    },
}

#[derive(Clone, Subcommand)]
enum OrganizeAction {
    /// Inventory a folder (metadata only) and ask the model for a validated move plan (no files touched).
    Plan {
        /// Root directory whose files may be reorganized.
        dir: PathBuf,
        /// Maximum inventory entries to send (default 500).
        #[arg(long = "max-files")]
        max_files: Option<usize>,
        /// Print the redacted request preview without sending anything.
        #[arg(long)]
        dry_run: bool,
        /// Write the validated plan JSON here (atomic replace).
        #[arg(long = "plan-out")]
        plan_out: Option<PathBuf>,
    },
    /// Apply a reviewed plan after exact plan-id confirmation (backup snapshot + journaled moves).
    Apply {
        /// Organize plan JSON produced by `limnium ai organize plan`.
        #[arg(long)]
        plan: PathBuf,
        /// Exact plan id confirmation token (`plan_id` from the plan JSON).
        #[arg(long)]
        confirm: String,
        /// Skip the pre-organize vault backup snapshot (journal-only undo; not recommended).
        #[arg(long = "no-backup")]
        no_backup: bool,
        /// Tag for the pre-organize backup snapshot.
        #[arg(long, default_value = "pre-organize")]
        tag: String,
    },
    /// Reverse the moves recorded in the journal for an organize plan.
    Undo {
        /// Organize plan JSON whose journal should be reversed.
        #[arg(long)]
        plan: PathBuf,
    },
}

/// Shell targets for `limnium completions` (#213). A local enum keeps the
/// CLI independent of `clap_complete`'s own feature flags.
#[derive(Clone, Copy, Debug, ValueEnum)]
enum CompletionShell {
    Bash,
    Zsh,
    Fish,
    #[value(name = "powershell")]
    PowerShell,
    Elvish,
}

/// Heartbeat protocol selector for `limnium alerts heartbeat` (#211).
#[derive(Clone, Copy, Debug, ValueEnum)]
enum HeartbeatStyleArg {
    /// healthchecks.io-style ping URL (`/start`, success, `/fail`).
    Hc,
    /// Uptime Kuma push URL (`status=up|down`).
    Kuma,
    /// POST the JSON event document to the URL as-is.
    Json,
}

#[derive(Clone, Subcommand)]
enum AlertsAction {
    /// Show configured webhooks, the heartbeat, and recent alerts.
    List,
    /// Configure the dead-man's-switch heartbeat pinged around every
    /// scheduled snapshot cycle (#211).
    Heartbeat {
        /// Heartbeat URL (healthchecks.io ping URL, Uptime Kuma push URL,
        /// or any JSON endpoint). Omit to show the saved heartbeat.
        #[arg(long)]
        url: Option<String>,
        /// Protocol: `hc` (healthchecks.io), `kuma` (Uptime Kuma), `json`.
        #[arg(long, value_enum, default_value_t = HeartbeatStyleArg::Hc)]
        style: HeartbeatStyleArg,
        /// Remove the configured heartbeat.
        #[arg(long)]
        clear: bool,
        /// Send one heartbeat ping now (uses --url when given, else the
        /// saved heartbeat) without changing the configuration.
        #[arg(long)]
        test: bool,
        /// Phase for --test: `start`, `success`, or `failure`.
        #[arg(long, default_value = "success")]
        on: String,
        /// Optional message for the --test ping.
        #[arg(long)]
        message: Option<String>,
    },
    /// Send a test alert through the configured webhooks.
    Test {
        /// Alert event kind to simulate (default: test).
        #[arg(long)]
        event: Option<String>,
    },
}

/// Actions for the optional persistent search index (#255) and the
/// opt-in OCR/PDF extraction (#212) and semantic indexes (#212).
#[derive(Clone, Subcommand)]
enum IndexAction {
    /// Build (or rebuild) the persistent index from every snapshot manifest.
    Build,
    /// Show index state: fresh, stale, missing, unreadable, or incompatible.
    Status,
    /// Remove the persistent index directory (search falls back to streaming).
    Clear,
    /// Extract text from PDFs (pure Rust) and images (on-device OCR)
    /// into the search index, keyed by content hash (#212). Opt-in:
    /// nothing is extracted until this command runs. Discloses local
    /// CPU/battery cost; no network, no subprocess, no telemetry.
    Extract {
        /// Snapshot source path prefix or glob to index (repeatable;
        /// default: every source in the vault).
        #[arg(long = "source")]
        source: Vec<String>,
        /// Restrict extraction to images (on-device OCR). Without
        /// --ocr or --pdf, both kinds are extracted.
        #[arg(long)]
        ocr: bool,
        /// Restrict extraction to PDFs. Without --ocr or --pdf, both
        /// kinds are extracted.
        #[arg(long)]
        pdf: bool,
        /// Include paths matching the default secret exclusions.
        #[arg(long)]
        include_secrets: bool,
        /// Maximum payload bytes read per file (default 64MiB).
        #[arg(long)]
        max_file_bytes: Option<String>,
        /// Total payload read budget for this run (default 512MiB).
        #[arg(long)]
        budget: Option<String>,
        /// Ignore existing extracted-text records and rebuild from the vault.
        #[arg(long)]
        rebuild: bool,
    },
    /// Manage the opt-in on-device semantic search index (#212):
    /// fetch the pinned model, build vectors, inspect, or clear.
    Semantic {
        #[command(subcommand)]
        action: SemanticAction,
    },
}

/// Actions for the on-device sensitive-data classification engine (#299).
#[derive(Clone, Subcommand)]
enum ClassifyAction {
    /// Scan snapshots and/or live source directories for sensitive data
    /// (PII, financial, health, credentials, keys), optionally using the
    /// extracted-text index, and write the encrypted redacted inventory
    /// to `<vault>/classification/index.lmc`. Never stores or prints
    /// matched secret values. Local only; no network, no telemetry.
    Scan {
        /// Snapshot source path prefix or glob to scan (repeatable;
        /// default: the latest snapshot of every source).
        #[arg(long = "source")]
        source: Vec<String>,
        /// Scan these specific snapshot sequence numbers instead of the
        /// latest snapshot per source (repeatable).
        #[arg(long = "seq")]
        seqs: Vec<u64>,
        /// Live source directory to scan in addition to snapshots
        /// (repeatable; symlinks are never followed).
        #[arg(long = "path", value_name = "DIR")]
        paths: Vec<PathBuf>,
        /// Maximum payload bytes read per file (default 4MiB).
        #[arg(long = "max-file-bytes")]
        max_file_bytes: Option<String>,
        /// Total payload read budget for this scan (default 128MiB).
        #[arg(long)]
        budget: Option<String>,
        /// Ignore the previous index/history and start a new baseline.
        #[arg(long)]
        rebuild: bool,
        /// Do not consult indexed OCR/PDF extracted text.
        #[arg(long = "no-search-index")]
        no_search_index: bool,
        /// Override the scan timestamp (unix ms; deterministic tests/scripts).
        #[arg(long = "now-ms")]
        now_ms: Option<u64>,
        /// Age in days after which sensitive files are reported stale.
        #[arg(long = "stale-after-days")]
        stale_after_days: Option<u32>,
    },
    /// Show the classification index state (fresh/stale/missing) and
    /// findings counts by category. Read-only.
    Status,
    /// Build the deterministic sensitive-data inventory report: findings
    /// by path/category/volume, growth over time, newly exposed data,
    /// stale or over-permissioned files, and unexpected paths. Contains
    /// no secret values (redacted samples only).
    Report {
        /// Write the redacted JSON report to this file as well.
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// Deterministically redact sensitive spans from text read from
    /// stdin (default), `--text`, or `--file`. Prints only redacted text.
    Redact {
        /// Literal text to redact.
        #[arg(long)]
        text: Option<String>,
        /// Read text from this file instead of stdin.
        #[arg(long)]
        file: Option<PathBuf>,
    },
}

/// Actions for the opt-in on-device semantic search index (#212).
#[derive(Clone, Subcommand)]
enum SemanticAction {
    /// Download the pinned default embedding model once
    /// (minishlab/potion-base-2M, MIT, ~8 MB, SHA-256 verified) into
    /// `<vault>/models/potion-base-2M/`. On device; no telemetry.
    Fetch,
    /// Embed selected file contents into the vault-local semantic
    /// index. Uses extracted OCR/PDF text when present and UTF-8 text
    /// payloads otherwise. Runs on the local CPU (pure Rust).
    Build {
        /// Local embedding model directory to install and use
        /// (offline/CI; default: the pinned fetched model).
        #[arg(long, value_name = "DIR")]
        model: Option<std::path::PathBuf>,
        /// Snapshot source path prefix or glob to index (repeatable;
        /// default: every source in the vault).
        #[arg(long = "source")]
        source: Vec<String>,
        /// Include paths matching the default secret exclusions.
        #[arg(long)]
        include_secrets: bool,
        /// Maximum text/payload bytes embedded per document (default 64KiB).
        #[arg(long)]
        max_doc_bytes: Option<String>,
        /// Maximum tokens pooled per document and query (default 512).
        #[arg(long)]
        max_tokens: Option<usize>,
        /// Total payload read budget for this run (default 512MiB).
        #[arg(long)]
        budget: Option<String>,
        /// Ignore existing vectors and rebuild the index from the vault.
        #[arg(long)]
        rebuild: bool,
    },
    /// Show semantic index state, model, and record counts.
    Status,
    /// Remove the vault-local semantic vector index.
    Clear,
}

#[derive(Clone, Subcommand)]
enum PorAction {
    /// Build an engine `ChallengeSet` over LMSK v2 vault drops (#201).
    Challenge {
        /// Challenge exactly these drop ids (64-hex or `b3:...`;
        /// repeatable or comma-separated).
        #[arg(long = "drops", value_delimiter = ',')]
        drops: Vec<String>,
        /// Snapshot whose drop universe is challenged (default: latest).
        #[arg(long)]
        seq: Option<u64>,
        /// Deterministically sample N drops from the snapshot universe.
        #[arg(long)]
        sample: Option<usize>,
        /// Frames challenged per drop (default 8; at least 1).
        #[arg(long = "frames", default_value_t = limnium_core::DEFAULT_FRAMES_PER_DROP)]
        frames: usize,
        /// Challenge seed as 64 hex characters (default: fresh CSPRNG seed).
        #[arg(long)]
        seed: Option<String>,
        /// Write the challenge document (JSON) here.
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// Answer a `PoR` challenge: decode only the challenged frames and
    /// emit the response document (JSON).
    Respond {
        /// Challenge document file (`-` reads stdin).
        #[arg(long)]
        challenge: PathBuf,
        /// Write the response document (JSON) here.
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// Verify a `PoR` response against its challenge (footer commitments
    /// and BLAKE3 only, zero frame decodes).
    Verify {
        /// Challenge document file (`-` reads stdin).
        #[arg(long)]
        challenge: PathBuf,
        /// Response document file (`-` reads stdin).
        #[arg(long)]
        response: PathBuf,
    },
}

#[derive(Clone, Debug, Subcommand)]
enum CleanroomAction {
    /// Run the clean-room recovery orchestration.
    Run {
        /// Snapshot sequence number (default: latest).
        seq: Option<u64>,
        /// Operator-supplied clean-room profile JSON file.
        #[arg(long)]
        profile: Option<PathBuf>,
        /// Recovery target: local-sandbox, qemu-vm, container, or mock.
        #[arg(long)]
        target: Option<String>,
        /// Network policy: none, isolated, or airgap (anything else is refused).
        #[arg(long)]
        network: Option<String>,
        /// Operator-supplied isolated host identifier.
        #[arg(long)]
        host: Option<String>,
        /// Parent directory for the isolated sandbox (outside the vault).
        #[arg(long = "scratch-dir")]
        scratch_dir: Option<PathBuf>,
        /// Container image for the container target.
        #[arg(long = "container-image")]
        container_image: Option<String>,
        /// Keep the sandbox after the run for inspection.
        #[arg(long)]
        keep_scratch: bool,
        /// Skip the attestation drill during clean-room recovery.
        #[arg(long)]
        no_drill: bool,
        /// Restrict drift checks to this snapshot-relative path (repeatable).
        #[arg(long = "verify-path")]
        verify_paths: Vec<String>,
        /// Refuse to restore more logical bytes than this.
        #[arg(long = "max-restore-bytes")]
        max_restore_bytes: Option<u64>,
        /// Deterministic seed for drift sampling and the drill.
        #[arg(long, default_value_t = limnium_core::resilience::cleanroom::DEFAULT_CLEANROOM_SEED)]
        seed: u64,
        /// Files content-verified for drift.
        #[arg(long = "drift-sample", default_value_t = limnium_core::resilience::cleanroom::DEFAULT_DRIFT_SAMPLE)]
        drift_sample: usize,
        /// Optional RPO target literal (`90`, `5m`, `1h`, `1d`).
        #[arg(long = "rpo-target")]
        rpo_target: Option<String>,
        /// Optional RTO target literal (`90`, `5m`, `1h`).
        #[arg(long = "rto-target")]
        rto_target: Option<String>,
        /// Plan only: validate and estimate, create nothing.
        #[arg(long)]
        dry_run: bool,
        /// Restore from an air-gap export set directory (contains vault/ + export.json).
        #[arg(long = "from-airgap")]
        from_airgap: Option<PathBuf>,
        /// Attest and sign the drill report (JSON + Markdown, trend point).
        #[arg(long)]
        attest: bool,
        /// Ed25519 signing identity for `--attest` (default: vault signing key).
        #[arg(long, env = "LIMNIUM_SIGNING_KEY")]
        signing_key: Option<PathBuf>,
        /// Write the attested JSON report here (default: <vault>/drills/).
        #[arg(long)]
        out: Option<PathBuf>,
        /// Write the attested Markdown report here.
        #[arg(long)]
        markdown: Option<PathBuf>,
    },
}

#[derive(Clone, Debug, Subcommand)]
enum CanaryAction {
    /// Plant canary (honeytoken) files in a protected source tree and save the manifest in the vault.
    Plant {
        /// Source directory to plant canaries in.
        dir: PathBuf,
        /// Number of canary files to plant (1-64).
        #[arg(long, default_value_t = 4)]
        count: usize,
        /// Deterministic planting seed.
        #[arg(long, default_value_t = 42)]
        seed: u64,
    },
    /// List the vault's canary manifest.
    List,
    /// Scan a snapshot or restored directory for canary violations and ransomware indicators.
    Scan {
        /// Snapshot sequence number (default: latest).
        #[arg(long)]
        seq: Option<u64>,
        /// Scan a restored directory instead of the vault.
        #[arg(long)]
        dir: Option<PathBuf>,
        /// Override anomaly thresholds with a JSON file.
        #[arg(long)]
        thresholds: Option<PathBuf>,
        /// Quarantine the compromised snapshot and pin the clean recovery point.
        #[arg(long)]
        quarantine: bool,
        /// Do not raise the ransomware/anomaly alert.
        #[arg(long)]
        no_alert: bool,
        /// Skip the snapshot-delta anomaly analysis.
        #[arg(long)]
        no_anomaly: bool,
        /// Report only: no quarantine, hold, or alert writes.
        #[arg(long)]
        dry_run: bool,
        /// Reason recorded with a quarantine.
        #[arg(long)]
        reason: Option<String>,
    },
}

#[derive(Clone, Debug, Subcommand)]
enum QuarantineAction {
    /// List quarantined snapshots and current legal holds.
    List,
    /// Quarantine compromised snapshot sequence numbers and pin the clean recovery point.
    Apply {
        /// Snapshot sequence numbers (positional, comma-separated).
        #[arg(value_delimiter = ',')]
        seqs: Vec<u64>,
        /// Snapshot sequence numbers (repeatable / comma-separated).
        #[arg(long = "seq", value_delimiter = ',')]
        seq_opts: Vec<u64>,
        /// Why the snapshots are quarantined.
        #[arg(long)]
        reason: String,
        /// Recommended clean recovery snapshot to pin.
        #[arg(long = "clean-recovery")]
        clean_recovery: Option<u64>,
        /// Report what would change without writing.
        #[arg(long)]
        dry_run: bool,
    },
    /// Release a quarantine and clear its legal holds.
    Release {
        /// Snapshot sequence numbers (positional, comma-separated).
        #[arg(value_delimiter = ',')]
        seqs: Vec<u64>,
        /// Snapshot sequence numbers (repeatable / comma-separated).
        #[arg(long = "seq", value_delimiter = ',')]
        seq_opts: Vec<u64>,
        /// Release reason.
        #[arg(long, default_value = "operator release")]
        reason: String,
        /// Report what would change without writing.
        #[arg(long)]
        dry_run: bool,
    },
}

#[derive(Clone, Debug, Subcommand)]
enum ImmutableAction {
    /// Evaluate the 3-2-1-1-0 state: copies, media, offsite, offline, immutable, independent, zero errors.
    Status,
    /// Configure the offline air-gap volume, rotation, independent copy, and recovery SLA targets.
    Configure {
        /// Marked removable volume for the offline air-gap copy.
        #[arg(long = "airgap-volume")]
        airgap_volume: Option<PathBuf>,
        /// Air-gap export sets to keep on rotation.
        #[arg(long)]
        rotate: Option<u32>,
        /// Post-export verification mode: sample, full, or none.
        #[arg(long = "airgap-verify")]
        airgap_verify: Option<String>,
        /// Operator label for the offline media.
        #[arg(long = "offline-media")]
        offline_media: Option<String>,
        /// Provider name or label for the independent copy.
        #[arg(long = "independent-copy")]
        independent_copy: Option<String>,
        /// Recovery SLA RTO target literal (`90`, `5m`, `1h`).
        #[arg(long = "sla-rto")]
        sla_rto: Option<String>,
        /// Recovery SLA RPO target literal (`90`, `5m`, `1h`, `1d`).
        #[arg(long = "sla-rpo")]
        sla_rpo: Option<String>,
        /// Clear the configured air-gap volume.
        #[arg(long = "clear-airgap")]
        clear_airgap: bool,
    },
    /// List the built-in WORM / Object Lock retention presets.
    Presets,
    /// Preview or apply a WORM / Object Lock preset to policy.json.
    Preset {
        /// Preset name (immutable-30d, immutable-90d, immutable-1y, immutable-3y, immutable-7y).
        #[arg(long)]
        name: String,
        /// Write the preset into policy.json (otherwise preview only).
        #[arg(long)]
        apply: bool,
    },
    /// Verify an air-gap export set and record the outcome in resilience.json.
    VerifyMedia {
        /// Marked removable volume.
        #[arg(long)]
        to: PathBuf,
        /// Export set name (default: newest complete set).
        #[arg(long)]
        set: Option<String>,
        /// Verify mode: sample, full, or none.
        #[arg(long, default_value = "sample")]
        verify: String,
        /// Deterministic seed for sampled verification.
        #[arg(long, default_value_t = 42)]
        seed: u64,
    },
    /// Rotate air-gap sets, keeping the newest N complete sets.
    RotateMedia {
        /// Marked removable volume.
        #[arg(long)]
        to: PathBuf,
        /// Number of complete sets to keep.
        #[arg(long, default_value_t = 7)]
        keep: u32,
    },
    /// Export to air-gap media, verify, restore from the exported copy and the live vault, prove byte-identical trees, and record WORM manifest locks.
    Roundtrip {
        /// Marked removable volume.
        #[arg(long)]
        to: PathBuf,
        /// Snapshot sequence number (default: latest).
        #[arg(long)]
        seq: Option<u64>,
        /// Rotate to keep this many complete sets after the export.
        #[arg(long)]
        rotate: Option<u32>,
        /// Export verification mode: sample, full, or none.
        #[arg(long, default_value = "sample")]
        verify: String,
        /// Deterministic seed for sampled verification.
        #[arg(long, default_value_t = 42)]
        seed: u64,
        /// Do not record local WORM manifest locks.
        #[arg(long)]
        no_locks: bool,
    },
    /// Print (and optionally write) the restore-from-airgap runbook.
    Runbook {
        /// Write the runbook Markdown to this file.
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// Record local WORM manifest locks for snapshots under the active policy.
    Lock {
        /// Plan only: no ledger writes.
        #[arg(long)]
        dry_run: bool,
    },
}

#[derive(Clone, Debug, Subcommand)]
enum IdentityAction {
    /// Configure a read-only identity source (credential references only).
    Add {
        /// Source id.
        #[arg(long)]
        id: String,
        /// Provider: ad, entra, okta, or google.
        #[arg(long)]
        kind: String,
        /// API root (`scheme://host[:port]`) or `ldap://host[:port]`.
        #[arg(long = "base-url")]
        base_url: Option<String>,
        /// AD bind DN.
        #[arg(long = "bind-dn")]
        bind_dn: Option<String>,
        /// AD bind password reference (`env:`/`file:`/`keychain:`).
        #[arg(long = "password-ref")]
        password_ref: Option<String>,
        /// AD search base DN.
        #[arg(long = "base-dn")]
        base_dn: Option<String>,
        /// Bearer/API token reference (`env:`/`file:`/`keychain:`).
        #[arg(long = "token-ref")]
        token_ref: Option<String>,
        /// OAuth client id.
        #[arg(long = "client-id")]
        client_id: Option<String>,
        /// OAuth client secret reference.
        #[arg(long = "client-secret-ref")]
        client_secret_ref: Option<String>,
        /// OAuth token endpoint URL.
        #[arg(long = "token-url")]
        token_url: Option<String>,
        /// Google customer id or tenant label.
        #[arg(long)]
        tenant: Option<String>,
        /// OAuth scopes (repeatable / comma-separated).
        #[arg(long = "scope", value_delimiter = ',')]
        scope: Vec<String>,
        /// HTTP/LDAP timeout in seconds.
        #[arg(long = "timeout-secs")]
        timeout_secs: Option<u64>,
        /// Allow guarded live Graph apply for this source.
        #[arg(long = "apply-enabled")]
        apply_enabled: bool,
    },
    /// List configured identity sources.
    List,
    /// Remove an identity source.
    Remove {
        /// Source id.
        #[arg(long)]
        id: String,
    },
    /// Read-only backup/export with redaction, change deltas, tombstones, and a vault snapshot.
    Backup {
        /// Source id (default: all configured sources).
        #[arg(long)]
        id: Option<String>,
        /// Do not snapshot the mirror into the vault.
        #[arg(long)]
        no_snapshot: bool,
    },
    /// Inventory objects, deltas, tombstones, and recovery metadata.
    Inventory {
        /// Source id (default: all configured sources).
        #[arg(long)]
        id: Option<String>,
    },
    /// Build a deterministic restore plan with preflight checks and dry-run impact.
    Plan {
        /// Source id.
        #[arg(long)]
        id: String,
        /// Restore from this vault snapshot (default: current mirror).
        #[arg(long)]
        snapshot: Option<u64>,
        /// Export destination directory.
        #[arg(long)]
        to: PathBuf,
        /// Write the plan JSON here (for `identity restore --plan`).
        #[arg(long)]
        out: Option<PathBuf>,
        /// Also render the plan as Markdown here.
        #[arg(long)]
        markdown: Option<PathBuf>,
    },
    /// Apply a restore plan behind confirmation: byte-identical export, or guarded Graph apply.
    Restore {
        /// Source id.
        #[arg(long)]
        id: String,
        /// Restore plan JSON written by `identity plan`.
        #[arg(long)]
        plan: PathBuf,
        /// Exact `plan_id` confirmation token.
        #[arg(long)]
        confirm: Option<String>,
        /// Issue guarded live Graph restore actions (Entra ID only; requires --apply-enabled).
        #[arg(long)]
        apply: bool,
        /// Validate and print the plan without applying.
        #[arg(long)]
        dry_run: bool,
    },
    /// Verify the hash-chained identity audit log.
    VerifyAudit {
        /// Source id.
        #[arg(long)]
        id: String,
    },
}

#[derive(Clone, Debug, Subcommand)]
enum ConfigAction {
    /// Configure a config source (git, secrets, certificates, kms, iac, files).
    Add {
        /// Source id.
        #[arg(long)]
        id: String,
        /// Source kind: git, secrets, certificates, kms, iac, or files.
        #[arg(long)]
        kind: String,
        /// Source directory path.
        #[arg(long)]
        path: PathBuf,
        /// Seal the source payloads (default for secrets/certificates/kms).
        #[arg(long)]
        sealed: bool,
        /// Store the source payloads unsealed.
        #[arg(long)]
        unsealed: bool,
        /// Service name this configuration belongs to.
        #[arg(long)]
        service: Option<String>,
        /// Identity source required before this config is restored.
        #[arg(long = "identity-source")]
        identity_source: Option<String>,
        /// Other config source ids restored before this one.
        #[arg(long = "depends-on", value_delimiter = ',')]
        depends_on: Vec<String>,
    },
    /// List configured config sources.
    List,
    /// Remove a config source.
    Remove {
        /// Source id.
        #[arg(long)]
        id: String,
    },
    /// Snapshot config sources (Git repos, secrets/PKI/KMS, IaC/config trees) into the vault.
    Backup {
        /// Source id (default: all configured sources).
        #[arg(long)]
        id: Option<String>,
        /// Do not snapshot the mirror into the vault.
        #[arg(long)]
        no_snapshot: bool,
    },
    /// Inventory files, certificate expiry, SSH/KMS metadata, Git refs, and references.
    Inventory {
        /// Source id (default: all configured sources).
        #[arg(long)]
        id: Option<String>,
    },
    /// Show the service dependency graph (identity/secret/certificate/config needs).
    Graph {
        /// Restrict to one service (matches service name or source id).
        #[arg(long)]
        service: Option<String>,
    },
    /// Build a dependency-ordered restore plan (identity, secrets, certificates, config, data).
    Plan {
        /// Restore destination directory.
        #[arg(long)]
        to: PathBuf,
        /// Restrict to these config source ids (comma-separated/repeatable).
        #[arg(long = "source", value_delimiter = ',')]
        sources: Vec<String>,
        /// Restrict to one service.
        #[arg(long)]
        service: Option<String>,
        /// Restrict to these stages (identity,secrets,certificates,config,data).
        #[arg(long = "stage", value_delimiter = ',')]
        stages: Vec<String>,
        /// Also include a data restore item for this vault snapshot (stage data).
        #[arg(long)]
        snapshot: Option<u64>,
        /// Write the plan JSON here (for `config restore --plan`).
        #[arg(long)]
        out: Option<PathBuf>,
        /// Also render the plan as Markdown here.
        #[arg(long)]
        markdown: Option<PathBuf>,
    },
    /// Apply a config restore plan in dependency order behind confirmation.
    Restore {
        /// Restore plan JSON written by `config plan`.
        #[arg(long)]
        plan: PathBuf,
        /// Exact `plan_id` confirmation token.
        #[arg(long)]
        confirm: Option<String>,
        /// Validate and print the plan without applying.
        #[arg(long)]
        dry_run: bool,
    },
    /// Verify the hash-chained config restore audit log.
    VerifyAudit,
}

#[derive(Subcommand)]
#[allow(clippy::large_enum_variant)]
enum Cmd {
    /// Create the vault if it does not exist.
    Init {
        /// Wrap the new vault master key to this recipient public key
        /// (hex; repeatable). Omit for an unencrypted vault.
        #[arg(long = "recipient")]
        recipients: Vec<String>,
        /// Seal drops with per-drop key envelopes (#201): enables
        /// `limnium erase --drops <ids>` cryptographic erasure at the
        /// cost of one tiny `.lkey` envelope per drop. Opt-in; default
        /// vault-level master-key sealing is unchanged.
        #[arg(long = "per-drop-keys")]
        per_drop_keys: bool,
    },
    /// Snapshot a source tree into the vault (incremental; unchanged
    /// files are carried forward without being read).
    Backup {
        /// The tree to protect.
        source: PathBuf,
        /// Label recorded with the snapshot.
        #[arg(long, default_value = "manual")]
        tag: String,
        /// `FastCDC` average chunk size in KiB (default: the profile's
        /// chunker — 64 KiB for `balanced`, 128 KiB for `archive`/`max-ratio`).
        #[arg(long)]
        chunk_kb: Option<u32>,
        /// Compression profile (engine 0.4.13 set). Fast/active:
        /// `max-speed`, `balanced` (active-tier default), `competitive`,
        /// `web`, `embedded`. Ratio/archive: `max-ratio-fast`,
        /// `balanced-solid`, `max-ratio-seekable`, `archive` (archive-tier
        /// default), `max-ratio-blocks`, `max-ratio`, `max-ratio-ultra`.
        /// Read/write image: `max-read`, `max-write`, `max-write-rw`,
        /// `max-read-rw`, `balanced-rw`. Omit to take the tier default
        /// (#273).
        #[arg(long, value_name = "PROFILE", value_parser = parse_compression_profile)]
        profile: Option<String>,
        /// Linux crash-consistency snapshot policy (#195): `auto`, `btrfs`,
        /// `zfs:<cmd>`, `lvm:<cmd>`, or `off` (overrides the configured
        /// source policy; default: configured policy or `auto` on Linux).
        #[arg(long = "linux-snapshot", value_name = "POLICY")]
        linux_snapshot: Option<String>,
        /// Windows VSS crash-consistency policy (#194): `required`,
        /// `preferred`, or `off` (overrides the configured source policy;
        /// default: configured policy or `preferred` on Windows).
        #[arg(long = "windows-vss", value_name = "POLICY")]
        windows_vss: Option<String>,
        /// Ed25519 signing identity (PKCS#8 PEM) for the thin manifest;
        /// pass an ML-DSA-65 PEM (`key generate-signing --ml-dsa`) with
        /// `--ml-dsa` for the opt-in ML-DSA manifest profile (#218).
        #[arg(long, env = "LIMNIUM_SIGNING_KEY")]
        signing_key: Option<PathBuf>,
        /// Opt-in ML-DSA-65 manifest profile (#218): sign new snapshot
        /// manifests with ML-DSA-65 (requires an ML-DSA-65 signing key;
        /// equivalent to `signing.mldsa = true` in vault.toml). Default
        /// stays Ed25519; Ed25519 manifests still verify.
        #[arg(long = "ml-dsa")]
        ml_dsa: bool,
        /// Optional second signing identity for the dual-signature
        /// transition window (#292): the manifest sidecar carries both
        /// signatures (e.g. existing Ed25519 plus new ML-DSA-87) so old
        /// and new verifiers accept the same manifest.
        #[arg(long = "transition-signing-key")]
        transition_signing_key: Option<PathBuf>,
        /// Multi-host shared-vault mode (#7): coordinate with other
        /// hosts snapshotting into the same vault through the engine
        /// CAS oplog and shared `limnium.lock` instead of taking the
        /// exclusive single-writer lock.
        #[arg(long)]
        multi_host: bool,
        /// Create a macOS APFS local snapshot before backing up (#93;
        /// opt-in, macOS only — a no-op warning elsewhere).
        #[arg(long)]
        apfs_snapshot: bool,
        /// Exclude paths matching this prefix or glob (#157; repeatable).
        #[arg(long = "exclude")]
        exclude: Vec<String>,
        /// Read exclusion patterns from a file, one per line (#157).
        #[arg(long = "exclude-file")]
        exclude_file: Option<PathBuf>,
        /// Exclude regular files smaller than this size, e.g. `4KB` (#157).
        #[arg(long = "exclude-min-size")]
        exclude_min_size: Option<String>,
        /// Exclude regular files larger than this size, e.g. `1GB` (#157).
        #[arg(long = "exclude-max-size")]
        exclude_max_size: Option<String>,
    },
    /// Vault encryption keys: recipients, envelopes, rotation, custody.
    #[command(visible_alias = "keys")]
    Key {
        #[command(subcommand)]
        action: KeyAction,
    },
    /// Crypto-agility: algorithm inventory, migration plan, and CNSA 2.0 profile management.
    Crypto {
        #[command(subcommand)]
        action: CryptoAction,
    },
    /// Rotate the vault master key: rewrap the tiny recipient
    /// envelopes only (never slab bytes).
    Rewrap,
    /// List snapshots.
    Snapshots,
    /// Every recorded revision of one path across snapshots.
    Versions {
        /// Path inside the snapshot (e.g. `Documents/thesis.ch`).
        path: String,
        /// Group snapshots into content versions with added/changed
        /// change info and size deltas (#113).
        #[arg(long)]
        history: bool,
        /// Restrict --history to this snapshot source prefix or glob.
        #[arg(long)]
        source: Option<String>,
        /// Restrict --history to snapshots with this exact tag.
        #[arg(long)]
        tag: Option<String>,
    },
    /// Search filenames, paths, and metadata (and optionally file
    /// content) across snapshots and versions (#113). Alias: `search`.
    #[command(alias = "search")]
    Find {
        /// Text to match: case-insensitive substring; `*`/`?` globs for
        /// filenames/paths; literal substring for --metadata/--content.
        query: String,
        /// Search one attached read-only snapshot (e.g. `restic:<id>`,
        /// `borg:<id-or-name>`, or `time-machine:<id-or-name>`)
        /// instead of the vault.
        #[arg(long, value_name = "SELECTOR")]
        snapshot: Option<String>,
        /// Snapshot source path prefix or glob.
        #[arg(long)]
        source: Option<String>,
        /// Exact snapshot tag.
        #[arg(long)]
        tag: Option<String>,
        /// First snapshot sequence number to include (inclusive).
        #[arg(long = "from")]
        from: Option<u64>,
        /// Last snapshot sequence number to include (inclusive).
        #[arg(long = "to")]
        to: Option<u64>,
        /// Earliest snapshot creation time: unix ms or `YYYY-MM-DD`
        /// (UTC midnight).
        #[arg(long)]
        since: Option<String>,
        /// Latest snapshot creation time: unix ms or `YYYY-MM-DD`
        /// (end of day UTC).
        #[arg(long)]
        until: Option<String>,
        /// Minimum entry size (e.g. 1KB, 4MiB).
        #[arg(long)]
        min_size: Option<String>,
        /// Maximum entry size (e.g. 10MB).
        #[arg(long)]
        max_size: Option<String>,
        /// Entry kind: `file` or `dir`.
        #[arg(long, value_enum)]
        kind: Option<KindArg>,
        /// Extension filter without the dot (e.g. `pdf`, `md`).
        #[arg(long)]
        extension: Option<String>,
        /// Snapshot path prefix or glob (e.g. `docs` or `*.rs`).
        #[arg(long)]
        path: Option<String>,
        /// Also match metadata: snapshot tag/source, kind, extension,
        /// mode, uid/gid, mtime, and size in bytes.
        #[arg(long)]
        metadata: bool,
        /// Opt in to searching file content (reads bounded payload
        /// prefixes, and indexed OCR/PDF text from
        /// `limnium index extract` when present; local only).
        #[arg(long)]
        content: bool,
        /// Opt in to on-device semantic search (#212): embed the query
        /// with the installed local model and blend vector hits with
        /// every filter on this query.
        #[arg(long)]
        semantic: bool,
        /// Minimum cosine similarity for --semantic hits (0.0-1.0,
        /// default 0.25).
        #[arg(long, value_name = "SCORE")]
        semantic_threshold: Option<f32>,
        /// Disable the default secret-path content exclusion.
        #[arg(long)]
        include_secrets: bool,
        /// Filter hits by sensitive-data classification category or rule
        /// (`pii`, `financial`, `health`, `credential`, `secret_key`, or
        /// a detector rule such as `email`, `credit_card`);
        /// requires `limnium classify scan` first. Repeatable/comma-separated.
        #[arg(long = "classification", value_delimiter = ',')]
        classification: Vec<String>,
        /// Exclude paths matching this prefix or glob (repeatable).
        #[arg(long = "exclude")]
        exclude: Vec<String>,
        /// Maximum ranked results to return (default 100).
        #[arg(long)]
        limit: Option<usize>,
        /// Maximum payload prefix read per file for --content (default 1MiB).
        #[arg(long)]
        content_max_file_bytes: Option<String>,
        /// Total payload budget for --content (default 64MiB).
        #[arg(long)]
        content_budget: Option<String>,
    },
    /// Optional persistent local search index: build, inspect, or clear the
    /// fast path for `find` and `versions --history` (#255).
    Index {
        #[command(subcommand)]
        action: IndexAction,
    },
    /// On-device DSPM sensitive-data classification (#299): scan
    /// snapshots/sources into an encrypted, redacted inventory, inspect
    /// status, build a reproducible report, or redact text.
    Classify {
        #[command(subcommand)]
        action: ClassifyAction,
    },
    /// Vault status: counts, bytes on disk, the reduction figure.
    Status,
    /// Cancel the daemon's in-flight snapshot, if any (`--daemon`).
    Cancel,
    /// Restore a snapshot (or one subtree) into a destination.
    Restore {
        /// Snapshot sequence number (see `snapshots`) or an attached
        /// read-only reference such as `restic:<snapshot-id>`,
        /// `borg:<snapshot-id-or-name>`, or `time-machine:<snapshot>`.
        #[arg(value_name = "SNAPSHOT")]
        seq: Option<String>,
        /// Select the manifest by name (with `--from`; wins over `seq`).
        #[arg(long)]
        manifest: Option<String>,
        /// Restore only this subtree.
        #[arg(long)]
        path: Option<String>,
        /// Destination directory.
        #[arg(long)]
        to: PathBuf,
        /// Replace existing files.
        #[arg(long)]
        overwrite: bool,
        /// Restore from a remote `limnium serve` endpoint (`http://` or `https://` host:port).
        #[arg(long = "from")]
        from: Option<String>,
        /// Bearer token for the remote endpoint.
        #[arg(long)]
        token: Option<String>,
        /// Refuse any slab requiring a retrieval tier above this
        /// ceiling (`hot` | `warm` | `cold` | `deep`).
        #[arg(long)]
        max_retrieval_tier: Option<String>,
        /// Metadata fidelity: report reads/writes the preservation
        /// report; strict refuses lossy restores.
        #[arg(long, value_enum)]
        fidelity: Option<FidelityArg>,
        /// Export instead of restoring a plain tree (#207, #305):
        /// `docker-volume` writes a volume root/TAR with a
        /// `.limnium-volume.json` manifest; `oci-image` (alias
        /// `docker-image`) writes a deterministic OCI image layout archive
        /// with the snapshot under `/data`; `k8s-pvc` writes a Kubernetes
        /// PVC restore package (directory or `.tar`); `qcow2`, `vhdx`,
        /// `vmdk`, or `vhd` build a bootable GPT virtual disk image with
        /// the snapshot tree in an EROFS partition.
        #[arg(long, value_name = "KIND")]
        export: Option<String>,
        /// With `--export qcow2|vhdx`, also write a tiny boot initramfs
        /// (`cpio.gz`, busybox + `/init`) that mounts the EROFS root
        /// read-only and drops into a shell.
        #[arg(long, value_name = "FILE")]
        initramfs_to: Option<PathBuf>,
        /// Static busybox binary embedded in the `--initramfs-to` archive
        /// (default: `busybox` on `PATH`).
        #[arg(long, value_name = "FILE")]
        busybox: Option<PathBuf>,
        /// Client TLS options for remote restores (`--from https://...`).
        #[command(flatten)]
        tls: TlsClientArgs,
    },
    /// List one level of a snapshot's tree (or a single file).
    Ls {
        /// Snapshot sequence number (see `snapshots`) or an attached
        /// read-only reference such as `restic:<snapshot-id>`,
        /// `borg:<snapshot-id-or-name>`, or `time-machine:<snapshot>`.
        #[arg(value_name = "SNAPSHOT")]
        snapshot: String,
        /// Subdirectory or file path inside the snapshot.
        #[arg(long)]
        path: Option<String>,
    },
    /// Write one file's bytes from a snapshot to stdout.
    Cat {
        /// Snapshot sequence number (see `snapshots`) or an attached
        /// read-only reference such as `restic:<snapshot-id>`,
        /// `borg:<snapshot-id-or-name>`, or `time-machine:<snapshot>`.
        #[arg(value_name = "SNAPSHOT")]
        snapshot: String,
        /// File path inside the snapshot.
        path: String,
    },
    /// Tree diff between two snapshots: added, removed, changed.
    Diff {
        /// Older snapshot.
        from: u64,
        /// Newer snapshot.
        to: u64,
        /// Restrict the diff to this subtree.
        #[arg(long)]
        path: Option<String>,
    },
    /// Delta restore: apply the `--from` → `--to` changes onto an
    /// existing restored tree.
    Sync {
        /// Snapshot the destination currently represents.
        #[arg(long)]
        from: u64,
        /// Snapshot to bring the destination to.
        #[arg(long)]
        to: u64,
        /// Destination directory.
        dest: PathBuf,
        /// Delete paths removed between `--from` and `--to` (tracked
        /// paths only; untracked destination files are never touched).
        #[arg(long)]
        delete: bool,
        /// Network-first remote read controls (#271): cache dir/cap,
        /// prefetch frames, attempts per locator, fetch budgets.
        #[command(flatten)]
        remote: RemoteReadArgs,
    },
    /// Serve a vault directory as an append-only repository endpoint (#30):
    /// ranged GET, chunked/content-length PUT, manifest CAS, bearer-auth
    /// per-host tokens/quotas/stats. No DELETE endpoint — maintenance
    /// (prune/delete) is a server-side action with the owner's filesystem
    /// credential, never a client credential. Plain HTTP is the default;
    /// pass --tls-cert and --tls-key for in-process HTTPS (rustls, pure
    /// Rust, ALPN http/1.1), add --tls-client-ca for client-certificate
    /// (mTLS) authentication, or terminate TLS via a reverse proxy
    /// (ACME/Let's Encrypt), Tailscale, or the platform web server and
    /// bind to loopback/private interfaces
    Serve {
        /// Bind address (default: `serve.json` bind, or 127.0.0.1:7878).
        #[arg(long)]
        bind: Option<String>,
        /// Client token spec `name=token[:quota_bytes]` (repeatable).
        #[arg(long = "token")]
        tokens: Vec<String>,
        /// Serve config path (default: `<vault>/serve.json`).
        #[arg(long)]
        config: Option<PathBuf>,
        /// PEM certificate chain file for in-process TLS (HTTPS); must be
        /// paired with `--tls-key`. Overrides `serve.json` `tls_cert`.
        #[arg(long = "tls-cert", value_name = "PEM")]
        tls_cert: Option<PathBuf>,
        /// PEM private key file (`PKCS#8`/`PKCS#1`/`SEC1`) matching
        /// `--tls-cert`; keep it owner-only (`0600`). Overrides `serve.json`
        /// `tls_key`.
        #[arg(long = "tls-key", value_name = "PEM")]
        tls_key: Option<PathBuf>,
        /// PEM file with CA certificate(s) trusted for client certificates
        /// (mTLS). When set, every TLS client must present a valid
        /// certificate signed by one of these CAs. Overrides `serve.json`
        /// `tls_client_ca`.
        #[arg(long = "tls-client-ca", value_name = "PEM")]
        tls_client_ca: Option<PathBuf>,
        /// Require a client certificate from every TLS client (already
        /// implied by `--tls-client-ca`; rejected without one).
        #[arg(long = "tls-require-client-cert")]
        tls_require_client_cert: bool,
        /// TLS key-exchange policy (#292): `compat` (default classical
        /// groups), `hybrid-preferred` (offer X25519MLKEM768 first with
        /// classical fallback), or `hybrid-required` (require
        /// X25519MLKEM768, refuse downgrade). Overrides `serve.json`
        /// `tls_kx`; the `LIMNIUM_TLS_KX` environment variable supplies
        /// the default when neither is set.
        #[arg(long = "tls-kx", value_name = "POLICY")]
        tls_kx: Option<String>,
        /// Enable the read-only `WebDAV` snapshot bridge at `/dav/` (#97):
        /// browse snapshots/versions, HEAD/GET ranged reads; writes
        /// refused. With no `--token`, binds loopback only.
        #[arg(long)]
        webdav: bool,
        /// Upload bandwidth limit in bytes/second (0 rejected; default
        /// unlimited or the serve.json `limits` value).
        #[arg(long)]
        upload_bps: Option<u64>,
        /// Download bandwidth limit in bytes/second.
        #[arg(long)]
        download_bps: Option<u64>,
        /// Token-bucket burst size in bytes (default: one second of rate).
        #[arg(long)]
        burst_bytes: Option<u64>,
        /// Daily UTC pause window `HH:MM-HH:MM` (repeatable; replaces
        /// the config windows).
        #[arg(long = "pause-window")]
        pause_windows: Vec<String>,
        /// Enable the read-only browser restore portal at `/ui` (#214):
        /// snapshot picker, folder browser, find search, versions, text
        /// preview, and on-the-fly ZIP/TAR downloads behind the existing
        /// bearer authentication.
        #[arg(long)]
        ui: bool,
        /// Enable the mobile companion PWA at `/companion` and its
        /// scoped alerts/approvals API (#305).
        #[arg(long)]
        companion: bool,
        /// Manage scoped, expiring share tokens (#250) instead of serving.
        #[command(subcommand)]
        action: Option<ServeSubcommand>,
    },
    /// Run the governed Model Context Protocol (MCP) server on stdio or
    /// HTTP with scoped tokens, approvals, audit trail, and tools for
    /// search, verify, restore planning/restore, rollback, checkpoints,
    /// and agent inventory (#203, #296); also manages MCP tokens and
    /// audit verification.
    #[command(args_conflicts_with_subcommands = true)]
    Mcp {
        #[command(subcommand)]
        action: Option<McpAction>,
        /// Scoped MCP bearer token (`$LIMNIUM_MCP_TOKEN`). Required when
        /// tokens are configured in `<vault>/mcp-tokens.json`; with no
        /// tokens configured the server runs read-only as `local`.
        #[arg(long)]
        token: Option<String>,
        /// Serve MCP over HTTP (`POST /mcp`, bearer auth, `GET /health`)
        /// on this address (e.g. `127.0.0.1:8787`) instead of stdio.
        #[arg(long, value_name = "ADDR")]
        http: Option<String>,
        /// Approval lifetime in seconds for destructive-tool
        /// confirmations (default 900 = 15 minutes).
        #[arg(long = "approval-ttl-secs")]
        approval_ttl_secs: Option<u64>,
        /// Allow binding a non-loopback plain-HTTP MCP address (not
        /// recommended: plain HTTP has no transport encryption).
        #[arg(long = "allow-remote")]
        allow_remote: bool,
    },
    /// Mount a snapshot read-only over FUSE at an empty directory (opt-in
    /// `fuse` Cargo feature; Linux /dev/fuse + fuse3, macOS macFUSE;
    /// Windows: use `serve --webdav`)
    Mount {
        /// Snapshot sequence number or `latest`.
        snapshot: String,
        /// Empty mount point directory (must not be the vault or inside it).
        mountpoint: PathBuf,
        /// Expose only this subtree as the mount root.
        #[arg(long)]
        path: Option<String>,
        /// Explicit foreground assertion (mounts always serve in the
        /// foreground; Ctrl-C unmounts cleanly).
        #[arg(long)]
        foreground: bool,
        /// Explicit read-only assertion (the mount is always read-only;
        /// every mutation returns EROFS).
        #[arg(long = "read-only")]
        read_only: bool,
        /// Allow mounting when running as root (Linux `mount(2)` path;
        /// macOS macFUSE may reject root mounts).
        #[arg(long = "allow-root")]
        allow_root: bool,
    },
    /// Governed agentic operations and push mode: with no subcommand,
    /// snapshot a source locally (staging vault = offline queue) and push
    /// new slabs + manifests to a `limnium serve` endpoint (idempotent,
    /// offline-tolerant; pass the endpoint URL as the global `--vault`);
    /// subcommands provide agent inventory, pre-change checkpoints
    /// (guard/watch), destructive-change diff, byte-exact rewind with
    /// vault-backed undo, and audit verification (#296).
    #[command(args_conflicts_with_subcommands = true)]
    Agent {
        #[command(subcommand)]
        action: Option<AgentAction>,
        /// Source tree to snapshot and push (push mode).
        #[arg(long)]
        source: Option<PathBuf>,
        /// Bearer token for the serve endpoint.
        #[arg(long)]
        token: Option<String>,
        /// Label recorded with the snapshot.
        #[arg(long, default_value = "agent")]
        tag: String,
        /// Local staging vault (the offline queue; default: `~/.limnium/agent-vault`).
        #[arg(long)]
        staging: Option<PathBuf>,
        /// Repeat every N seconds (default: one run, then exit).
        #[arg(long)]
        interval: Option<u64>,
        /// Upload bandwidth limit in bytes/second (#97).
        #[arg(long)]
        upload_bps: Option<u64>,
        /// Download bandwidth limit in bytes/second (#97).
        #[arg(long)]
        download_bps: Option<u64>,
        /// Token-bucket burst size in bytes (#97).
        #[arg(long)]
        burst_bytes: Option<u64>,
        /// Daily UTC pause window `HH:MM-HH:MM` (repeatable, #97).
        #[arg(long = "pause-window")]
        pause_windows: Vec<String>,
        /// Client TLS options for an `https://` serve endpoint.
        #[command(flatten)]
        tls: TlsClientArgs,
    },
    /// Prune old snapshots under a GFS retention policy (or `--keep-latest`).
    Prune {
        #[command(flatten)]
        policy: PolicyArgs,
        /// Show what would be deleted without touching the vault.
        #[arg(long)]
        dry_run: bool,
    },
    /// Delete due tombstoned slabs (dry-run unless `--execute`).
    Gc {
        /// Actually delete due tombstones (default: preview only).
        #[arg(long)]
        execute: bool,
    },
    /// Inspect or purge the disk hydration cache.
    Cache {
        #[command(subcommand)]
        action: CacheAction,
    },
    /// Compact partially-live slabs: rewrite surviving drops into fresh slabs and reclaim dead bytes
    Compact {
        /// Show the repack plan, projected reclaimed bytes, and retrieval cost without touching the vault.
        #[arg(long)]
        dry_run: bool,
    },
    /// View or set tier placement config (`<vault>/tier.json`).
    Placement {
        #[command(flatten)]
        args: PlacementArgs,
    },
    /// View or set the daemon's automatic retention policy (`<vault>/daemon.json`).
    Retention {
        #[command(flatten)]
        policy: PolicyArgs,
        /// Show the current retention policy.
        #[arg(long)]
        show: bool,
        /// Clear the configured retention policy.
        #[arg(long)]
        clear: bool,
        /// Add/replace a per-path rule: a source-path prefix or glob
        /// with the supplied GFS flags as its own policy.
        #[arg(long)]
        path: Option<String>,
        /// Remove all per-path rules.
        #[arg(long)]
        clear_paths: bool,
    },
    /// Tier transitions as a retention lever: plan or apply hot → warm
    /// → cold transitions with a cost projection (#18).
    Tier {
        #[command(subcommand)]
        action: TierAction,
    },
    /// Restore tiered slabs to their previous class, with a retrieval
    /// cost estimate.
    WarmBack {
        /// Restore every tiered slab.
        #[arg(long)]
        all: bool,
        /// Restore one slab (canonical key or locator stem such as
        /// `slab-2-abcd1234`); repeatable.
        #[arg(long = "slab")]
        slabs: Vec<String>,
        /// Execute the inverse fetch: copy slabs back to verified local
        /// sidecars, update placement and tier state, then remove the
        /// remote copies.
        #[arg(long)]
        execute: bool,
        /// Print the retrieval-cost estimate without fetching (the
        /// default when `--execute` is absent).
        #[arg(long, conflicts_with = "execute")]
        dry_run: bool,
        /// Keep the remote cold copy after the local copy is verified.
        #[arg(long, requires = "execute")]
        keep_remote_copy: bool,
    },
    /// Export the vault as a sparsebundle-shaped bundle (#4).
    Export {
        #[command(subcommand)]
        action: ExportAction,
    },
    /// BLAKE3-verify snapshot drops (all, or a deterministic sample).
    Verify {
        #[arg(long)]
        seq: Option<u64>,
        /// Verify only N sampled drops (seeded, reproducible).
        #[arg(long)]
        sample: Option<usize>,
        #[arg(long, default_value_t = 42)]
        seed: u64,
        /// Frame-level (sub-drop, LMSK v2) audit instead of drop hashes (#58).
        #[arg(long)]
        frames: bool,
        /// Refuse any slab requiring a retrieval tier above this
        /// ceiling (`hot` | `warm` | `cold` | `deep`).
        #[arg(long)]
        max_retrieval_tier: Option<String>,
        /// Scrub mode: `full` drops, seeded `sample`, or manifest `hashes` only (#6).
        #[arg(long, value_enum)]
        scrub: Option<ScrubArg>,
        /// Sample percentage of the snapshot's drop universe (`--scrub sample`).
        #[arg(long)]
        percent: Option<f64>,
        /// Hard cap on bytes retrieved by this scrub, in GB (#6).
        #[arg(long)]
        max_retrieval_gb: Option<f64>,
        /// Print the projected retrieval bill without reading slabs or updating state.
        #[arg(long)]
        dry_run: bool,
        /// Repair failing slabs from their `.ec` parity sidecars (#6).
        #[arg(long)]
        repair: bool,
        /// Deep-verify and repair through the engine
        /// `deep_verify_and_repair` orchestrator (full by default;
        /// combine with `--sample`/`--percent` for a deterministic
        /// sample). The JSON report embeds the engine `deep-repair-v1`
        /// report under `deep`.
        #[arg(long)]
        deep: bool,
    },
    /// Estimate monthly provider costs for a vault size (#24).
    Providers(ProvidersArgs),
    /// Configure storage providers and replica placement (#20).
    Provider {
        #[command(subcommand)]
        action: ProviderAction,
    },
    /// Back up `SaaS` data as vault sources (#219, #300): Google Workspace (Drive/Gmail/Calendar/Contacts/Chat/Admin), Microsoft 365 (OneDrive/Outlook/Exchange/SharePoint/Teams/Entra), Nextcloud, Salesforce, `ServiceNow`, Slack, Box, Dropbox, Jira, Confluence, GitHub, and GitLab
    Source {
        #[command(subcommand)]
        action: SourceAction,
    },
    /// Back up cloud workloads, VMs, and Kubernetes namespaces into the vault (#301): AWS/Azure/GCP snapshots, `VMware`/Proxmox/Hyper-V/libvirt, CSI PVC and manifest backup, quiesce hooks, cost previews, and verified raw/QCOW2/VMDK/VHDX restore/export
    Workload {
        #[command(subcommand)]
        action: WorkloadAction,
    },
    /// Database point-in-time and CDC backups (#302): PostgreSQL, MySQL/MariaDB,
    /// SQL Server (TDS), MongoDB, and Redis — pure-Rust wire protocols, no client binaries
    Db {
        #[command(subcommand)]
        action: DbAction,
    },
    /// Project a vault's monthly cost from stored bytes × price config (#20, #59).
    #[command(alias = "cost")]
    Costs,
    /// Multi-source consolidation & near-duplicate forensics (#28).
    Consolidate {
        #[command(subcommand)]
        action: ConsolidateAction,
    },
    /// Copy selected snapshots from one vault into another (cross-vault replication, #245).
    Copy {
        /// Source vault directory.
        #[arg(long = "from-vault", value_name = "DIR")]
        from_vault: PathBuf,
        /// Target vault directory (an existing Limnium vault).
        #[arg(long = "to", value_name = "DIR")]
        to: PathBuf,
        /// Snapshot selector (sequence number, `latest`, manifest root
        /// hex or unique prefix, manifest file name, or tag); repeatable.
        /// Omit to copy every source snapshot in sequence order.
        #[arg(long = "snapshot", value_name = "SEQ|latest|ID")]
        snapshot: Vec<String>,
        /// Report projected bytes transferred and target cost without
        /// writing to the target vault.
        #[arg(long)]
        dry_run: bool,
        /// Ed25519 signing identity (PKCS#8 PEM) for copied manifests
        /// (default: the target vault's configured signing key).
        #[arg(long = "signing-key")]
        signing_key: Option<PathBuf>,
    },
    /// Space explorer: live scan, snapshot history, time-travel diff,
    /// snapshot tree, unified vault+live overview (#95, #110).
    Space {
        #[command(subcommand)]
        action: SpaceAction,
    },
    /// Reclaim simulator and safe cleanup: simulate, cleanup plan,
    /// confirmed Trash move, vault-backed undo (#110).
    Reclaim {
        #[command(subcommand)]
        action: ReclaimAction,
    },
    /// Duplicate and similarity discovery across live folders and vault
    /// snapshots (#96, #111).
    Duplicates {
        #[command(subcommand)]
        action: DuplicatesAction,
    },
    /// Opt-in AI assistant: OpenAI-compatible model endpoint for read-only
    /// Q&A, duplicate review, and folder organization plans (advisory only).
    Ai {
        #[command(subcommand)]
        action: AiAction,
    },
    /// Reed-Solomon slab parity: create or regenerate `.ec` sidecars (#65, #21).
    Parity {
        #[command(subcommand)]
        action: ParityAction,
    },
    /// Verify slabs against their `.ec` parity sidecars and repair
    /// corrupt or missing shards (#65).
    Repair,
    /// Multi-provider redundancy policy, placement, and 3-2-1 audit (#21).
    Redundancy {
        #[command(subcommand)]
        action: RedundancyAction,
    },
    /// PoR-lite spot-check audit: ranged-GET frame challenges over
    /// per-frame BLAKE3 commitments (#22).
    Audit {
        #[command(flatten)]
        args: AuditCmdArgs,
    },
    /// Automated restore fire drill (#112): restore sampled files into
    /// an isolated scratch directory, verify BLAKE3 content and
    /// metadata against the snapshot manifest, self-verify an EROFS
    /// export of the snapshot (`verify_erofs`), report pass/fail with
    /// RPO/RTO timing, and clean up.
    Drill {
        /// Snapshot sequence number (default: latest).
        seq: Option<u64>,
        /// Deterministic selection seed (same seed selects the same files).
        #[arg(long, default_value_t = limnium_core::DEFAULT_DRILL_SEED)]
        seed: u64,
        /// Number of regular files to sample.
        #[arg(long, default_value_t = limnium_core::DEFAULT_DRILL_SAMPLE)]
        sample: usize,
        /// Parent directory for the isolated scratch restore (default:
        /// the system temp directory; must be outside the vault).
        #[arg(long = "scratch-dir")]
        scratch_dir: Option<PathBuf>,
        /// Keep the scratch restore directory for inspection (default:
        /// removed on every exit path).
        #[arg(long)]
        keep_scratch: bool,
        /// Optional RPO target literal (`90`, `5m`, `1h`, `1d`): fails
        /// the drill when the tested snapshot is older.
        #[arg(long = "rpo-target")]
        rpo_target: Option<String>,
        /// Optional RTO target literal (`90`, `5m`, `1h`): fails the
        /// drill when restore + verify takes longer.
        #[arg(long = "rto-target")]
        rto_target: Option<String>,
        /// Attest and sign the drill report (JSON + Markdown, trend point).
        #[arg(long)]
        attest: bool,
        /// Ed25519 signing identity for `--attest` (default: vault signing key).
        #[arg(long, env = "LIMNIUM_SIGNING_KEY")]
        signing_key: Option<PathBuf>,
        /// Write the attested JSON report here (default: <vault>/drills/).
        #[arg(long)]
        out: Option<PathBuf>,
        /// Write the attested Markdown report here.
        #[arg(long)]
        markdown: Option<PathBuf>,
        /// Verify an attested report file instead of running a drill.
        #[arg(long = "verify")]
        verify: Option<PathBuf>,
        /// Show the drill trend dashboard (JSON with `--json`).
        #[arg(long)]
        trend: bool,
        /// Print the drill attestation JSON Schema.
        #[arg(long)]
        schema: bool,
    },
    /// Isolated clean-room recovery orchestration (#297): restore into a network-isolated target, verify drift, optionally run an attested drill, tear down with report
    Cleanroom {
        #[command(subcommand)]
        action: CleanroomAction,
    },
    /// Ransomware canary and anomaly detection (#297): plant honeytokens, scan snapshots or restored trees, alert, and point to a clean recovery snapshot
    Canary {
        #[command(subcommand)]
        action: CanaryAction,
    },
    /// Quarantined snapshot workflow (#297): record, pin, list, and release compromised snapshots
    Quarantine {
        #[command(subcommand)]
        action: QuarantineAction,
    },
    /// Immutable and air-gapped recovery copies (#297): 3-2-1-1-0 status, WORM/Object Lock presets, provider compatibility, media verify/rotate, byte-identical round-trip, and runbook
    Immutable {
        #[command(subcommand)]
        action: ImmutableAction,
    },
    /// Identity infrastructure recovery (#298): read-only backup and export of AD/LDAP, Entra ID, Okta, and Google Directory with redaction, deltas, plans, and guarded restore
    Identity {
        #[command(subcommand)]
        action: IdentityAction,
    },
    /// Configuration, secrets, PKI, and Git/IaC recovery (#298): snapshot config sources, inventory expiry, dependency graph, and dependency-ordered restore plans
    Config {
        #[command(subcommand)]
        action: ConfigAction,
    },
    /// Export a redacted diagnostics bundle (#107): versions, daemon /
    /// service status, schedule/journal summary, vault health, config /
    /// cost summary, and recent logs/errors. Secrets, key paths, source
    /// paths, and file contents are redacted.
    Diagnostics {
        /// Write the JSON bundle to this file or directory (default:
        /// print it). A directory receives `diagnostics.json`.
        #[arg(long)]
        out: Option<PathBuf>,
        /// Number of recent daemon log lines to include.
        #[arg(long = "log-lines", default_value_t = 50)]
        log_lines: usize,
    },
    /// Configure alert webhooks and send a test alert (#91). Webhooks
    /// are opt-in: nothing is sent over the network until one is set.
    Notify {
        /// List the configured webhooks and recent alerts.
        #[arg(long)]
        list: bool,
        /// Add/replace a webhook URL (`http://` or `https://`; HTTPS is
        /// delivered in-process with certificate verification).
        #[arg(long)]
        webhook: Option<String>,
        /// Comma-separated alert events for --webhook:
        /// `snapshot_success`, `snapshot_failure`, `at_risk`, `low_space`,
        /// `audit_anomaly` (default: all events).
        #[arg(long)]
        events: Option<String>,
        /// Remove a webhook URL.
        #[arg(long = "remove-webhook")]
        remove_webhook: Option<String>,
        /// Remove every configured webhook.
        #[arg(long)]
        clear: bool,
        /// Send a test alert through the configured webhooks.
        #[arg(long)]
        test: bool,
        /// Alert event kind to simulate with --test (default: test).
        #[arg(long)]
        event: Option<String>,
        /// Delivery payload format for --webhook: `generic`, `slack`,
        /// `teams`, or `discord` (default: generic).
        #[arg(long)]
        format: Option<String>,
    },
    /// Alerting: dead-man's-switch heartbeats and test alerts (#211);
    /// webhooks are configured with `limnium notify`.
    Alerts {
        #[command(subcommand)]
        action: AlertsAction,
    },
    /// Install, remove, or inspect the daemon's system service.
    Daemon {
        #[command(subcommand)]
        action: DaemonAction,
    },
    /// Configure the daemon's schedule (`<vault>/daemon.json`).
    Schedule {
        /// Add/replace this protected source.
        #[arg(long)]
        source: Option<PathBuf>,
        /// Remove this protected source.
        #[arg(long)]
        remove_source: Option<PathBuf>,
        /// Time between snapshots: `90`, `5m`, `15m`, `1h`, `1d`.
        #[arg(long)]
        rpo: Option<String>,
        /// Ed25519 signing identity (PKCS#8 PEM) for daemon snapshots.
        #[arg(long)]
        signing_key: Option<PathBuf>,
        /// Sync slabs to these provider ids after each snapshot/prune
        /// (repeatable or comma-separated) (#90).
        #[arg(long = "cloud-sync-providers", value_delimiter = ',')]
        cloud_sync_providers: Vec<String>,
        /// Disable scheduled cloud sync.
        #[arg(long = "clear-cloud-sync")]
        clear_cloud_sync: bool,
        /// Cap uploads per scheduled cloud sync run.
        #[arg(long = "cloud-sync-max-objects")]
        cloud_sync_max_objects: Option<usize>,
        /// Rate limit scheduled cloud sync in bytes per second.
        #[arg(long = "cloud-sync-bytes-per-second")]
        cloud_sync_bytes_per_second: Option<u64>,
        /// Disable remote listing/resume for scheduled cloud sync.
        #[arg(long = "cloud-sync-no-resume")]
        cloud_sync_no_resume: bool,
        /// Allow scheduled sync to retrieval-class (cold) providers.
        #[arg(long = "cloud-sync-allow-archive")]
        cloud_sync_allow_archive: bool,
        /// Upload bandwidth limit in bytes/second for provider transfers (#97).
        #[arg(long)]
        upload_bps: Option<u64>,
        /// Download bandwidth limit in bytes/second for provider transfers (#97).
        #[arg(long)]
        download_bps: Option<u64>,
        /// Token-bucket burst size in bytes (#97).
        #[arg(long)]
        burst_bytes: Option<u64>,
        /// Daily UTC pause window `HH:MM-HH:MM` (repeatable, #97).
        #[arg(long = "pause-window")]
        pause_windows: Vec<String>,
        /// Continuous sync: snapshot after this much journal idle time
        /// (`30`, `1m`), or `off` to disable (#94).
        #[arg(long)]
        continuous: Option<String>,
        /// Recurring duplicates monitor (#96, #111): interval (`30m`,
        /// `1h`, `3600`) or `off` to disable. Off by default.
        #[arg(long = "duplicates-monitor")]
        duplicates_monitor: Option<String>,
        /// Directory to monitor for duplicates (repeatable; replaces
        /// the monitor path list when given).
        #[arg(long = "duplicates-path", value_name = "DIR")]
        duplicates_paths: Vec<PathBuf>,
        /// Ignore monitored files below this size (e.g. `4KB`).
        #[arg(long = "duplicates-min-size")]
        duplicates_min_size: Option<String>,
        /// Cap files scanned per monitor run.
        #[arg(long = "duplicates-max-files")]
        duplicates_max_files: Option<usize>,
        /// Create a macOS APFS local snapshot before each scheduled
        /// snapshot (#93; opt-in, macOS only).
        #[arg(long)]
        apfs_snapshot: bool,
        /// Disable the APFS local snapshot hook.
        #[arg(long = "no-apfs-snapshot")]
        no_apfs_snapshot: bool,
        /// Pause scheduled snapshot cycles (manual backups still run).
        #[arg(long)]
        pause: bool,
        /// Resume scheduled snapshot cycles after a pause.
        #[arg(long)]
        resume: bool,
        /// Pause scheduled snapshot cycles for a duration (`30m`, `2h`,
        /// `1d`, or bare seconds); implies `--pause` and resumes
        /// automatically when the deadline passes.
        #[arg(long = "pause-for", value_name = "DURATION")]
        pause_for: Option<String>,
        /// Show the current schedule.
        #[arg(long)]
        list: bool,
        /// Exclude paths matching this prefix or glob (#157; repeatable).
        #[arg(long = "exclude")]
        exclude: Vec<String>,
        /// Read exclusion patterns from a file, one per line (#157).
        #[arg(long = "exclude-file")]
        exclude_file: Option<PathBuf>,
        /// Exclude regular files smaller than this size, e.g. `4KB` (#157).
        #[arg(long = "exclude-min-size")]
        exclude_min_size: Option<String>,
        /// Exclude regular files larger than this size, e.g. `1GB` (#157).
        #[arg(long = "exclude-max-size")]
        exclude_max_size: Option<String>,
        /// Scope the exclusion flags to this configured source instead of
        /// all sources (#157).
        #[arg(long = "exclude-source")]
        exclude_source: Option<PathBuf>,
        /// Clear configured exclusions (global, or the `--exclude-source`
        /// rules) (#157).
        #[arg(long = "clear-exclusions")]
        clear_exclusions: bool,
        /// Run this command before each snapshot of the source (#196;
        /// repeatable; replaces the source's hooks, requires --source or
        /// --hook-source).
        #[arg(long = "hook-pre", value_name = "CMD")]
        hook_pre: Vec<String>,
        /// Run this command after each snapshot attempt of the source,
        /// success or not (#196; repeatable).
        #[arg(long = "hook-post", value_name = "CMD")]
        hook_post: Vec<String>,
        /// Run this command only after a failed snapshot of the source
        /// (#196; repeatable).
        #[arg(long = "hook-post-on-failure", value_name = "CMD")]
        hook_post_on_failure: Vec<String>,
        /// Per-hook timeout in seconds (#196; default 120).
        #[arg(long = "hook-timeout", value_name = "SECS")]
        hook_timeout: Option<u64>,
        /// When a pre-snapshot hook fails: `abort` skips the snapshot
        /// (default), `continue` snapshots anyway (#196).
        #[arg(long = "on-pre-failure", value_name = "POLICY")]
        on_pre_failure: Option<String>,
        /// Clear the source's command hooks (#196).
        #[arg(long = "clear-hooks")]
        clear_hooks: bool,
        /// Configure hooks on this existing source (path or tag) instead
        /// of --source (#196).
        #[arg(long = "hook-source", value_name = "PATH_OR_TAG")]
        hook_source: Option<String>,
        /// Scheduled air-gap export onto this marked, detachable volume
        /// (#209): the daemon exports there when due and the disk is
        /// attached (`limnium export init --to <dir>` marks it once).
        #[arg(long = "export-to", value_name = "DIR")]
        export_to: Option<PathBuf>,
        /// Keep the newest N export sets on the volume after each export
        /// (#209); `0` never rotates.
        #[arg(long = "export-rotate", value_name = "N")]
        export_rotate: Option<u32>,
        /// Restore verification of a finished export set: `sample`
        /// (default), `full`, or `none` (#209).
        #[arg(long = "export-verify", value_name = "MODE")]
        export_verify: Option<String>,
        /// Export cadence: `1d`, `6h`, `3600` (#209; default 1 day).
        #[arg(long = "export-every", value_name = "DURATION")]
        export_every: Option<String>,
        /// Disable the scheduled air-gap export (#209).
        #[arg(long = "clear-export")]
        clear_export: bool,
    },
    /// Validate, explain, plan (what-if), or migrate the declarative
    /// policy document `<vault>/policy.json` (#114).
    Policy {
        #[command(subcommand)]
        action: PolicyAction,
    },
    /// Ransomware / anomaly scan of snapshot deltas, pre-incident
    /// snapshot pinning, safe restore, and restore-target scanning (#115).
    Anomalies(AnomaliesArgs),
    /// Manage legal holds on snapshots (`daemon.json` `retention.hold`).
    Hold {
        #[command(subcommand)]
        action: Option<HoldAction>,
    },
    /// WORM / Object Lock audit and signed audit-chain verification (#115).
    Worm {
        #[command(subcommand)]
        action: WormAction,
    },
    /// Signed catalog anchor: show, sign, or verify the catalog head
    /// (rollback detection for `catalog.json`).
    Anchor {
        #[command(subcommand)]
        action: AnchorAction,
    },
    /// Generate a selective-disclosure proof for a file in a snapshot
    /// (#201): membership, or a predicate proof with `--predicate
    /// size<=N` / `hash-prefix=<hex>`.
    Prove {
        /// Snapshot sequence number.
        seq: u64,
        /// File path inside the snapshot.
        path: String,
        /// Predicate to prove (`size<=N`, `hash-prefix=<hex>`; repeatable).
        #[arg(long = "predicate")]
        predicate: Vec<String>,
        /// `BLAKE3(content)` hex for slice-backed files with hash
        /// predicates.
        #[arg(long = "content-hash")]
        content_hash: Option<String>,
        /// Write the proof document here (JSON).
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// Verify a selective-disclosure proof document (#201) against an
    /// expected manifest root (default: the proof's declared root).
    ProveVerify {
        /// Proof document file (JSON).
        file: PathBuf,
        /// Expected manifest root (64-hex or `b3:` text).
        #[arg(long)]
        root: Option<String>,
    },
    /// Build an `OpenTimestamps`-compatible storage anchor proof for a
    /// snapshot manifest root (#201; distinct from the catalog `anchor`).
    StorageAnchor {
        /// Snapshot sequence number (default: latest).
        #[arg(long)]
        seq: Option<u64>,
        /// Calendar URI recorded in the pending attestation.
        #[arg(long)]
        calendar: Option<String>,
        /// Write the `limnifs-anchor-v1` JSON proof here.
        #[arg(long)]
        out: Option<PathBuf>,
        /// Also write the `OpenTimestamps` binary proof here.
        #[arg(long = "ots-out")]
        ots_out: Option<PathBuf>,
    },
    /// Verify a storage anchor proof (JSON or `.ots`) against a
    /// manifest root and an optional Bitcoin block header (#201).
    StorageAnchorVerify {
        /// Proof file (`limnifs-anchor-v1` JSON or `.ots` bytes).
        file: PathBuf,
        /// Expected manifest root (default: the proof's digest).
        #[arg(long)]
        root: Option<String>,
        /// Bitcoin block header as 160-character hex.
        #[arg(long)]
        header: Option<String>,
        /// Bitcoin block header from a file (80 raw bytes or hex).
        #[arg(long = "header-file")]
        header_file: Option<PathBuf>,
    },
    /// Proof-of-retrievability spot checks over LMSK v2 frame
    /// commitments (#201; engine `limnifs_core::por`): challenge, respond,
    /// verify.
    Por {
        #[command(subcommand)]
        action: PorAction,
    },
    /// Cryptographically erase drops in a per-drop-key sealed vault
    /// (#201): destroy their key envelopes and append a hash-chained
    /// erasure record. Prints the plan unless `--confirm <plan_id>`.
    Erase {
        /// Drop ids to erase (64-hex or `b3:...`; repeatable or
        /// comma-separated).
        #[arg(long = "drops", value_delimiter = ',', required = true)]
        drops: Vec<String>,
        /// Print the read-only erase plan (including `plan_id`).
        #[arg(long)]
        dry_run: bool,
        /// Exact `plan_id` from the plan to execute the erasure.
        #[arg(long)]
        confirm: Option<String>,
    },
    /// Verify `<vault>/erasure.log` (hash chain + every recorded drop's
    /// key envelope absent, #201).
    VerifyErasure,
    /// Signed compliance report: gather retention, integrity, hold, and
    /// RPO evidence, sign it, verify it, and flag drift (#210)
    Compliance {
        #[command(subcommand)]
        action: ComplianceAction,
    },
    /// Chain-of-custody evidence case files (#328): build, sign and
    /// verify snapshot reports, and emit case-bound selective-disclosure
    /// proofs.
    Custody {
        #[command(subcommand)]
        action: CustodyAction,
    },
    /// Threshold legacy and emergency-access kits (#329): compose a
    /// recovery bundle with M-of-N key shares and guardrails, and verify
    /// a kit. Shares are never printed in reports.
    Legacy {
        #[command(subcommand)]
        action: LegacyAction,
    },
    /// Data residency and sovereignty policy: apply, show, check,
    /// report, verify (#295).
    Residency {
        #[command(subcommand)]
        action: ResidencyAction,
    },
    /// Data-subject requests / eDiscovery: search, export, delete,
    /// verify across snapshots with an audit ledger (#295).
    Dsr {
        #[command(subcommand)]
        action: DsrAction,
    },
    /// iPhone/iPad device backup: inspect or import a local backup; verify device snapshots (#94).
    Device {
        #[command(subcommand)]
        action: DeviceAction,
    },
    /// Block-device and VM disk-image backup: snapshot raw or qcow2 images, restore, and export (#251).
    Disk {
        #[command(subcommand)]
        action: DiskAction,
    },
    /// Inspect, snapshot, and export a Photos library (`.photoslibrary`) (#94).
    Photos {
        #[command(subcommand)]
        action: PhotosAction,
    },
    /// Bootable recovery orchestration (#93): recovery plan, self-contained
    /// recovery kit (binaries, runbook, checksums, restore scripts), kit
    /// verification, and the explicit macOS APFS local-snapshot hook.
    Recovery {
        #[command(subcommand)]
        action: RecoveryAction,
    },
    /// Guided network / Time-Capsule-class target pairing (#93): local
    /// mounted volumes (registered as `local-dir` provider endpoints) and
    /// `limnium serve` endpoints (credential references only).
    Target {
        #[command(subcommand)]
        action: TargetAction,
    },
    /// Store or delete OS-keychain credential entries
    /// (`keychain:SERVICE/ACCOUNT`).
    Secret {
        #[command(subcommand)]
        action: SecretAction,
    },
    /// Local-only "set and forget" onboarding preset (#93): initialize a
    /// vault, add common sources, set RPO/retention defaults, and configure
    /// health notification hooks.
    Setup {
        /// Select the local-only preset (the default).
        #[arg(long)]
        local: bool,
        /// Protected source tree (repeatable). Defaults to existing
        /// Documents/Desktop/Pictures under `--home` (or `$HOME`).
        #[arg(long = "source")]
        sources: Vec<PathBuf>,
        /// Base directory probed for default sources (default: `$HOME`).
        #[arg(long)]
        home: Option<PathBuf>,
        /// Time between snapshots: `90`, `5m`, `1h`, `1d` (default `1h`).
        #[arg(long)]
        rpo: Option<String>,
        /// Optional alert webhook for health notifications (`http://` or `https://`).
        #[arg(long)]
        webhook: Option<String>,
    },
    /// Attach and import existing backup repositories (#205).
    Import {
        #[command(subcommand)]
        action: ImportAction,
    },
    /// Print a shell completion script for `limnium` and `limniumd`
    /// (bash, zsh, fish, PowerShell, elvish).
    Completions {
        /// Shell to generate completions for.
        #[arg(long, value_enum, default_value_t = CompletionShell::Bash)]
        shell: CompletionShell,
    },
    /// Render roff man pages for `limnium` and every subcommand plus
    /// `limniumd` into a directory (`limnium.1`, `limnium-<cmd>.1`,
    /// `limniumd.1`).
    Man {
        /// Output directory for the man pages (created when missing).
        #[arg(long)]
        out: PathBuf,
    },
    /// Enterprise administration and MSP multi-tenant control plane (#303):
    /// SSO/SCIM, RBAC, audit, approvals/break-glass, SIEM/ITSM, tenants,
    /// metering/billing, `OpenAPI`, and the admin REST API server.
    Admin {
        #[command(subcommand)]
        action: limnium_cli::admin::AdminAction,
    },
    /// Permission check and simulation (`authz check` / `authz simulate`).
    Authz {
        #[command(subcommand)]
        action: limnium_cli::admin::AuthzAction,
    },
    /// Mobile companion pairing, alert center, and action approvals (#305).
    Companion {
        #[command(subcommand)]
        action: limnium_cli::ecosystem::CompanionAction,
    },
    /// Plugin/hook SDK: validate manifests and invoke plugins over JSON-RPC (#305).
    Plugin {
        #[command(subcommand)]
        action: limnium_cli::ecosystem::PluginAction,
    },
}

#[derive(Clone, Subcommand)]
enum McpAction {
    /// Manage scoped MCP tokens: add (prints the bearer secret once),
    /// list metadata (never secrets or hashes), or revoke by label.
    Token {
        #[command(subcommand)]
        action: McpTokenAction,
    },
    /// Show the governance audit trail or verify its SHA-256 hash chain.
    Audit {
        /// Verify the hash chain instead of listing entries.
        #[arg(long)]
        verify: bool,
        /// Newest N entries to list (default 20).
        #[arg(long)]
        limit: Option<usize>,
    },
}

#[derive(Clone, Subcommand)]
enum McpTokenAction {
    /// Create a scoped token; prints the bearer secret exactly once.
    /// With no capability flag the token is read-only.
    Add {
        /// Token label (letters, digits, `-`, `_`, `.`).
        label: String,
        /// Allow read tools.
        #[arg(long)]
        read: bool,
        /// Allow the non-destructive write tool (`checkpoint`).
        #[arg(long)]
        write: bool,
        /// Allow destructive tools (`restore`, `rollback`); implies `--write`.
        #[arg(long)]
        destructive: bool,
        /// Restrict to these tool names (repeatable; empty = every tool
        /// allowed by the capability flags).
        #[arg(long = "tool", value_name = "NAME")]
        tools: Vec<String>,
        /// Restrict vault reads/writes to this snapshot-relative path
        /// prefix (e.g. `docs/`).
        #[arg(long = "path", value_name = "PREFIX")]
        path_prefix: Option<String>,
        /// Restrict to these snapshot sequence numbers (repeatable;
        /// empty = all snapshots).
        #[arg(long = "snapshot")]
        snapshots: Vec<u64>,
        /// Restrict checkpoint/rollback/restore to these workspace roots
        /// (repeatable; empty = any path outside the vault).
        #[arg(long = "workspace", value_name = "DIR")]
        workspaces: Vec<PathBuf>,
        /// Absolute expiry time in unix milliseconds.
        #[arg(long = "expires-ms")]
        expires_ms: Option<u64>,
        /// Expiry relative to now in seconds (mutually exclusive with
        /// `--expires-ms`).
        #[arg(long = "expires-in-secs")]
        expires_in_secs: Option<u64>,
    },
    /// List scoped MCP token metadata (never secrets or hashes).
    List,
    /// Revoke a scoped MCP token by label.
    Revoke {
        /// Token label to revoke.
        label: String,
    },
}

/// Actions for governed agentic operations (`limnium agent ...`, #296).
#[derive(Clone, Subcommand)]
enum AgentAction {
    /// Discover local AI agent configs/prompt/tool/permission files under
    /// `--root` directories (default: `$HOME`), classify each agent's
    /// required risk and data access (never env values), and optionally
    /// register the redacted inventory in the vault.
    Inventory {
        /// Directory to search for agent configs (repeatable; default
        /// `$HOME`).
        #[arg(long = "root", value_name = "DIR")]
        roots: Vec<PathBuf>,
        /// Workspace paths to classify as accessible to discovered agents
        /// (repeatable).
        #[arg(long = "workspace", value_name = "DIR")]
        workspaces: Vec<PathBuf>,
        /// Persist the redacted inventory in `<vault>/agents/registry.json`.
        #[arg(long)]
        register: bool,
        /// Override the clock (unix milliseconds; tests/scripts).
        #[arg(long = "now-ms")]
        now_ms: Option<u64>,
    },
    /// Create a pre-change checkpoint (Agent Guard) of one or more
    /// workspace directories. `--watch` polls and creates a new
    /// checkpoint whenever the workspace tree digest changes.
    Guard {
        /// Workspace directory to checkpoint (repeatable; required).
        #[arg(long = "workspace", value_name = "DIR", required = true)]
        workspaces: Vec<PathBuf>,
        /// Agent label recorded with the checkpoint.
        #[arg(long)]
        agent: Option<String>,
        /// Free-form checkpoint label.
        #[arg(long)]
        label: Option<String>,
        /// Watch mode: poll and checkpoint detected changes.
        #[arg(long)]
        watch: bool,
        /// Seconds between watch polls (default 1; only with `--watch`).
        #[arg(long = "interval-secs")]
        interval_secs: Option<u64>,
        /// Stop watch mode after N cycles (default 1 with `--watch`;
        /// 0 = run until interrupted).
        #[arg(long)]
        cycles: Option<u32>,
        /// Override the clock (unix milliseconds; tests/scripts).
        #[arg(long = "now-ms")]
        now_ms: Option<u64>,
    },
    /// Compare a checkpoint against the live workspace(s): added,
    /// deleted, and modified paths, byte impact, and destructive-change
    /// detection. Records an `agent_anomaly` alert when policy enables it.
    Diff {
        /// Checkpoint id.
        checkpoint: String,
        /// Override the clock (unix milliseconds; tests/scripts).
        #[arg(long = "now-ms")]
        now_ms: Option<u64>,
    },
    /// Roll workspace(s) back to a pre-agent checkpoint byte-exactly
    /// (Agent Rewind). Without `--confirm <plan_id>` this prints the
    /// dry-run diff/impact plan and changes nothing; execution creates a
    /// vault-backed undo checkpoint first.
    Rewind {
        /// Checkpoint id (or an undo checkpoint id to undo a rollback).
        checkpoint: String,
        /// Print the dry-run plan (the default when `--confirm` is omitted).
        #[arg(long)]
        dry_run: bool,
        /// Exact plan id from the dry run; executes the rewind when it
        /// still matches the current workspace state.
        #[arg(long)]
        confirm: Option<String>,
        /// Override the clock (unix milliseconds; tests/scripts).
        #[arg(long = "now-ms")]
        now_ms: Option<u64>,
    },
    /// List Agent Guard checkpoints and the registered agent inventory.
    Status {
        /// Override the clock (unix milliseconds; tests/scripts).
        #[arg(long = "now-ms")]
        now_ms: Option<u64>,
    },
    /// List the governance audit trail or verify its hash chain.
    Audit {
        /// Verify the hash chain instead of listing entries.
        #[arg(long)]
        verify: bool,
        /// Newest N entries to list (default 20).
        #[arg(long)]
        limit: Option<usize>,
    },
}

#[derive(Clone, Subcommand)]
enum ImportAction {
    /// Attach and/or import a restic repository.
    Restic {
        /// Repository path (local directory).
        #[arg(long)]
        repo: String,
        /// Password reference (`env:VAR`, `file:PATH`, or
        /// `keychain:SERVICE/ACCOUNT`); never a raw password.
        #[arg(long = "password-ref")]
        password_ref: String,
        /// Register the repository as a read-only attachment.
        #[arg(long)]
        attach: bool,
        /// Copy a snapshot's content into the vault as a tagged snapshot.
        #[arg(long = "into-vault")]
        into_vault: bool,
        /// Snapshot ID or unique hex prefix to import (default: latest).
        #[arg(long)]
        snapshot: Option<String>,
        /// Snapshot tag for `--into-vault` (default: `restic`).
        #[arg(long)]
        tag: Option<String>,
        /// Attachment name (default: `restic-<basename>`).
        #[arg(long)]
        name: Option<String>,
    },
    /// Attach and/or import a Borg 1.x repository.
    Borg {
        /// Repository path (local directory).
        #[arg(long)]
        repo: String,
        /// Password reference (`env:VAR`, `file:PATH`, or
        /// `keychain:SERVICE/ACCOUNT`); never a raw password. Omit for
        /// unencrypted (`none`) repositories.
        #[arg(long = "password-ref")]
        password_ref: Option<String>,
        /// Explicit key file for `keyfile` / `keyfile-blake2` repositories
        /// (default: discover via `BORG_KEYS_DIR` / `~/.config/borg/keys`).
        #[arg(long = "key-file")]
        key_file: Option<PathBuf>,
        /// Register the repository as a read-only attachment.
        #[arg(long)]
        attach: bool,
        /// Copy an archive's content into the vault as a tagged snapshot.
        #[arg(long = "into-vault")]
        into_vault: bool,
        /// Archive name, ID, or unique hex prefix to import (default: latest).
        #[arg(long)]
        snapshot: Option<String>,
        /// Snapshot tag for `--into-vault` (default: `borg`).
        #[arg(long)]
        tag: Option<String>,
        /// Attachment name (default: `borg-<basename>`).
        #[arg(long)]
        name: Option<String>,
    },
    /// Attach and/or import a Time Machine backup directory or HFS+
    /// sparsebundle image.
    TimeMachine {
        /// Time Machine backup directory (`Backups.backupdb`, a host
        /// directory, a `*.backup` directory, or a volume containing one)
        /// or an HFS+ `*.sparsebundle` / `*.backupbundle` image. Mount
        /// APFS-formatted images first and attach the mounted backup
        /// database.
        #[arg(long)]
        repo: String,
        /// Register the backup store as a read-only attachment.
        #[arg(long)]
        attach: bool,
        /// Copy a snapshot's content into the vault as a tagged snapshot.
        #[arg(long = "into-vault")]
        into_vault: bool,
        /// Snapshot directory name, date prefix, or ID to import
        /// (default: latest complete snapshot, skipping `.inProgress`).
        #[arg(long)]
        snapshot: Option<String>,
        /// Snapshot tag for `--into-vault` (default: `time-machine`).
        #[arg(long)]
        tag: Option<String>,
        /// Attachment name (default: `time-machine-<basename>`).
        #[arg(long)]
        name: Option<String>,
    },
    /// Repair an extracted Google Takeout photo export into a clean,
    /// dated, deduplicated staging library (#326). The source directory
    /// is read-only; exact duplicates across year and album folders are
    /// collapsed to one canonical copy, capture timestamps are restored
    /// from sidecar JSON, and a deterministic report is written.
    Takeout {
        /// Extracted Takeout directory (containing `Google Photos/`), or
        /// the `Google Photos` folder itself.
        #[arg(long)]
        source: PathBuf,
        /// Destination staging library directory (new or empty, a previous
        /// Takeout import directory, or any directory with --force).
        #[arg(long)]
        to: PathBuf,
        /// Do not set staged file mtimes from Takeout sidecar capture
        /// timestamps (metadata is still recorded in the report).
        #[arg(long = "no-recover-timestamps")]
        no_recover_timestamps: bool,
        /// Allow writing into a non-empty directory that is not a previous
        /// Takeout import. Existing files are never deleted.
        #[arg(long)]
        force: bool,
    },
    /// List attached read-only repositories.
    List,
    /// Detach an attached read-only repository (by name or repo path).
    Detach {
        /// Attachment name or repository path.
        target: String,
    },
}

#[derive(Clone, Subcommand)]
enum RecoveryAction {
    /// Print the derived recovery plan: vault path, snapshot catalog
    /// summary/latest seq, public key metadata (never key material),
    /// configured provider/target references, and concrete restore/verify/
    /// drill commands.
    Plan,
    /// Write a self-contained recovery kit into a new/empty directory:
    /// copied `limnium`/`limniumd` binaries, generated `RECOVERY.md`, redacted
    /// `recovery.json`, `SHA256SUMS`, executable `restore.sh`, and `restore.ps1`.
    Bundle {
        /// Destination directory for the recovery kit.
        #[arg(long)]
        to: PathBuf,
        /// Directory containing the `limnium` and `limniumd` binaries
        /// (default: the current executable's directory).
        #[arg(long = "bin-dir")]
        bin_dir: Option<PathBuf>,
        /// Overwrite a non-empty destination even when it is not a
        /// previously generated recovery kit.
        #[arg(long)]
        force: bool,
    },
    /// Verify a recovery kit: required files present, SHA-256 checksums
    /// match, and `recovery.json` parses. Exits non-zero on tamper.
    Verify {
        /// Recovery kit directory to verify.
        bundle_dir: PathBuf,
    },
    /// Plan, then write, a bootable recovery medium: a user-supplied OS
    /// installer image written to a block device (Unix) or an image file,
    /// optionally followed by the self-contained Limnium recovery kit on
    /// the same volume. Planning is read-only; writing requires the exact
    /// plan id (`--confirm <plan_id>`), overwrites the target's existing
    /// contents, and reads the bytes back to verify.
    Media {
        /// OS installer image (source; must be a non-empty regular file).
        #[arg(long)]
        image: PathBuf,
        /// Target block device (e.g. `/dev/rdiskN` on macOS or `/dev/sdX`
        /// on Linux) or regular file to write the image to. DESTRUCTIVE:
        /// the target's existing contents are overwritten.
        #[arg(long)]
        device: PathBuf,
        /// Mounted volume directory that receives the recovery kit under
        /// `limnium-recovery/` after the image write.
        #[arg(long = "kit-to")]
        kit_to: Option<PathBuf>,
        /// Plan id from the plan output. Without it the plan is printed
        /// and nothing is written; with the exact id the image is written
        /// and verified.
        #[arg(long)]
        confirm: Option<String>,
        /// Skip reading the target back to verify the written SHA-256.
        #[arg(long = "no-verify")]
        no_verify: bool,
        /// Directory containing the `limnium` and `limniumd` binaries for
        /// the optional recovery kit (default: the current executable's
        /// directory).
        #[arg(long = "bin-dir")]
        bin_dir: Option<PathBuf>,
    },
    /// macOS APFS local snapshot hook (#93): explicitly create or list
    /// local snapshots via `tmutil` (macOS only; opt-in).
    Apfs {
        /// Create a local APFS snapshot now (`tmutil localsnapshot`).
        #[arg(long)]
        create: bool,
        /// List local APFS snapshots (`tmutil listlocalsnapshots /`).
        #[arg(long)]
        list: bool,
    },
}

#[derive(Clone, Subcommand)]
#[allow(clippy::large_enum_variant)]
enum TargetAction {
    /// Pair a local/mounted-volume target or a `limnium serve` endpoint.
    /// Validates writability/connectivity with a tiny probe, stores only
    /// credential references (`env:VAR` / `file:PATH` / `keychain:SERVICE/ACCOUNT`),
    /// and optionally enables scheduled cloud sync for local targets.
    Add {
        /// Target id (letters, digits, '-', '_', '.' only).
        id: String,
        /// Local directory or mounted volume path.
        #[arg(long)]
        path: Option<PathBuf>,
        /// `limnium serve` endpoint URL (`http://` or `https://` host:port).
        #[arg(long = "serve-url")]
        serve_url: Option<String>,
        /// Environment variable holding the serve bearer token (stored as
        /// `env:VAR`; the value is never persisted or printed).
        #[arg(long = "token-env")]
        token_env: Option<String>,
        /// File holding the serve bearer token (stored as `file:PATH`; the
        /// value is never persisted or printed).
        #[arg(long = "token-file")]
        token_file: Option<PathBuf>,
        /// Credential reference holding the serve bearer token (`env:VAR`,
        /// `file:PATH`, or `keychain:SERVICE/ACCOUNT`; the value is never
        /// persisted or printed).
        #[arg(long = "token-ref")]
        token_ref: Option<String>,
        /// Skip the connectivity/authentication probe.
        #[arg(long = "no-test")]
        no_test: bool,
        /// Enable scheduled cloud sync in `daemon.json` for a local target.
        #[arg(long)]
        schedule: bool,
        /// Client TLS options for a `--serve-url https://...` target
        /// (paths are stored in `targets.json`; never key contents).
        #[command(flatten)]
        tls: TlsClientArgs,
    },
    /// List paired targets (deterministic, credential references only).
    List,
    /// Test one paired target: local writability probe or serve
    /// `/health` + authenticated `/catalog`.
    Test {
        /// Target id.
        id: String,
    },
    /// Remove a paired target (and its matching `local-dir` provider endpoint).
    Remove {
        /// Target id.
        id: String,
    },
}

#[derive(Clone, Subcommand)]
enum SecretAction {
    /// Store a secret for a `keychain:SERVICE/ACCOUNT` reference. The secret
    /// is read from standard input (one trailing newline is stripped) and is
    /// never printed.
    Set {
        /// Keychain credential reference (`keychain:SERVICE/ACCOUNT`).
        reference: String,
        /// Read the secret from standard input (required; no terminal prompt).
        #[arg(long)]
        stdin: bool,
    },
    /// Delete the OS-keychain entry for a `keychain:SERVICE/ACCOUNT` reference.
    Delete {
        /// Keychain credential reference (`keychain:SERVICE/ACCOUNT`).
        reference: String,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, clap::ValueEnum)]
enum ScrubArg {
    Full,
    Sample,
    Hashes,
}

impl ScrubArg {
    fn mode(self) -> ScrubMode {
        match self {
            Self::Full => ScrubMode::Full,
            Self::Sample => ScrubMode::Sample,
            Self::Hashes => ScrubMode::Hashes,
        }
    }
}

#[derive(Clone, Debug)]
#[allow(clippy::struct_excessive_bools)]
struct VerifyArgs {
    seq: Option<u64>,
    sample: Option<usize>,
    seed: u64,
    frames: bool,
    max_retrieval_tier: Option<String>,
    scrub: Option<ScrubArg>,
    percent: Option<f64>,
    max_retrieval_gb: Option<f64>,
    dry_run: bool,
    repair: bool,
    deep: bool,
    identity: Option<PathBuf>,
}

#[derive(clap::Args, Clone, Debug, Default)]
struct PolicyArgs {
    /// Keep the newest snapshot in each of the last N hourly buckets.
    #[arg(long)]
    hourly: Option<u32>,
    /// Keep the newest snapshot in each of the last N daily buckets.
    #[arg(long)]
    daily: Option<u32>,
    /// Keep the newest snapshot in each of the last N weekly buckets.
    #[arg(long)]
    weekly: Option<u32>,
    /// Keep the newest snapshot in each of the last N monthly buckets.
    #[arg(long)]
    monthly: Option<u32>,
    /// Keep the newest snapshot in each of the last N yearly buckets.
    #[arg(long)]
    yearly: Option<u32>,
    /// Always keep the newest N snapshots.
    #[arg(long)]
    keep_latest: Option<u32>,
    /// Snapshot sequence numbers exempt from pruning (legal hold; repeatable).
    #[arg(long = "hold")]
    hold: Vec<u64>,
}

#[derive(clap::Args, Clone, Debug)]
struct ProvidersArgs {
    /// Stored size, e.g. `2TB`, `500GB`, `1.5TB`.
    #[arg(long)]
    size: String,
    /// Access profile: `active` (all hot), `archive` (all cold),
    /// `mixed` (20% hot / 80% archive).
    #[arg(long, default_value = "mixed")]
    profile: String,
    /// Redundancy: `none`, `mirror`, `mirror:N`, `ec`, `ec:K+M` (default 4+2).
    #[arg(long, default_value = "none")]
    redundancy: String,
    /// Expected monthly retrieval volume (e.g. `100GB`).
    #[arg(long)]
    retrieval: Option<String>,
    /// Expected monthly egress volume (e.g. `100GB`).
    #[arg(long)]
    egress: Option<String>,
    /// Slab target for request-cost math (default 32 MiB; cloud targets 16–64 MB).
    #[arg(long, default_value = "32MiB")]
    slab_size: String,
}

impl PolicyArgs {
    fn into_policy(self) -> RetentionPolicy {
        RetentionPolicy {
            hourly: self.hourly,
            daily: self.daily,
            weekly: self.weekly,
            monthly: self.monthly,
            yearly: self.yearly,
            keep_latest: self.keep_latest,
            hold: self.hold,
            paths: Vec::new(),
        }
    }
}

fn value_failed(cmd_kind: &str, value: &serde_json::Value) -> bool {
    (cmd_kind == "export-bagit-verify"
        && value.get("ok").and_then(serde_json::Value::as_bool) == Some(false))
        || (cmd_kind == "custody-verify"
            && value.get("ok").and_then(serde_json::Value::as_bool) == Some(false))
        || (cmd_kind == "legacy-verify"
            && value.get("ok").and_then(serde_json::Value::as_bool) == Some(false))
        || (cmd_kind == "drill"
            && value.get("passed").and_then(serde_json::Value::as_bool) == Some(false))
        || (cmd_kind == "worm"
            && value.get("valid").and_then(serde_json::Value::as_bool) == Some(false))
        || (cmd_kind == "worm"
            && value.get("manifests_total").is_some()
            && value.get("complete").and_then(serde_json::Value::as_bool) == Some(false))
        || (cmd_kind == "hold"
            && value.get("objects_desired").is_some()
            && value.get("complete").and_then(serde_json::Value::as_bool) == Some(false))
        || (cmd_kind == "recovery"
            && (value.get("ok").and_then(serde_json::Value::as_bool) == Some(false)
                || matches!(
                    value.get("status").and_then(serde_json::Value::as_str),
                    Some("unsupported" | "unavailable" | "failed")
                )))
        || (cmd_kind == "target"
            && value.get("ok").and_then(serde_json::Value::as_bool) == Some(false))
        || (cmd_kind == "anchor-verify"
            && value.get("ok").and_then(serde_json::Value::as_bool) == Some(false))
        || ((cmd_kind == "prove-verify" || cmd_kind == "storage-anchor-verify")
            && value.get("ok").and_then(serde_json::Value::as_bool) == Some(false))
        || (cmd_kind == "device-verify"
            && value.get("passed").and_then(serde_json::Value::as_bool) == Some(false))
        || (cmd_kind == "device-import"
            && value["verification"]["mode"].as_str() != Some("none")
            && value.get("verified").and_then(serde_json::Value::as_bool) == Some(false))
        || (cmd_kind == "photos-export"
            && value.get("verified").and_then(serde_json::Value::as_bool) == Some(false))
        || (cmd_kind == "ai-test"
            && value.get("ok").and_then(serde_json::Value::as_bool) == Some(false))
        || (cmd_kind == "ai-organize-apply"
            && value.get("status").and_then(serde_json::Value::as_str) == Some("failed"))
        || (cmd_kind == "ai-organize-undo"
            && value.get("status").and_then(serde_json::Value::as_str) == Some("conflict"))
        || (cmd_kind == "sync"
            && value.get("ok").and_then(serde_json::Value::as_bool) == Some(false))
        || (cmd_kind == "workload-verify"
            && value.get("ok").and_then(serde_json::Value::as_bool) == Some(false))
        || (cmd_kind == "workload-backup" && value.get("aborted").is_some())
        || ((cmd_kind == "workload-restore" || cmd_kind == "workload-export")
            && value.get("verified").and_then(serde_json::Value::as_bool) == Some(false))
        || (cmd_kind == "source-verify"
            && value.get("ok").and_then(serde_json::Value::as_bool) == Some(false))
        || (cmd_kind == "por-verify"
            && value.get("ok").and_then(serde_json::Value::as_bool) == Some(false))
        || (cmd_kind == "verify-erasure"
            && value.get("clean").and_then(serde_json::Value::as_bool) == Some(false))
        || (cmd_kind == "drill"
            && value.get("ok").and_then(serde_json::Value::as_bool) == Some(false))
        || (cmd_kind == "cleanroom"
            && value.get("dry_run").and_then(serde_json::Value::as_bool) != Some(true)
            && value.get("passed").and_then(serde_json::Value::as_bool) == Some(false))
        || (cmd_kind == "canary-scan"
            && value.get("verdict").and_then(serde_json::Value::as_str) != Some("clean"))
        || (cmd_kind == "immutable-verify-media"
            && value["verification"]
                .get("ok")
                .and_then(serde_json::Value::as_bool)
                == Some(false))
        || (cmd_kind == "immutable-roundtrip"
            && value.get("passed").and_then(serde_json::Value::as_bool) == Some(false))
        || ((cmd_kind == "identity-restore" || cmd_kind == "config-restore")
            && value.get("ok").and_then(serde_json::Value::as_bool) == Some(false))
        || ((cmd_kind == "identity-verify-audit" || cmd_kind == "config-verify-audit")
            && value.get("ok").and_then(serde_json::Value::as_bool) == Some(false))
        || ((cmd_kind == "mcp-audit" || cmd_kind == "agent-audit")
            && value.get("ok").and_then(serde_json::Value::as_bool) == Some(false))
        || (cmd_kind == "agent-rewind"
            && value.get("verified").and_then(serde_json::Value::as_bool) == Some(false))
}

fn error_text_for(key: &'static str, args: &[(&str, &str)]) -> String {
    i18n::format_active(key, args)
}

fn error_line(message: &str) -> String {
    error_text_for(i18n_keys::CLI_ERROR_LINE, &[("error", message)])
}

fn error_text(key: &'static str) -> String {
    i18n::tr_active(key).to_string()
}

fn daemon_error_line(message: &str) -> String {
    error_text_for(i18n_keys::CLI_DAEMON_ERROR, &[("error", message)])
}

fn daemon_not_reachable_line(error: &str) -> String {
    error_text_for(i18n_keys::CLI_DAEMON_NOT_REACHABLE, &[("error", error)])
}

fn main() -> ExitCode {
    #[cfg(windows)]
    {
        // The exhaustive clap command tree and dispatcher exceed the
        // default 1 MiB Windows main-thread stack in debug builds.
        match std::thread::Builder::new()
            .name("limnium-main".to_string())
            .stack_size(16 * 1024 * 1024)
            .spawn(run_cli)
        {
            Ok(handle) => handle.join().unwrap_or(ExitCode::FAILURE),
            Err(error) => {
                eprintln!(
                    "{}",
                    error_text_for(
                        i18n_keys::CLI_ERROR_CLI_THREAD,
                        &[("error", &error.to_string())]
                    )
                );
                ExitCode::FAILURE
            }
        }
    }
    #[cfg(not(windows))]
    {
        run_cli()
    }
}

#[allow(clippy::too_many_lines)]
fn run_cli() -> ExitCode {
    let raw_args: Vec<String> = std::env::args().skip(1).collect();
    let flag_locale = i18n::locale_flag_value(&raw_args);
    let requested_locale = i18n::resolve_app_locale(flag_locale.as_deref(), None);
    i18n::set_active_locale(requested_locale);
    let matches = i18n::localize_command(Cli::command(), requested_locale).get_matches();
    let cli = match Cli::from_arg_matches(&matches) {
        Ok(cli) => cli,
        Err(error) => error.exit(),
    };
    let locale = cli
        .locale
        .as_deref()
        .and_then(Locale::parse_preferred)
        .unwrap_or(requested_locale);
    i18n::set_active_locale(locale);
    let vault_dir = cli.vault.clone().unwrap_or_else(default_vault_dir);
    let json = cli.json;
    let identity = cli.identity.clone();

    // `cat` writes raw bytes to stdout: bypass the JSON/human printers.
    if let Cmd::Cat { snapshot, path } = &cli.cmd {
        return run_cat(&vault_dir, snapshot, path, identity.as_deref(), cli.daemon);
    }

    // `completions` and `man` print generated shell scripts / roff pages and
    // never touch a vault: like `cat`, they bypass the daemon/JSON printers.
    if let Cmd::Completions { shell } = &cli.cmd {
        return completions_cmd(*shell);
    }
    if let Cmd::Man { out } = &cli.cmd {
        return man_cmd(out);
    }

    // `mcp` speaks JSON-RPC over stdio (or HTTP) and sends every tool
    // call through the daemon IPC socket; stdout carries protocol
    // messages only. `mcp token ...` and `mcp audit ...` are local vault
    // management commands.
    if let Cmd::Mcp {
        action,
        token,
        http,
        approval_ttl_secs,
        allow_remote,
    } = &cli.cmd
    {
        match action {
            Some(McpAction::Token { action }) => {
                return finish_cmd_result(mcp_token_cmd(&vault_dir, action), json, "mcp-token");
            }
            Some(McpAction::Audit { verify, limit }) => {
                return finish_cmd_result(
                    mcp_audit_cmd(&vault_dir, *verify, *limit),
                    json,
                    "mcp-audit",
                );
            }
            None => {
                let token = token.clone().or_else(|| {
                    std::env::var(limnium_cli::mcp::TOKEN_ENV)
                        .ok()
                        .filter(|value| !value.is_empty())
                });
                let options = limnium_cli::mcp::McpOptions {
                    token,
                    approval_ttl_ms: approval_ttl_secs
                        .map_or(limnium_core::agentgov::DEFAULT_APPROVAL_TTL_MS, |secs| {
                            secs.saturating_mul(1000)
                        }),
                    now_ms: None,
                };
                let result = if let Some(addr) = http {
                    limnium_cli::mcp::serve_http(&vault_dir, addr, &options, *allow_remote)
                } else {
                    limnium_cli::mcp::serve_stdio_with(&vault_dir, &options)
                };
                return match result {
                    Ok(()) => ExitCode::SUCCESS,
                    Err(error) => {
                        eprintln!("{}", error_line(&error.to_string()));
                        ExitCode::FAILURE
                    }
                };
            }
        }
    }

    let cmd_kind = cmd_kind(&cli.cmd);

    // `serve` blocks until terminated; it never goes through the daemon
    // or the direct-command result printer.
    if matches!(&cli.cmd, Cmd::Serve { .. }) {
        let Cmd::Serve {
            bind,
            tokens,
            config,
            tls_cert,
            tls_key,
            tls_client_ca,
            tls_require_client_cert,
            tls_kx,
            webdav,
            ui,
            companion,
            upload_bps,
            download_bps,
            burst_bytes,
            pause_windows,
            action,
        } = cli.cmd
        else {
            unreachable!("checked above");
        };
        if let Some(action) = action {
            let ServeSubcommand::Token { action } = action;
            return match serve_token_cmd(&vault_dir, action, config.as_deref()) {
                Ok(value) => {
                    if json {
                        println!("{}", serde_json::to_string(&value).unwrap_or_default());
                    } else {
                        print_serve_token(&value);
                    }
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    if json {
                        println!(
                            "{}",
                            serde_json::json!({"ok": false, "error": e.to_string()})
                        );
                    } else {
                        eprintln!("{}", error_line(&e.to_string()));
                    }
                    ExitCode::FAILURE
                }
            };
        }
        let args = limnium_cli::serve::ServeCli {
            vault_dir: &vault_dir,
            bind: bind.as_deref(),
            tokens: &tokens,
            config: config.as_deref(),
            json,
            webdav,
            ui,
            companion,
            upload_bps,
            download_bps,
            burst_bytes,
            pause_windows: &pause_windows,
            tls_cert: tls_cert.as_deref(),
            tls_key: tls_key.as_deref(),
            tls_client_ca: tls_client_ca.as_deref(),
            tls_require_client_cert,
            tls_kx: tls_kx.as_deref(),
            identity: identity.as_deref(),
        };
        return match limnium_cli::serve::serve_blocking(&args) {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("{}", error_line(&e.to_string()));
                ExitCode::FAILURE
            }
        };
    }

    // `mount` blocks in the foreground until the filesystem is unmounted;
    // it reads the vault directly (no vault lock, no daemon round-trip).
    if let Cmd::Mount {
        snapshot,
        mountpoint,
        path,
        foreground,
        read_only,
        allow_root,
    } = &cli.cmd
    {
        let args = limnium_cli::mount::MountCli {
            vault_dir: &vault_dir,
            snapshot,
            mountpoint,
            path: path.as_deref(),
            foreground: *foreground,
            read_only: *read_only,
            allow_root: *allow_root,
            identity: identity.as_deref(),
            json,
        };
        return match limnium_cli::mount::mount_blocking(&args) {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                if json {
                    println!(
                        "{}",
                        serde_json::json!({"ok": false, "error": e.to_string()})
                    );
                } else {
                    eprintln!("{}", error_line(&e.to_string()));
                }
                ExitCode::FAILURE
            }
        };
    }

    // `ai chat` is an interactive multi-turn loop: each turn is one
    // `ai-ask` request (direct or over daemon IPC), so it is dispatched
    // before the single-command daemon/direct pipelines.
    if let Cmd::Ai {
        action:
            AiAction::Chat {
                include_vault,
                path,
                dry_run,
                stream,
                tools,
            },
    } = &cli.cmd
    {
        let options = AiChatCliOptions {
            include_vault: *include_vault,
            path: path.clone(),
            dry_run: *dry_run,
            stream: *stream,
            tools: *tools,
        };
        return run_ai_chat(&vault_dir, identity.as_deref(), json, cli.daemon, &options);
    }

    // Daemon-first commands: when the daemon is running, drive it.
    // `recovery media` has daemon IPC endpoints (plan/write); the other
    // recovery actions stay direct-only.
    let recovery_stays_direct = matches!(
        &cli.cmd,
        Cmd::Recovery { action } if !matches!(action, RecoveryAction::Media { .. })
    );
    if cli.daemon
        && !recovery_stays_direct
        && !matches!(
            &cli.cmd,
            Cmd::Init { .. }
                | Cmd::Key { .. }
                | Cmd::Crypto { .. }
                | Cmd::Rewrap
                | Cmd::Cache { .. }
                | Cmd::Retention { .. }
                | Cmd::Providers(_)
                | Cmd::Source { .. }
                | Cmd::Companion { .. }
                | Cmd::Plugin { .. }
                | Cmd::Workload { .. }
                | Cmd::Admin { .. }
                | Cmd::Authz { .. }
                | Cmd::Db { .. }
                | Cmd::Serve { .. }
                | Cmd::Agent { .. }
                | Cmd::Gc { .. }
                | Cmd::Compact { .. }
                | Cmd::Placement { .. }
                | Cmd::Diagnostics { .. }
                | Cmd::Anomalies(_)
                | Cmd::Worm { .. }
                | Cmd::Cleanroom { .. }
                | Cmd::Canary { .. }
                | Cmd::Quarantine { .. }
                | Cmd::Immutable { .. }
                | Cmd::Identity { .. }
                | Cmd::Config { .. }
                | Cmd::Drill { attest: true, .. }
                | Cmd::Drill {
                    verify: Some(_),
                    ..
                }
                | Cmd::Drill { trend: true, .. }
                | Cmd::Drill { schema: true, .. }
                | Cmd::Drill { out: Some(_), .. }
                | Cmd::Drill {
                    markdown: Some(_),
                    ..
                }
                | Cmd::Drill {
                    signing_key: Some(_),
                    ..
                }
                | Cmd::Anchor { .. }
                | Cmd::Prove { .. }
                | Cmd::ProveVerify { .. }
                | Cmd::StorageAnchor { .. }
                | Cmd::StorageAnchorVerify { .. }
                | Cmd::Por { .. }
                | Cmd::Erase { .. }
                | Cmd::VerifyErasure
                | Cmd::Compliance { .. }
                | Cmd::Custody { .. }
                | Cmd::Legacy { .. }
                | Cmd::Residency { .. }
                | Cmd::Dsr { .. }
                | Cmd::Export {
                    action: ExportAction::Init { .. }
                        | ExportAction::Verify { .. }
                        | ExportAction::List { .. }
                        | ExportAction::Sparsebundle { .. }
                        | ExportAction::Nbd { .. }
                        | ExportAction::NbdScripts { .. }
                        | ExportAction::Bagit { .. }
                        | ExportAction::BagitVerify { .. },
                }
                | Cmd::Device { .. }
                | Cmd::Disk { .. }
                | Cmd::Photos { .. }
                | Cmd::Target { .. }
                | Cmd::Secret { .. }
                | Cmd::Setup { .. }
                | Cmd::Alerts { .. }
                | Cmd::Import { .. }
                | Cmd::Find {
                    snapshot: Some(_),
                    ..
                }
                | Cmd::Classify {
                    action: ClassifyAction::Redact { .. } | ClassifyAction::Report { out: Some(_) },
                }
                | Cmd::Restore { from: Some(_), .. }
        )
    {
        return run_via_daemon(&vault_dir, &cli.cmd, json, cmd_kind);
    }

    let result = run_direct(&vault_dir, json, identity.as_deref(), cli.cmd);

    match result {
        Ok(value) => {
            if json {
                println!("{value}");
            } else {
                print_human(cmd_kind, &value);
            }
            if value_failed(cmd_kind, &value) {
                ExitCode::FAILURE
            } else {
                ExitCode::SUCCESS
            }
        }
        Err(e) => {
            if json {
                println!(
                    "{}",
                    serde_json::json!({"ok": false, "error": e.to_string()})
                );
            } else {
                eprintln!("{}", error_line(&e.to_string()));
            }
            ExitCode::FAILURE
        }
    }
}

struct RestoreCliArgs {
    seq: Option<String>,
    manifest: Option<String>,
    path: Option<String>,
    to: PathBuf,
    overwrite: bool,
    from: Option<String>,
    token: Option<String>,
    max_retrieval_tier: Option<String>,
    fidelity: Option<FidelityArg>,
    export: Option<String>,
    initramfs_to: Option<PathBuf>,
    busybox: Option<PathBuf>,
    identity: Option<PathBuf>,
    tls: limnium_core::http::ClientTlsOptions,
}

struct AgentCliArgs {
    source: PathBuf,
    token: Option<String>,
    tag: String,
    staging: Option<PathBuf>,
    interval: Option<u64>,
    limits: limnium_core::RateLimitConfig,
    tls: limnium_core::http::ClientTlsOptions,
}

#[allow(clippy::too_many_lines)]
fn restore_cmd(vault_dir: &Path, json: bool, args: &RestoreCliArgs) -> CmdResult {
    if let Some(selector) = args.seq.as_deref() {
        if attached_selector(selector).is_some() {
            return restore_attached_cmd(vault_dir, selector, args);
        }
    }
    let parsed_seq: Option<u64> = args.seq.as_deref().map(parse_vault_seq).transpose()?;
    if !args.tls.is_empty() && args.from.is_none() {
        return Err(limnium_core::VaultError::InvalidInput(
            "--tls-ca/--tls-client-cert/--tls-client-key only apply to remote restores (--from https://...)"
                .to_string(),
        ));
    }
    if let Some(from) = args.from.as_deref() {
        if args.fidelity.is_some() {
            return Err(limnium_core::VaultError::Corrupt(
                "--fidelity is only supported for local restores".to_string(),
            ));
        }
        if args.identity.is_some() {
            return Err(limnium_core::VaultError::Corrupt(
                "--identity is only supported for local restores".to_string(),
            ));
        }
        let report = limnium_core::restore_remote_with_tls(
            from,
            args.token.as_deref(),
            parsed_seq,
            args.manifest.as_deref(),
            args.path.as_deref(),
            &args.to,
            args.overwrite,
            &args.tls,
        )?;
        return serde_json::to_value(&report)
            .map_err(|e| limnium_core::VaultError::Corrupt(e.to_string()));
    }
    let seq = parsed_seq.ok_or_else(|| {
        limnium_core::VaultError::Corrupt(error_text(i18n_keys::CLI_ERROR_RESTORE_NEEDS_SEQ))
    })?;
    if args.manifest.is_some() {
        return Err(limnium_core::VaultError::Corrupt(error_text(
            i18n_keys::CLI_ERROR_MANIFEST_NEEDS_FROM,
        )));
    }
    let ceiling = parse_ceiling(args.max_retrieval_tier.as_deref())?;
    if let Some(export) = args.export.as_deref() {
        let kind = export.trim().to_ascii_lowercase().replace('_', "-");
        let vm_format = limnium_core::vm_export::VmImageFormat::parse(&kind);
        let supported = vm_format.is_some()
            || matches!(
                kind.as_str(),
                "docker-volume" | "oci-image" | "docker-image" | "k8s-pvc" | "kubernetes-pvc"
            );
        if !supported {
            return Err(limnium_core::VaultError::InvalidInput(format!(
                "unknown --export kind `{export}` (supported: docker-volume, oci-image, k8s-pvc, qcow2, vhdx, vmdk, vhd)"
            )));
        }
        if args.path.is_some() {
            return Err(limnium_core::VaultError::InvalidInput(
                "--export does not support --path; export the whole snapshot".to_string(),
            ));
        }
        if vm_format.is_none() && (args.initramfs_to.is_some() || args.busybox.is_some()) {
            return Err(limnium_core::VaultError::InvalidInput(
                "--initramfs-to/--busybox only apply to VM disk-image exports (qcow2|vhdx|vmdk|vhd)".to_string(),
            ));
        }
        return with_vault(vault_dir, |vault| -> CmdResult {
            unlock_vault(vault, args.identity.as_deref())?;
            if let Some(tier) = ceiling {
                vault.set_max_retrieval_tier(Some(tier));
            }
            let plan = vault.restore_estimate(seq, None)?;
            if !json {
                println!("{}", plan.estimate.render());
            }
            let mut value = if let Some(format) = vm_format {
                let options = limnium_core::vm_export::VmExportOptions {
                    format,
                    initramfs: args.initramfs_to.clone(),
                    busybox: args.busybox.clone(),
                    overwrite: args.overwrite,
                };
                serde_json::to_value(limnium_core::vm_export::export_vm_image(
                    vault, seq, &args.to, &options,
                )?)
                .map_err(|e| limnium_core::VaultError::Corrupt(e.to_string()))?
            } else if kind == "docker-volume" {
                let report = limnium_core::docker_volume::export_docker_volume(
                    vault,
                    seq,
                    &args.to,
                    args.overwrite,
                    limnium_core::now_ms(),
                )?;
                serde_json::to_value(&report)
                    .map_err(|e| limnium_core::VaultError::Corrupt(e.to_string()))?
            } else if kind == "oci-image" || kind == "docker-image" {
                let report = limnium_core::oci_image::export_oci_image(
                    vault,
                    seq,
                    &args.to,
                    args.overwrite,
                    None,
                )?;
                serde_json::to_value(&report)
                    .map_err(|e| limnium_core::VaultError::Corrupt(e.to_string()))?
            } else {
                let report = limnium_core::k8s_pvc::export_k8s_pvc(
                    vault,
                    seq,
                    &args.to,
                    &limnium_core::k8s_pvc::PvcExportOptions {
                        overwrite: args.overwrite,
                        ..limnium_core::k8s_pvc::PvcExportOptions::default()
                    },
                )?;
                serde_json::to_value(&report)
                    .map_err(|e| limnium_core::VaultError::Corrupt(e.to_string()))?
            };
            if let Some(object) = value.as_object_mut() {
                object.insert(
                    "projected_cost".to_string(),
                    serde_json::to_value(&plan.estimate)
                        .map_err(|e| limnium_core::VaultError::Corrupt(e.to_string()))?,
                );
            }
            Ok(value)
        });
    }
    if args.initramfs_to.is_some() || args.busybox.is_some() {
        return Err(limnium_core::VaultError::InvalidInput(
            "--initramfs-to/--busybox require a VM disk-image export (--export qcow2|vhdx|vmdk|vhd)"
                .to_string(),
        ));
    }
    let opts = RestoreOptions {
        overwrite: args.overwrite,
        fidelity: args
            .fidelity
            .map_or(FidelityMode::Off, FidelityArg::into_mode),
    };
    with_vault(vault_dir, |vault| -> CmdResult {
        unlock_vault(vault, args.identity.as_deref())?;
        if let Some(tier) = ceiling {
            vault.set_max_retrieval_tier(Some(tier));
        }
        let plan = vault.restore_estimate(seq, args.path.as_deref())?;
        if !json {
            println!("{}", plan.estimate.render());
        }
        let report = vault.restore_with(seq, args.path.as_deref(), &args.to, &opts)?;
        let mut value = serde_json::to_value(&report)
            .map_err(|e| limnium_core::VaultError::Corrupt(e.to_string()))?;
        if let Some(object) = value.as_object_mut() {
            object.insert(
                "projected_cost".to_string(),
                serde_json::to_value(&plan.estimate)
                    .map_err(|e| limnium_core::VaultError::Corrupt(e.to_string()))?,
            );
        }
        Ok(value)
    })
}

fn agent_cmd(vault_dir: &Path, json: bool, args: &AgentCliArgs) -> CmdResult {
    let remote = limnium_cli::serve::remote_url(vault_dir)?;
    if let Some(secs) = args.interval {
        let secs = secs.max(1);
        loop {
            let report = limnium_cli::serve::agent_once_with_tls(
                &remote,
                &args.source,
                args.token.as_deref(),
                &args.tag,
                args.staging.as_deref(),
                &args.tls,
                &args.limits,
            )?;
            print_agent(json, &report);
            std::thread::sleep(std::time::Duration::from_secs(secs));
        }
    }
    let report = limnium_cli::serve::agent_once_with_tls(
        &remote,
        &args.source,
        args.token.as_deref(),
        &args.tag,
        args.staging.as_deref(),
        &args.tls,
        &args.limits,
    )?;
    serde_json::to_value(report).map_err(|e| limnium_core::VaultError::Corrupt(e.to_string()))
}

fn cancel_cmd() -> CmdResult {
    Err(limnium_core::VaultError::Unavailable(error_text(
        i18n_keys::CLI_ERROR_CANCEL_NEEDS_DAEMON,
    )))
}

fn serve_handled_before_dispatch() -> CmdResult {
    Err(limnium_core::VaultError::Corrupt(
        "serve is handled before dispatch".to_string(),
    ))
}

fn versions_cmd(
    vault_dir: &Path,
    path: &str,
    history: bool,
    source: Option<&str>,
    tag: Option<&str>,
    identity: Option<&Path>,
) -> CmdResult {
    if !history && (source.is_some() || tag.is_some()) {
        return Err(limnium_core::VaultError::InvalidSearch(error_text(
            i18n_keys::CLI_ERROR_SOURCE_TAG_HISTORY,
        )));
    }
    with_vault(vault_dir, |vault| -> CmdResult {
        unlock_vault(vault, identity)?;
        if history {
            let (report, usage) = limnium_core::search::path_history_with_usage(
                vault,
                path,
                &limnium_core::search::HistoryOptions {
                    source: source.map(str::to_string),
                    tag: tag.map(str::to_string),
                },
            )?;
            print_index_usage_notice(&usage);
            return serde_json::to_value(report)
                .map_err(|e| limnium_core::VaultError::Corrupt(e.to_string()));
        }
        let versions = vault.file_versions(path)?;
        serde_json::to_value(versions).map_err(|e| limnium_core::VaultError::Corrupt(e.to_string()))
    })
}

/// Surface a search-index fallback notice on stderr without changing
/// the machine-readable report (#255).
fn print_index_usage_notice(usage: &limnium_core::search::SearchIndexUsage) {
    if let Some(notice) = &usage.notice {
        eprintln!("notice: {notice}");
    }
}

fn index_cmd(vault_dir: &Path, identity: Option<&Path>, action: IndexAction) -> CmdResult {
    with_vault(vault_dir, |vault| -> CmdResult {
        unlock_vault(vault, identity)?;
        match action {
            IndexAction::Build => to_json(limnium_core::search_index::build_index(vault)?),
            IndexAction::Status => to_json(limnium_core::search_index::index_status(vault)),
            IndexAction::Clear => to_json(limnium_core::search_index::clear_index(vault)?),
            IndexAction::Extract {
                source,
                ocr,
                pdf,
                include_secrets,
                max_file_bytes,
                budget,
                rebuild,
            } => {
                let options = extract_options(
                    &source,
                    ocr,
                    pdf,
                    include_secrets,
                    max_file_bytes.as_deref(),
                    budget.as_deref(),
                    rebuild,
                )?;
                to_json(limnium_core::text_extract::build_extracted_index(
                    vault, &options,
                )?)
            }
            IndexAction::Semantic { action } => semantic_cmd(vault, action),
        }
    })
}

fn semantic_cmd(vault: &mut limnium_core::Vault, action: SemanticAction) -> CmdResult {
    match action {
        SemanticAction::Fetch => {
            to_json(limnium_core::semantic::fetch_pinned_semantic_model(vault)?)
        }
        SemanticAction::Build {
            model,
            source,
            include_secrets,
            max_doc_bytes,
            max_tokens,
            budget,
            rebuild,
        } => {
            let options = semantic_build_options(
                &source,
                include_secrets,
                max_doc_bytes.as_deref(),
                max_tokens,
                budget.as_deref(),
                rebuild,
            )?;
            let model_source = semantic_model_source(model.as_deref());
            to_json(limnium_core::semantic::build_semantic_index(
                vault,
                &options,
                &model_source,
            )?)
        }
        SemanticAction::Status => to_json(limnium_core::semantic::semantic_status(vault)),
        SemanticAction::Clear => to_json(limnium_core::semantic::clear_semantic_index(vault)?),
    }
}

#[allow(clippy::too_many_arguments)]
fn classify_scan_options(
    source: &[String],
    seqs: &[u64],
    paths: &[PathBuf],
    max_file_bytes: Option<&str>,
    budget: Option<&str>,
    rebuild: bool,
    no_search_index: bool,
    now_ms: Option<u64>,
    stale_after_days: Option<u32>,
) -> Result<limnium_core::classify::ScanOptions, limnium_core::VaultError> {
    let max_file_bytes = max_file_bytes
        .map(|text| parse_search_size("--max-file-bytes", text))
        .transpose()?;
    let budget_bytes = budget
        .map(|text| parse_search_size("--budget", text))
        .transpose()?;
    Ok(limnium_core::classify::ScanOptions {
        sources: source.to_vec(),
        snapshot_seqs: seqs.to_vec(),
        paths: paths.to_vec(),
        max_file_bytes,
        budget_bytes,
        rebuild,
        include_search_index: Some(!no_search_index),
        now_ms,
        stale_after_days,
    })
}

fn classify_cmd(vault_dir: &Path, identity: Option<&Path>, action: ClassifyAction) -> CmdResult {
    match action {
        ClassifyAction::Scan {
            source,
            seqs,
            paths,
            max_file_bytes,
            budget,
            rebuild,
            no_search_index,
            now_ms,
            stale_after_days,
        } => {
            let options = classify_scan_options(
                &source,
                &seqs,
                &paths,
                max_file_bytes.as_deref(),
                budget.as_deref(),
                rebuild,
                no_search_index,
                now_ms,
                stale_after_days,
            )?;
            with_vault(vault_dir, |vault| -> CmdResult {
                unlock_vault(vault, identity)?;
                to_json(limnium_core::classify::scan_vault(vault, &options)?)
            })
        }
        ClassifyAction::Status => {
            ensure_vault_dir(vault_dir)?;
            to_json(limnium_core::classify::status(vault_dir))
        }
        ClassifyAction::Report { out } => {
            ensure_vault_dir(vault_dir)?;
            let report = limnium_core::classify::build_report(vault_dir)?;
            let value = to_json(&report)?;
            if let Some(path) = out {
                write_json_atomic(&path, &value)?;
            }
            Ok(value)
        }
        ClassifyAction::Redact { text, file } => {
            let source = match (text, file) {
                (Some(text), None) => text,
                (None, Some(path)) => std::fs::read_to_string(&path).map_err(|error| {
                    limnium_core::VaultError::InvalidInput(format!(
                        "cannot read {}: {error}",
                        path.display()
                    ))
                })?,
                (None, None) => {
                    let mut buffer = String::new();
                    std::io::Read::read_to_string(&mut std::io::stdin(), &mut buffer)?;
                    buffer
                }
                (Some(_), Some(_)) => {
                    return Err(limnium_core::VaultError::InvalidInput(
                        "classify redact accepts either --text or --file, not both".to_string(),
                    ));
                }
            };
            let config = limnium_core::classify::ClassifyConfig::load(vault_dir)?;
            let redacted = limnium_core::classify::redact_text(&source, &config)?;
            Ok(serde_json::json!({
                "redacted": redacted.redacted,
                "by_rule": redacted.by_rule,
                "text": redacted.text,
            }))
        }
    }
}

#[allow(clippy::fn_params_excessive_bools)] // mirrors the CLI flag groups
fn extract_options(
    source: &[String],
    ocr: bool,
    pdf: bool,
    include_secrets: bool,
    max_file_bytes: Option<&str>,
    budget: Option<&str>,
    rebuild: bool,
) -> Result<limnium_core::text_extract::ExtractOptions, limnium_core::VaultError> {
    let (ocr, pdf) = if ocr || pdf { (ocr, pdf) } else { (true, true) };
    let max_file_bytes = max_file_bytes
        .map(|text| parse_search_size("--max-file-bytes", text))
        .transpose()?
        .unwrap_or(limnium_core::text_extract::DEFAULT_EXTRACT_MAX_FILE_BYTES);
    let budget_bytes = budget
        .map(|text| parse_search_size("--budget", text))
        .transpose()?
        .unwrap_or(limnium_core::text_extract::DEFAULT_EXTRACT_BUDGET_BYTES);
    Ok(limnium_core::text_extract::ExtractOptions {
        sources: source.to_vec(),
        ocr,
        pdf,
        include_secrets,
        max_file_bytes,
        budget_bytes,
        rebuild,
    })
}

fn semantic_build_options(
    source: &[String],
    include_secrets: bool,
    max_doc_bytes: Option<&str>,
    max_tokens: Option<usize>,
    budget: Option<&str>,
    rebuild: bool,
) -> Result<limnium_core::semantic::SemanticBuildOptions, limnium_core::VaultError> {
    let max_doc_bytes = max_doc_bytes
        .map(|text| parse_search_size("--max-doc-bytes", text))
        .transpose()?
        .unwrap_or(limnium_core::semantic::DEFAULT_SEMANTIC_MAX_DOC_BYTES);
    let budget_bytes = budget
        .map(|text| parse_search_size("--budget", text))
        .transpose()?
        .unwrap_or(limnium_core::semantic::DEFAULT_SEMANTIC_BUILD_BUDGET_BYTES);
    Ok(limnium_core::semantic::SemanticBuildOptions {
        sources: source.to_vec(),
        include_secrets,
        max_doc_bytes,
        budget_bytes,
        max_tokens: max_tokens.unwrap_or(limnium_core::embedding::DEFAULT_MODEL_MAX_TOKENS),
        rebuild,
    })
}

fn semantic_model_source(model: Option<&Path>) -> limnium_core::semantic::SemanticModelSource {
    model.map_or(
        limnium_core::semantic::SemanticModelSource::Pinned,
        |path| limnium_core::semantic::SemanticModelSource::Local {
            path: path.to_string_lossy().to_string(),
        },
    )
}

/// Build the core search query from the CLI `find` flags.
fn find_query(cmd: &Cmd) -> Result<limnium_core::search::SearchQuery, limnium_core::VaultError> {
    let Cmd::Find {
        query,
        snapshot: _,
        source,
        tag,
        from,
        to,
        since,
        until,
        min_size,
        max_size,
        kind,
        extension,
        path,
        metadata,
        content,
        semantic,
        semantic_threshold,
        include_secrets,
        classification,
        exclude,
        limit,
        content_max_file_bytes,
        content_budget,
    } = cmd
    else {
        return Err(limnium_core::VaultError::InvalidSearch(
            "internal: not a find command".to_string(),
        ));
    };
    let min_size = min_size
        .as_deref()
        .map(|text| parse_search_size("--min-size", text))
        .transpose()?;
    let max_size = max_size
        .as_deref()
        .map(|text| parse_search_size("--max-size", text))
        .transpose()?;
    let since_ms = since
        .as_deref()
        .map(|text| limnium_core::search::parse_time_ms(text, false))
        .transpose()?;
    let until_ms = until
        .as_deref()
        .map(|text| limnium_core::search::parse_time_ms(text, true))
        .transpose()?;
    let content_max_file_bytes = content_max_file_bytes
        .as_deref()
        .map(|text| parse_search_size("--content-max-file-bytes", text))
        .transpose()?;
    let content_budget_bytes = content_budget
        .as_deref()
        .map(|text| parse_search_size("--content-budget", text))
        .transpose()?;
    Ok(limnium_core::search::SearchQuery {
        query: query.clone(),
        source: source.clone(),
        tag: tag.clone(),
        seq_from: *from,
        seq_to: *to,
        since_ms,
        until_ms,
        min_size,
        max_size,
        kind: kind.map(|kind| match kind {
            KindArg::File => limnium_core::search::SearchKind::File,
            KindArg::Dir => limnium_core::search::SearchKind::Dir,
        }),
        extension: extension.clone(),
        path: path.clone(),
        metadata: *metadata,
        content: *content,
        semantic: *semantic,
        semantic_threshold: *semantic_threshold,
        include_secrets: *include_secrets,
        classification: classification.clone(),
        exclude: exclude.clone(),
        limit: *limit,
        content_max_file_bytes,
        content_budget_bytes,
    })
}

fn parse_search_size(flag: &str, text: &str) -> Result<u64, limnium_core::VaultError> {
    limnium_core::parse_size(text)
        .map_err(|message| limnium_core::VaultError::InvalidSearch(format!("{flag}: {message}")))
}

fn find_cmd(
    vault_dir: &Path,
    query: &limnium_core::search::SearchQuery,
    identity: Option<&Path>,
) -> CmdResult {
    with_vault(vault_dir, |vault| -> CmdResult {
        unlock_vault(vault, identity)?;
        let (report, usage) = limnium_core::search::search_vault_with_usage(vault, query)?;
        print_index_usage_notice(&usage);
        serde_json::to_value(&report).map_err(|e| limnium_core::VaultError::Corrupt(e.to_string()))
    })
}

fn print_versions(value: &serde_json::Value) {
    if !value.is_array() {
        print_history(value);
        return;
    }
    let Some(list) = value.as_array() else {
        return;
    };
    if list.is_empty() {
        println!("no recorded versions");
        return;
    }
    println!(
        "{:<4} {:<20} {:>12} {:>12}",
        "#", "recorded", "size", "delta"
    );
    for entry in list {
        let delta = entry["delta_bytes"].as_i64().unwrap_or(0);
        let delta_text = if delta >= 0 {
            format!("+{}", fmt_bytes(delta.unsigned_abs()))
        } else {
            format!("-{}", fmt_bytes(delta.unsigned_abs()))
        };
        println!(
            "{:<4} {:<20} {:>12} {:>12}",
            entry["seq"],
            limnium_cli::fmtutil::fmt_time(entry["at_ms"].as_u64().unwrap_or(0)),
            fmt_bytes(entry["size"].as_u64().unwrap_or(0)),
            delta_text,
        );
    }
}

fn print_history(value: &serde_json::Value) {
    let versions = value["versions"].as_array().cloned().unwrap_or_default();
    println!(
        "path {}: {} version(s) across {} snapshot(s)",
        value["path"].as_str().unwrap_or("?"),
        versions.len(),
        value["snapshots_scanned"].as_u64().unwrap_or(0),
    );
    for (index, version) in versions.iter().enumerate() {
        let delta = version["delta_bytes"].as_i64().unwrap_or(0);
        let delta_text = match delta.cmp(&0) {
            std::cmp::Ordering::Equal => String::new(),
            std::cmp::Ordering::Greater => format!(", Δ +{}", fmt_bytes(delta.unsigned_abs())),
            std::cmp::Ordering::Less => format!(", Δ -{}", fmt_bytes(delta.unsigned_abs())),
        };
        let seqs: Vec<String> = version["snapshots"]
            .as_array()
            .map(|list| {
                list.iter()
                    .filter_map(|seq| seq.as_u64().map(|s| format!("#{s}")))
                    .collect()
            })
            .unwrap_or_default();
        println!(
            "  v{}  {}  {}  {}  seq #{}-#{} ({} snapshot(s): {})  first {}",
            index + 1,
            version["change"].as_str().unwrap_or("?"),
            fmt_bytes(version["size"].as_u64().unwrap_or(0)),
            delta_text.trim_start_matches(", "),
            version["first_seq"],
            version["last_seq"],
            version["snapshot_count"],
            seqs.join(" "),
            limnium_cli::fmtutil::fmt_time(version["first_seen_ms"].as_u64().unwrap_or(0)),
        );
    }
}

fn print_find(value: &serde_json::Value) {
    let hits = value["hits"].as_array().cloned().unwrap_or_default();
    let truncated = value["truncated"].as_bool().unwrap_or(false);
    if hits.is_empty() {
        println!(
            "no matches for \"{}\" across {} snapshot(s)",
            value["query"].as_str().unwrap_or("?"),
            value["snapshots_scanned"]
        );
    } else {
        println!(
            "search \"{}\": {} hit(s) ({} shown, limit {}) across {} snapshot(s){}",
            value["query"].as_str().unwrap_or("?"),
            value["total_hits"],
            value["returned"],
            value["limit"],
            value["snapshots_scanned"],
            if truncated { " · truncated" } else { "" },
        );
    }
    for hit in &hits {
        let matched: Vec<&str> = hit["matched"]
            .as_array()
            .map(|list| list.iter().filter_map(|field| field.as_str()).collect())
            .unwrap_or_default();
        let seqs: Vec<String> = hit["snapshots"]
            .as_array()
            .map(|list| {
                list.iter()
                    .filter_map(|seq| seq.as_u64().map(|s| s.to_string()))
                    .collect()
            })
            .unwrap_or_default();
        let delta = hit["delta_bytes"].as_i64().unwrap_or(0);
        let delta_text = if delta == 0 {
            String::new()
        } else {
            format!(", Δ {delta:+} B")
        };
        println!(
            "  [{}] {} ({}, {}) · source {} · {}{} · seq #{}-#{} ({} snapshot(s): {}) · matched {}{}",
            hit["score"],
            hit["path"].as_str().unwrap_or("?"),
            if hit["kind"] == "Dir" { "dir" } else { "file" },
            fmt_bytes(hit["size"].as_u64().unwrap_or(0)),
            hit["source"].as_str().unwrap_or("?"),
            hit["change"].as_str().unwrap_or("?"),
            delta_text,
            hit["first_seq"],
            hit["last_seq"],
            hit["snapshot_count"],
            seqs.join(" "),
            matched.join(","),
            hit["classification"]
                .as_array()
                .filter(|tags| !tags.is_empty())
                .map(|tags| {
                    format!(
                        " · class {}",
                        tags.iter()
                            .filter_map(|tag| tag.as_str())
                            .collect::<Vec<_>>()
                            .join(",")
                    )
                })
                .unwrap_or_default(),
        );
        if let Some(snippet) = hit["snippet"].as_str() {
            let suffix = match (
                hit["extracted"].as_str(),
                hit["content_truncated"].as_bool().unwrap_or(false),
            ) {
                (Some(kind), true) => format!(" ({kind}, prefix)"),
                (Some(kind), false) => format!(" ({kind})"),
                (None, true) => " (prefix)".to_string(),
                (None, false) => String::new(),
            };
            println!("      content{suffix}: \"{snippet}\"");
        }
    }
    if value["content_enabled"].as_bool().unwrap_or(false) {
        println!(
            "  content: scanned {} file(s), {} · redacted {} · binary skipped {} · extracted {} · truncated {}",
            value["content_scanned_files"],
            fmt_bytes(value["content_scanned_bytes"].as_u64().unwrap_or(0)),
            value["content_redacted_files"],
            value["content_skipped_binary"],
            value["content_extracted_files"].as_u64().unwrap_or(0),
            value["content_truncated"].as_bool().unwrap_or(false),
        );
    }
    if value["semantic_enabled"].as_bool().unwrap_or(false) {
        println!(
            "  semantic: model {} · threshold {} · {} vector(s) compared",
            value["semantic_model"].as_str().unwrap_or("?"),
            value["semantic_threshold"],
            value["semantic_scanned_files"],
        );
    }
}

fn print_index(value: &serde_json::Value) {
    if let Some(cleared) = value["cleared"].as_bool() {
        println!(
            "search index: {} · {}",
            if cleared { "cleared" } else { "not present" },
            value["index_dir"].as_str().unwrap_or("?"),
        );
        return;
    }
    println!(
        "search index: {} · {} snapshot(s), {} indexed · {} root(s), {} path(s) · {} · {}",
        value["state"].as_str().unwrap_or("?"),
        value["snapshots"],
        value["indexed_snapshots"],
        value["roots"],
        value["paths"],
        fmt_bytes(value["bytes"].as_u64().unwrap_or(0)),
        value["index_dir"].as_str().unwrap_or("?"),
    );
    if value["extracted_records"].as_u64().unwrap_or(0) > 0 {
        println!("  extracted text: {} record(s)", value["extracted_records"]);
    }
    if value["semantic_records"].as_u64().unwrap_or(0) > 0 {
        println!(
            "  semantic index: {} record(s) · model {}",
            value["semantic_records"],
            value["semantic_model"].as_str().unwrap_or("?")
        );
    }
    if let Some(notice) = value["notice"].as_str() {
        eprintln!("notice: {notice}");
    }
}

fn finish_cmd_result(result: CmdResult, json: bool, cmd_kind: &str) -> ExitCode {
    match result {
        Ok(value) => {
            if json {
                println!("{value}");
            } else {
                print_human(cmd_kind, &value);
            }
            if value_failed(cmd_kind, &value) {
                ExitCode::FAILURE
            } else {
                ExitCode::SUCCESS
            }
        }
        Err(error) => {
            if json {
                println!(
                    "{}",
                    serde_json::json!({"ok": false, "error": error.to_string()})
                );
            } else {
                eprintln!("{}", error_line(&error.to_string()));
            }
            ExitCode::FAILURE
        }
    }
}

fn mcp_token_cmd(vault_dir: &Path, action: &McpTokenAction) -> CmdResult {
    ensure_vault_dir(vault_dir)?;
    match action {
        McpTokenAction::Add {
            label,
            read,
            write,
            destructive,
            tools,
            path_prefix,
            snapshots,
            workspaces,
            expires_ms,
            expires_in_secs,
        } => {
            if expires_ms.is_some() && expires_in_secs.is_some() {
                return Err(limnium_core::VaultError::InvalidInput(
                    "--expires-ms and --expires-in-secs are mutually exclusive".to_string(),
                ));
            }
            let now = limnium_core::now_ms();
            let expires = match (expires_ms, expires_in_secs) {
                (Some(ms), _) => Some(*ms),
                (None, Some(secs)) => Some(now.saturating_add(secs.saturating_mul(1_000))),
                (None, None) => None,
            };
            let scope = limnium_core::agentgov::McpTokenScope {
                read: *read || (!*write && !*destructive),
                write: *write || *destructive,
                destructive: *destructive,
                tools: tools.clone(),
                path_prefix: path_prefix.clone().unwrap_or_default(),
                snapshots: snapshots.clone(),
                workspaces: workspaces
                    .iter()
                    .map(|workspace| workspace.to_string_lossy().to_string())
                    .collect(),
            };
            let mut store = limnium_core::agentgov::McpTokenStore::load(vault_dir)?;
            let secret = store.add_token(label, scope, expires, now)?;
            store.save(vault_dir)?;
            let record = store.tokens.get(label.trim()).cloned();
            Ok(serde_json::json!({
                "label": label.trim(),
                "token": secret,
                "scope": record.as_ref().map(|record| record.scope.clone()),
                "expires_ms": expires,
                "created_ms": now,
                "note": "Store this bearer token now: only its SHA-256 hash is kept in the vault.",
            }))
        }
        McpTokenAction::List => {
            let store = limnium_core::agentgov::McpTokenStore::load(vault_dir)?;
            let tokens = store.listing(limnium_core::now_ms());
            Ok(serde_json::json!({"count": tokens.len(), "tokens": tokens}))
        }
        McpTokenAction::Revoke { label } => {
            let mut store = limnium_core::agentgov::McpTokenStore::load(vault_dir)?;
            if !store.revoke_token(label) {
                return Err(limnium_core::VaultError::InvalidInput(format!(
                    "no MCP token labelled `{label}`"
                )));
            }
            store.save(vault_dir)?;
            Ok(serde_json::json!({"revoked": label.trim()}))
        }
    }
}

fn mcp_audit_cmd(vault_dir: &Path, verify: bool, limit: Option<usize>) -> CmdResult {
    ensure_vault_dir(vault_dir)?;
    if verify {
        return to_json(limnium_core::agentgov::verify_audit(vault_dir)?);
    }
    let limit = limit.unwrap_or(20).clamp(1, 500);
    let entries = limnium_core::agentgov::load_audit(vault_dir, Some(limit))?;
    Ok(serde_json::json!({"count": entries.len(), "entries": entries}))
}

#[allow(clippy::too_many_lines)]
fn agent_governance_cmd(vault_dir: &Path, action: AgentAction) -> CmdResult {
    ensure_vault_dir(vault_dir)?;
    match action {
        AgentAction::Inventory {
            roots,
            workspaces,
            register,
            now_ms,
        } => {
            let now = now_ms.unwrap_or_else(limnium_core::now_ms);
            let policy = limnium_core::policy::Policy::load(vault_dir)?
                .map(|policy| policy.agents)
                .unwrap_or_default();
            let report = limnium_core::agentgov::discover_agents(&roots, &workspaces, &policy);
            if register {
                let registry = limnium_core::agentgov::register_inventory(vault_dir, &report, now)?;
                Ok(serde_json::json!({"report": report, "registry": registry}))
            } else {
                to_json(report)
            }
        }
        AgentAction::Guard {
            workspaces,
            agent,
            label,
            watch,
            interval_secs,
            cycles,
            now_ms,
        } => {
            let base_now = now_ms.unwrap_or_else(limnium_core::now_ms);
            if !watch {
                let manifest = limnium_core::agentgov::create_checkpoint(
                    vault_dir,
                    &workspaces,
                    agent.as_deref(),
                    limnium_core::agentgov::CheckpointKind::Guard,
                    label.as_deref(),
                    None,
                    base_now,
                )?;
                return to_json(manifest);
            }
            let interval = std::time::Duration::from_secs(interval_secs.unwrap_or(1).max(1));
            let interval_ms = u64::try_from(interval.as_millis()).unwrap_or(1_000);
            let max_cycles = cycles.unwrap_or(1);
            let mut checkpoints: Vec<serde_json::Value> = Vec::new();
            let mut last_digest: Option<String> = None;
            let mut cycle = 0u32;
            loop {
                let now = base_now.saturating_add(u64::from(cycle).saturating_mul(interval_ms));
                let digest = limnium_core::agentgov::live_tree_digest(&workspaces)?;
                if last_digest.as_deref() != Some(digest.as_str()) {
                    let kind = if checkpoints.is_empty() {
                        if agent.is_some() {
                            limnium_core::agentgov::CheckpointKind::Guard
                        } else {
                            limnium_core::agentgov::CheckpointKind::Watch
                        }
                    } else {
                        limnium_core::agentgov::CheckpointKind::Watch
                    };
                    let manifest = limnium_core::agentgov::create_checkpoint(
                        vault_dir,
                        &workspaces,
                        agent.as_deref(),
                        kind,
                        label.as_deref(),
                        None,
                        now,
                    )?;
                    checkpoints.push(to_json(manifest)?);
                    last_digest = Some(digest);
                }
                cycle += 1;
                if max_cycles != 0 && cycle >= max_cycles {
                    break;
                }
                std::thread::sleep(interval);
            }
            Ok(serde_json::json!({
                "watch": true,
                "cycles": cycle,
                "checkpoints": checkpoints,
                "last_digest": last_digest,
            }))
        }
        AgentAction::Diff { checkpoint, now_ms } => {
            let now = now_ms.unwrap_or_else(limnium_core::now_ms);
            let plan = limnium_core::agentgov::diff_checkpoint(vault_dir, &checkpoint, now)?;
            let alerted = limnium_core::agentgov::alert_destructive_change(vault_dir, &plan, now);
            let mut value = to_json(&plan)?;
            if let Some(object) = value.as_object_mut() {
                object.insert("alert_raised".to_string(), serde_json::Value::Bool(alerted));
            }
            Ok(value)
        }
        AgentAction::Rewind {
            checkpoint,
            dry_run,
            confirm,
            now_ms,
        } => {
            let now = now_ms.unwrap_or_else(limnium_core::now_ms);
            if dry_run && confirm.is_some() {
                return Err(limnium_core::VaultError::InvalidInput(
                    "--dry-run and --confirm are mutually exclusive".to_string(),
                ));
            }
            let confirm = if dry_run { None } else { confirm.as_deref() };
            match limnium_core::agentgov::rewind(vault_dir, &checkpoint, confirm, now)? {
                limnium_core::agentgov::RewindOutcome::DryRun(plan) => {
                    let alerted =
                        limnium_core::agentgov::alert_destructive_change(vault_dir, &plan, now);
                    let mut value = to_json(&plan)?;
                    if let Some(object) = value.as_object_mut() {
                        object.insert("executed".to_string(), serde_json::Value::Bool(false));
                        object.insert("dry_run".to_string(), serde_json::Value::Bool(true));
                        object.insert("alert_raised".to_string(), serde_json::Value::Bool(alerted));
                    }
                    Ok(value)
                }
                limnium_core::agentgov::RewindOutcome::Executed(report) => to_json(&report),
            }
        }
        AgentAction::Status { now_ms } => {
            let now = now_ms.unwrap_or_else(limnium_core::now_ms);
            let checkpoints = limnium_core::agentgov::list_checkpoints(vault_dir)?;
            let registry = limnium_core::agentgov::load_registry(vault_dir)?;
            Ok(serde_json::json!({
                "now_ms": now,
                "checkpoints": checkpoints,
                "latest_by_workspace": limnium_core::agentgov::latest_checkpoints(vault_dir),
                "registry": registry,
            }))
        }
        AgentAction::Audit { verify, limit } => mcp_audit_cmd(vault_dir, verify, limit),
    }
}

fn print_mcp_token(value: &serde_json::Value) {
    if let Some(token) = value["token"].as_str() {
        println!(
            "MCP token `{}` created",
            value["label"].as_str().unwrap_or("?")
        );
        println!("  token: {token}");
        let scope = &value["scope"];
        println!(
            "  scope: read={} write={} destructive={} tools={} path={} snapshots={} workspaces={}",
            scope["read"],
            scope["write"],
            scope["destructive"],
            scope["tools"].as_array().map_or(0, Vec::len),
            if scope["path_prefix"].as_str().unwrap_or("").is_empty() {
                "all"
            } else {
                scope["path_prefix"].as_str().unwrap_or("")
            },
            if scope["snapshots"].as_array().is_some_and(Vec::is_empty) {
                "all".to_string()
            } else {
                format!("{:?}", scope["snapshots"])
            },
            scope["workspaces"].as_array().map_or(0, Vec::len),
        );
        if let Some(expires) = value["expires_ms"].as_u64() {
            println!("  expires: {expires}");
        }
        println!("  store the token now: only its SHA-256 hash is kept in the vault");
        return;
    }
    if let Some(revoked) = value["revoked"].as_str() {
        println!("MCP token `{revoked}` revoked");
        return;
    }
    let tokens = value["tokens"].as_array().cloned().unwrap_or_default();
    if tokens.is_empty() {
        println!("no MCP tokens configured (the server runs read-only as `local`)");
        return;
    }
    println!("MCP tokens: {}", tokens.len());
    for token in &tokens {
        println!(
            "  {} · read={} write={} destructive={} · path={} · snapshots={} · expired={}",
            token["label"].as_str().unwrap_or("?"),
            token["read"],
            token["write"],
            token["destructive"],
            if token["path_prefix"].as_str().unwrap_or("").is_empty() {
                "all"
            } else {
                token["path_prefix"].as_str().unwrap_or("")
            },
            token["snapshots"].as_array().map_or(0, Vec::len),
            token["expired"],
        );
    }
}

fn print_agent_audit(value: &serde_json::Value) {
    if value.get("entries").is_none() && value.get("ok").is_some() {
        println!(
            "governance audit chain: {} · {} entry(ies){}",
            if value["ok"].as_bool().unwrap_or(false) {
                "OK"
            } else {
                "FAILED"
            },
            value["entries"],
            value["head_hash"]
                .as_str()
                .map(|hash| format!(" · head {}", &hash[..hash.len().min(16)]))
                .unwrap_or_default(),
        );
        if let Some(error) = value["error"].as_str() {
            println!("  {error}");
        }
        return;
    }
    let entries = value["entries"].as_array().cloned().unwrap_or_default();
    println!("governance audit: {} entry(ies)", entries.len());
    for entry in &entries {
        println!(
            "  #{:<4} {} · {} · {} {} → {}/{}",
            entry["seq"],
            limnium_cli::fmtutil::fmt_time(entry["ts_ms"].as_u64().unwrap_or(0)),
            entry["principal"].as_str().unwrap_or("?"),
            entry["tool"].as_str().unwrap_or("?"),
            entry["decision"].as_str().unwrap_or("?"),
            entry["outcome"].as_str().unwrap_or("?"),
            entry["action"].as_str().unwrap_or("?"),
        );
        if let Some(detail) = entry["detail"].as_str() {
            println!("       {detail}");
        }
    }
}

fn print_agent_inventory(value: &serde_json::Value) {
    let report = value.get("report").unwrap_or(value);
    let agents = report["agents"].as_array().cloned().unwrap_or_default();
    println!(
        "agent inventory: {} agent config(s) · {} file(s) scanned · risk low={} medium={} high={}",
        agents.len(),
        report["files_scanned"],
        report["risk_counts"]["low"],
        report["risk_counts"]["medium"],
        report["risk_counts"]["high"],
    );
    for agent in &agents {
        println!(
            "  {} · risk {} · {} · mcp=[{}] · allowed={}{}",
            agent["kind"].as_str().unwrap_or("?"),
            agent["risk"].as_str().unwrap_or("?"),
            agent["config_path"].as_str().unwrap_or("?"),
            agent["mcp_servers"]
                .as_array()
                .map(|list| list
                    .iter()
                    .filter_map(|item| item.as_str())
                    .collect::<Vec<_>>()
                    .join(","))
                .unwrap_or_default(),
            agent["policy_allowed"],
            if agent["permission"]["shell"].as_bool().unwrap_or(false) {
                " · shell"
            } else {
                ""
            },
        );
        for reason in agent["risk_reasons"].as_array().into_iter().flatten() {
            println!("      reason: {}", reason.as_str().unwrap_or("?"));
        }
    }
    if value.get("registry").is_some() && value.get("report").is_some() {
        println!("  registered in <vault>/agents/registry.json");
    }
}

fn print_agent_checkpoint(value: &serde_json::Value) {
    if let Some(checkpoints) = value["checkpoints"].as_array() {
        if value["watch"].as_bool() == Some(true) {
            println!(
                "agent guard watch: {} cycle(s) · {} checkpoint(s) created",
                value["cycles"],
                checkpoints.len()
            );
            for checkpoint in checkpoints {
                println!(
                    "  {} · {} file(s) · {} · digest {}",
                    checkpoint["id"].as_str().unwrap_or("?"),
                    checkpoint["total_files"],
                    fmt_bytes(checkpoint["total_bytes"].as_u64().unwrap_or(0)),
                    checkpoint["digest"].as_str().unwrap_or("?"),
                );
            }
            return;
        }
        println!(
            "agent status: {} checkpoint(s) · registry {}",
            checkpoints.len(),
            if value["registry"].is_null() {
                "not registered".to_string()
            } else {
                "present".to_string()
            }
        );
        for checkpoint in checkpoints {
            println!(
                "  {} · {} · {} file(s) · {} · workspaces {}",
                checkpoint["id"].as_str().unwrap_or("?"),
                checkpoint["kind"].as_str().unwrap_or("?"),
                checkpoint["total_files"],
                fmt_bytes(checkpoint["total_bytes"].as_u64().unwrap_or(0)),
                checkpoint["workspaces"].as_array().map_or(0, Vec::len),
            );
        }
        return;
    }
    println!(
        "checkpoint {} · {} file(s) · {} · digest {}",
        value["id"].as_str().unwrap_or("?"),
        value["total_files"],
        fmt_bytes(value["total_bytes"].as_u64().unwrap_or(0)),
        value["digest"].as_str().unwrap_or("?"),
    );
    for workspace in value["workspaces"].as_array().into_iter().flatten() {
        println!(
            "  workspace {} · {} entries",
            workspace["root"].as_str().unwrap_or("?"),
            workspace["files"].as_array().map_or(0, Vec::len),
        );
    }
}

fn print_agent_diff(value: &serde_json::Value) {
    println!(
        "agent diff · checkpoint {} · destructive={} · severity {} · +{} added, -{} deleted, ~{} modified · plan {}",
        value["checkpoint_id"].as_str().unwrap_or("?"),
        value["destructive"],
        value["severity"].as_str().unwrap_or("?"),
        value["total_added"],
        value["total_deleted"],
        value["total_modified"],
        value["plan_id"].as_str().unwrap_or("?"),
    );
    for reason in value["destructive_reasons"]
        .as_array()
        .into_iter()
        .flatten()
    {
        println!("  reason: {}", reason.as_str().unwrap_or("?"));
    }
    for workspace in value["workspaces"].as_array().into_iter().flatten() {
        println!("  workspace {}", workspace["root"].as_str().unwrap_or("?"));
        for (key, marker) in [("added", "+"), ("deleted", "-"), ("modified", "~")] {
            for path in workspace[key].as_array().into_iter().flatten() {
                println!("    {marker} {}", path.as_str().unwrap_or("?"));
            }
        }
    }
}

fn print_agent_rewind(value: &serde_json::Value) {
    if value["executed"].as_bool() == Some(true) || value["undo_checkpoint_id"].is_string() {
        println!(
            "agent rewind executed · checkpoint {} · undo checkpoint {} · restored {} file(s), removed {} · {} · verified={}",
            value["checkpoint_id"].as_str().unwrap_or("?"),
            value["undo_checkpoint_id"].as_str().unwrap_or("?"),
            value["restored_files"],
            value["removed_files"],
            fmt_bytes(value["restored_bytes"].as_u64().unwrap_or(0)),
            value["verified"],
        );
        return;
    }
    println!(
        "agent rewind dry-run · checkpoint {} · destructive={} · plan {} (nothing modified)",
        value["checkpoint_id"].as_str().unwrap_or("?"),
        value["destructive"],
        value["plan_id"].as_str().unwrap_or("?"),
    );
    for reason in value["destructive_reasons"]
        .as_array()
        .into_iter()
        .flatten()
    {
        println!("  reason: {}", reason.as_str().unwrap_or("?"));
    }
    println!("  run again with --confirm <plan_id> to execute (creates an undo checkpoint first)");
}

fn print_classify_scan(value: &serde_json::Value) {
    println!(
        "classification scan: {} file(s), {} read · {} finding(s) in {} file(s) · {} snapshot(s) · {} live root(s)",
        value["scanned_files"],
        fmt_bytes(value["scanned_bytes"].as_u64().unwrap_or(0)),
        value["findings"],
        value["files_with_findings"],
        value["scanned_snapshots"].as_array().map_or(0, Vec::len),
        value["scanned_live_roots"].as_array().map_or(0, Vec::len),
    );
    println!(
        "  index encrypted at rest: {} · {}",
        value["index_encrypted"].as_bool().unwrap_or(false),
        value["index_path"].as_str().unwrap_or("?")
    );
    if let Some(counts) = value["counts_by_category"].as_object() {
        for (category, count) in counts {
            println!("  {category}: {count}");
        }
    }
    if let Some(newly) = value["newly_exposed"].as_array() {
        if !newly.is_empty() {
            println!("  newly exposed: {} finding(s)", newly.len());
        }
    }
    if let Some(unexpected) = value["unexpected"].as_array() {
        if !unexpected.is_empty() {
            println!("  unexpected paths: {} finding(s)", unexpected.len());
        }
    }
    for row in value["inventory"].as_array().into_iter().flatten().take(20) {
        println!(
            "  {} · {} · {} · ×{} · {}",
            row["path"].as_str().unwrap_or("?"),
            row["category"].as_str().unwrap_or("?"),
            row["rule"].as_str().unwrap_or("?"),
            row["count"],
            row["redacted_sample"].as_str().unwrap_or("[REDACTED]"),
        );
    }
}

fn print_classify_status(value: &serde_json::Value) {
    println!(
        "classification: {} · {} finding(s) in {} file(s) · {} scan(s) · encrypted={} · policy={}",
        value["state"].as_str().unwrap_or("?"),
        value["findings"],
        value["files_with_findings"],
        value["scans"],
        value["encrypted"].as_bool().unwrap_or(false),
        value["enabled_in_policy"].as_bool().unwrap_or(false),
    );
    if let Some(counts) = value["counts_by_category"].as_object() {
        for (category, count) in counts {
            println!("  {category}: {count}");
        }
    }
    if let Some(notice) = value["notice"].as_str() {
        println!("  notice: {notice}");
    }
}

fn print_classify_report(value: &serde_json::Value) {
    println!(
        "classification report: {} finding(s) in {} file(s) · {} by path · generated {} · encrypted={}",
        value["findings"],
        value["files_with_findings"],
        value["by_path"].as_array().map_or(0, Vec::len),
        limnium_cli::fmtutil::fmt_time(value["generated_ms"].as_u64().unwrap_or(0)),
        value["encrypted"].as_bool().unwrap_or(false),
    );
    let growth = &value["growth"];
    println!(
        "  growth: {} -> {} finding(s) (Δ {:+})",
        growth["previous_findings"],
        value["findings"],
        growth["delta_findings"].as_i64().unwrap_or(0),
    );
    if let Some(counts) = value["counts_by_category"].as_object() {
        for (category, count) in counts {
            println!("  {category}: {count}");
        }
    }
    for key in ["newly_exposed", "unexpected", "over_permissioned", "stale"] {
        let count = value[key].as_array().map_or(0, Vec::len);
        if count > 0 {
            println!("  {key}: {count}");
        }
    }
    for row in value["inventory"].as_array().into_iter().flatten().take(20) {
        println!(
            "  {} · {} · {} · ×{} · {}",
            row["path"].as_str().unwrap_or("?"),
            row["category"].as_str().unwrap_or("?"),
            row["rule"].as_str().unwrap_or("?"),
            row["count"],
            row["redacted_sample"].as_str().unwrap_or("[REDACTED]"),
        );
    }
}

fn print_index_extract(value: &serde_json::Value) {
    println!(
        "extracted text: {} extracted, {} cached, {} record(s) · read {} of {} budget",
        value["files_extracted"],
        value["files_cached"],
        value["records_total"],
        fmt_bytes(value["bytes_read"].as_u64().unwrap_or(0)),
        fmt_bytes(value["budget_bytes"].as_u64().unwrap_or(0)),
    );
    println!(
        "  skipped: {} unsupported, {} kind-filtered, {} redacted, {} oversize, {} budget, {} OCR-unavailable · {} failed",
        value["files_unsupported"],
        value["files_skipped_kind"],
        value["files_redacted"],
        value["files_oversize"],
        value["files_skipped_budget"],
        value["files_ocr_unavailable"],
        value["extraction_failed"],
    );
    if let Some(engine) = value["ocr_engine"].as_str() {
        println!("  ocr: {engine} (on-device; local CPU/battery)");
    } else {
        println!(
            "  ocr: unavailable ({})",
            value["ocr_unavailable_reason"]
                .as_str()
                .unwrap_or("unsupported on this platform")
        );
    }
    println!("  local only: no network, no subprocess, no telemetry");
}

fn print_semantic_fetch(value: &serde_json::Value) {
    println!(
        "semantic model: {} · {}-dim · {} · SHA-256 verified · {} file(s)",
        value["name"],
        value["dim"],
        value["origin"]["kind"].as_str().unwrap_or("?"),
        value["files"].as_array().map_or(0, Vec::len),
    );
    println!("  local only: model verified and stored in the vault; no telemetry");
}

fn print_semantic_build(value: &serde_json::Value) {
    println!(
        "semantic index: {} embedded, {} cached, {} record(s) · model {} ({}-dim) · read {} of {} budget",
        value["files_embedded"],
        value["files_cached"],
        value["records_total"],
        value["model"]["name"],
        value["model"]["dim"],
        fmt_bytes(value["bytes_read"].as_u64().unwrap_or(0)),
        fmt_bytes(value["budget_bytes"].as_u64().unwrap_or(0)),
    );
    println!(
        "  skipped: {} empty, {} secret, {} binary, {} oversize, {} budget",
        value["files_skipped_empty"],
        value["files_skipped_secret"],
        value["files_unsupported"],
        value["files_skipped_oversize"],
        value["files_skipped_budget"],
    );
    println!("  on-device: local CPU inference, no network, no subprocess, no telemetry");
}

fn print_semantic_status(value: &serde_json::Value) {
    println!(
        "semantic index: {} · {} record(s) · {} · model {} ({})",
        value["state"].as_str().unwrap_or("?"),
        value["records"],
        fmt_bytes(value["bytes"].as_u64().unwrap_or(0)),
        value["model"]["name"].as_str().unwrap_or("-"),
        if value["model_installed"].as_bool().unwrap_or(false) {
            "installed"
        } else {
            "not installed"
        },
    );
    if let Some(notice) = value["notice"].as_str() {
        eprintln!("notice: {notice}");
    }
}

fn print_semantic_clear(value: &serde_json::Value) {
    println!(
        "semantic index: {} · {}",
        if value["cleared"].as_bool().unwrap_or(false) {
            "cleared"
        } else {
            "not present"
        },
        value["path"].as_str().unwrap_or("?"),
    );
}

fn snapshots_cmd(vault_dir: &Path, identity: Option<&Path>) -> CmdResult {
    with_vault(vault_dir, |vault| -> CmdResult {
        unlock_vault(vault, identity)?;
        vault.ensure_catalog_unlocked()?;
        serde_json::to_value(vault.snapshots())
            .map_err(|e| limnium_core::VaultError::Corrupt(e.to_string()))
    })
}

fn verify_dispatch(vault_dir: &Path, args: &VerifyArgs) -> CmdResult {
    let ceiling = parse_ceiling(args.max_retrieval_tier.as_deref())?;
    if args.frames {
        if args.scrub.is_some() || args.deep {
            return Err(limnium_core::VaultError::Corrupt(
                "--frames cannot be combined with --scrub".to_string(),
            ));
        }
        return verify_frames_cmd(
            vault_dir,
            args.seq,
            args.sample,
            args.seed,
            ceiling,
            args.identity.as_deref(),
        );
    }
    let use_scrub = args.scrub.is_some()
        || args.percent.is_some()
        || args.max_retrieval_gb.is_some()
        || args.dry_run
        || args.repair
        || args.deep;
    if !use_scrub {
        return verify_cmd(
            vault_dir,
            args.seq,
            args.sample,
            args.seed,
            ceiling,
            args.identity.as_deref(),
        );
    }
    let (mode, sample_count, percent) = match args.scrub {
        Some(ScrubArg::Full) => {
            if args.sample.is_some() || args.percent.is_some() {
                return Err(limnium_core::VaultError::Corrupt(
                    "--scrub full verifies every drop; remove --sample/--percent".to_string(),
                ));
            }
            (ScrubMode::Full, None, None)
        }
        Some(ScrubArg::Hashes) => {
            if args.sample.is_some() || args.percent.is_some() || args.max_retrieval_gb.is_some() {
                return Err(limnium_core::VaultError::Corrupt(
                    "--scrub hashes reads the manifest only; remove --sample/--percent/--max-retrieval-gb"
                        .to_string(),
                ));
            }
            (ScrubMode::Hashes, None, None)
        }
        Some(ScrubArg::Sample) => {
            let percent = if args.sample.is_some() {
                args.percent
            } else {
                Some(args.percent.unwrap_or(1.0))
            };
            (ScrubMode::Sample, args.sample, percent)
        }
        None => {
            if args.percent.is_some() || args.sample.is_some() {
                (ScrubMode::Sample, args.sample, args.percent)
            } else {
                (ScrubMode::Full, None, None)
            }
        }
    };
    let opts = ScrubOptions {
        seq: args.seq,
        seed: args.seed,
        mode,
        sample_count,
        percent,
        max_retrieval_gb: args.max_retrieval_gb,
        pricing: None,
        dry_run: args.dry_run,
        repair: args.repair,
    };
    scrub_cmd(vault_dir, &opts, ceiling, args.identity.as_deref())
}

fn verify_cmd_args(vault_dir: &Path, cmd: &Cmd, identity: Option<&Path>) -> CmdResult {
    let Cmd::Verify {
        seq,
        sample,
        seed,
        frames,
        max_retrieval_tier,
        scrub,
        percent,
        max_retrieval_gb,
        dry_run,
        repair,
        deep,
    } = cmd
    else {
        return Err(limnium_core::VaultError::Corrupt(
            "internal: not a verify command".to_string(),
        ));
    };
    verify_dispatch(
        vault_dir,
        &VerifyArgs {
            seq: *seq,
            sample: *sample,
            seed: *seed,
            frames: *frames,
            max_retrieval_tier: max_retrieval_tier.clone(),
            scrub: *scrub,
            percent: *percent,
            max_retrieval_gb: *max_retrieval_gb,
            dry_run: *dry_run,
            repair: *repair,
            deep: *deep,
            identity: identity.map(Path::to_path_buf),
        },
    )
}

fn parity_cmd(vault_dir: &Path, action: ParityAction) -> CmdResult {
    match action {
        ParityAction::Create { k, m, force } => parity_create_cmd(vault_dir, k, m, force),
        ParityAction::Regenerate { from, k, m, force } => {
            parity_regenerate_cmd(vault_dir, &from, k, m, force)
        }
    }
}

fn repair_cmd(vault_dir: &Path, identity: Option<&Path>) -> CmdResult {
    with_vault(vault_dir, |vault| -> CmdResult {
        unlock_vault(vault, identity)?;
        let report = vault.repair()?;
        serde_json::to_value(report).map_err(|e| limnium_core::VaultError::Corrupt(e.to_string()))
    })
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
fn backup_cmd(
    vault_dir: &Path,
    source: &Path,
    tag: &str,
    chunk_kb: Option<u32>,
    profile: Option<String>,
    signing_key: Option<&Path>,
    ml_dsa: bool,
    transition_signing_key: Option<&Path>,
    multi_host: bool,
    identity: Option<&Path>,
    apfs_snapshot: bool,
    exclusions: limnium_core::exclusions::ExclusionRules,
    linux_snapshot: Option<String>,
    windows_vss: Option<String>,
) -> CmdResult {
    use limnium_cli::hooks::{pre_allows_snapshot, run_phase, HookEnv, HookPhase};

    // Guardrail (#114): a `policy.json` free-space floor is a pre-snapshot
    // volume check — refuse before snapshotting when the vault volume is
    // below it. Legacy-migrated policies never set the floor.
    if let Some(policy) = limnium_core::policy::Policy::load(vault_dir)? {
        limnium_core::policy::enforce_min_free_space(&policy, vault_dir)?;
    }
    // Command hooks (#196): a direct backup of a configured source runs
    // that source's hooks exactly like the daemon — quiesce before
    // anything reads the source, resume afterwards whatever happened.
    let config = DaemonConfig::load(vault_dir).ok();
    let hooks = config
        .as_ref()
        .map_or_else(limnium_cli::hooks::SourceHooks::default, |config| {
            config.hooks_for(source, tag)
        });
    let snapshot_policy = linux_snapshot.or_else(|| {
        config
            .as_ref()
            .and_then(|config| config.linux_snapshot_for(source, tag))
    });
    let windows_vss = windows_vss.or_else(|| {
        config
            .as_ref()
            .and_then(|config| config.windows_vss_for(source, tag))
    });
    // Production default on Windows is `preferred` (VSS attempted for
    // every source, falling back to live reads with the reason recorded).
    #[cfg(target_os = "windows")]
    let windows_vss = Some(windows_vss.unwrap_or_else(|| {
        limnium_core::snapshot_session::default_windows_policy()
            .describe()
            .to_string()
    }));
    let hook_env = HookEnv {
        source_path: source.display().to_string(),
        source_tag: tag.to_string(),
        snapshot_seq: None,
    };
    let pre = run_phase(&hooks, HookPhase::Pre, &hook_env, None);
    warn_failed_hooks(HookPhase::Pre, &pre);
    if !pre_allows_snapshot(hooks.on_pre_failure, &pre) {
        let post = run_phase(&hooks, HookPhase::Post, &hook_env, None);
        warn_failed_hooks(HookPhase::Post, &post);
        return Err(limnium_core::VaultError::Corrupt(format!(
            "pre-snapshot hook failed; snapshot of {tag} skipped (on_pre_failure=abort)"
        )));
    }
    // Opt-in ML-DSA manifest profile (#218): `--ml-dsa` or vault.toml
    // `signing.mldsa = true`; the default stays Ed25519.
    let mldsa_enabled = ml_dsa
        || limnium_core::VaultConfig::load_or_default(vault_dir)?
            .signing
            .mldsa;
    let store = VaultKeyStore::new(vault_dir);
    let custody_policy = store.custody_policy()?;
    let external_signer = store.external_signer()?;
    let use_external_signer = custody_policy.require_external_signing
        || (signing_key.is_none() && external_signer.is_some());
    let signing = if use_external_signer {
        if signing_key.is_some() {
            return Err(limnium_core::VaultError::Corrupt(
                "custody policy requires external signing; file-based --signing-key is refused \
                 (the external KMS holds the signing key)"
                    .to_string(),
            ));
        }
        None
    } else {
        match signing_key.map(SigningIdentity::load).transpose()? {
            Some(identity) => {
                limnium_core::vaultkeys::validate_signing_profile(&identity, mldsa_enabled)?;
                limnium_core::crypto_agility::validate_signing_for_vault(vault_dir, &identity)?;
                Some(identity)
            }
            None if mldsa_enabled => {
                return Err(limnium_core::VaultError::Corrupt(
                    "the ML-DSA manifest profile (`--ml-dsa` / `signing.mldsa = true`) requires \
                     --signing-key with an ML-DSA-65 PEM (`limnium key generate-signing --ml-dsa`)"
                        .to_string(),
                ));
            }
            None => None,
        }
    };
    let external_signing = if use_external_signer {
        Some(external_signer.ok_or_else(|| {
            limnium_core::VaultError::Corrupt(
                "custody policy requires external signing, but no external signer is bound; \
                 run `limnium keys signer bind --to <provider>`"
                    .to_string(),
            )
        })?)
    } else {
        None
    };
    let transition_signing = match transition_signing_key {
        Some(path) => {
            let identity = SigningIdentity::load(path)?;
            if signing.is_none() {
                return Err(limnium_core::VaultError::Corrupt(
                    "--transition-signing-key requires --signing-key (the primary signer)"
                        .to_string(),
                ));
            }
            if signing
                .as_ref()
                .is_some_and(|primary| primary.scheme() == identity.scheme())
            {
                return Err(limnium_core::VaultError::Corrupt(format!(
                    "--transition-signing-key must use a different scheme from --signing-key (both are {})",
                    identity.scheme().as_str()
                )));
            }
            limnium_core::vaultkeys::validate_signing_profile(
                &identity,
                mldsa_enabled || identity.is_pq(),
            )?;
            limnium_core::crypto_agility::validate_signing_for_vault(vault_dir, &identity)?;
            Some(identity)
        }
        None => None,
    };
    let opts = SnapshotOptions {
        avg_chunk_size: chunk_kb.map(|kb| kb * 1_024),
        profile,
        signing,
        external_signing,
        transition_signing,
        exclusions,
        snapshot_policy,
        windows_vss,
        ..SnapshotOptions::default()
    };
    let result = with_vault_mode(vault_dir, multi_host, |vault| -> CmdResult {
        unlock_vault(vault, identity)?;
        let apfs = if apfs_snapshot {
            let outcome = limnium_core::apfs::create_local_snapshot(true);
            if let Some(warning) = &outcome.warning {
                eprintln!("warning: {warning}");
            }
            Some(outcome)
        } else {
            None
        };
        let entry = vault.snapshot(source, tag, &opts)?;
        let mut value = serde_json::to_value(&entry)
            .map_err(|e| limnium_core::VaultError::Corrupt(e.to_string()))?;
        if let Some(outcome) = apfs {
            value["apfs_snapshot"] = serde_json::to_value(&outcome)
                .map_err(|e| limnium_core::VaultError::Corrupt(e.to_string()))?;
        }
        Ok(value)
    });
    let post_env = HookEnv {
        snapshot_seq: result
            .as_ref()
            .ok()
            .and_then(|value| value.get("seq").and_then(serde_json::Value::as_u64)),
        ..hook_env
    };
    let post_on_failure = if result.is_err() {
        run_phase(&hooks, HookPhase::PostOnFailure, &post_env, None)
    } else {
        Vec::new()
    };
    warn_failed_hooks(HookPhase::PostOnFailure, &post_on_failure);
    let post = run_phase(&hooks, HookPhase::Post, &post_env, None);
    warn_failed_hooks(HookPhase::Post, &post);
    let mut value = result?;
    if !hooks.is_empty() {
        let failed = pre
            .iter()
            .chain(post_on_failure.iter())
            .chain(post.iter())
            .filter(|outcome| !outcome.ok)
            .count();
        value["hooks"] = serde_json::json!({
            "pre": pre,
            "post": post,
            "post_on_failure": post_on_failure,
            "failed": failed,
        });
    }
    Ok(value)
}

fn warn_failed_hooks(
    phase: limnium_cli::hooks::HookPhase,
    outcomes: &[limnium_cli::hooks::HookOutcome],
) {
    for outcome in outcomes.iter().filter(|outcome| !outcome.ok) {
        eprintln!(
            "warning: {} hook failed ({}): {}",
            phase.label(),
            outcome.failure_reason(),
            outcome.command
        );
        if !outcome.output.is_empty() {
            eprintln!("  {}", outcome.output);
        }
    }
}

fn backup_dispatch(vault_dir: &Path, cmd: Cmd, identity: Option<&Path>) -> CmdResult {
    let Cmd::Backup {
        source,
        tag,
        chunk_kb,
        profile,
        signing_key,
        ml_dsa,
        transition_signing_key,
        multi_host,
        apfs_snapshot,
        exclude,
        exclude_file,
        exclude_min_size,
        exclude_max_size,
        linux_snapshot,
        windows_vss,
    } = cmd
    else {
        return Err(limnium_core::VaultError::Corrupt(
            "internal: backup_dispatch called with a non-backup command".to_string(),
        ));
    };
    let exclusions = parse_exclusion_flags(
        &exclude,
        exclude_file.as_deref(),
        exclude_min_size.as_deref(),
        exclude_max_size.as_deref(),
        false,
    )?
    .unwrap_or_default();
    backup_cmd(
        vault_dir,
        &source,
        &tag,
        chunk_kb,
        profile,
        signing_key.as_deref(),
        ml_dsa,
        transition_signing_key.as_deref(),
        multi_host,
        identity,
        apfs_snapshot,
        exclusions,
        linux_snapshot,
        windows_vss,
    )
}

fn recovery_cmd(vault_dir: &Path, action: RecoveryAction) -> CmdResult {
    match action {
        RecoveryAction::Plan => {
            let plan = limnium_core::recovery::plan_recovery(vault_dir)?;
            to_json(plan)
        }
        RecoveryAction::Bundle { to, bin_dir, force } => {
            let report = limnium_core::recovery::write_recovery_bundle(
                vault_dir,
                &to,
                &limnium_core::recovery::BundleOptions { bin_dir, force },
            )?;
            to_json(report)
        }
        RecoveryAction::Verify { bundle_dir } => {
            let verification = limnium_core::recovery::verify_recovery_bundle(&bundle_dir)?;
            to_json(verification)
        }
        RecoveryAction::Media {
            image,
            device,
            kit_to,
            confirm,
            no_verify,
            bin_dir,
        } => match confirm {
            None => {
                // Plan only: read-only, nothing is written.
                let plan = limnium_core::recovery_media::recovery_media_plan(
                    &image,
                    &device,
                    kit_to.as_deref(),
                )?;
                to_json(plan)
            }
            Some(confirm) => {
                let options = limnium_core::recovery_media::RecoveryMediaWriteOptions {
                    verify: !no_verify,
                    bin_dir,
                    vault_dir: Some(vault_dir.to_path_buf()),
                };
                let report = limnium_core::recovery_media::recovery_media_write(
                    &image,
                    &device,
                    kit_to.as_deref(),
                    &confirm,
                    &options,
                    None,
                )?;
                to_json(report)
            }
        },
        RecoveryAction::Apfs { create, list } => {
            if create == list {
                return Err(limnium_core::VaultError::InvalidInput(
                    "pass exactly one of --create or --list".to_string(),
                ));
            }
            let value = if create {
                let outcome = limnium_core::apfs::create_local_snapshot(true);
                if let Some(warning) = &outcome.warning {
                    eprintln!("warning: {warning}");
                }
                to_json(outcome)?
            } else {
                let outcome = limnium_core::apfs::list_local_snapshots();
                if let Some(warning) = &outcome.warning {
                    eprintln!("warning: {warning}");
                }
                to_json(outcome)?
            };
            Ok(value)
        }
    }
}

fn update_target_schedule(
    vault_dir: &Path,
    provider_id: &str,
    enable: bool,
) -> Result<serde_json::Value, limnium_core::VaultError> {
    let mut cfg = DaemonConfig::load(vault_dir)?;
    if enable {
        let mut next = cfg.cloud_sync.clone().unwrap_or_default();
        if !next.providers.iter().any(|id| id == provider_id) {
            next.providers.push(provider_id.to_string());
        }
        next.providers.sort();
        next.enabled = true;
        next.after_snapshot = true;
        cfg.set_cloud_sync(Some(next));
    } else if let Some(mut next) = cfg.cloud_sync.clone() {
        next.providers.retain(|id| id != provider_id);
        if next.providers.is_empty() {
            cfg.set_cloud_sync(None);
        } else {
            cfg.set_cloud_sync(Some(next));
        }
    }
    cfg.save(vault_dir)?;
    if let Ok(mut targets) = limnium_core::target::TargetConfig::load(vault_dir) {
        if let Some(target) = targets
            .targets
            .iter_mut()
            .find(|target| target.id == provider_id)
        {
            target.scheduled = enable;
            let _ = targets.save(vault_dir);
        }
    }
    // Keep a running daemon's in-memory schedule in sync (ignored when
    // no daemon answers).
    if let Some(schedule) = cfg.cloud_sync.clone() {
        let request = Request::CloudSyncSchedule {
            enabled: !schedule.providers.is_empty(),
            providers: schedule.providers.clone(),
            max_objects_per_run: schedule.max_objects_per_run,
            bytes_per_second: schedule.bytes_per_second,
            resume: Some(schedule.resume),
            allow_archive: Some(schedule.allow_archive),
        };
        let _ = ipc::call(vault_dir, &request);
    } else {
        let request = Request::CloudSyncSchedule {
            enabled: false,
            providers: Vec::new(),
            max_objects_per_run: None,
            bytes_per_second: None,
            resume: None,
            allow_archive: None,
        };
        let _ = ipc::call(vault_dir, &request);
    }
    Ok(serde_json::json!(cfg.cloud_sync))
}

/// `limnium secret set/delete`: store or remove a `keychain:SERVICE/ACCOUNT`
/// entry in the OS keychain. The secret is read from STDIN only (no
/// terminal prompt) and is never echoed or logged.
fn secret_cmd(action: SecretAction) -> CmdResult {
    match action {
        SecretAction::Set { reference, stdin } => {
            let reference = keychain_reference(&reference)?;
            if !stdin {
                return Err(limnium_core::VaultError::InvalidInput(
                    "reading a secret from a terminal is not supported: pipe it with --stdin"
                        .to_string(),
                ));
            }
            let secret = read_secret_from_stdin()?;
            secret_set_with(
                &reference,
                &secret,
                &limnium_core::credentials::SystemKeychain,
            )
        }
        SecretAction::Delete { reference } => {
            secret_delete_with(&reference, &limnium_core::credentials::SystemKeychain)
        }
    }
}

fn keychain_reference(reference: &str) -> Result<String, limnium_core::VaultError> {
    let parsed = limnium_core::credentials::CredentialRef::parse(reference)
        .map_err(|error| limnium_core::VaultError::InvalidInput(error.to_string()))?;
    if parsed.keychain_parts().is_none() {
        return Err(limnium_core::VaultError::InvalidInput(
            "only keychain:SERVICE/ACCOUNT references can be stored or deleted in the OS keychain \
             (env: and file: references are read-only)"
                .to_string(),
        ));
    }
    Ok(parsed.to_string())
}

const MAX_STDIN_SECRET_BYTES: usize = 1024 * 1024;

fn read_secret_from_stdin() -> Result<String, limnium_core::VaultError> {
    use std::io::Read as _;

    let mut buffer = String::new();
    let mut stdin = std::io::stdin()
        .lock()
        .take((MAX_STDIN_SECRET_BYTES as u64) + 1);
    stdin.read_to_string(&mut buffer).map_err(|error| {
        limnium_core::VaultError::InvalidInput(format!(
            "cannot read the secret from stdin: {error}"
        ))
    })?;
    if buffer.len() > MAX_STDIN_SECRET_BYTES {
        return Err(limnium_core::VaultError::InvalidInput(format!(
            "secret from stdin exceeds {MAX_STDIN_SECRET_BYTES} bytes"
        )));
    }
    let secret = buffer.trim().to_string();
    if secret.is_empty() {
        return Err(limnium_core::VaultError::InvalidInput(
            "refusing to store an empty secret".to_string(),
        ));
    }
    Ok(secret)
}

fn secret_set_with(
    reference: &str,
    secret: &str,
    backend: &dyn limnium_core::credentials::KeychainBackend,
) -> CmdResult {
    let reference = keychain_reference(reference)?;
    limnium_core::credentials::store_with_backend(&reference, secret, backend)
        .map_err(|error| limnium_core::VaultError::InvalidInput(error.to_string()))?;
    Ok(serde_json::json!({"reference": reference, "stored": true}))
}

fn secret_delete_with(
    reference: &str,
    backend: &dyn limnium_core::credentials::KeychainBackend,
) -> CmdResult {
    let reference = keychain_reference(reference)?;
    let deleted = limnium_core::credentials::delete_with_backend(&reference, backend)
        .map_err(|error| limnium_core::VaultError::InvalidInput(error.to_string()))?;
    Ok(serde_json::json!({"reference": reference, "deleted": deleted}))
}

fn serve_target_token_ref(
    token_env: Option<String>,
    token_file: Option<PathBuf>,
    token_ref: Option<String>,
) -> Result<Option<String>, limnium_core::VaultError> {
    let token_actions = usize::from(token_env.is_some())
        + usize::from(token_file.is_some())
        + usize::from(token_ref.is_some());
    if token_actions > 1 {
        return Err(limnium_core::VaultError::InvalidInput(
            "pass only one of --token-env, --token-file, or --token-ref".to_string(),
        ));
    }
    if let Some(variable) = token_env {
        return limnium_core::target::env_token_ref(&variable).map(Some);
    }
    if let Some(file) = token_file {
        return limnium_core::target::file_token_ref(&file).map(Some);
    }
    if let Some(reference) = token_ref {
        limnium_core::target::validate_token_ref(&reference)?;
        return Ok(Some(reference.trim().to_string()));
    }
    Ok(None)
}

fn target_cmd(vault_dir: &Path, action: TargetAction) -> CmdResult {
    match action {
        TargetAction::Add {
            id,
            path,
            serve_url,
            token_env,
            token_file,
            token_ref,
            no_test,
            schedule,
            tls,
        } => match (path, serve_url) {
            (Some(root), None) => {
                if token_env.is_some() || token_file.is_some() || token_ref.is_some() {
                    return Err(limnium_core::VaultError::InvalidInput(
                        "--token-env/--token-file/--token-ref apply to --serve-url targets"
                            .to_string(),
                    ));
                }
                if tls.is_set() {
                    return Err(limnium_core::VaultError::InvalidInput(
                        "--tls-ca/--tls-client-cert/--tls-client-key apply to --serve-url targets"
                            .to_string(),
                    ));
                }
                let report = limnium_core::target::add_local_target(vault_dir, &id, &root)?;
                let mut value = to_json(report.clone())?;
                let test = if no_test {
                    serde_json::Value::Null
                } else {
                    to_json(limnium_core::target::test_target_entry(&report.target))?
                };
                value["test"] = test;
                if schedule {
                    value["cloud_sync"] = update_target_schedule(vault_dir, &id, true)?;
                    value["scheduled"] = serde_json::json!(true);
                } else {
                    value["scheduled"] = serde_json::json!(false);
                }
                Ok(value)
            }
            (None, Some(url)) => {
                let token_ref = serve_target_token_ref(token_env, token_file, token_ref)?;
                let tls_options = tls.to_options();
                let report = limnium_core::target::add_serve_target_with_tls(
                    vault_dir,
                    &id,
                    &url,
                    token_ref.as_deref(),
                    &tls_options,
                    !no_test,
                    schedule,
                )?;
                let mut value = to_json(report)?;
                value["scheduled"] = serde_json::json!(schedule);
                Ok(value)
            }
            (Some(_), Some(_)) => Err(limnium_core::VaultError::InvalidInput(
                "pass exactly one of --path or --serve-url".to_string(),
            )),
            (None, None) => Err(limnium_core::VaultError::InvalidInput(
                "target add needs --path <dir> (local/mounted volume) or --serve-url <url>"
                    .to_string(),
            )),
        },
        TargetAction::List => {
            let config = limnium_core::target::TargetConfig::load(vault_dir)?;
            let scheduled = limnium_core::target::scheduled_provider_ids(vault_dir);
            let mut targets = Vec::with_capacity(config.targets.len());
            for target in &config.targets {
                let mut value = to_json(target)?;
                value["endpoint_redacted"] = serde_json::Value::String(target.endpoint_redacted());
                value["scheduled"] = serde_json::json!(
                    target.scheduled || scheduled.iter().any(|id| id == &target.id)
                );
                targets.push(value);
            }
            Ok(serde_json::json!({
                "targets": targets,
                "scheduled_providers": scheduled,
            }))
        }
        TargetAction::Test { id } => {
            let report = limnium_core::target::test_target(vault_dir, &id)?;
            to_json(report)
        }
        TargetAction::Remove { id } => {
            let was_scheduled =
                limnium_core::target::scheduled_provider_ids(vault_dir).contains(&id);
            let report = limnium_core::target::remove_target(vault_dir, &id)?;
            let mut value = to_json(report)?;
            if was_scheduled {
                value["cloud_sync"] = update_target_schedule(vault_dir, &id, false)?;
                value["schedule_updated"] = serde_json::json!(true);
            } else {
                value["schedule_updated"] = serde_json::json!(false);
            }
            Ok(value)
        }
    }
}

fn setup_cmd(
    vault_dir: &Path,
    sources: &[PathBuf],
    home: Option<&Path>,
    rpo: Option<&str>,
    webhook: Option<&str>,
) -> CmdResult {
    let rpo_secs = rpo.map(config::parse_rpo).transpose()?;
    limnium_cli::setup::apply_local_preset(
        vault_dir,
        &limnium_cli::setup::LocalPresetOptions {
            home,
            sources,
            rpo_secs,
            webhook,
        },
    )
}

#[allow(clippy::too_many_lines)] // one exhaustive CLI command dispatcher
fn run_direct(vault_dir: &Path, json: bool, identity: Option<&Path>, cmd: Cmd) -> CmdResult {
    if let Some(result) = pit_direct_cmd(vault_dir, &cmd, identity) {
        return result;
    }
    match cmd {
        Cmd::Init {
            recipients,
            per_drop_keys,
        } => init_vault(vault_dir, &recipients, per_drop_keys),
        cmd @ Cmd::Backup { .. } => backup_dispatch(vault_dir, cmd, identity),
        Cmd::Key { action } => key_cmd(vault_dir, action, identity),
        Cmd::Crypto { action } => crypto_cmd(vault_dir, action, identity),
        Cmd::Rewrap => rewrap_cmd(vault_dir, identity),
        Cmd::Snapshots => snapshots_cmd(vault_dir, identity),
        Cmd::Versions {
            path,
            history,
            source,
            tag,
        } => versions_cmd(
            vault_dir,
            &path,
            history,
            source.as_deref(),
            tag.as_deref(),
            identity,
        ),
        Cmd::Find { .. } => Err(limnium_core::VaultError::Corrupt(
            "internal: find is dispatched directly from main".to_string(),
        )),
        Cmd::Index { action } => index_cmd(vault_dir, identity, action),
        Cmd::Classify { action } => classify_cmd(vault_dir, identity, action),
        Cmd::Status => status_cmd(vault_dir, identity),

        Cmd::Cancel => cancel_cmd(),
        Cmd::Restore {
            seq,
            manifest,
            path,
            to,
            overwrite,
            from,
            token,
            max_retrieval_tier,
            fidelity,
            export,
            initramfs_to,
            busybox,
            tls,
        } => restore_cmd(
            vault_dir,
            json,
            &RestoreCliArgs {
                seq,
                manifest,
                path,
                to,
                overwrite,
                from,
                token,
                max_retrieval_tier,
                fidelity,
                export,
                initramfs_to,
                busybox,
                identity: identity.map(Path::to_path_buf),
                tls: tls.to_options(),
            },
        ),
        Cmd::Ls { .. } | Cmd::Cat { .. } | Cmd::Diff { .. } | Cmd::Sync { .. } => {
            cat_not_dispatched()
        }
        Cmd::Serve { .. } => serve_handled_before_dispatch(),
        Cmd::Mount { .. } => Err(limnium_core::VaultError::Corrupt(
            "mount is handled before dispatch".to_string(),
        )),
        Cmd::Agent {
            action,
            source,
            token,
            tag,
            staging,
            interval,
            upload_bps,
            download_bps,
            burst_bytes,
            pause_windows,
            tls,
        } => {
            if let Some(action) = action {
                agent_governance_cmd(vault_dir, action)
            } else {
                let source = source.ok_or_else(|| {
                    limnium_core::VaultError::InvalidInput(
                        "agent push mode requires --source <DIR>, or use an `agent` subcommand \
                         (inventory, guard, diff, rewind, status, audit)"
                            .to_string(),
                    )
                })?;
                agent_cmd(
                    vault_dir,
                    json,
                    &AgentCliArgs {
                        source,
                        token,
                        tag,
                        staging,
                        interval,
                        limits: limnium_cli::serve::merge_limit_flags(
                            &limnium_core::RateLimitConfig::default(),
                            upload_bps,
                            download_bps,
                            burst_bytes,
                            &pause_windows,
                        )?,
                        tls: tls.to_options(),
                    },
                )
            }
        }
        Cmd::Prune { policy, dry_run } => {
            prune_cmd(vault_dir, policy.into_policy(), dry_run, identity)
        }
        Cmd::Gc { execute } => gc_cmd(vault_dir, execute),
        Cmd::Cache { action } => cache_cmd(vault_dir, action),
        Cmd::Compact { dry_run } => compact_cmd(vault_dir, dry_run, identity),
        Cmd::Placement { args } => placement_cmd(vault_dir, &args),
        Cmd::Retention {
            policy,
            show,
            clear,
            path,
            clear_paths,
        } => retention_cmd(vault_dir, policy, show, clear, path, clear_paths),
        Cmd::Tier { action } => tier_cmd(vault_dir, action, identity),
        Cmd::WarmBack {
            all,
            slabs,
            execute,
            dry_run,
            keep_remote_copy,
        } => warm_back_cmd(
            vault_dir,
            all,
            slabs,
            execute,
            dry_run,
            keep_remote_copy,
            identity,
        ),
        Cmd::Export { action } => export_cmd(vault_dir, json, identity, &action),
        command @ Cmd::Verify { .. } => verify_cmd_args(vault_dir, &command, identity),
        Cmd::Providers(args) => providers_cmd(&args),
        Cmd::Provider { action } => provider_cmd(vault_dir, action, json),
        Cmd::Source { action } => source_cmd(vault_dir, action),
        Cmd::Workload { action } => workload_cmd(vault_dir, action),
        Cmd::Db { action } => db_cmd(vault_dir, action, identity),
        Cmd::Costs => costs_cmd(vault_dir, identity),
        Cmd::Consolidate { action } => consolidate_cmd(vault_dir, action, identity),
        Cmd::Copy {
            from_vault,
            to,
            snapshot,
            dry_run,
            signing_key,
        } => copy_cmd(&from_vault, &to, &snapshot, dry_run, signing_key.as_deref()),
        Cmd::Space { action } => space_cmd(vault_dir, action, identity),
        Cmd::Reclaim { action } => reclaim_cmd(vault_dir, action, identity),
        Cmd::Duplicates { action } => duplicates_cmd(vault_dir, action, identity),
        Cmd::Ai { action } => ai_cmd(vault_dir, identity, json, action),
        Cmd::Parity { action } => parity_cmd(vault_dir, action),
        Cmd::Repair => repair_cmd(vault_dir, identity),
        Cmd::Redundancy { action } => redundancy_cmd(vault_dir, &action, identity),
        Cmd::Audit { args } => audit_cmd(vault_dir, &args),
        cmd @ Cmd::Drill { .. } => drill_cmd_args(vault_dir, identity, &cmd),
        cmd @ Cmd::Diagnostics { .. } => diagnostics_cmd_args(vault_dir, identity, &cmd),
        cmd @ Cmd::Notify { .. } => notify_cmd(vault_dir, &cmd),
        Cmd::Alerts { action } => alerts_cmd(vault_dir, &action),
        Cmd::Import { action } => import_cmd(vault_dir, identity, json, action),
        Cmd::Schedule {
            source,
            remove_source,
            rpo,
            signing_key,
            cloud_sync_providers,
            clear_cloud_sync,
            cloud_sync_max_objects,
            cloud_sync_bytes_per_second,
            cloud_sync_no_resume,
            cloud_sync_allow_archive,
            upload_bps,
            download_bps,
            burst_bytes,
            pause_windows,
            continuous,
            duplicates_monitor,
            duplicates_paths,
            duplicates_min_size,
            duplicates_max_files,
            apfs_snapshot,
            no_apfs_snapshot,
            pause,
            resume,
            pause_for,
            list,
            exclude,
            exclude_file,
            exclude_min_size,
            exclude_max_size,
            exclude_source,
            clear_exclusions,
            hook_pre,
            hook_post,
            hook_post_on_failure,
            hook_timeout,
            on_pre_failure,
            clear_hooks,
            hook_source,
            export_to,
            export_rotate,
            export_verify,
            export_every,
            clear_export,
        } => {
            let hooks = hook_flags_update(&HookFlags {
                pre: &hook_pre,
                post: &hook_post,
                post_on_failure: &hook_post_on_failure,
                timeout_secs: hook_timeout,
                on_pre_failure: on_pre_failure.as_deref(),
                clear: clear_hooks,
                hook_source: hook_source.as_deref(),
                source: source.as_deref(),
            })
            .map_err(limnium_core::VaultError::Corrupt)?;
            let export = export_schedule_patch(
                export_to,
                export_rotate,
                export_verify.as_deref(),
                export_every.as_deref(),
                clear_export,
            )
            .map_err(limnium_core::VaultError::Corrupt)?;
            let limits = if upload_bps.is_some()
                || download_bps.is_some()
                || burst_bytes.is_some()
                || !pause_windows.is_empty()
            {
                Some(limnium_cli::serve::merge_limit_flags(
                    &limnium_core::RateLimitConfig::default(),
                    upload_bps,
                    download_bps,
                    burst_bytes,
                    &pause_windows,
                )?)
            } else {
                None
            };
            let continuous = continuous
                .as_deref()
                .map(config::parse_continuous)
                .transpose()?;
            let monitor = duplicates_monitor_patch_from_args(
                duplicates_monitor.as_deref(),
                &duplicates_paths,
                duplicates_min_size.as_deref(),
                duplicates_max_files,
            )?;
            let apfs = match (apfs_snapshot, no_apfs_snapshot) {
                (true, true) => {
                    return Err(limnium_core::VaultError::Corrupt(
                        "--apfs-snapshot and --no-apfs-snapshot are mutually exclusive".to_string(),
                    ));
                }
                (true, false) => Some(true),
                (false, true) => Some(false),
                (false, false) => None,
            };
            let pause_until_ms = pause_for
                .as_deref()
                .map(|text| {
                    parse_pause_for_ms(text).ok_or_else(|| {
                        limnium_core::VaultError::Corrupt(format!(
                            "invalid --pause-for `{text}` (use e.g. 30m, 2h, 1d)"
                        ))
                    })
                })
                .transpose()?
                .map(|ms| limnium_core::now_ms().saturating_add(ms));
            let paused = match (pause || pause_for.is_some(), resume) {
                (true, true) => {
                    return Err(limnium_core::VaultError::Corrupt(
                        "--pause and --resume are mutually exclusive".to_string(),
                    ));
                }
                (true, false) => Some(true),
                (false, true) => Some(false),
                (false, false) => None,
            };
            let exclusion_rules = parse_exclusion_flags(
                &exclude,
                exclude_file.as_deref(),
                exclude_min_size.as_deref(),
                exclude_max_size.as_deref(),
                clear_exclusions,
            )?;
            if exclude_source.is_some() && exclusion_rules.is_none() {
                return Err(limnium_core::VaultError::Corrupt(
                    "--exclude-source requires --exclude/--exclude-file/--exclude-min-size/--exclude-max-size/--clear-exclusions".to_string(),
                ));
            }
            schedule(
                vault_dir,
                source.as_deref(),
                remove_source.as_deref(),
                rpo.as_deref(),
                signing_key.as_deref(),
                identity,
                list,
                limits,
                continuous,
                monitor,
                apfs,
                paused,
                pause_until_ms,
                &ScheduleCloudArgs {
                    providers: cloud_sync_providers,
                    clear: clear_cloud_sync,
                    max_objects: cloud_sync_max_objects,
                    bytes_per_second: cloud_sync_bytes_per_second,
                    no_resume: cloud_sync_no_resume,
                    allow_archive: cloud_sync_allow_archive,
                },
                exclusion_rules.as_ref(),
                exclude_source.as_deref(),
                hooks.as_ref(),
                export,
            )
        }
        Cmd::Daemon { action } => daemon_service(vault_dir, action),
        Cmd::Policy { action } => policy_cmd(vault_dir, identity, &action),
        Cmd::Anomalies(args) => anomalies_cmd(vault_dir, identity, &args),
        Cmd::Hold { action } => hold_cmd(vault_dir, identity, action.as_ref()),
        Cmd::Worm { action } => worm_cmd(vault_dir, identity, &action),
        Cmd::Cleanroom { action } => match &action {
            CleanroomAction::Run {
                seq,
                profile,
                target,
                network,
                host,
                scratch_dir,
                container_image,
                keep_scratch,
                no_drill,
                verify_paths,
                max_restore_bytes,
                seed,
                drift_sample,
                rpo_target,
                rto_target,
                dry_run,
                from_airgap,
                attest,
                signing_key,
                out,
                markdown,
            } => cleanroom_run_cmd(
                vault_dir,
                identity,
                *seq,
                profile.as_deref(),
                target.as_deref(),
                network.as_deref(),
                host.as_deref(),
                scratch_dir.as_deref(),
                container_image.as_deref(),
                *keep_scratch,
                *no_drill,
                verify_paths,
                *max_restore_bytes,
                *seed,
                *drift_sample,
                rpo_target.as_deref(),
                rto_target.as_deref(),
                *dry_run,
                from_airgap.as_deref(),
                *attest,
                signing_key.as_deref(),
                out.as_deref(),
                markdown.as_deref(),
            ),
        },
        Cmd::Canary { action } => canary_cmd(vault_dir, identity, &action),
        Cmd::Quarantine { action } => quarantine_cmd(vault_dir, &action),
        Cmd::Immutable { action } => immutable_cmd(vault_dir, identity, &action),
        Cmd::Identity { action } => identity_cmd(vault_dir, identity, &action),
        Cmd::Config { action } => config_cmd(vault_dir, identity, &action),
        Cmd::Anchor { action } => anchor_cmd(vault_dir, &action, identity),
        Cmd::Prove {
            seq,
            path,
            predicate,
            content_hash,
            out,
        } => prove_cmd(
            vault_dir,
            seq,
            &path,
            &predicate,
            content_hash.as_deref(),
            out.as_deref(),
        ),
        Cmd::ProveVerify { file, root } => prove_verify_cmd(vault_dir, &file, root.as_deref()),
        Cmd::StorageAnchor {
            seq,
            calendar,
            out,
            ots_out,
        } => storage_anchor_cmd(
            vault_dir,
            seq,
            calendar.as_deref(),
            out.as_deref(),
            ots_out.as_deref(),
        ),
        Cmd::StorageAnchorVerify {
            file,
            root,
            header,
            header_file,
        } => storage_anchor_verify_cmd(
            &file,
            root.as_deref(),
            header.as_deref(),
            header_file.as_deref(),
        ),
        Cmd::Por { action } => por_cmd(vault_dir, &action, identity),
        Cmd::Erase {
            drops,
            dry_run,
            confirm,
        } => erase_cmd(vault_dir, &drops, dry_run, confirm.as_deref(), identity),
        Cmd::VerifyErasure => verify_erasure_cmd(vault_dir),
        Cmd::Compliance { action } => compliance_cmd(vault_dir, &action),
        Cmd::Custody { action } => custody_cmd(vault_dir, identity, &action),
        Cmd::Legacy { action } => legacy_cmd(vault_dir, identity, &action),
        Cmd::Residency { action } => residency_cmd(vault_dir, &action),
        Cmd::Dsr { action } => dsr_cmd(vault_dir, identity, &action),
        Cmd::Device { action } => device_cmd(vault_dir, identity, &action),
        Cmd::Disk { action } => disk_cmd(vault_dir, identity, &action),
        Cmd::Photos { action } => photos_cmd(vault_dir, identity, &action),
        Cmd::Recovery { action } => recovery_cmd(vault_dir, action),
        Cmd::Target { action } => target_cmd(vault_dir, action),
        Cmd::Secret { action } => secret_cmd(action),
        Cmd::Admin { action } => limnium_cli::admin::run(vault_dir, &action),
        Cmd::Authz { action } => limnium_cli::admin::run_authz(vault_dir, &action),
        Cmd::Companion { action } => limnium_cli::ecosystem::run_companion(vault_dir, &action),
        Cmd::Plugin { action } => limnium_cli::ecosystem::run_plugin(&action),
        Cmd::Setup {
            local: _,
            sources,
            home,
            rpo,
            webhook,
        } => setup_cmd(
            vault_dir,
            &sources,
            home.as_deref(),
            rpo.as_deref(),
            webhook.as_deref(),
        ),
        // Handled in `run_cli` before any vault/daemon dispatch.
        Cmd::Mcp { .. } => Err(limnium_core::VaultError::InvalidInput(
            "mcp is handled before vault dispatch".to_string(),
        )),
        Cmd::Completions { .. } | Cmd::Man { .. } => Err(limnium_core::VaultError::InvalidInput(
            "completions and man are handled before vault dispatch".to_string(),
        )),
    }
}

/// Map a CLI command onto its daemon IPC request; `Err` carries the
/// user-facing error line (`error: ...`) exactly as printed.
#[allow(clippy::too_many_lines)]
fn daemon_request(cmd: &Cmd) -> Result<Request, String> {
    match cmd {
        Cmd::Status => Ok(Request::Status),
        Cmd::Costs => Ok(Request::Costs),
        Cmd::Backup {
            exclude,
            exclude_file,
            exclude_min_size,
            exclude_max_size,
            ..
        } => {
            let exclusions = parse_exclusion_flags(
                exclude,
                exclude_file.as_deref(),
                exclude_min_size.as_deref(),
                exclude_max_size.as_deref(),
                false,
            )
            .map_err(|error| error_line(&error.to_string()))?;
            Ok(Request::Backup { exclusions })
        }
        Cmd::Cancel => Ok(Request::CancelBackup),
        Cmd::Snapshots => Ok(Request::Snapshots),
        Cmd::Versions {
            path,
            history,
            source,
            tag,
        } => {
            if *history {
                Ok(Request::PathHistory {
                    path: path.clone(),
                    source: source.clone(),
                    tag: tag.clone(),
                })
            } else if source.is_some() || tag.is_some() {
                Err(error_line(&error_text(
                    i18n_keys::CLI_ERROR_SOURCE_TAG_HISTORY,
                )))
            } else {
                Ok(Request::FileVersions { path: path.clone() })
            }
        }
        Cmd::Find { .. } => find_query(cmd)
            .map(|query| Request::Search {
                query: Box::new(query),
            })
            .map_err(|error| error_line(&error.to_string())),
        Cmd::Index { action } => index_daemon_request(action),
        Cmd::Classify { action } => classify_daemon_request(action),
        Cmd::Verify {
            seq: None,
            sample,
            seed,
            frames,
            scrub,
            percent,
            max_retrieval_gb,
            dry_run,
            repair,
            deep,
            ..
        } => Ok(Request::Verify {
            sample: *sample,
            seed: *seed,
            frames: *frames,
            scrub: scrub.map(|s| s.mode().as_str().to_string()).or_else(|| {
                if *deep {
                    Some(
                        if sample.is_some() || percent.is_some() {
                            "sample"
                        } else {
                            "full"
                        }
                        .to_string(),
                    )
                } else {
                    None
                }
            }),
            percent: *percent,
            max_retrieval_gb: *max_retrieval_gb,
            dry_run: *dry_run,
            repair: *repair,
        }),
        Cmd::Drill {
            seq,
            seed,
            sample,
            scratch_dir,
            keep_scratch,
            rpo_target,
            rto_target,
            ..
        } => {
            if scratch_dir.is_some() || *keep_scratch {
                return Err(error_text(i18n_keys::CLI_ERROR_SCRATCH_DAEMON));
            }
            Ok(Request::Drill {
                seq: *seq,
                seed: *seed,
                sample: *sample,
                rpo_target_ms: parse_target_ms("rpo-target", rpo_target.as_deref())
                    .map_err(|e| error_line(&e.to_string()))?,
                rto_target_ms: parse_target_ms("rto-target", rto_target.as_deref())
                    .map_err(|e| error_line(&e.to_string()))?,
            })
        }
        Cmd::Restore { .. } | Cmd::Ls { .. } | Cmd::Diff { .. } | Cmd::Sync { .. } => {
            pit_daemon_request(cmd).map_err(|message| error_line(&message))
        }
        Cmd::Schedule {
            source,
            remove_source,
            rpo,
            signing_key,
            cloud_sync_providers,
            clear_cloud_sync,
            cloud_sync_max_objects,
            cloud_sync_bytes_per_second,
            cloud_sync_no_resume,
            cloud_sync_allow_archive,
            upload_bps,
            download_bps,
            burst_bytes,
            pause_windows,
            continuous,
            duplicates_monitor,
            duplicates_paths,
            duplicates_min_size,
            duplicates_max_files,
            apfs_snapshot,
            no_apfs_snapshot,
            pause,
            resume,
            pause_for,
            exclude,
            exclude_file,
            exclude_min_size,
            exclude_max_size,
            exclude_source,
            clear_exclusions,
            hook_pre,
            hook_post,
            hook_post_on_failure,
            hook_timeout,
            on_pre_failure,
            clear_hooks,
            hook_source,
            export_to,
            export_rotate,
            export_verify,
            export_every,
            clear_export,
            ..
        } => {
            let exclusion_rules = parse_exclusion_flags(
                exclude,
                exclude_file.as_deref(),
                exclude_min_size.as_deref(),
                exclude_max_size.as_deref(),
                *clear_exclusions,
            )
            .map_err(|error| error_line(&error.to_string()))?;
            let hooks = hook_flags_update(&HookFlags {
                pre: hook_pre,
                post: hook_post,
                post_on_failure: hook_post_on_failure,
                timeout_secs: *hook_timeout,
                on_pre_failure: on_pre_failure.as_deref(),
                clear: *clear_hooks,
                hook_source: hook_source.as_deref(),
                source: source.as_deref(),
            })
            .map_err(|message| error_line(&message))?;
            if exclude_source.is_some() && exclusion_rules.is_none() {
                return Err(error_line(
                    "--exclude-source requires --exclude/--exclude-file/--exclude-min-size/--exclude-max-size/--clear-exclusions",
                ));
            }
            let exclusion_update = exclusion_rules.map(|rules| limnium_cli::ipc::ExclusionUpdate {
                source: exclude_source
                    .as_ref()
                    .map(|path| path.to_string_lossy().to_string()),
                exclusions: rules,
            });
            let export = export_schedule_patch(
                export_to.clone(),
                *export_rotate,
                export_verify.as_deref(),
                export_every.as_deref(),
                *clear_export,
            )
            .map_err(|message| error_line(&message))?;
            let apfs = match (apfs_snapshot, no_apfs_snapshot) {
                (true, true) => {
                    return Err(
                        "error: --apfs-snapshot and --no-apfs-snapshot are mutually exclusive"
                            .to_string(),
                    );
                }
                (true, false) => Some(true),
                (false, true) => Some(false),
                (false, false) => None,
            };
            let limits = if upload_bps.is_some()
                || download_bps.is_some()
                || burst_bytes.is_some()
                || !pause_windows.is_empty()
            {
                Some(
                    limnium_cli::serve::merge_limit_flags(
                        &limnium_core::RateLimitConfig::default(),
                        *upload_bps,
                        *download_bps,
                        *burst_bytes,
                        pause_windows,
                    )
                    .map_err(|e| error_line(&e.to_string()))?,
                )
            } else {
                None
            };
            let continuous = continuous
                .as_deref()
                .map(config::parse_continuous)
                .transpose()
                .map_err(|e| error_line(&e.to_string()))?;
            let duplicates_monitor = duplicates_monitor_patch_from_args(
                duplicates_monitor.as_deref(),
                duplicates_paths,
                duplicates_min_size.as_deref(),
                *duplicates_max_files,
            )
            .map_err(|e| error_line(&e.to_string()))?;
            let cloud_touched = !cloud_sync_providers.is_empty()
                || *clear_cloud_sync
                || cloud_sync_max_objects.is_some()
                || cloud_sync_bytes_per_second.is_some()
                || *cloud_sync_no_resume
                || *cloud_sync_allow_archive;
            let pause_until_ms = pause_for
                .as_deref()
                .map(|text| {
                    parse_pause_for_ms(text).ok_or_else(|| {
                        error_line(&format!(
                            "invalid --pause-for `{text}` (use e.g. 30m, 2h, 1d)"
                        ))
                    })
                })
                .transpose()?
                .map(|ms| limnium_core::now_ms().saturating_add(ms));
            let paused = match (*pause || pause_for.is_some(), *resume) {
                (true, true) => {
                    return Err(error_line("--pause and --resume are mutually exclusive"));
                }
                (true, false) => Some(true),
                (false, true) => Some(false),
                (false, false) => None,
            };
            if let Some(paused) = paused {
                if source.is_some()
                    || remove_source.is_some()
                    || rpo.is_some()
                    || signing_key.is_some()
                    || limits.is_some()
                    || continuous.is_some()
                    || duplicates_monitor.is_some()
                    || apfs.is_some()
                    || exclusion_update.is_some()
                    || hooks.is_some()
                    || export.is_some()
                    || cloud_touched
                {
                    return Err(error_line(
                        "--pause/--resume cannot be combined with other schedule options over daemon IPC",
                    ));
                }
                return Ok(Request::PauseSchedule {
                    paused,
                    until_ms: if paused { pause_until_ms } else { None },
                });
            }
            if cloud_touched {
                if source.is_some()
                    || remove_source.is_some()
                    || rpo.is_some()
                    || signing_key.is_some()
                    || limits.is_some()
                    || continuous.is_some()
                    || duplicates_monitor.is_some()
                    || apfs.is_some()
                    || exclusion_update.is_some()
                    || hooks.is_some()
                    || export.is_some()
                {
                    return Err(
                        "error: cloud sync schedule options cannot be combined with                          --source/--remove-source/--rpo/--signing-key/rate-limit/--duplicates-monitor/--apfs-snapshot/--exclude flags over daemon IPC"
                            .to_string(),
                    );
                }
                return Ok(Request::CloudSyncSchedule {
                    enabled: !clear_cloud_sync,
                    providers: cloud_sync_providers.clone(),
                    max_objects_per_run: *cloud_sync_max_objects,
                    bytes_per_second: *cloud_sync_bytes_per_second,
                    resume: Some(!cloud_sync_no_resume),
                    allow_archive: Some(*cloud_sync_allow_archive),
                });
            }
            schedule_daemon_request(
                source.as_deref(),
                remove_source.as_deref(),
                rpo.as_deref(),
                signing_key.as_deref(),
                limits,
                continuous,
                duplicates_monitor,
                apfs,
                exclusion_update,
                hooks.as_ref(),
                export,
            )
            .map_err(|message| error_line(&message))
        }
        Cmd::Consolidate {
            action: ConsolidateAction::Analyze { seqs, min_jaccard },
        } => Ok(Request::Analyze {
            seqs: seqs.clone(),
            min_jaccard: *min_jaccard,
        }),
        Cmd::Consolidate {
            action: ConsolidateAction::Merge {
                seqs, policy, to, ..
            },
        } => {
            if !seqs.is_empty() {
                return Err(error_text(i18n_keys::CLI_ERROR_MERGE_SEQ_DAEMON));
            }
            Ok(Request::ConsolidateMerge {
                policy: policy.clone(),
                to: to.to_string_lossy().to_string(),
            })
        }
        Cmd::Space { action } => match action {
            SpaceAction::Scan {
                path,
                summary_depth,
                top,
                max_depth,
                max_entries,
                json_out: _,
            } => Ok(Request::SpaceScan {
                path: path.to_string_lossy().to_string(),
                summary_depth: *summary_depth,
                top: *top,
                max_depth: *max_depth,
                max_entries: *max_entries,
            }),
            SpaceAction::History { source, limit } => Ok(Request::SpaceHistory {
                source: source.clone(),
                limit: *limit,
            }),
            SpaceAction::Diff {
                from,
                to,
                path,
                top,
            } => Ok(Request::SpaceDiff {
                from: *from,
                to: *to,
                path: path.clone(),
                top: *top,
            }),
            SpaceAction::Snapshot {
                seq,
                summary_depth,
                top,
            } => Ok(Request::SpaceSnapshot {
                seq: *seq,
                summary_depth: *summary_depth,
                top: *top,
            }),
            SpaceAction::Overview { .. } => {
                Err(error_text(i18n_keys::CLI_ERROR_SPACE_OVERVIEW_DAEMON))
            }
            SpaceAction::Libraries { home } => Ok(Request::SpaceLibraries {
                home: home.as_ref().map(|path| path.to_string_lossy().to_string()),
            }),
            SpaceAction::Junk {
                paths,
                min_age_days,
                large_bytes,
                max_entries,
                max_depth,
                categories,
                no_hidden,
                plan_out,
                backup,
                tag,
                now_ms,
            } => {
                if paths.is_empty() {
                    return Err(error_line("space junk requires at least one --path"));
                }
                if *backup && plan_out.is_none() {
                    return Err(error_line("--backup requires --plan-out"));
                }
                if plan_out.is_some() && paths.len() != 1 {
                    return Err(error_line(
                        "space junk --plan-out requires exactly one --path",
                    ));
                }
                let large_file_bytes = match large_bytes.as_deref() {
                    Some(text) => limnium_core::parse_size(text)
                        .map_err(|error| error_line(&format!("--large-bytes: {error}")))?,
                    None => limnium_core::junk::DEFAULT_LARGE_FILE_BYTES,
                };
                let categories = parse_junk_categories(categories)
                    .map_err(|error| error_line(&error.to_string()))?;
                Ok(Request::SpaceJunk {
                    paths: paths
                        .iter()
                        .map(|path| path.to_string_lossy().to_string())
                        .collect(),
                    min_age_days: *min_age_days,
                    large_file_bytes,
                    max_entries: *max_entries,
                    max_depth: *max_depth,
                    categories,
                    include_hidden: !*no_hidden,
                    now_ms: *now_ms,
                    plan: plan_out.is_some(),
                    backup: *backup,
                    tag: Some(tag.clone()),
                })
            }
        },
        Cmd::Duplicates {
            action: DuplicatesAction::Scan { args },
        } => {
            let min_file_size = match args.min_size.as_deref() {
                Some(text) => limnium_core::parse_size(text)
                    .map_err(|error| error_line(&format!("--min-size: {error}")))?,
                None => 0,
            };
            let max_file_size = match args.max_size.as_deref() {
                Some(text) => Some(
                    limnium_core::parse_size(text)
                        .map_err(|error| error_line(&format!("--max-size: {error}")))?,
                ),
                None => None,
            };
            Ok(Request::DuplicatesScan {
                paths: args
                    .paths
                    .iter()
                    .map(|path| path.to_string_lossy().to_string())
                    .collect(),
                from_snapshots: args.from_snapshots,
                include_snapshots: args.include_snapshots,
                seqs: args.seqs.clone(),
                min_jaccard: args.min_jaccard,
                chunk_kb: args.chunk_kb,
                min_file_size,
                max_file_size,
                extensions: args.extensions.clone(),
                perceptual: !args.no_perceptual,
                perceptual_max_distance: args.perceptual_distance,
                max_files: args.max_files,
                only_exact: args.only_exact,
                top_clusters: args.top_clusters,
            })
        }
        Cmd::Duplicates {
            action:
                DuplicatesAction::Cleanup {
                    scan,
                    policy,
                    backup,
                    tag,
                    out: _,
                    dry_run,
                },
        } => {
            if scan.from_snapshots || scan.include_snapshots || !scan.seqs.is_empty() {
                return Err(error_line(
                    "duplicates cleanup scans live --path directories only; snapshot flags are not supported",
                ));
            }
            if scan.paths.len() != 1 {
                return Err(error_line("duplicates cleanup requires exactly one --path"));
            }
            let policy =
                limnium_core::duplicates::DuplicatePolicy::parse(policy).ok_or_else(|| {
                    error_line(&format!(
                        "unknown duplicate policy `{policy}` (newest-wins | largest-wins | keep-all | decide-later)"
                    ))
                })?;
            let min_file_size = match scan.min_size.as_deref() {
                Some(text) => limnium_core::parse_size(text)
                    .map_err(|error| error_line(&format!("--min-size: {error}")))?,
                None => 0,
            };
            let max_file_size = match scan.max_size.as_deref() {
                Some(text) => Some(
                    limnium_core::parse_size(text)
                        .map_err(|error| error_line(&format!("--max-size: {error}")))?,
                ),
                None => None,
            };
            Ok(Request::DuplicatesCleanupPlan {
                paths: scan
                    .paths
                    .iter()
                    .map(|path| path.to_string_lossy().to_string())
                    .collect(),
                policy: Some(policy.as_str().to_string()),
                min_jaccard: scan.min_jaccard,
                chunk_kb: scan.chunk_kb,
                min_file_size,
                max_file_size,
                extensions: scan.extensions.clone(),
                perceptual: !scan.no_perceptual,
                perceptual_max_distance: scan.perceptual_distance,
                max_files: scan.max_files,
                backup: *backup,
                tag: Some(tag.clone()),
                dry_run: *dry_run,
            })
        }
        Cmd::Duplicates {
            action: DuplicatesAction::Monitor { force, now_ms },
        } => Ok(Request::DuplicatesMonitorRun {
            force: *force,
            now_ms: *now_ms,
        }),
        Cmd::Reclaim { action } => match action {
            ReclaimAction::Simulate {
                policy,
                hot_days,
                warm_days,
                source,
                candidates,
                candidates_file,
                free,
                capacity,
                growth_window,
                now_ms,
                dry_run: _,
            } => {
                let tier_policy = match (*hot_days, *warm_days) {
                    (None, None) => None,
                    (Some(hot_days), Some(warm_days)) => Some(limnium_core::TierPolicy {
                        hot_days,
                        warm_days,
                    }),
                    _ => {
                        return Err(error_line(
                            "--hot-days and --warm-days must be given together",
                        ));
                    }
                };
                let candidates = read_candidate_list(candidates_file.as_deref(), candidates, None)
                    .map_err(|error| error_line(&error.to_string()))?;
                let free_bytes = free
                    .as_deref()
                    .map(|text| parse_size_option(text, "--free"))
                    .transpose()
                    .map_err(|error| error_line(&error.to_string()))?;
                let capacity_bytes = capacity
                    .as_deref()
                    .map(|text| parse_size_option(text, "--capacity"))
                    .transpose()
                    .map_err(|error| error_line(&error.to_string()))?;
                Ok(Request::SpaceReclaim {
                    retention: policy.clone().into_policy(),
                    source: source
                        .as_ref()
                        .map(|path| path.to_string_lossy().to_string()),
                    candidates,
                    tier_policy,
                    free_bytes,
                    capacity_bytes,
                    growth_window: *growth_window,
                    now_ms: *now_ms,
                })
            }
            ReclaimAction::Cleanup {
                source,
                candidates,
                candidates_file,
                reason,
                backup,
                tag,
                out: _,
                dry_run,
            } => {
                let candidates =
                    read_candidate_list(candidates_file.as_deref(), candidates, reason.as_deref())
                        .map_err(|error| error_line(&error.to_string()))?;
                Ok(Request::SpaceCleanupPlan {
                    source: source.to_string_lossy().to_string(),
                    candidates,
                    reason: reason.clone(),
                    selector: None,
                    backup: *backup,
                    tag: Some(tag.clone()),
                    dry_run: *dry_run,
                })
            }
            ReclaimAction::Execute {
                plan,
                confirm,
                trash_dir,
                dry_run,
            } => {
                let plan =
                    load_cleanup_plan(plan).map_err(|error| error_line(&error.to_string()))?;
                Ok(Request::SpaceCleanupExecute {
                    plan,
                    confirm: confirm.clone(),
                    trash_dir: trash_dir
                        .as_ref()
                        .map(|path| path.to_string_lossy().to_string()),
                    dry_run: *dry_run,
                })
            }
            ReclaimAction::Undo {
                plan,
                to,
                path,
                overwrite,
            } => {
                let plan =
                    load_cleanup_plan(plan).map_err(|error| error_line(&error.to_string()))?;
                Ok(Request::SpaceCleanupUndo {
                    plan,
                    to: to.to_string_lossy().to_string(),
                    path: path.clone(),
                    overwrite: *overwrite,
                })
            }
        },
        Cmd::Notify {
            list: _,
            webhook,
            events,
            remove_webhook,
            clear,
            test,
            event,
            format,
        } => notify_daemon_request(
            webhook.as_deref(),
            events.as_deref(),
            format.as_deref(),
            remove_webhook.as_deref(),
            *clear,
            *test,
            event.as_deref(),
        )
        .map_err(|message| error_line(&message)),
        Cmd::Provider { action } => provider_daemon_request(action),
        Cmd::Copy {
            from_vault,
            to,
            snapshot,
            dry_run,
            signing_key,
        } => Ok(Request::Copy {
            from_vault: from_vault.to_string_lossy().to_string(),
            to: to.to_string_lossy().to_string(),
            snapshots: snapshot.clone(),
            dry_run: *dry_run,
            signing_key: signing_key
                .as_ref()
                .map(|path| path.to_string_lossy().to_string()),
        }),
        Cmd::Policy { action } => policy_daemon_request(action),
        Cmd::Ai { action } => ai_daemon_request(action),
        Cmd::Hold { action } => {
            hold_daemon_request(action.as_ref()).map_err(|message| error_line(&message))
        }
        Cmd::Export {
            action: ExportAction::Run { to, rotate, verify },
        } => {
            limnium_core::airgap::ExportVerify::parse(verify).ok_or_else(|| {
                error_line(&format!(
                    "invalid --verify `{verify}` (use sample, full, or none)"
                ))
            })?;
            Ok(Request::ExportRun {
                to: Some(to.to_string_lossy().to_string()),
                rotate: *rotate,
                verify: Some(verify.clone()),
            })
        }
        Cmd::Worm { .. } => Err(error_text(i18n_keys::CLI_ERROR_WORM_DAEMON)),
        Cmd::Recovery {
            action:
                RecoveryAction::Media {
                    image,
                    device,
                    kit_to,
                    confirm,
                    no_verify,
                    bin_dir,
                },
        } => {
            let image = image.to_string_lossy().to_string();
            let device = device.to_string_lossy().to_string();
            let kit_to = kit_to.as_ref().map(|dir| dir.to_string_lossy().to_string());
            match confirm {
                None => Ok(Request::RecoveryMediaPlan {
                    image,
                    device,
                    kit_to,
                }),
                Some(confirm) => Ok(Request::RecoveryMediaWrite {
                    image,
                    device,
                    kit_to,
                    confirm: confirm.clone(),
                    verify: !no_verify,
                    bin_dir: bin_dir
                        .as_ref()
                        .map(|dir| dir.to_string_lossy().to_string()),
                }),
            }
        }
        _ => Err(error_text(i18n_keys::CLI_ERROR_NO_DAEMON_ENDPOINT)),
    }
}

/// Map `limnium --daemon index ...` onto the daemon IPC index requests
/// (#255, #212).
fn index_daemon_request(action: &IndexAction) -> Result<Request, String> {
    match action {
        IndexAction::Build => Ok(Request::IndexBuild),
        IndexAction::Status => Ok(Request::IndexStatus),
        IndexAction::Clear => Ok(Request::IndexClear),
        IndexAction::Extract {
            source,
            ocr,
            pdf,
            include_secrets,
            max_file_bytes,
            budget,
            rebuild,
        } => {
            let options = extract_options(
                source,
                *ocr,
                *pdf,
                *include_secrets,
                max_file_bytes.as_deref(),
                budget.as_deref(),
                *rebuild,
            )
            .map_err(|error| error_line(&error.to_string()))?;
            Ok(Request::IndexExtract { options })
        }
        IndexAction::Semantic { action } => semantic_daemon_request(action),
    }
}

/// Map `limnium classify ...` onto daemon IPC requests (#299).
fn classify_daemon_request(action: &ClassifyAction) -> Result<Request, String> {
    match action {
        ClassifyAction::Scan {
            source,
            seqs,
            paths,
            max_file_bytes,
            budget,
            rebuild,
            no_search_index,
            now_ms,
            stale_after_days,
        } => {
            let options = classify_scan_options(
                source,
                seqs,
                paths,
                max_file_bytes.as_deref(),
                budget.as_deref(),
                *rebuild,
                *no_search_index,
                *now_ms,
                *stale_after_days,
            )
            .map_err(|error| error_line(&error.to_string()))?;
            Ok(Request::ClassifyScan {
                options: Box::new(options),
            })
        }
        ClassifyAction::Status => Ok(Request::ClassifyStatus),
        ClassifyAction::Report { .. } => Ok(Request::ClassifyReport),
        ClassifyAction::Redact { .. } => Err(error_line(
            "classify redact runs locally and does not use the daemon",
        )),
    }
}

fn semantic_daemon_request(action: &SemanticAction) -> Result<Request, String> {
    match action {
        SemanticAction::Fetch => Ok(Request::SemanticFetch),
        SemanticAction::Status => Ok(Request::SemanticStatus),
        SemanticAction::Clear => Ok(Request::SemanticClear),
        SemanticAction::Build {
            model,
            source,
            include_secrets,
            max_doc_bytes,
            max_tokens,
            budget,
            rebuild,
        } => {
            let options = semantic_build_options(
                source,
                *include_secrets,
                max_doc_bytes.as_deref(),
                *max_tokens,
                budget.as_deref(),
                *rebuild,
            )
            .map_err(|error| error_line(&error.to_string()))?;
            Ok(Request::SemanticBuild {
                options,
                model: semantic_model_source(model.as_deref()),
            })
        }
    }
}

/// Map `limnium --daemon ai ...` onto the daemon IPC AI requests.
/// File-path flags (`--plan`, `--plan-out`, `--review-out`) stay on the
/// CLI side: plans travel as stateless JSON in the request/reply just
/// like the cleanup IPC flow.
#[allow(clippy::too_many_lines)]
fn ai_daemon_request(action: &AiAction) -> Result<Request, String> {
    match action {
        AiAction::Config {
            endpoint,
            model,
            key_env,
            key_file,
            key_ref,
            clear_key,
            max_output_tokens,
            timeout_secs,
            input_cost_per_million,
            output_cost_per_million,
            allow_insecure_http,
            no_allow_insecure_http,
            json_mode,
            no_json_mode,
            max_requests_per_call,
        } => {
            let key_actions = usize::from(key_env.is_some())
                + usize::from(key_file.is_some())
                + usize::from(key_ref.is_some())
                + usize::from(*clear_key);
            if key_actions > 1 {
                return Err(error_line(
                    "pass only one of --key-env, --key-file, --key-ref, or --clear-key",
                ));
            }
            if *json_mode && *no_json_mode {
                return Err(error_line(
                    "--json-mode and --no-json-mode are mutually exclusive",
                ));
            }
            if *allow_insecure_http && *no_allow_insecure_http {
                return Err(error_line(
                    "--allow-insecure-http and --no-allow-insecure-http are mutually exclusive",
                ));
            }
            let has_setter = endpoint.is_some()
                || model.is_some()
                || key_actions > 0
                || max_output_tokens.is_some()
                || timeout_secs.is_some()
                || input_cost_per_million.is_some()
                || output_cost_per_million.is_some()
                || *allow_insecure_http
                || *no_allow_insecure_http
                || *json_mode
                || *no_json_mode
                || max_requests_per_call.is_some();
            if !has_setter {
                return Ok(Request::AiConfigGet);
            }
            let api_key_ref = if let Some(variable) = key_env {
                Some(
                    limnium_core::target::env_token_ref(variable)
                        .map_err(|error| error_line(&error.to_string()))?,
                )
            } else if let Some(file) = key_file {
                Some(
                    limnium_core::target::file_token_ref(file)
                        .map_err(|error| error_line(&error.to_string()))?,
                )
            } else {
                key_ref
                    .as_ref()
                    .map(|reference| reference.trim().to_string())
            };
            let allow_insecure = if *allow_insecure_http {
                Some(true)
            } else if *no_allow_insecure_http {
                Some(false)
            } else {
                None
            };
            let json_mode = if *json_mode {
                Some(true)
            } else if *no_json_mode {
                Some(false)
            } else {
                None
            };
            Ok(Request::AiConfigSet {
                endpoint: endpoint.as_ref().map(|value| value.trim().to_string()),
                model: model.as_ref().map(|value| value.trim().to_string()),
                api_key_ref,
                clear_api_key_ref: *clear_key,
                max_output_tokens: *max_output_tokens,
                timeout_secs: *timeout_secs,
                input_cost_per_million_usd: *input_cost_per_million,
                output_cost_per_million_usd: *output_cost_per_million,
                allow_insecure_http: allow_insecure,
                json_mode,
                max_requests_per_call: *max_requests_per_call,
                temperature: None,
            })
        }
        AiAction::Test { dry_run } => Ok(Request::AiTest { dry_run: *dry_run }),
        AiAction::Ask {
            question,
            dry_run,
            context,
            path,
            stream,
            tools,
            history_file,
        } => {
            let history = match history_file {
                Some(path) => load_ai_history_file(path).map_err(|message| error_line(&message))?,
                None => Vec::new(),
            };
            Ok(Request::AiAsk {
                question: question.join(" "),
                include_vault: *context,
                path: path.as_ref().map(|dir| dir.to_string_lossy().to_string()),
                dry_run: *dry_run,
                history,
                tools: *tools,
                stream: *stream,
            })
        }
        AiAction::Chat { .. } => Err(error_line(
            "ai chat is handled as a sequence of ai-ask requests before daemon request mapping",
        )),
        AiAction::Duplicates {
            paths,
            from_snapshots,
            include_snapshots,
            seqs,
            min_size,
            no_perceptual,
            max_clusters,
            dry_run,
            review_out: _,
        } => {
            let scan_vault = *from_snapshots || *include_snapshots || !seqs.is_empty();
            if *from_snapshots && !*include_snapshots && !paths.is_empty() {
                return Err(error_line(
                    "--from-snapshots scans snapshots instead of live paths; drop --path or add --include-snapshots",
                ));
            }
            if paths.is_empty() && !scan_vault {
                return Err(error_line(
                    "ai duplicates requires at least one --path <dir> or --from-snapshots",
                ));
            }
            let min_file_size = min_size
                .as_deref()
                .map(|text| parse_size_option(text, "--min-size"))
                .transpose()
                .map_err(|error| error_line(&error.to_string()))?
                .unwrap_or(0);
            Ok(Request::AiDuplicates {
                paths: paths
                    .iter()
                    .map(|path| path.to_string_lossy().to_string())
                    .collect(),
                from_snapshots: *from_snapshots,
                include_snapshots: *include_snapshots,
                seqs: seqs.clone(),
                min_jaccard: limnium_core::duplicates::DEFAULT_MIN_JACCARD,
                chunk_kb: None,
                min_file_size,
                max_file_size: None,
                extensions: Vec::new(),
                perceptual: !*no_perceptual,
                perceptual_max_distance: limnium_core::duplicates::DEFAULT_PERCEPTUAL_DISTANCE,
                max_files: None,
                max_clusters: max_clusters
                    .unwrap_or(limnium_core::ai::DEFAULT_DUPLICATE_REVIEW_CLUSTERS),
                max_members_per_cluster: limnium_core::ai::DEFAULT_DUPLICATE_REVIEW_MEMBERS,
                max_prompt_bytes: limnium_core::ai::DEFAULT_DUPLICATE_REVIEW_PROMPT_BYTES,
                dry_run: *dry_run,
            })
        }
        AiAction::Organize { action } => match action {
            OrganizeAction::Plan {
                dir,
                max_files,
                dry_run,
                plan_out: _,
            } => Ok(Request::AiOrganizePlan {
                root: dir.to_string_lossy().to_string(),
                max_files: *max_files,
                dry_run: *dry_run,
            }),
            OrganizeAction::Apply {
                plan: plan_path,
                confirm,
                no_backup,
                tag,
            } => {
                let plan = load_organize_plan(plan_path)
                    .map_err(|error| error_line(&error.to_string()))?;
                Ok(Request::AiOrganizeApply {
                    plan,
                    confirm: Some(confirm.clone()),
                    no_backup: *no_backup,
                    tag: Some(tag.clone()),
                    plan_file: Some(plan_path.display().to_string()),
                })
            }
            OrganizeAction::Undo { plan: plan_path } => {
                let plan = load_organize_plan(plan_path)
                    .map_err(|error| error_line(&error.to_string()))?;
                Ok(Request::AiOrganizeUndo { plan })
            }
        },
    }
}

/// CLI-side output files for `--daemon ai ...` replies: `--review-out`
/// receives the whole review report; `--plan-out` receives the nested
/// `plan` object (live runs only).
enum AiOutFile {
    Review(PathBuf),
    Plan { path: PathBuf, dry_run: bool },
}

fn daemon_ai_out_file(cmd: &Cmd) -> Option<AiOutFile> {
    match cmd {
        Cmd::Ai {
            action:
                AiAction::Duplicates {
                    review_out: Some(out),
                    ..
                },
        } => Some(AiOutFile::Review(out.clone())),
        Cmd::Ai {
            action:
                AiAction::Organize {
                    action:
                        OrganizeAction::Plan {
                            plan_out: Some(out),
                            dry_run,
                            ..
                        },
                },
        } => Some(AiOutFile::Plan {
            path: out.clone(),
            dry_run: *dry_run,
        }),
        _ => None,
    }
}

/// Map `limnium --daemon provider ...` onto the daemon IPC provider
/// requests (#90): add/edit → `ProviderSet`, test, bootstrap, sync.
fn provider_daemon_request(action: &ProviderAction) -> Result<Request, String> {
    match action {
        ProviderAction::Add {
            id,
            dir,
            url,
            latency_ms,
            storage_class,
            allow_archive,
            s3,
            gcs,
            azure,
            webdav,
            oauth,
            sftp,
            smb,
            tls,
        } => {
            let class = storage_class
                .as_deref()
                .map(|text| {
                    limnium_core::cost::StorageClass::parse(text).ok_or_else(|| {
                        format!(
                            "error: unknown storage class `{text}` (hot | warm | cold)"
                        )
                    })
                })
                .transpose()?;
            let transport = build_provider_transport(
                id,
                dir.as_deref(),
                url.as_deref(),
                s3,
                gcs,
                azure,
                webdav,
                oauth,
                sftp,
                smb,
                tls,
            )
            .map_err(|error| format!("error: {error}"))?;
            Ok(Request::ProviderSet {
                endpoint: Box::new(limnium_core::provider_route::ProviderEndpoint {
                    id: id.clone(),
                    transport,
                    latency_ms: latency_ms.unwrap_or(0),
                    storage_class: class,
                }),
                allow_archive: *allow_archive,
            })
        }
        ProviderAction::List => Ok(Request::ProviderList),
        ProviderAction::Remove { id } => Ok(Request::ProviderRemove { id: id.clone() }),
        ProviderAction::Test { id, write_probe } => Ok(Request::ProviderTest {
            id: id.clone(),
            write_probe: *write_probe,
        }),
        ProviderAction::Bootstrap { id, create_bucket } => Ok(Request::ProviderBootstrap {
            id: id.clone(),
            create_bucket: *create_bucket,
        }),
        ProviderAction::Sync {
            providers,
            dry_run,
            no_resume,
            allow_archive,
            max_objects,
            bytes_per_second,
        } => {
            if bytes_per_second.is_some() {
                return Err(
                    "error: --bytes-per-second is not supported over daemon IPC; run without --daemon"
                        .to_string(),
                );
            }
            Ok(Request::CloudSync {
                providers: providers.clone(),
                dry_run: *dry_run,
                resume: Some(!*no_resume),
                allow_archive: *allow_archive,
                max_objects: *max_objects,
            })
        }
        ProviderAction::Place { .. } => Err(
            "error: provider place has no daemon endpoint — run it without --daemon".to_string(),
        ),
        ProviderAction::OAuth { .. } => Err(
            "error: provider oauth runs interactively and has no daemon endpoint — run it \
             without --daemon"
                .to_string(),
        ),
        ProviderAction::Setup { .. } => Err(
            "error: provider setup is not supported over --daemon — run it without --daemon, or use provider add/test/bootstrap/sync with --daemon"
                .to_string(),
        ),
    }
}

/// Map `limnium policy ...` onto the daemon IPC policy requests.
fn policy_daemon_request(action: &PolicyAction) -> Result<Request, String> {
    let parse_size = |text: &str| -> Result<u64, String> {
        limnium_core::cost::parse_size(text).map_err(|error| error_line(&error))
    };
    match action {
        PolicyAction::Show {
            years,
            growth,
            restore,
        } => Ok(Request::Policy {
            years: *years,
            growth_bytes: parse_size(growth)?,
            restore_bytes: parse_size(restore)?,
        }),
        PolicyAction::Validate => Ok(Request::PolicyValidate),
        PolicyAction::Explain {
            years,
            growth,
            restore,
        } => Ok(Request::PolicyExplain {
            years: *years,
            growth_bytes: parse_size(growth)?,
            restore_bytes: parse_size(restore)?,
        }),
        PolicyAction::Plan {
            years,
            growth,
            restore,
            enforce,
        } => Ok(Request::PolicyPlan {
            years: *years,
            growth_bytes: parse_size(growth)?,
            restore_bytes: parse_size(restore)?,
            enforce: *enforce,
        }),
        PolicyAction::Apply { dry_run, file } => {
            let policy = match file {
                Some(path) => {
                    let text = std::fs::read_to_string(path).map_err(|error| {
                        format!("error: policy file {}: {error}", path.display())
                    })?;
                    Some(
                        policy_engine::Policy::parse(&text)
                            .map_err(|error| format!("error: policy: {error}"))?,
                    )
                }
                None => None,
            };
            Ok(Request::PolicyApply {
                policy: policy.map(Box::new),
                dry_run: *dry_run,
            })
        }
        PolicyAction::Reload => Ok(Request::PolicyReload),
        PolicyAction::Run {
            dry_run,
            force,
            confirm_destructive,
            now_ms,
        } => Ok(Request::PolicyRun {
            dry_run: *dry_run,
            force: *force,
            confirm_destructive: *confirm_destructive,
            now_ms: *now_ms,
        }),
        PolicyAction::Migrate { write } => Ok(Request::PolicyMigrate { write: *write }),
    }
}

/// Where a daemon-replied cleanup plan should be written (`--out`), and
/// whether the plan is nested under `plan` in the reply (duplicates
/// cleanup returns `{plan, selected, summary}`; reclaim cleanup returns
/// the plan itself).
fn daemon_plan_out_file(cmd: &Cmd) -> Option<(PathBuf, bool)> {
    match cmd {
        Cmd::Reclaim {
            action: ReclaimAction::Cleanup { out: Some(out), .. },
        } => Some((out.clone(), false)),
        Cmd::Duplicates {
            action: DuplicatesAction::Cleanup { out: Some(out), .. },
        }
        | Cmd::Space {
            action:
                SpaceAction::Junk {
                    plan_out: Some(out),
                    ..
                },
        } => Some((out.clone(), true)),
        _ => None,
    }
}

/// Where a daemon-replied live scan report should be written (`--json-out`)
/// for `space scan`.
fn daemon_space_scan_out_file(cmd: &Cmd) -> Option<PathBuf> {
    match cmd {
        Cmd::Space {
            action:
                SpaceAction::Scan {
                    json_out: Some(out),
                    ..
                },
        } => Some(out.clone()),
        _ => None,
    }
}

fn run_via_daemon(
    vault_dir: &Path,
    cmd: &Cmd,
    json: bool,
    cmd_kind: &'static str,
) -> std::process::ExitCode {
    let request = match daemon_request(cmd) {
        Ok(request) => request,
        Err(message) => {
            eprintln!("{message}");
            return std::process::ExitCode::FAILURE;
        }
    };
    let streaming = matches!(&request, Request::AiAsk { stream: true, .. });
    let mut printer = StreamPrinter::new(json, streaming);
    let reply_result = if streaming {
        ipc::call_streaming(vault_dir, &request, &mut |delta| printer.emit(delta))
    } else {
        ipc::call(vault_dir, &request)
    };
    printer.finish();
    match reply_result {
        Ok(reply) if reply.ok => {
            let value = reply
                .result
                .unwrap_or_else(|| serde_json::json!({"ok": true}));
            let mut value = if cmd_kind == "notify" {
                sanitize_notify_reply(value)
            } else {
                value
            };
            if let Some((out, nested)) = daemon_plan_out_file(cmd) {
                let plan_value = if nested {
                    value.get("plan").unwrap_or(&serde_json::Value::Null)
                } else {
                    &value
                };
                if plan_value.is_null() {
                    eprintln!("{}", error_line("daemon reply carried no cleanup plan"));
                    return std::process::ExitCode::FAILURE;
                }
                if let Err(error) = write_plan_file(&out, plan_value) {
                    eprintln!("{}", error_line(&error.to_string()));
                    return std::process::ExitCode::FAILURE;
                }
            }
            if let Some(out) = daemon_space_scan_out_file(cmd) {
                if let Err(error) = write_json_atomic(&out, &value) {
                    eprintln!("{}", error_line(&error.to_string()));
                    return std::process::ExitCode::FAILURE;
                }
            }
            if let Some(out) = daemon_ai_out_file(cmd) {
                match out {
                    AiOutFile::Review(path) => {
                        if let Err(error) = write_plan_file(&path, &value) {
                            eprintln!("{}", error_line(&error.to_string()));
                            return std::process::ExitCode::FAILURE;
                        }
                    }
                    AiOutFile::Plan { path, dry_run } => {
                        if dry_run {
                            if let Some(notes) = value
                                .get_mut("notes")
                                .and_then(serde_json::Value::as_array_mut)
                            {
                                notes.push(serde_json::json!(
                                    "dry run: --plan-out was not written (no plan was built)"
                                ));
                            }
                        } else if let Some(plan) =
                            value.get("plan").filter(|plan| !plan.is_null()).cloned()
                        {
                            if let Err(error) = write_plan_file(&path, &plan) {
                                eprintln!("{}", error_line(&error.to_string()));
                                return std::process::ExitCode::FAILURE;
                            }
                        }
                    }
                }
            }
            if json {
                println!("{value}");
            } else {
                print_human(cmd_kind, &value);
            }
            if value_failed(cmd_kind, &value) {
                std::process::ExitCode::FAILURE
            } else {
                std::process::ExitCode::SUCCESS
            }
        }
        Ok(reply) => {
            eprintln!("{}", daemon_error_line(&reply.error.unwrap_or_default()));
            std::process::ExitCode::FAILURE
        }
        Err(e) => {
            eprintln!("{}", daemon_not_reachable_line(&e.to_string()));
            std::process::ExitCode::FAILURE
        }
    }
}

type CmdResult = Result<serde_json::Value, limnium_core::VaultError>;

/// `limnium cat`: write a snapshot file's raw bytes to stdout.
fn run_cat(
    vault_dir: &Path,
    snapshot: &str,
    path: &str,
    identity: Option<&Path>,
    daemon: bool,
) -> ExitCode {
    let numeric_seq = snapshot.parse::<u64>().ok();
    let bytes = if let Some(seq) = numeric_seq {
        if daemon {
            match ipc::call(
                vault_dir,
                &Request::Cat {
                    seq,
                    path: path.to_string(),
                },
            ) {
                Ok(reply) if reply.ok => {
                    let value = reply.result.unwrap_or_default();
                    let Some(encoded) = value["data_b64"].as_str() else {
                        eprintln!("error: daemon reply carried no file data");
                        return ExitCode::FAILURE;
                    };
                    let Some(decoded) = ipc::base64_decode(encoded) else {
                        eprintln!("error: daemon reply carried malformed file data");
                        return ExitCode::FAILURE;
                    };
                    decoded
                }
                Ok(reply) => {
                    eprintln!("{}", daemon_error_line(&reply.error.unwrap_or_default()));
                    return ExitCode::FAILURE;
                }
                Err(e) => {
                    eprintln!("{}", daemon_not_reachable_line(&e.to_string()));
                    return ExitCode::FAILURE;
                }
            }
        } else {
            let mut vault = match Vault::open(vault_dir) {
                Ok(vault) => vault,
                Err(e) => {
                    eprintln!("{}", error_line(&e.to_string()));
                    return ExitCode::FAILURE;
                }
            };
            if let Err(e) = unlock_vault(&mut vault, identity) {
                eprintln!("{}", error_line(&e.to_string()));
                return ExitCode::FAILURE;
            }
            let mut buffer = Vec::new();
            if let Err(e) = vault.cat(seq, path, &mut buffer) {
                eprintln!("{}", error_line(&e.to_string()));
                return ExitCode::FAILURE;
            }
            if let Err(e) = vault.checkpoint() {
                eprintln!("{}", error_line(&e.to_string()));
                return ExitCode::FAILURE;
            }
            buffer
        }
    } else {
        match open_attached(vault_dir, snapshot).and_then(|attached| attached.read_file(path)) {
            Ok(bytes) => bytes,
            Err(e) => {
                eprintln!("{}", error_line(&e.to_string()));
                return ExitCode::FAILURE;
            }
        }
    };
    let mut stdout = std::io::stdout().lock();
    if let Err(e) = stdout.write_all(&bytes).and_then(|()| stdout.flush()) {
        eprintln!("{}", error_line(&e.to_string()));
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}

/// Dispatch the point-in-time direct commands (`ls`, `cat`, `diff`, `sync`).
fn pit_direct_cmd(vault_dir: &Path, cmd: &Cmd, identity: Option<&Path>) -> Option<CmdResult> {
    match cmd {
        Cmd::Find {
            snapshot: Some(selector),
            ..
        } if attached_selector(selector).is_some() => {
            Some(find_attached_cmd(vault_dir, cmd, selector))
        }
        Cmd::Find {
            snapshot: Some(selector),
            ..
        } => Some(Err(limnium_core::VaultError::InvalidInput(format!(
            "find --snapshot expects an attached restic, borg, or time-machine snapshot selector, got `{selector}`"
        )))),
        Cmd::Find { .. } => {
            Some(find_query(cmd).and_then(|query| find_cmd(vault_dir, &query, identity)))
        }
        Cmd::Ls { snapshot, path } => Some(ls_selector_cmd(
            vault_dir,
            snapshot,
            path.as_deref(),
            identity,
        )),
        Cmd::Diff { from, to, path } => {
            Some(diff_cmd(vault_dir, *from, *to, path.as_deref(), identity))
        }
        Cmd::Sync {
            from,
            to,
            dest,
            delete,
            remote,
        } => Some(sync_cmd(
            vault_dir, *from, *to, dest, *delete, remote, identity,
        )),
        Cmd::Cat { .. } => Some(cat_not_dispatched()),
        _ => None,
    }
}

fn cat_not_dispatched() -> CmdResult {
    Err(limnium_core::VaultError::Corrupt(
        "internal: cat is dispatched directly from main".to_string(),
    ))
}

fn parse_vault_seq(text: &str) -> Result<u64, limnium_core::VaultError> {
    text.parse::<u64>().map_err(|_| {
        limnium_core::VaultError::InvalidInput(format!(
            "invalid snapshot selector `{text}` (expected a snapshot sequence number or \
             restic:<snapshot-id> / borg:<snapshot-id> / time-machine:<snapshot>)"
        ))
    })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum AttachedKind {
    Restic,
    Borg,
    TimeMachine,
}

impl AttachedKind {
    fn label(self) -> &'static str {
        match self {
            Self::Restic => "restic",
            Self::Borg => "borg",
            Self::TimeMachine => "time-machine",
        }
    }
}

enum AttachedSnapshot {
    Restic(
        limnium_core::restic::ResticRepo,
        limnium_core::restic::ResticSnapshot,
    ),
    Borg(
        limnium_core::borg::BorgRepo,
        limnium_core::borg::BorgSnapshot,
    ),
    TimeMachine(
        limnium_core::time_machine::TimeMachineRepo,
        limnium_core::time_machine::TimeMachineSnapshot,
    ),
}

impl AttachedSnapshot {
    fn kind(&self) -> AttachedKind {
        match self {
            Self::Restic(..) => AttachedKind::Restic,
            Self::Borg(..) => AttachedKind::Borg,
            Self::TimeMachine(..) => AttachedKind::TimeMachine,
        }
    }

    fn ls_json(&self, path: Option<&str>) -> Result<serde_json::Value, limnium_core::VaultError> {
        let (snapshot, entries) = match self {
            Self::Restic(repo, snapshot) => (
                format!("restic:{}", snapshot.id),
                serde_json::to_value(repo.ls(&snapshot.id, path)?),
            ),
            Self::Borg(repo, snapshot) => (
                format!("borg:{}", snapshot.id),
                serde_json::to_value(repo.ls(&snapshot.id, path)?),
            ),
            Self::TimeMachine(repo, snapshot) => (
                format!("time-machine:{}", snapshot.id),
                serde_json::to_value(repo.ls(&snapshot.id, path)?),
            ),
        };
        let entries =
            entries.map_err(|error| limnium_core::VaultError::Corrupt(error.to_string()))?;
        serde_json::to_value(serde_json::json!({
            "snapshot": snapshot,
            "path": path.unwrap_or(""),
            "entries": entries,
        }))
        .map_err(|error| limnium_core::VaultError::Corrupt(error.to_string()))
    }

    fn read_file(&self, path: &str) -> Result<Vec<u8>, limnium_core::VaultError> {
        match self {
            Self::Restic(repo, snapshot) => repo.read_file(&snapshot.id, path),
            Self::Borg(repo, snapshot) => repo.read_file(&snapshot.id, path),
            Self::TimeMachine(repo, snapshot) => repo.read_file(&snapshot.id, path),
        }
    }

    fn restore(
        &self,
        path: Option<&str>,
        to: &Path,
        overwrite: bool,
    ) -> Result<serde_json::Value, limnium_core::VaultError> {
        let report = match self {
            Self::Restic(repo, snapshot) => {
                serde_json::to_value(repo.restore(&snapshot.id, path, to, overwrite)?)
            }
            Self::Borg(repo, snapshot) => {
                serde_json::to_value(repo.restore(&snapshot.id, path, to, overwrite)?)
            }
            Self::TimeMachine(repo, snapshot) => {
                serde_json::to_value(repo.restore(&snapshot.id, path, to, overwrite)?)
            }
        }
        .map_err(|error| limnium_core::VaultError::Corrupt(error.to_string()))?;
        let mut value = report;
        if let Some(object) = value.as_object_mut() {
            object.insert(
                "projected_cost".to_string(),
                serde_json::json!({"total_usd": 0.0}),
            );
            object.insert(self.kind().label().to_string(), serde_json::json!(true));
        }
        Ok(value)
    }
}

/// Non-numeric selectors that refer to attached read-only repositories
/// (`restic:<id>`, `borg:<id>`, or a bare 4-64 hex snapshot id).
fn attached_selector(text: &str) -> Option<(Option<AttachedKind>, &str)> {
    if let Some(rest) = text.strip_prefix("restic:") {
        return Some((Some(AttachedKind::Restic), rest));
    }
    if let Some(rest) = text.strip_prefix("borg:") {
        return Some((Some(AttachedKind::Borg), rest));
    }
    for prefix in ["time-machine:", "timemachine:", "tm:"] {
        if let Some(rest) = text.strip_prefix(prefix) {
            return Some((Some(AttachedKind::TimeMachine), rest));
        }
    }
    let looks_like_hex =
        (4..=64).contains(&text.len()) && text.bytes().all(|byte| byte.is_ascii_hexdigit());
    if looks_like_hex && text.parse::<u64>().is_err() {
        Some((None, text))
    } else {
        None
    }
}

fn open_attached_restic(
    vault_dir: &Path,
    selector: &str,
) -> Result<
    (
        limnium_core::restic::ResticRepo,
        limnium_core::restic::ResticSnapshot,
    ),
    limnium_core::VaultError,
> {
    use limnium_core::attachments::{AttachmentStore, ATTACHMENT_KIND_RESTIC};
    let store = AttachmentStore::load(vault_dir)?;
    let attachments = store.of_kind(ATTACHMENT_KIND_RESTIC);
    if attachments.is_empty() {
        return Err(limnium_core::VaultError::InvalidInput(
            "no attached restic repository; run `limnium import restic --repo <path> \
             --password-ref env:VAR --attach`"
                .to_string(),
        ));
    }
    let mut matches = Vec::new();
    let mut errors = Vec::new();
    for attachment in attachments {
        let secret = match limnium_core::credentials::resolve_reference(&attachment.password_ref) {
            Ok(secret) => secret,
            Err(error) => {
                errors.push(format!("{}: {error}", attachment.name));
                continue;
            }
        };
        let repo = match limnium_core::restic::ResticRepo::open(
            Path::new(&attachment.repo),
            secret.expose(),
        ) {
            Ok(repo) => repo,
            Err(error) => {
                errors.push(format!("{}: {error}", attachment.name));
                continue;
            }
        };
        match repo.find_snapshot(selector) {
            Ok(snapshot) => matches.push((repo, snapshot)),
            Err(limnium_core::VaultError::InvalidInput(message))
                if message.contains("not found") => {}
            Err(error) => errors.push(format!("{}: {error}", attachment.name)),
        }
    }
    match matches.len() {
        1 => Ok(matches.pop().expect("one match")),
        0 => {
            if errors.is_empty() {
                Err(limnium_core::VaultError::InvalidInput(format!(
                    "restic snapshot `{selector}` not found in attached repositories"
                )))
            } else {
                Err(limnium_core::VaultError::InvalidInput(format!(
                    "restic snapshot `{selector}` not found ({}); attached errors: {}",
                    "no attached repository matched",
                    errors.join("; ")
                )))
            }
        }
        count => Err(limnium_core::VaultError::InvalidInput(format!(
            "restic snapshot `{selector}` is ambiguous across {count} attached repositories"
        ))),
    }
}

fn open_attached_borg(
    vault_dir: &Path,
    selector: &str,
) -> Result<
    (
        limnium_core::borg::BorgRepo,
        limnium_core::borg::BorgSnapshot,
    ),
    limnium_core::VaultError,
> {
    use limnium_core::attachments::{AttachmentStore, ATTACHMENT_KIND_BORG};
    let store = AttachmentStore::load(vault_dir)?;
    let attachments = store.of_kind(ATTACHMENT_KIND_BORG);
    if attachments.is_empty() {
        return Err(limnium_core::VaultError::InvalidInput(
            "no attached borg repository; run `limnium import borg --repo <path> \
             [--password-ref env:VAR] --attach`"
                .to_string(),
        ));
    }
    let mut matches = Vec::new();
    let mut errors = Vec::new();
    for attachment in attachments {
        let secret = if attachment.password_ref.trim().is_empty() {
            None
        } else {
            match limnium_core::credentials::resolve_reference(&attachment.password_ref) {
                Ok(secret) => Some(secret),
                Err(error) => {
                    errors.push(format!("{}: {error}", attachment.name));
                    continue;
                }
            }
        };
        let password = secret.as_ref().map_or("", |value| value.expose());
        let key_file = attachment.key_file.as_deref().map(Path::new);
        let repo = match limnium_core::borg::BorgRepo::open(
            Path::new(&attachment.repo),
            password,
            key_file,
        ) {
            Ok(repo) => repo,
            Err(error) => {
                errors.push(format!("{}: {error}", attachment.name));
                continue;
            }
        };
        match repo.find_snapshot(selector) {
            Ok(snapshot) => matches.push((repo, snapshot)),
            Err(limnium_core::VaultError::InvalidInput(message))
                if message.contains("not found") => {}
            Err(error) => errors.push(format!("{}: {error}", attachment.name)),
        }
    }
    match matches.len() {
        1 => Ok(matches.pop().expect("one match")),
        0 => {
            if errors.is_empty() {
                Err(limnium_core::VaultError::InvalidInput(format!(
                    "borg snapshot `{selector}` not found in attached repositories"
                )))
            } else {
                Err(limnium_core::VaultError::InvalidInput(format!(
                    "borg snapshot `{selector}` not found ({}); attached errors: {}",
                    "no attached repository matched",
                    errors.join("; ")
                )))
            }
        }
        count => Err(limnium_core::VaultError::InvalidInput(format!(
            "borg snapshot `{selector}` is ambiguous across {count} attached repositories"
        ))),
    }
}

fn open_attached_time_machine(
    vault_dir: &Path,
    selector: &str,
) -> Result<
    (
        limnium_core::time_machine::TimeMachineRepo,
        limnium_core::time_machine::TimeMachineSnapshot,
    ),
    limnium_core::VaultError,
> {
    use limnium_core::attachments::{AttachmentStore, ATTACHMENT_KIND_TIME_MACHINE};
    let store = AttachmentStore::load(vault_dir)?;
    let attachments = store.of_kind(ATTACHMENT_KIND_TIME_MACHINE);
    if attachments.is_empty() {
        return Err(limnium_core::VaultError::InvalidInput(
            "no attached time-machine repository; run `limnium import time-machine --repo <path> \
             --attach`"
                .to_string(),
        ));
    }
    let mut matches = Vec::new();
    let mut errors = Vec::new();
    for attachment in attachments {
        let repo =
            match limnium_core::time_machine::TimeMachineRepo::open(Path::new(&attachment.repo)) {
                Ok(repo) => repo,
                Err(error) => {
                    errors.push(format!("{}: {error}", attachment.name));
                    continue;
                }
            };
        match repo.find_snapshot(selector) {
            Ok(snapshot) => matches.push((repo, snapshot)),
            Err(limnium_core::VaultError::InvalidInput(message))
                if message.contains("not found") => {}
            Err(error) => errors.push(format!("{}: {error}", attachment.name)),
        }
    }
    match matches.len() {
        1 => Ok(matches.pop().expect("one match")),
        0 => {
            if errors.is_empty() {
                Err(limnium_core::VaultError::InvalidInput(format!(
                    "time-machine snapshot `{selector}` not found in attached repositories"
                )))
            } else {
                Err(limnium_core::VaultError::InvalidInput(format!(
                    "time-machine snapshot `{selector}` not found ({}); attached errors: {}",
                    "no attached repository matched",
                    errors.join("; ")
                )))
            }
        }
        count => Err(limnium_core::VaultError::InvalidInput(format!(
            "time-machine snapshot `{selector}` is ambiguous across {count} attached repositories"
        ))),
    }
}

fn open_attached(
    vault_dir: &Path,
    text: &str,
) -> Result<AttachedSnapshot, limnium_core::VaultError> {
    use limnium_core::attachments::{
        AttachmentStore, ATTACHMENT_KIND_BORG, ATTACHMENT_KIND_RESTIC, ATTACHMENT_KIND_TIME_MACHINE,
    };
    let Some((kind, selector)) = attached_selector(text) else {
        return Err(limnium_core::VaultError::InvalidInput(format!(
            "invalid attached snapshot selector `{text}`"
        )));
    };
    match kind {
        Some(AttachedKind::Restic) => open_attached_restic(vault_dir, selector)
            .map(|(repo, snapshot)| AttachedSnapshot::Restic(repo, snapshot)),
        Some(AttachedKind::Borg) => open_attached_borg(vault_dir, selector)
            .map(|(repo, snapshot)| AttachedSnapshot::Borg(repo, snapshot)),
        Some(AttachedKind::TimeMachine) => open_attached_time_machine(vault_dir, selector)
            .map(|(repo, snapshot)| AttachedSnapshot::TimeMachine(repo, snapshot)),
        None => {
            let store = AttachmentStore::load(vault_dir)?;
            let has_restic = !store.of_kind(ATTACHMENT_KIND_RESTIC).is_empty();
            let has_borg = !store.of_kind(ATTACHMENT_KIND_BORG).is_empty();
            let has_time_machine = !store.of_kind(ATTACHMENT_KIND_TIME_MACHINE).is_empty();
            if !has_restic && !has_borg && !has_time_machine {
                return Err(limnium_core::VaultError::InvalidInput(
                    "no attached repositories; run `limnium import restic|borg|time-machine \
                     --repo <path> ... --attach`"
                        .to_string(),
                ));
            }
            let mut found: Vec<AttachedSnapshot> = Vec::new();
            let mut errors: Vec<String> = Vec::new();
            if has_restic {
                match open_attached_restic(vault_dir, selector) {
                    Ok((repo, snapshot)) => found.push(AttachedSnapshot::Restic(repo, snapshot)),
                    Err(error) => errors.push(format!("restic: {error}")),
                }
            }
            if has_borg {
                match open_attached_borg(vault_dir, selector) {
                    Ok((repo, snapshot)) => found.push(AttachedSnapshot::Borg(repo, snapshot)),
                    Err(error) => errors.push(format!("borg: {error}")),
                }
            }
            if has_time_machine {
                match open_attached_time_machine(vault_dir, selector) {
                    Ok((repo, snapshot)) => {
                        found.push(AttachedSnapshot::TimeMachine(repo, snapshot));
                    }
                    Err(error) => errors.push(format!("time-machine: {error}")),
                }
            }
            match found.len() {
                1 => Ok(found.pop().expect("one match")),
                0 => Err(limnium_core::VaultError::InvalidInput(format!(
                    "snapshot `{selector}` not found in attached repositories ({})",
                    errors.join("; ")
                ))),
                count => Err(limnium_core::VaultError::InvalidInput(format!(
                    "snapshot prefix `{selector}` is ambiguous across {count} attached repositories"
                ))),
            }
        }
    }
}

fn ls_selector_cmd(
    vault_dir: &Path,
    snapshot: &str,
    path: Option<&str>,
    identity: Option<&Path>,
) -> CmdResult {
    if let Ok(seq) = snapshot.parse::<u64>() {
        return ls_cmd(vault_dir, seq, path, identity);
    }
    let attached = open_attached(vault_dir, snapshot)?;
    attached.ls_json(path)
}

fn restore_attached_cmd(vault_dir: &Path, selector: &str, args: &RestoreCliArgs) -> CmdResult {
    if args.from.is_some()
        || args.token.is_some()
        || !args.tls.is_empty()
        || args.max_retrieval_tier.is_some()
    {
        return Err(limnium_core::VaultError::InvalidInput(
            "--from/--token/TLS/--max-retrieval-tier do not apply to attached read-only snapshots"
                .to_string(),
        ));
    }
    if args.manifest.is_some() {
        return Err(limnium_core::VaultError::InvalidInput(
            "--manifest requires --from".to_string(),
        ));
    }
    if args.export.is_some() || args.initramfs_to.is_some() || args.busybox.is_some() {
        return Err(limnium_core::VaultError::InvalidInput(
            "--export/--initramfs-to/--busybox are only supported for vault snapshots".to_string(),
        ));
    }
    if args.fidelity.is_some() {
        return Err(limnium_core::VaultError::InvalidInput(
            "--fidelity is not supported for attached read-only snapshots".to_string(),
        ));
    }
    let attached = open_attached(vault_dir, selector)?;
    attached.restore(args.path.as_deref(), &args.to, args.overwrite)
}

#[allow(clippy::too_many_lines)]
fn find_attached_cmd(vault_dir: &Path, cmd: &Cmd, selector: &str) -> CmdResult {
    let query = find_query(cmd)?;
    if query.semantic {
        return Err(limnium_core::VaultError::InvalidInput(
            "--semantic is not supported for attached read-only snapshots".to_string(),
        ));
    }
    if query.seq_from.is_some()
        || query.seq_to.is_some()
        || query.since_ms.is_some()
        || query.until_ms.is_some()
    {
        return Err(limnium_core::VaultError::InvalidInput(
            "--from/--to/--since/--until are not supported for attached read-only snapshots"
                .to_string(),
        ));
    }
    let attached = open_attached(vault_dir, selector)?;
    let kind = query.kind.map(|kind| match kind {
        limnium_core::search::SearchKind::File => "file".to_string(),
        limnium_core::search::SearchKind::Dir => "dir".to_string(),
    });
    let report = match &attached {
        AttachedSnapshot::Restic(repo, snapshot) => serde_json::to_value(repo.find(
            &snapshot.id,
            &limnium_core::restic::ResticFindQuery {
                query: query.query.clone(),
                tag: query.tag.clone(),
                source: query.source.clone(),
                path: query.path.clone(),
                extension: query.extension.clone(),
                kind,
                min_size: query.min_size,
                max_size: query.max_size,
                exclude: query.exclude.clone(),
                metadata: query.metadata,
                content: query.content,
                include_secrets: query.include_secrets,
                limit: query.limit,
                content_max_file_bytes: query.content_max_file_bytes,
                content_budget_bytes: query.content_budget_bytes,
            },
        )?),
        AttachedSnapshot::Borg(repo, snapshot) => serde_json::to_value(repo.find(
            &snapshot.id,
            &limnium_core::borg::BorgFindQuery {
                query: query.query.clone(),
                tag: query.tag.clone(),
                source: query.source.clone(),
                path: query.path.clone(),
                extension: query.extension.clone(),
                kind,
                min_size: query.min_size,
                max_size: query.max_size,
                exclude: query.exclude.clone(),
                metadata: query.metadata,
                content: query.content,
                include_secrets: query.include_secrets,
                limit: query.limit,
                content_max_file_bytes: query.content_max_file_bytes,
                content_budget_bytes: query.content_budget_bytes,
            },
        )?),
        AttachedSnapshot::TimeMachine(repo, snapshot) => serde_json::to_value(repo.find(
            &snapshot.id,
            &limnium_core::time_machine::TimeMachineFindQuery {
                query: query.query,
                tag: query.tag,
                source: query.source,
                path: query.path,
                extension: query.extension,
                kind,
                min_size: query.min_size,
                max_size: query.max_size,
                exclude: query.exclude,
                metadata: query.metadata,
                content: query.content,
                include_secrets: query.include_secrets,
                limit: query.limit,
                content_max_file_bytes: query.content_max_file_bytes,
                content_budget_bytes: query.content_budget_bytes,
            },
        )?),
    }
    .map_err(|error| limnium_core::VaultError::Corrupt(error.to_string()))?;
    Ok(report)
}

struct StagingGuard(PathBuf);

impl Drop for StagingGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Snapshot a materialized foreign-repository tree into the vault as a
/// tagged snapshot (shared by `import restic|borg|time-machine --into-vault`):
/// reports file progress and adds the source snapshot ID plus the
/// zero-cost projection.
#[allow(clippy::too_many_arguments)]
fn import_staging_snapshot(
    vault_dir: &Path,
    identity: Option<&Path>,
    json: bool,
    staging: &Path,
    tag: &str,
    snapshot_key: &str,
    snapshot_id: &str,
) -> CmdResult {
    with_vault(vault_dir, |vault| -> CmdResult {
        unlock_vault(vault, identity)?;
        let opts = SnapshotOptions::default();
        let mut on_progress = |progress: limnium_core::SnapshotProgress| {
            if !json
                && progress.files_total > 0
                && (progress.files_done == 0
                    || progress.files_done == progress.files_total
                    || progress.files_done % 50 == 0)
            {
                eprintln!(
                    "import: {}/{} files",
                    progress.files_done, progress.files_total
                );
            }
            true
        };
        let entry = vault.snapshot_with_progress(staging, tag, &opts, &mut on_progress)?;
        let mut value = serde_json::to_value(&entry)
            .map_err(|error| limnium_core::VaultError::Corrupt(error.to_string()))?;
        if let Some(object) = value.as_object_mut() {
            object.insert(snapshot_key.to_string(), serde_json::json!(snapshot_id));
            object.insert(
                "projected_cost".to_string(),
                serde_json::json!({"total_usd": 0.0}),
            );
        }
        Ok(value)
    })
}

#[allow(clippy::too_many_lines)]
fn import_cmd(
    vault_dir: &Path,
    identity: Option<&Path>,
    json: bool,
    action: ImportAction,
) -> CmdResult {
    use limnium_core::attachments::{
        Attachment, AttachmentStore, ATTACHMENT_KIND_BORG, ATTACHMENT_KIND_RESTIC,
        ATTACHMENT_KIND_TIME_MACHINE,
    };
    match action {
        ImportAction::Takeout {
            source,
            to,
            no_recover_timestamps,
            force,
        } => {
            let report = limnium_core::takeout::import_takeout(
                &source,
                &to,
                &limnium_core::takeout::TakeoutOptions {
                    recover_timestamps: !no_recover_timestamps,
                    force,
                },
            )?;
            serde_json::to_value(report)
                .map_err(|error| limnium_core::VaultError::Corrupt(error.to_string()))
        }
        ImportAction::List => {
            let store = AttachmentStore::load(vault_dir)?;
            serde_json::to_value(&store)
                .map_err(|error| limnium_core::VaultError::Corrupt(error.to_string()))
        }
        ImportAction::Detach { target } => {
            let mut store = AttachmentStore::load(vault_dir)?;
            let detached = store.detach(&target)?;
            store.save(vault_dir)?;
            Ok(serde_json::json!({
                "detached": detached,
                "attachments": store.attachments,
            }))
        }
        ImportAction::Restic {
            repo,
            password_ref,
            attach,
            into_vault,
            snapshot,
            tag,
            name,
        } => {
            limnium_core::credentials::CredentialRef::parse(&password_ref).map_err(|error| {
                limnium_core::VaultError::InvalidInput(format!("--password-ref: {error}"))
            })?;
            let secret =
                limnium_core::credentials::resolve_reference(&password_ref).map_err(|error| {
                    limnium_core::VaultError::InvalidInput(format!(
                        "cannot resolve password reference {password_ref}: {error}"
                    ))
                })?;
            let repo_path = std::fs::canonicalize(&repo).map_err(|error| {
                limnium_core::VaultError::InvalidInput(format!(
                    "restic repository `{repo}`: {error}"
                ))
            })?;
            let restic = limnium_core::restic::ResticRepo::open(&repo_path, secret.expose())?;
            let snapshots = restic.snapshots()?;
            let mut output = serde_json::json!({
                "kind": ATTACHMENT_KIND_RESTIC,
                "repo": repo_path.display().to_string(),
                "repository_id": restic.repository_id(),
                "snapshots": snapshots,
            });
            let target_snapshot = if into_vault {
                Some(match snapshot.as_deref() {
                    Some(selector) => restic.find_snapshot(selector)?,
                    None => snapshots.last().cloned().ok_or_else(|| {
                        limnium_core::VaultError::InvalidInput(
                            "restic repository has no snapshots to import".to_string(),
                        )
                    })?,
                })
            } else {
                None
            };
            if attach {
                if !vault_dir.is_dir() {
                    return Err(limnium_core::VaultError::InvalidInput(format!(
                        "vault directory {} does not exist (run `limnium init`)",
                        vault_dir.display()
                    )));
                }
                let mut store = AttachmentStore::load(vault_dir)?;
                let default_name = format!(
                    "restic-{}",
                    repo_path.file_name().map_or_else(
                        || "repo".to_string(),
                        |value| value.to_string_lossy().into_owned(),
                    )
                );
                let attachment = Attachment {
                    kind: ATTACHMENT_KIND_RESTIC.to_string(),
                    name: name.unwrap_or(default_name),
                    repo: repo_path.display().to_string(),
                    password_ref: password_ref.clone(),
                    key_file: None,
                    added_ms: Some(limnium_core::now_ms()),
                };
                store.attach(attachment.clone())?;
                store.save(vault_dir)?;
                output["attachment"] = serde_json::to_value(&attachment)
                    .map_err(|error| limnium_core::VaultError::Corrupt(error.to_string()))?;
            }
            if let Some(target) = target_snapshot {
                let staging = std::env::temp_dir().join(format!(
                    "limnium-import-restic-{}-{}",
                    std::process::id(),
                    limnium_core::now_ms()
                ));
                let _ = std::fs::remove_dir_all(&staging);
                let _guard = StagingGuard(staging.clone());
                restic.restore(&target.id, None, &staging, true)?;
                let tag = tag.unwrap_or_else(|| "restic".to_string());
                output["imported"] = import_staging_snapshot(
                    vault_dir,
                    identity,
                    json,
                    &staging,
                    &tag,
                    "restic_snapshot",
                    &target.id,
                )?;
            }
            Ok(output)
        }
        ImportAction::Borg {
            repo,
            password_ref,
            key_file,
            attach,
            into_vault,
            snapshot,
            tag,
            name,
        } => {
            let resolved_secret = match password_ref.as_deref() {
                Some(reference) => {
                    limnium_core::credentials::CredentialRef::parse(reference).map_err(
                        |error| {
                            limnium_core::VaultError::InvalidInput(format!(
                                "--password-ref: {error}"
                            ))
                        },
                    )?;
                    Some(
                        limnium_core::credentials::resolve_reference(reference).map_err(
                            |error| {
                                limnium_core::VaultError::InvalidInput(format!(
                                    "cannot resolve password reference {reference}: {error}"
                                ))
                            },
                        )?,
                    )
                }
                None => None,
            };
            let password = resolved_secret
                .as_ref()
                .map_or("", |secret| secret.expose());
            let repo_path = std::fs::canonicalize(&repo).map_err(|error| {
                limnium_core::VaultError::InvalidInput(format!("borg repository `{repo}`: {error}"))
            })?;
            let key_file_path = match key_file {
                Some(path) => Some(std::fs::canonicalize(&path).map_err(|error| {
                    limnium_core::VaultError::InvalidInput(format!(
                        "borg key file `{}`: {error}",
                        path.display()
                    ))
                })?),
                None => None,
            };
            let borg =
                limnium_core::borg::BorgRepo::open(&repo_path, password, key_file_path.as_deref())?;
            let snapshots = borg.snapshots()?;
            let mut output = serde_json::json!({
                "kind": ATTACHMENT_KIND_BORG,
                "repo": repo_path.display().to_string(),
                "repository_id": borg.repository_id(),
                "snapshots": snapshots,
            });
            let target_snapshot = if into_vault {
                Some(match snapshot.as_deref() {
                    Some(selector) => borg.find_snapshot(selector)?,
                    None => snapshots.last().cloned().ok_or_else(|| {
                        limnium_core::VaultError::InvalidInput(
                            "borg repository has no snapshots to import".to_string(),
                        )
                    })?,
                })
            } else {
                None
            };
            if attach {
                if !vault_dir.is_dir() {
                    return Err(limnium_core::VaultError::InvalidInput(format!(
                        "vault directory {} does not exist (run `limnium init`)",
                        vault_dir.display()
                    )));
                }
                let mut store = AttachmentStore::load(vault_dir)?;
                let default_name = format!(
                    "borg-{}",
                    repo_path.file_name().map_or_else(
                        || "repo".to_string(),
                        |value| value.to_string_lossy().into_owned(),
                    )
                );
                let attachment = Attachment {
                    kind: ATTACHMENT_KIND_BORG.to_string(),
                    name: name.unwrap_or(default_name),
                    repo: repo_path.display().to_string(),
                    password_ref: password_ref.clone().unwrap_or_default(),
                    key_file: key_file_path
                        .as_ref()
                        .map(|path| path.display().to_string()),
                    added_ms: Some(limnium_core::now_ms()),
                };
                store.attach(attachment.clone())?;
                store.save(vault_dir)?;
                output["attachment"] = serde_json::to_value(&attachment)
                    .map_err(|error| limnium_core::VaultError::Corrupt(error.to_string()))?;
            }
            if let Some(target) = target_snapshot {
                let staging = std::env::temp_dir().join(format!(
                    "limnium-import-borg-{}-{}",
                    std::process::id(),
                    limnium_core::now_ms()
                ));
                let _ = std::fs::remove_dir_all(&staging);
                let _guard = StagingGuard(staging.clone());
                borg.restore(&target.id, None, &staging, true)?;
                let tag = tag.unwrap_or_else(|| "borg".to_string());
                output["imported"] = import_staging_snapshot(
                    vault_dir,
                    identity,
                    json,
                    &staging,
                    &tag,
                    "borg_snapshot",
                    &target.id,
                )?;
            }
            Ok(output)
        }
        ImportAction::TimeMachine {
            repo,
            attach,
            into_vault,
            snapshot,
            tag,
            name,
        } => {
            let repo_path = std::fs::canonicalize(&repo).map_err(|error| {
                limnium_core::VaultError::InvalidInput(format!(
                    "time-machine repository `{repo}`: {error}"
                ))
            })?;
            let time_machine = limnium_core::time_machine::TimeMachineRepo::open(&repo_path)?;
            let snapshots = time_machine.snapshots()?;
            let mut output = serde_json::json!({
                "kind": ATTACHMENT_KIND_TIME_MACHINE,
                "repo": repo_path.display().to_string(),
                "repository_id": time_machine.repository_id(),
                "layout": time_machine.layout(),
                "snapshots": snapshots,
            });
            let target_snapshot = if into_vault {
                Some(match snapshot.as_deref() {
                    Some(selector) => time_machine.find_snapshot(selector)?,
                    None => time_machine.latest_complete_snapshot().ok_or_else(|| {
                        limnium_core::VaultError::InvalidInput(
                            "time-machine repository has no complete snapshots to import \
                             (only .inProgress backups exist; pass --snapshot <name> to import one \
                             explicitly)"
                                .to_string(),
                        )
                    })?,
                })
            } else {
                None
            };
            if attach {
                if !vault_dir.is_dir() {
                    return Err(limnium_core::VaultError::InvalidInput(format!(
                        "vault directory {} does not exist (run `limnium init`)",
                        vault_dir.display()
                    )));
                }
                let mut store = AttachmentStore::load(vault_dir)?;
                let default_name = format!(
                    "time-machine-{}",
                    repo_path.file_name().map_or_else(
                        || "repo".to_string(),
                        |value| value.to_string_lossy().into_owned(),
                    )
                );
                let attachment = Attachment {
                    kind: ATTACHMENT_KIND_TIME_MACHINE.to_string(),
                    name: name.unwrap_or(default_name),
                    repo: repo_path.display().to_string(),
                    password_ref: String::new(),
                    key_file: None,
                    added_ms: Some(limnium_core::now_ms()),
                };
                store.attach(attachment.clone())?;
                store.save(vault_dir)?;
                output["attachment"] = serde_json::to_value(&attachment)
                    .map_err(|error| limnium_core::VaultError::Corrupt(error.to_string()))?;
            }
            if let Some(target) = target_snapshot {
                let staging = std::env::temp_dir().join(format!(
                    "limnium-import-time-machine-{}-{}",
                    std::process::id(),
                    limnium_core::now_ms()
                ));
                let _ = std::fs::remove_dir_all(&staging);
                let _guard = StagingGuard(staging.clone());
                time_machine.restore(&target.id, None, &staging, true)?;
                let tag = tag.unwrap_or_else(|| "time-machine".to_string());
                output["imported"] = import_staging_snapshot(
                    vault_dir,
                    identity,
                    json,
                    &staging,
                    &tag,
                    "time_machine_snapshot",
                    &target.id,
                )?;
            }
            Ok(output)
        }
    }
}

fn ls_cmd(vault_dir: &Path, seq: u64, path: Option<&str>, identity: Option<&Path>) -> CmdResult {
    with_vault(vault_dir, |vault| -> CmdResult {
        unlock_vault(vault, identity)?;
        let report = vault.ls(seq, path)?;
        serde_json::to_value(&report).map_err(|e| limnium_core::VaultError::Corrupt(e.to_string()))
    })
}

fn diff_cmd(
    vault_dir: &Path,
    from: u64,
    to: u64,
    path: Option<&str>,
    identity: Option<&Path>,
) -> CmdResult {
    with_vault(vault_dir, |vault| -> CmdResult {
        unlock_vault(vault, identity)?;
        let report = vault.diff(from, to, path)?;
        serde_json::to_value(&report).map_err(|e| limnium_core::VaultError::Corrupt(e.to_string()))
    })
}

fn sync_cmd(
    vault_dir: &Path,
    from: u64,
    to: u64,
    dest: &Path,
    delete: bool,
    remote_args: &RemoteReadArgs,
    identity: Option<&Path>,
) -> CmdResult {
    with_vault(vault_dir, |vault| -> CmdResult {
        unlock_vault(vault, identity)?;
        let mut config = VaultConfig::load_or_default(vault.dir())?.remote;
        remote_args.apply(&mut config)?;
        let reader = limnium_core::RemoteReader::new(config);
        match reader.sync(vault, from, to, dest, delete) {
            Ok(report) => {
                let remote_report = reader.report();
                emit_remote_read_logs(&remote_report);
                if let Some(event) =
                    limnium_core::remote_read::remote_read_alert(&remote_report, to, None)
                {
                    let _ = raise_cli_alert(vault.dir(), &event);
                }
                serde_json::to_value(&report)
                    .map_err(|e| limnium_core::VaultError::Corrupt(e.to_string()))
            }
            Err(error) => {
                let remote_report = reader.report();
                emit_remote_read_logs(&remote_report);
                if let Some(event) = limnium_core::remote_read::remote_read_alert(
                    &remote_report,
                    to,
                    Some(&error.to_string()),
                ) {
                    let _ = raise_cli_alert(vault.dir(), &event);
                }
                Ok(serde_json::json!({
                    "ok": false,
                    "error": error.to_string(),
                    "error_class": remote_report.final_error_class,
                    "remote": remote_report,
                }))
            }
        }
    })
}

/// Surface remote-read failures, failover, and budget/unsupported
/// refusals in operator logs with their `RemoteErrorClass` (#271).
fn emit_remote_read_logs(report: &limnium_core::RemoteReadReport) {
    let failed: Vec<&limnium_core::RemoteLocatorAttempt> = report
        .locator_attempts
        .iter()
        .filter(|attempt| !attempt.ok)
        .collect();
    for attempt in &failed {
        let detail = attempt.error.as_deref().unwrap_or("");
        eprintln!(
            "limnium: remote read: locator {} [{}] {}",
            attempt.locator, attempt.class, detail
        );
    }
    if report.failover {
        if let Some(ok) = report
            .locator_attempts
            .iter()
            .rev()
            .find(|attempt| attempt.ok)
        {
            eprintln!(
                "limnium: remote read: failed over to {} after {} failed attempt(s)",
                ok.locator,
                failed.len()
            );
        }
    }
    if let Some(class) = &report.final_error_class {
        eprintln!("limnium: remote read: failed [{class}]");
    }
}

/// Map the point-in-time commands to their daemon IPC requests.
fn pit_daemon_request(cmd: &Cmd) -> Result<Request, String> {
    match cmd {
        Cmd::Restore {
            seq,
            manifest,
            path,
            to,
            overwrite,
            from,
            fidelity,
            export,
            ..
        } => {
            if export.is_some() {
                return Err(
                    "--export is not supported through the daemon; run without --daemon"
                        .to_string(),
                );
            }
            if from.is_some() {
                return Err(
                    "--from is not supported through the daemon; run without --daemon".to_string(),
                );
            }
            if manifest.is_some() {
                return Err("--manifest requires --from".to_string());
            }
            let Some(seq_text) = seq else {
                return Err("restore requires a snapshot sequence number".to_string());
            };
            let seq = seq_text.parse::<u64>().map_err(|_| {
                "attached read-only snapshots are not available through the daemon; run without --daemon"
                    .to_string()
            })?;
            Ok(Request::Restore {
                seq,
                path: path.clone(),
                to: to.to_string_lossy().to_string(),
                overwrite: *overwrite,
                fidelity: fidelity.map(|f| f.into_mode().as_str().to_string()),
            })
        }
        Cmd::Ls { snapshot, path, .. } => Ok(Request::Ls {
            seq: snapshot.parse::<u64>().map_err(|_| {
                "attached read-only snapshots are not available through the daemon; run without --daemon"
                    .to_string()
            })?,
            path: path.clone(),
        }),
        Cmd::Diff { from, to, path } => Ok(Request::Diff {
            from: *from,
            to: *to,
            path: path.clone(),
        }),
        Cmd::Sync {
            from,
            to,
            dest,
            delete,
            remote,
        } => {
            if remote.is_set() {
                return Err(
                    "--cache-dir/--no-cache/--cache-max-bytes/--remote-prefetch-frames/--max-attempts-per-locator/--max-fetch-bytes/--max-total-bytes/--s3-region/--s3-endpoint/--s3-credentials-file/--s3-credentials-profile are not supported through the daemon; run without --daemon"
                        .to_string(),
                );
            }
            Ok(Request::Sync {
                from: *from,
                to: *to,
                dest: dest.to_string_lossy().to_string(),
                delete: *delete,
            })
        }
        _ => Err("internal: not a point-in-time command".to_string()),
    }
}

fn with_vault(vault_dir: &Path, f: impl FnOnce(&mut Vault) -> CmdResult) -> CmdResult {
    with_vault_mode(vault_dir, false, f)
}

fn with_vault_mode(
    vault_dir: &Path,
    multi_host: bool,
    f: impl FnOnce(&mut Vault) -> CmdResult,
) -> CmdResult {
    let mut vault = if multi_host {
        Vault::open_multi_host(vault_dir)?
    } else {
        Vault::open(vault_dir)?
    };
    let value = f(&mut vault)?;
    vault.checkpoint()?;
    Ok(value)
}

/// Unlock an encrypted vault with `identity` (`--identity` /
/// `$LIMNIUM_IDENTITY`); plain vaults are unaffected.
fn unlock_vault(
    vault: &mut Vault,
    identity: Option<&Path>,
) -> Result<(), limnium_core::VaultError> {
    let policy = VaultKeyStore::new(vault.dir()).custody_policy()?;
    if vault.has_hardware_custody()? {
        return match vault.unlock_with_custody() {
            Ok(()) => Ok(()),
            Err(error) => {
                if policy.require_external {
                    return Err(error);
                }
                // Mixed software + external custody vault: fall back to
                // a software recipient identity when the external
                // backend is unavailable.
                if let Some(path) = identity {
                    if vault.unlock_with_identity_path(path).is_ok() {
                        return Ok(());
                    }
                }
                Err(error)
            }
        };
    }
    if policy.require_external {
        return Err(limnium_core::VaultError::Corrupt(
            "custody policy requires external key custody, but the vault is not bound to an \
             external/hardware key; run `limnium keys bind --to <provider>`"
                .to_string(),
        ));
    }
    match identity {
        Some(path) => vault.unlock_with_identity_path(path),
        None => Ok(()),
    }
}

/// Derive the metadata sealing key (#253) from a recipient identity for
/// read paths that do not open a full [`Vault`] (anchor, recovery).
fn metadata_key_for_identity(
    vault_dir: &Path,
    identity: Option<&Path>,
) -> Result<Option<limnium_core::MetadataKey>, limnium_core::VaultError> {
    if !limnium_core::snapshot_fs::vault_has_encryption_keys(vault_dir) {
        return Ok(None);
    }
    let store = VaultKeyStore::new(vault_dir);
    let policy = store.custody_policy()?;
    if store.custody_state()?.is_some() {
        return match store.derive_metadata_key_with_custody() {
            Ok(key) => Ok(Some(key)),
            Err(error) => {
                if policy.require_external {
                    return Err(error);
                }
                if let Some(path) = identity {
                    if let Ok(identity) = RecipientIdentity::load(path) {
                        if let Ok(key) = store.derive_metadata_key(&identity) {
                            return Ok(Some(key));
                        }
                    }
                }
                Err(error)
            }
        };
    }
    if policy.require_external {
        return Err(limnium_core::VaultError::Corrupt(
            "custody policy requires external key custody; software identities are refused"
                .to_string(),
        ));
    }
    match identity {
        Some(path) => {
            let identity = RecipientIdentity::load(path)?;
            Ok(Some(store.derive_metadata_key(&identity)?))
        }
        None => Ok(None),
    }
}

fn to_json<T: serde::Serialize>(value: T) -> CmdResult {
    serde_json::to_value(value).map_err(|e| limnium_core::VaultError::Corrupt(e.to_string()))
}

fn ensure_vault_dir(vault_dir: &Path) -> Result<(), limnium_core::VaultError> {
    if vault_dir.join("catalog.json").exists() || vault_dir.join("vault.idx").exists() {
        Ok(())
    } else {
        Err(limnium_core::VaultError::NotAVault(
            vault_dir.to_string_lossy().to_string(),
        ))
    }
}

fn init_vault(vault_dir: &Path, recipients: &[String], per_drop_keys: bool) -> CmdResult {
    if per_drop_keys && recipients.is_empty() {
        return Err(limnium_core::VaultError::InvalidInput(
            "--per-drop-keys requires at least one --recipient (per-drop key envelopes wrap each drop key to the vault's recipients)".to_string(),
        ));
    }
    let mut report = limnium_cli::setup::init_vault(vault_dir, recipients)?;
    if per_drop_keys {
        let state =
            VaultKeyStore::new(vault_dir).set_per_drop_keys(true, limnium_core::now_ms())?;
        report["per_drop_keys"] = serde_json::Value::Bool(state.per_drop_keys);
    }
    Ok(report)
}

fn generate_identity_cmd(out: Option<PathBuf>, pq: bool, cnsa2: bool) -> CmdResult {
    if pq && cnsa2 {
        return Err(limnium_core::VaultError::Corrupt(
            "--pq and --cnsa2 are mutually exclusive identity algorithms".to_string(),
        ));
    }
    let identity = if cnsa2 {
        RecipientIdentity::generate_cnsa2()?
    } else if pq {
        RecipientIdentity::generate_pq()?
    } else {
        RecipientIdentity::generate()?
    };
    let public = identity.public_key_hex();
    let algorithm = identity.algorithm().as_str();
    if let Some(path) = out {
        identity.save(&path)?;
        Ok(serde_json::json!({
            "public_key": public,
            "algorithm": algorithm,
            "identity_file": path.to_string_lossy(),
        }))
    } else {
        Ok(serde_json::json!({
            "public_key": public,
            "algorithm": algorithm,
            "identity": identity.document(),
        }))
    }
}

fn generate_signing_cmd(out: Option<PathBuf>, ml_dsa: bool, ml_dsa_87: bool) -> CmdResult {
    if ml_dsa && ml_dsa_87 {
        return Err(limnium_core::VaultError::Corrupt(
            "--ml-dsa and --ml-dsa-87 are mutually exclusive signing schemes".to_string(),
        ));
    }
    let identity = if ml_dsa_87 {
        SigningIdentity::generate_cnsa2()?
    } else if ml_dsa {
        SigningIdentity::generate_pq()?
    } else {
        SigningIdentity::generate()?
    };
    let public = identity.public_key_hex();
    let algorithm = identity.scheme().as_str();
    if let Some(path) = out {
        identity.save_pem(&path)?;
        Ok(serde_json::json!({
            "public_key": public,
            "algorithm": algorithm,
            "identity_file": path.to_string_lossy(),
        }))
    } else {
        Ok(serde_json::json!({
            "public_key": public,
            "algorithm": algorithm,
            "pem": identity.to_pem()?,
        }))
    }
}

fn unwrap_key_cmd(vault_dir: &Path, identity: Option<&Path>, out: Option<PathBuf>) -> CmdResult {
    ensure_vault_dir(vault_dir)?;
    let identity = identity.map(RecipientIdentity::load).transpose()?;
    let unwrapped = VaultKeyStore::new(vault_dir).unwrap_optional(identity.as_ref())?;
    if let Some(path) = out {
        limnium_core::vaultkeys::atomic_write_private(
            &path,
            unwrapped.master_key_hex().as_bytes(),
        )?;
        Ok(serde_json::json!({
            "recipient": unwrapped.recipient,
            "generation": unwrapped.generation,
            "master_key_file": path.to_string_lossy(),
        }))
    } else {
        Ok(serde_json::json!({
            "recipient": unwrapped.recipient,
            "generation": unwrapped.generation,
            "master_key": unwrapped.master_key_hex(),
        }))
    }
}

fn require_identity<'a>(
    identity: Option<&'a Path>,
    action: &str,
) -> Result<&'a Path, limnium_core::VaultError> {
    identity.ok_or_else(|| {
        limnium_core::VaultError::Corrupt(format!(
            "{action} requires --identity (or $LIMNIUM_IDENTITY)"
        ))
    })
}

#[allow(clippy::too_many_lines)]
fn key_cmd(vault_dir: &Path, action: KeyAction, identity: Option<&Path>) -> CmdResult {
    match action {
        KeyAction::Generate { out, pq, cnsa2 } => generate_identity_cmd(out, pq, cnsa2),
        KeyAction::GenerateSigning {
            out,
            ml_dsa,
            ml_dsa_87,
        } => generate_signing_cmd(out, ml_dsa, ml_dsa_87),
        KeyAction::Add { recipient } => {
            ensure_vault_dir(vault_dir)?;
            let public = parse_recipient_key(&recipient)?;
            let store = VaultKeyStore::new(vault_dir);
            let identity = if store.custody_state()?.is_some() {
                None
            } else {
                identity.map(RecipientIdentity::load).transpose()?
            };
            let report = store.add_recipient(&public, identity.as_ref(), limnium_core::now_ms())?;
            to_json(report)
        }
        KeyAction::Remove { recipient } => {
            ensure_vault_dir(vault_dir)?;
            let public = parse_recipient_key(&recipient)?;
            let store = VaultKeyStore::new(vault_dir);
            let identity = if store.custody_state()?.is_some() {
                None
            } else {
                Some(RecipientIdentity::load(require_identity(
                    identity,
                    "key remove",
                )?)?)
            };
            let report =
                store.remove_recipient_with(&public, identity.as_ref(), limnium_core::now_ms())?;
            to_json(report)
        }
        KeyAction::Unwrap { out } => unwrap_key_cmd(vault_dir, identity, out),
        KeyAction::List => {
            ensure_vault_dir(vault_dir)?;
            to_json(VaultKeyStore::new(vault_dir).list()?)
        }
        KeyAction::Split {
            threshold,
            shares,
            out_dir,
        } => key_split_cmd(vault_dir, identity, threshold, shares, out_dir),
        KeyAction::Recover {
            share,
            share_files,
            out,
            pq,
        } => key_recover_cmd(vault_dir, share, &share_files, &out, pq),
        KeyAction::PerDrop { disable } => {
            ensure_vault_dir(vault_dir)?;
            let state = VaultKeyStore::new(vault_dir)
                .set_per_drop_keys(!disable, limnium_core::now_ms())?;
            Ok(serde_json::json!({
                "per_drop_keys": state.per_drop_keys,
                "generation": state.generation,
                "updated_ms": state.updated_ms,
            }))
        }
        KeyAction::Rotate {
            pq,
            recipients,
            cnsa2,
        } => {
            ensure_vault_dir(vault_dir)?;
            let identity = RecipientIdentity::load(require_identity(identity, "key rotate")?)?;
            let store = VaultKeyStore::new(vault_dir);
            if cnsa2 {
                let keys = recipients
                    .iter()
                    .map(|recipient| parse_recipient_key(recipient))
                    .collect::<limnium_core::Result<Vec<_>>>()?;
                return to_json(store.rotate_cnsa2(&identity, &keys, limnium_core::now_ms())?);
            }
            if pq {
                let keys = recipients
                    .iter()
                    .map(|recipient| parse_recipient_key(recipient))
                    .collect::<limnium_core::Result<Vec<_>>>()?;
                to_json(store.rotate_pq(&identity, &keys, limnium_core::now_ms())?)
            } else {
                if !recipients.is_empty() {
                    return Err(limnium_core::VaultError::Corrupt(
                        "--recipient requires --pq (hybrid ML-KEM-768 rotation) or --cnsa2 (CNSA 2.0 ML-KEM-1024 rotation)".to_string(),
                    ));
                }
                to_json(store.rewrap(&identity, limnium_core::now_ms())?)
            }
        }
        KeyAction::SealMetadata { dry_run, rollback } => {
            ensure_vault_dir(vault_dir)?;
            let identity = identity.map(RecipientIdentity::load).transpose()?;
            let now = limnium_core::now_ms();
            let report = if rollback {
                limnium_core::sealmeta::rollback_vault_metadata(
                    vault_dir,
                    identity.as_ref(),
                    dry_run,
                    now,
                )?
            } else {
                limnium_core::sealmeta::seal_vault_metadata(
                    vault_dir,
                    identity.as_ref(),
                    dry_run,
                    now,
                )?
            };
            to_json(report)
        }
        KeyAction::Bind { to } => {
            ensure_vault_dir(vault_dir)?;
            let identity = identity.map(RecipientIdentity::load).transpose()?;
            let report = VaultKeyStore::new(vault_dir).bind_hardware(
                to.into_provider(),
                identity.as_ref(),
                limnium_core::now_ms(),
            )?;
            to_json(report)
        }
        KeyAction::Unbind => {
            ensure_vault_dir(vault_dir)?;
            let identity = RecipientIdentity::load(require_identity(identity, "keys unbind")?)?;
            let report =
                VaultKeyStore::new(vault_dir).unbind_hardware(&identity, limnium_core::now_ms())?;
            to_json(report)
        }
        KeyAction::Status => {
            ensure_vault_dir(vault_dir)?;
            to_json(VaultKeyStore::new(vault_dir).custody_status()?)
        }
        KeyAction::RotateCustody => {
            ensure_vault_dir(vault_dir)?;
            to_json(VaultKeyStore::new(vault_dir).rotate_custody_key(limnium_core::now_ms())?)
        }
        KeyAction::Policy { action } => {
            ensure_vault_dir(vault_dir)?;
            let store = VaultKeyStore::new(vault_dir);
            match action {
                KeyPolicyAction::Show => {
                    let policy = store.custody_policy()?;
                    to_json(serde_json::json!({
                        "require_external": policy.require_external,
                        "require_external_signing": policy.require_external_signing,
                    }))
                }
                KeyPolicyAction::Set {
                    require_external,
                    require_external_signing,
                } => {
                    if !require_external && !require_external_signing {
                        return Err(limnium_core::VaultError::Corrupt(
                            "pass --require-external and/or --require-external-signing (use `limnium keys policy clear` to reset)"
                                .to_string(),
                        ));
                    }
                    let policy = limnium_core::vaultkeys::CustodyPolicy {
                        require_external,
                        require_external_signing,
                    };
                    to_json(store.set_custody_policy(policy, limnium_core::now_ms())?)
                }
                KeyPolicyAction::Clear => to_json(store.set_custody_policy(
                    limnium_core::vaultkeys::CustodyPolicy::default(),
                    limnium_core::now_ms(),
                )?),
            }
        }
        KeyAction::Signer { action } => {
            ensure_vault_dir(vault_dir)?;
            let store = VaultKeyStore::new(vault_dir);
            match action {
                KeySignerAction::Show => to_json(serde_json::json!({
                    "signer": store.external_signer()?,
                })),
                KeySignerAction::Bind { to } => {
                    let report =
                        store.bind_external_signer(to.into_provider(), limnium_core::now_ms())?;
                    to_json(report)
                }
                KeySignerAction::Unbind => {
                    let removed = store.unbind_external_signer(limnium_core::now_ms())?;
                    to_json(serde_json::json!({ "removed": removed }))
                }
            }
        }
    }
}

fn crypto_cmd(vault_dir: &Path, action: CryptoAction, identity: Option<&Path>) -> CmdResult {
    ensure_vault_dir(vault_dir)?;
    match action {
        CryptoAction::Inventory => {
            to_json(limnium_core::crypto_agility::crypto_inventory(vault_dir)?)
        }
        CryptoAction::MigratePlan { to } => to_json(limnium_core::crypto_agility::migration_plan(
            vault_dir,
            to.into_profile(),
        )?),
        CryptoAction::Migrate { to, recipients } => {
            let keys = recipients
                .iter()
                .map(|recipient| parse_recipient_key(recipient))
                .collect::<limnium_core::Result<Vec<_>>>()?;
            to_json(limnium_core::crypto_agility::migrate(
                vault_dir,
                to.into_profile(),
                identity,
                &keys,
                limnium_core::now_ms(),
            )?)
        }
        CryptoAction::Profile { action } => {
            let store = VaultKeyStore::new(vault_dir);
            match action {
                CryptoProfileAction::Show => {
                    let profile = store.crypto_profile()?;
                    let versions: Vec<u8> = [1u8, 2, 3, 4]
                        .into_iter()
                        .filter(|version| profile.allows_envelope_version(*version))
                        .collect();
                    let schemes: Vec<&str> = ["ed25519", "ml-dsa-65", "ml-dsa-87"]
                        .into_iter()
                        .filter(|scheme| profile.allows_signature_scheme(scheme))
                        .collect();
                    to_json(serde_json::json!({
                        "profile": profile.as_str(),
                        "allowed_envelope_versions": versions,
                        "allowed_signature_schemes": schemes,
                    }))
                }
                CryptoProfileAction::Set { profile } => {
                    let report =
                        store.set_crypto_profile(profile.into_profile(), limnium_core::now_ms())?;
                    to_json(report)
                }
            }
        }
    }
}

fn print_crypto_inventory(value: &serde_json::Value) {
    println!(
        "crypto inventory · profile {} · encrypted {}",
        value["profile"].as_str().unwrap_or("?"),
        value["key_wrap"]["encrypted"].as_bool().unwrap_or(false)
    );
    if let Some(version) = value["key_wrap"]["envelope_version"].as_u64() {
        println!(
            "  envelopes: version {version} · {} · {} recipient(s) · generation {}",
            value["key_wrap"]["key_wrap"].as_str().unwrap_or("?"),
            value["key_wrap"]["recipients"]
                .as_array()
                .map_or(0, Vec::len),
            value["key_wrap"]["generation"].as_u64().unwrap_or(0)
        );
    }
    for recipient in value["key_wrap"]["recipients"]
        .as_array()
        .into_iter()
        .flatten()
    {
        let reference = recipient["key_reference"]
            .as_str()
            .map_or_else(String::new, |r| format!(" · ref {r}"));
        println!(
            "    {} · {}{reference}",
            recipient["recipient_id"].as_str().unwrap_or("?"),
            recipient["algorithm"].as_str().unwrap_or("?")
        );
    }
    println!(
        "  custody: {} · bound {} · exportable {}",
        value["key_wrap"]["custody"]["provider"]
            .as_str()
            .unwrap_or("?"),
        value["key_wrap"]["custody"]["bound"]
            .as_bool()
            .unwrap_or(false),
        value["key_wrap"]["custody"]["exportable"]
            .as_bool()
            .unwrap_or(false)
    );
    let signers = value["signers"].as_array().map_or(0, Vec::len);
    println!(
        "  signers: {signers} · manifests {} signed / {} unsigned · anchor {}",
        value["signatures"]["signed_manifests"]
            .as_u64()
            .unwrap_or(0),
        value["signatures"]["unsigned_manifests"]
            .as_u64()
            .unwrap_or(0),
        value["signatures"]["catalog_anchor_scheme"]
            .as_str()
            .unwrap_or("unsigned")
    );
    if let Some(schemes) = value["signatures"]["by_scheme"].as_object() {
        for (scheme, count) in schemes {
            println!("    signature {scheme}: {count}");
        }
    }
    let drops = value["drop_envelopes"]["count"].as_u64().unwrap_or(0);
    if drops > 0 {
        println!("  drop envelopes: {drops}");
    }
    println!(
        "  tls: {} · kx policy {} · groups {}",
        if value["tls"]["enabled"].as_bool().unwrap_or(false) {
            "enabled"
        } else {
            "disabled"
        },
        value["tls"]["kx_policy"].as_str().unwrap_or("compat"),
        value["tls"]["kx_groups"]
            .as_array()
            .map(|groups| groups
                .iter()
                .filter_map(|g| g.as_str())
                .collect::<Vec<_>>()
                .join(", "))
            .unwrap_or_default()
    );
    println!(
        "  recovery kit present: {} · threshold shares in vault: {}",
        value["recovery"]["recovery_kit_present"]
            .as_bool()
            .unwrap_or(false),
        value["recovery"]["threshold_shares_in_vault"]
            .as_bool()
            .unwrap_or(false)
    );
}

fn print_crypto_migrate_plan(value: &serde_json::Value) {
    println!(
        "crypto migration plan · {} → {} · {}",
        value["current_profile"].as_str().unwrap_or("?"),
        value["target_profile"].as_str().unwrap_or("?"),
        if value["ready"].as_bool().unwrap_or(false) {
            "ready"
        } else {
            "gaps found"
        }
    );
    for gap in value["gaps"].as_array().into_iter().flatten() {
        println!(
            "  [{}] {}",
            gap["code"].as_str().unwrap_or("gap"),
            gap["message"].as_str().unwrap_or("")
        );
    }
    for (index, step) in value["steps"].as_array().into_iter().flatten().enumerate() {
        println!(
            "  {}. {} — {}",
            index + 1,
            step["description"].as_str().unwrap_or(""),
            step["command"].as_str().unwrap_or("")
        );
    }
}

fn print_crypto_migrate(value: &serde_json::Value) {
    println!(
        "crypto migration · profile {} · {} · generation {} · envelope version {} · {} recipient(s)",
        value["target_profile"].as_str().unwrap_or("?"),
        if value["rotated"].as_bool().unwrap_or(false) {
            "rotated"
        } else {
            "already compliant"
        },
        value["generation"].as_u64().unwrap_or(0),
        value["envelope_version"].as_u64().unwrap_or(0),
        value["recipients"].as_array().map_or(0, Vec::len)
    );
    println!(
        "  wrap algorithm: {} · drop envelopes rewrapped: {}",
        value["wrap_algorithm"].as_str().unwrap_or("?"),
        value["drop_envelopes_rewrapped"].as_u64().unwrap_or(0)
    );
}

fn print_crypto_profile(value: &serde_json::Value) {
    if value["allowed_envelope_versions"].is_array() {
        println!(
            "crypto profile: {}",
            value["profile"].as_str().unwrap_or("?")
        );
        let versions: Vec<String> = value["allowed_envelope_versions"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|v| v.as_u64().map(|n| n.to_string()))
            .collect();
        println!("  envelope versions: {}", versions.join(", "));
        let schemes: Vec<&str> = value["allowed_signature_schemes"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|s| s.as_str())
            .collect();
        println!("  signature schemes: {}", schemes.join(", "));
    } else {
        println!(
            "crypto profile set: {} (generation {})",
            value["profile"].as_str().unwrap_or("?"),
            value["generation"].as_u64().unwrap_or(0)
        );
    }
}

fn serve_token_cmd(
    vault_dir: &Path,
    action: ServeTokenAction,
    config_path: Option<&Path>,
) -> CmdResult {
    ensure_vault_dir(vault_dir)?;
    let path = config_path.map_or_else(
        || vault_dir.join(limnium_core::serve::SERVE_CONFIG_FILE),
        Path::to_path_buf,
    );
    let mut config = limnium_core::serve::ServeConfig::load_file(&path)?;
    let now = limnium_core::now_ms();
    match action {
        ServeTokenAction::Add {
            label,
            write,
            approve,
            snapshots,
            path_prefix,
            expires_in_hours,
        } => {
            let scope = limnium_core::serve::TokenScope {
                write,
                approve,
                snapshots,
                path_prefix: path_prefix.unwrap_or_default(),
            };
            let expires_ms =
                expires_in_hours.map(|hours| now.saturating_add(hours.saturating_mul(3_600_000)));
            let secret = config.add_token(&label, scope, expires_ms, now)?;
            config.save_file(&path)?;
            Ok(serde_json::json!({
                "label": label,
                "token": secret,
                "config": path.to_string_lossy(),
                "expires_ms": expires_ms,
                "notice": "the token secret is shown once; store it now",
            }))
        }
        ServeTokenAction::List => {
            let tokens = config.token_listing(now);
            Ok(serde_json::json!({ "tokens": tokens }))
        }
        ServeTokenAction::Revoke { label } => {
            if !config.revoke_token(&label) {
                return Err(limnium_core::VaultError::Corrupt(format!(
                    "no share token labelled `{label}`"
                )));
            }
            config.save_file(&path)?;
            Ok(serde_json::json!({ "revoked": label, "config": path.to_string_lossy() }))
        }
    }
}

fn print_serve_token(value: &serde_json::Value) {
    if let Some(secret) = value["token"].as_str() {
        println!(
            "share token `{}` created · expires {}",
            value["label"].as_str().unwrap_or("?"),
            value["expires_ms"]
                .as_u64()
                .map_or_else(|| "never".to_string(), |ms| ms.to_string())
        );
        println!("  token: {secret}");
        println!("  the secret is shown once; store it now");
    } else if let Some(revoked) = value["revoked"].as_str() {
        println!("share token `{revoked}` revoked");
    } else if let Some(tokens) = value["tokens"].as_array() {
        println!("share tokens: {}", tokens.len());
        for token in tokens {
            let snapshots: Vec<String> = token["snapshots"]
                .as_array()
                .map(|items| {
                    items
                        .iter()
                        .filter_map(|v| v.as_u64().map(|n| n.to_string()))
                        .collect()
                })
                .unwrap_or_default();
            let scope = format!(
                "{}{}{}",
                if token["write"].as_bool().unwrap_or(false) {
                    "read-write"
                } else {
                    "read-only"
                },
                if snapshots.is_empty() {
                    String::new()
                } else {
                    format!(" · snapshots {}", snapshots.join(","))
                },
                token["path_prefix"]
                    .as_str()
                    .filter(|p| !p.is_empty())
                    .map_or_else(String::new, |p| format!(" · path {p}/")),
            );
            let expiry = token["expires_ms"].as_u64().map_or_else(
                || "never".to_string(),
                |ms| {
                    format!(
                        "{ms}{}",
                        if token["expired"].as_bool().unwrap_or(false) {
                            " (expired)"
                        } else {
                            ""
                        }
                    )
                },
            );
            println!(
                "  {} · {scope} · expires {expiry}",
                token["label"].as_str().unwrap_or("?")
            );
        }
    }
}

fn key_split_cmd(
    vault_dir: &Path,
    identity: Option<&Path>,
    threshold: u8,
    shares: u8,
    out_dir: Option<PathBuf>,
) -> CmdResult {
    ensure_vault_dir(vault_dir)?;
    let store = VaultKeyStore::new(vault_dir);
    let identity = if store.custody_state()?.is_some() {
        None
    } else {
        Some(RecipientIdentity::load(require_identity(
            identity,
            "key split",
        )?)?)
    };
    let report = store.split_recovery_shares_with(identity.as_ref(), threshold, shares)?;
    if let Some(dir) = out_dir {
        std::fs::create_dir_all(&dir)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let _ = std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700));
        }
        for (index, text) in report.shares.iter().enumerate() {
            let path = dir.join(format!("share-{}.txt", index + 1));
            limnium_core::vaultkeys::atomic_write_private(&path, format!("{text}\n").as_bytes())?;
        }
    }
    to_json(report)
}

fn key_recover_cmd(
    vault_dir: &Path,
    share: Vec<String>,
    share_files: &[PathBuf],
    out: &Path,
    pq: bool,
) -> CmdResult {
    ensure_vault_dir(vault_dir)?;
    if out.exists() {
        return Err(limnium_core::VaultError::Corrupt(format!(
            "refusing to overwrite existing identity file {}",
            out.display()
        )));
    }
    let mut texts = share;
    for path in share_files {
        let content = std::fs::read_to_string(path)?;
        texts.extend(
            content
                .lines()
                .map(str::trim)
                .filter(|line| !line.is_empty())
                .map(str::to_string),
        );
    }
    let new_identity = if pq {
        RecipientIdentity::generate_pq()?
    } else {
        RecipientIdentity::generate()?
    };
    let public = new_identity.public_key();
    let report = VaultKeyStore::new(vault_dir).recover_with_shares(
        &texts,
        &public,
        limnium_core::now_ms(),
    )?;
    new_identity.save(out)?;
    to_json(serde_json::json!({
        "vault_id": report.vault_id,
        "threshold": report.threshold,
        "shares_used": report.shares_used,
        "recipient": report.recipient,
        "recipient_id": report.recipient_id,
        "generation": report.generation,
        "recipients": report.recipients,
        "bytes_written": report.bytes_written,
        "public_key": new_identity.public_key_hex(),
        "algorithm": new_identity.algorithm().as_str(),
        "identity_file": out.to_string_lossy(),
    }))
}

fn rewrap_cmd(vault_dir: &Path, identity: Option<&Path>) -> CmdResult {
    ensure_vault_dir(vault_dir)?;
    let store = VaultKeyStore::new(vault_dir);
    let identity = if store.custody_state()?.is_some() {
        None
    } else {
        Some(RecipientIdentity::load(require_identity(
            identity, "rewrap",
        )?)?)
    };
    let report = store.rewrap_with(identity.as_ref(), limnium_core::now_ms())?;
    to_json(report)
}

/// Map `limnium notify` onto its daemon IPC requests (#91).
fn notify_daemon_request(
    webhook: Option<&str>,
    events: Option<&str>,
    format: Option<&str>,
    remove_webhook: Option<&str>,
    clear: bool,
    test: bool,
    event: Option<&str>,
) -> Result<Request, String> {
    let actions = usize::from(webhook.is_some())
        + usize::from(remove_webhook.is_some())
        + usize::from(clear)
        + usize::from(test);
    if actions > 1 {
        return Err(
            "choose one notify action (--webhook, --remove-webhook, --clear, --test)".to_string(),
        );
    }
    if test {
        if webhook.is_some()
            || remove_webhook.is_some()
            || clear
            || events.is_some()
            || format.is_some()
        {
            return Err(
                "--test cannot be combined with webhook edits, --events, or --format (use --event)"
                    .to_string(),
            );
        }
        return Ok(Request::NotifyTest {
            kind: event.map(str::to_string),
        });
    }
    if event.is_some() {
        return Err("--event requires --test".to_string());
    }
    if events.is_some() && webhook.is_none() {
        return Err("--events requires --webhook".to_string());
    }
    if format.is_some() && webhook.is_none() {
        return Err("--format requires --webhook".to_string());
    }
    if actions == 0 {
        return Ok(Request::Notifications);
    }
    let add_webhook = match webhook {
        Some(url) => {
            let event_list = match events {
                Some(raw_events) => limnium_core::notify::AlertKind::parse_list(raw_events)
                    .map_err(|error| error.to_string())?,
                None => Vec::new(),
            };
            let format = parse_webhook_format(format).map_err(|error| error.to_string())?;
            Some(limnium_core::notify::WebhookConfig::new(url, event_list).with_format(format))
        }
        None => None,
    };
    Ok(Request::NotificationsSet {
        add_webhook,
        remove_webhook: remove_webhook.map(str::to_string),
        clear_webhooks: if clear { Some(true) } else { None },
    })
}

fn parse_webhook_format(
    text: Option<&str>,
) -> Result<limnium_core::notify::WebhookFormat, limnium_core::VaultError> {
    let Some(text) = text else {
        return Ok(limnium_core::notify::WebhookFormat::Generic);
    };
    limnium_core::notify::WebhookFormat::parse(text).ok_or_else(|| {
        limnium_core::VaultError::Corrupt(format!(
            "unknown webhook format `{text}` (expected one of: {})",
            limnium_core::notify::WebhookFormat::ALL
                .iter()
                .map(|format| format.as_str())
                .collect::<Vec<_>>()
                .join(", ")
        ))
    })
}

/// Redacted heartbeat summary for CLI/UI JSON (never the raw URL).
fn heartbeat_summary(
    notifications: &limnium_core::notify::NotificationConfig,
) -> serde_json::Value {
    match notifications.heartbeat.as_ref() {
        Some(heartbeat) => serde_json::json!({
            "webhook": limnium_core::notify::redact_webhook_url(&heartbeat.url),
            "style": heartbeat.style.as_str(),
            "enabled": heartbeat.enabled,
        }),
        None => serde_json::Value::Null,
    }
}

fn notify_list_value(
    cfg: &DaemonConfig,
    alerts: &[limnium_core::notify::AlertRecord],
) -> serde_json::Value {
    serde_json::json!({
        "webhooks": limnium_core::notify::summarize_webhooks(&cfg.notifications),
        "heartbeat": heartbeat_summary(&cfg.notifications),
        "alerts": alerts,
    })
}

/// `limnium notify`: configure webhooks or send a test alert. Config
/// edits take the vault lock like `limnium schedule`; `--test` and
/// `--list` are read-only.
#[allow(clippy::too_many_lines)]
fn notify_cmd(vault_dir: &Path, cmd: &Cmd) -> CmdResult {
    let Cmd::Notify {
        list: _,
        webhook,
        events,
        remove_webhook,
        clear,
        test,
        event,
        format,
    } = cmd
    else {
        return Err(limnium_core::VaultError::Corrupt(
            "internal: not a notify command".to_string(),
        ));
    };
    let actions = usize::from(webhook.is_some())
        + usize::from(remove_webhook.is_some())
        + usize::from(*clear)
        + usize::from(*test);
    if actions > 1 {
        return Err(limnium_core::VaultError::Corrupt(
            "choose one notify action (--webhook, --remove-webhook, --clear, --test)".to_string(),
        ));
    }
    if *test {
        if webhook.is_some()
            || remove_webhook.is_some()
            || *clear
            || events.is_some()
            || format.is_some()
        {
            return Err(limnium_core::VaultError::Corrupt(
                "--test cannot be combined with webhook edits, --events, or --format (use --event)"
                    .to_string(),
            ));
        }
        let kind = match event.as_deref() {
            Some(text) => limnium_core::notify::AlertKind::parse(text).ok_or_else(|| {
                limnium_core::VaultError::Corrupt(format!(
                    "unknown alert event `{text}` (expected one of: {})",
                    limnium_core::notify::AlertKind::ALL
                        .iter()
                        .map(|kind| kind.as_str())
                        .collect::<Vec<_>>()
                        .join(", ")
                ))
            })?,
            None => limnium_core::notify::AlertKind::Test,
        };
        let cfg = DaemonConfig::load(vault_dir)?;
        let message = if kind == limnium_core::notify::AlertKind::Test {
            "This is a Limnium test alert — webhook delivery is working.".to_string()
        } else {
            format!("This is a Limnium test alert for `{}`.", kind.as_str())
        };
        let record = limnium_core::notify::AlertEvent::new(kind, message)
            .with_detail("test", true)
            .to_record(limnium_core::now_ms());
        let outcomes = limnium_core::notify::deliver_record(
            &cfg.notifications,
            &record,
            &limnium_core::notify::HttpWebhookTransport,
        );
        let delivered = outcomes.iter().filter(|outcome| outcome.ok).count();
        let failed = outcomes.len() - delivered;
        return Ok(serde_json::json!({
            "event": kind.as_str(),
            "matched": outcomes.len(),
            "delivered": delivered,
            "failed": failed,
            "results": outcomes,
        }));
    }
    if event.is_some() {
        return Err(limnium_core::VaultError::Corrupt(
            "--event requires --test".to_string(),
        ));
    }
    if events.is_some() && webhook.is_none() {
        return Err(limnium_core::VaultError::Corrupt(
            "--events requires --webhook".to_string(),
        ));
    }
    if format.is_some() && webhook.is_none() {
        return Err(limnium_core::VaultError::Corrupt(
            "--format requires --webhook".to_string(),
        ));
    }
    if actions == 0 {
        let cfg = DaemonConfig::load(vault_dir)?;
        return Ok(notify_list_value(
            &cfg,
            &limnium_core::notify::load_alerts(vault_dir),
        ));
    }
    // Take the same exclusive vault lock as `limnium schedule` direct
    // edits so a running daemon cannot race the config write.
    Vault::open(vault_dir)?;
    let mut cfg = DaemonConfig::load(vault_dir)?;
    if let Some(url) = webhook {
        let event_list = match events {
            Some(raw_events) => limnium_core::notify::AlertKind::parse_list(raw_events)?,
            None => Vec::new(),
        };
        let format = parse_webhook_format(format.as_deref())?;
        cfg.notifications.add_webhook(
            limnium_core::notify::WebhookConfig::new(url.trim(), event_list).with_format(format),
        )?;
    }
    if let Some(url) = remove_webhook {
        if !cfg.notifications.remove_webhook(url) {
            return Err(limnium_core::VaultError::Corrupt(format!(
                "webhook not configured: {}",
                limnium_core::redact_webhook_url(url)
            )));
        }
    }
    if *clear {
        cfg.notifications.clear_webhooks();
    }
    cfg.save(vault_dir)?;
    Ok(notify_list_value(
        &cfg,
        &limnium_core::notify::load_alerts(vault_dir),
    ))
}

/// Record a real alert from a direct CLI command in the alert center and
/// deliver it to the configured webhooks (#211). Test alerts skip this.
fn raise_cli_alert(vault_dir: &Path, event: &limnium_core::notify::AlertEvent) -> CmdResult {
    let cfg = DaemonConfig::load(vault_dir)?;
    let record = event.to_record(limnium_core::now_ms());
    let mut alerts = limnium_core::notify::load_alerts(vault_dir);
    limnium_core::notify::push_alert(&mut alerts, record.clone());
    limnium_core::notify::save_alerts(vault_dir, &alerts)?;
    let outcomes = limnium_core::notify::deliver_record(
        &cfg.notifications,
        &record,
        &limnium_core::notify::HttpWebhookTransport,
    );
    let delivered = outcomes.iter().filter(|outcome| outcome.ok).count();
    Ok(serde_json::json!({
        "kind": record.kind.as_str(),
        "title": record.title,
        "message": record.message,
        "matched": outcomes.len(),
        "delivered": delivered,
        "failed": outcomes.len() - delivered,
        "results": outcomes,
    }))
}

/// Send a test alert (no alert-center record) through the configured
/// webhooks.
fn send_test_alert(vault_dir: &Path, kind: limnium_core::notify::AlertKind) -> CmdResult {
    let cfg = DaemonConfig::load(vault_dir)?;
    let message = if kind == limnium_core::notify::AlertKind::Test {
        "This is a Limnium test alert — webhook delivery is working.".to_string()
    } else {
        format!("This is a Limnium test alert for `{}`.", kind.as_str())
    };
    let record = limnium_core::notify::AlertEvent::new(kind, message)
        .with_detail("test", true)
        .to_record(limnium_core::now_ms());
    let outcomes = limnium_core::notify::deliver_record(
        &cfg.notifications,
        &record,
        &limnium_core::notify::HttpWebhookTransport,
    );
    let delivered = outcomes.iter().filter(|outcome| outcome.ok).count();
    let failed = outcomes.len() - delivered;
    Ok(serde_json::json!({
        "event": kind.as_str(),
        "matched": outcomes.len(),
        "delivered": delivered,
        "failed": failed,
        "results": outcomes,
    }))
}

/// `limnium alerts`: dead-man's-switch heartbeats and test alerts (#211).
/// Stays direct-only (edits take the vault lock like `limnium notify`).
#[allow(clippy::too_many_lines)]
fn alerts_cmd(vault_dir: &Path, action: &AlertsAction) -> CmdResult {
    match action {
        AlertsAction::List => {
            let cfg = DaemonConfig::load(vault_dir)?;
            Ok(notify_list_value(
                &cfg,
                &limnium_core::notify::load_alerts(vault_dir),
            ))
        }
        AlertsAction::Test { event } => {
            let kind = match event.as_deref() {
                Some(text) => limnium_core::notify::AlertKind::parse(text).ok_or_else(|| {
                    limnium_core::VaultError::Corrupt(format!(
                        "unknown alert event `{text}` (expected one of: {})",
                        limnium_core::notify::AlertKind::ALL
                            .iter()
                            .map(|kind| kind.as_str())
                            .collect::<Vec<_>>()
                            .join(", ")
                    ))
                })?,
                None => limnium_core::notify::AlertKind::Test,
            };
            send_test_alert(vault_dir, kind)
        }
        AlertsAction::Heartbeat {
            url,
            style,
            clear,
            test,
            on,
            message,
        } => {
            let style = match style {
                HeartbeatStyleArg::Hc => limnium_core::notify::HeartbeatStyle::Hc,
                HeartbeatStyleArg::Kuma => limnium_core::notify::HeartbeatStyle::Kuma,
                HeartbeatStyleArg::Json => limnium_core::notify::HeartbeatStyle::Json,
            };
            if *clear && url.is_some() {
                return Err(limnium_core::VaultError::Corrupt(
                    "--clear cannot be combined with --url".to_string(),
                ));
            }
            if *test {
                if *clear {
                    return Err(limnium_core::VaultError::Corrupt(
                        "--test cannot be combined with --clear".to_string(),
                    ));
                }
                let phase = limnium_core::notify::HeartbeatPhase::parse(on).ok_or_else(|| {
                    limnium_core::VaultError::Corrupt(format!(
                        "unknown heartbeat phase `{on}` (expected: start, success, failure)"
                    ))
                })?;
                let heartbeat = if let Some(url) = url {
                    limnium_core::notify::HeartbeatConfig::new(url.trim(), style)
                } else {
                    DaemonConfig::load(vault_dir)?
                        .notifications
                        .heartbeat
                        .clone()
                        .ok_or_else(|| {
                            limnium_core::VaultError::Corrupt(
                                "no heartbeat configured; pass --url <URL>".to_string(),
                            )
                        })?
                };
                let config = limnium_core::notify::NotificationConfig {
                    heartbeat: Some(heartbeat),
                    ..Default::default()
                };
                let outcome = limnium_core::notify::deliver_heartbeat(
                    &config,
                    phase,
                    message.as_deref(),
                    limnium_core::now_ms(),
                    &limnium_core::notify::HttpWebhookTransport,
                )
                .ok_or_else(|| {
                    limnium_core::VaultError::Corrupt(
                        "the heartbeat does not send this phase (kuma has no start ping)"
                            .to_string(),
                    )
                })?;
                let ok = outcome.ok;
                let results = vec![outcome];
                let delivered = usize::from(ok);
                return Ok(serde_json::json!({
                    "event": format!("heartbeat-{}", phase.as_str()),
                    "phase": phase.as_str(),
                    "matched": 1,
                    "delivered": delivered,
                    "failed": 1 - delivered,
                    "results": results,
                }));
            }
            if !*clear && url.is_none() {
                let cfg = DaemonConfig::load(vault_dir)?;
                return Ok(notify_list_value(
                    &cfg,
                    &limnium_core::notify::load_alerts(vault_dir),
                ));
            }
            // Config edits take the same exclusive vault lock as `limnium
            // notify` direct edits so a running daemon cannot race the write.
            Vault::open(vault_dir)?;
            let mut cfg = DaemonConfig::load(vault_dir)?;
            if *clear {
                cfg.notifications.clear_heartbeat();
            } else if let Some(url) = url {
                cfg.notifications
                    .set_heartbeat(limnium_core::notify::HeartbeatConfig::new(
                        url.trim(),
                        style,
                    ))?;
            }
            cfg.save(vault_dir)?;
            Ok(notify_list_value(
                &cfg,
                &limnium_core::notify::load_alerts(vault_dir),
            ))
        }
    }
}

/// Build the partial duplicates monitor update from `limnium schedule`
/// flags (`None` when no monitor flag was given).
fn duplicates_monitor_patch_from_args(
    monitor: Option<&str>,
    paths: &[PathBuf],
    min_size: Option<&str>,
    max_files: Option<usize>,
) -> Result<
    Option<limnium_core::duplicates_monitor::DuplicatesMonitorPatch>,
    limnium_core::VaultError,
> {
    use limnium_core::duplicates_monitor::DuplicatesMonitorPatch;
    let mut patch = DuplicatesMonitorPatch::default();
    if let Some(text) = monitor {
        match config::parse_duplicates_monitor(text)? {
            Some(secs) => {
                patch.enabled = Some(true);
                patch.interval_secs = Some(secs);
            }
            None => patch.enabled = Some(false),
        }
    }
    if !paths.is_empty() {
        let mut normalized: Vec<PathBuf> = paths
            .iter()
            .map(|path| std::fs::canonicalize(path).unwrap_or_else(|_| path.clone()))
            .collect();
        normalized.sort();
        normalized.dedup();
        patch.paths = Some(normalized);
    }
    if let Some(text) = min_size {
        patch.min_file_size = Some(limnium_core::parse_size(text).map_err(|error| {
            limnium_core::VaultError::InvalidInput(format!("--duplicates-min-size: {error}"))
        })?);
    }
    if let Some(limit) = max_files {
        if limit == 0 {
            return Err(limnium_core::VaultError::Corrupt(
                "--duplicates-max-files must be greater than zero".to_string(),
            ));
        }
        patch.max_files = Some(limit);
    }
    if patch.is_empty() {
        return Ok(None);
    }
    Ok(Some(patch))
}

/// Parse the `--exclude*` flags (#157) into exclusion rules. `Ok(None)`
/// when no exclusion flag was passed (leave configured rules untouched);
/// `--clear-exclusions` returns `Some(default)` so the caller replaces
/// the configured rules with an empty set.
fn parse_exclusion_flags(
    exclude: &[String],
    exclude_file: Option<&Path>,
    min_size: Option<&str>,
    max_size: Option<&str>,
    clear: bool,
) -> Result<Option<limnium_core::exclusions::ExclusionRules>, limnium_core::VaultError> {
    use limnium_core::exclusions::{parse_exclude_file, ExclusionRules};
    let touched =
        !exclude.is_empty() || exclude_file.is_some() || min_size.is_some() || max_size.is_some();
    if clear {
        if touched {
            return Err(limnium_core::VaultError::Corrupt(
                "--clear-exclusions cannot be combined with --exclude/--exclude-file/--exclude-min-size/--exclude-max-size"
                    .to_string(),
            ));
        }
        return Ok(Some(ExclusionRules::default()));
    }
    if !touched {
        return Ok(None);
    }
    let mut patterns: Vec<String> = exclude
        .iter()
        .map(|pattern| pattern.trim().to_string())
        .collect();
    if let Some(path) = exclude_file {
        let text = std::fs::read_to_string(path)?;
        patterns.extend(parse_exclude_file(&text)?);
    }
    let min_size = min_size
        .map(|text| {
            limnium_core::parse_size(text).map_err(|error| {
                limnium_core::VaultError::InvalidInput(format!("--exclude-min-size: {error}"))
            })
        })
        .transpose()?;
    let max_size = max_size
        .map(|text| {
            limnium_core::parse_size(text).map_err(|error| {
                limnium_core::VaultError::InvalidInput(format!("--exclude-max-size: {error}"))
            })
        })
        .transpose()?;
    let rules = ExclusionRules {
        patterns,
        min_size,
        max_size,
    };
    rules.validate()?;
    Ok(Some(rules))
}

#[allow(clippy::too_many_arguments)]
fn schedule_daemon_request(
    source: Option<&Path>,
    remove_source: Option<&Path>,
    rpo: Option<&str>,
    signing_key: Option<&Path>,
    limits: Option<limnium_core::RateLimitConfig>,
    continuous: Option<limnium_core::ContinuousSyncConfig>,
    duplicates_monitor: Option<limnium_core::duplicates_monitor::DuplicatesMonitorPatch>,
    apfs: Option<bool>,
    exclusions: Option<limnium_cli::ipc::ExclusionUpdate>,
    hooks: Option<&limnium_cli::ipc::HooksUpdate>,
    export: Option<limnium_cli::ipc::ExportSchedulePatch>,
) -> Result<Request, String> {
    if signing_key.is_some() {
        return Err(
            "--signing-key is not supported over daemon IPC; run without --daemon".to_string(),
        );
    }
    let rpo_secs = rpo
        .map(config::parse_rpo)
        .transpose()
        .map_err(|e| e.to_string())?;
    let changed = source.is_some()
        || remove_source.is_some()
        || rpo_secs.is_some()
        || limits.is_some()
        || continuous.is_some()
        || duplicates_monitor.is_some()
        || exclusions.is_some()
        || hooks.is_some()
        || export.is_some();
    if apfs.is_some() {
        if changed {
            return Err(
                "--apfs-snapshot cannot be combined with other schedule changes over daemon IPC"
                    .to_string(),
            );
        }
        return Ok(Request::SetApfsSnapshot {
            enabled: apfs.unwrap_or(false),
        });
    }
    if !changed {
        return Ok(Request::Schedule);
    }
    Ok(Request::ScheduleSet {
        rpo_secs,
        add_source: source.map(|p| p.to_string_lossy().to_string()),
        remove_source: remove_source.map(|p| p.to_string_lossy().to_string()),
        limits,
        continuous,
        duplicates_monitor,
        exclusions,
        hooks: hooks.cloned().map(Box::new),
        export,
    })
}

/// Raw `--hook-*` flag values from `limnium schedule` (#196).
struct HookFlags<'a> {
    pre: &'a [String],
    post: &'a [String],
    post_on_failure: &'a [String],
    timeout_secs: Option<u64>,
    on_pre_failure: Option<&'a str>,
    clear: bool,
    hook_source: Option<&'a str>,
    source: Option<&'a Path>,
}

/// Parse the per-source command-hook flags (#196) into a replacement
/// `HooksUpdate`. `hook_source` names an existing source by path or tag;
/// otherwise `source` (the `--source` being added) is the target.
/// `Ok(None)` means no hook flag was given.
fn hook_flags_update(
    flags: &HookFlags<'_>,
) -> Result<Option<limnium_cli::ipc::HooksUpdate>, String> {
    use limnium_cli::hooks::{PreFailurePolicy, SourceHooks};

    let &HookFlags {
        pre,
        post,
        post_on_failure,
        timeout_secs,
        on_pre_failure,
        clear,
        hook_source,
        source,
    } = flags;
    let touched = !pre.is_empty()
        || !post.is_empty()
        || !post_on_failure.is_empty()
        || timeout_secs.is_some()
        || on_pre_failure.is_some()
        || clear;
    if !touched {
        if hook_source.is_some() {
            return Err(
                "--hook-source requires --hook-pre/--hook-post/--hook-post-on-failure/--hook-timeout/--on-pre-failure/--clear-hooks"
                    .to_string(),
            );
        }
        return Ok(None);
    }
    if hook_source.is_some() && source.is_some() {
        return Err("--hook-source cannot be combined with --source".to_string());
    }
    let Some(target) = hook_source.or_else(|| source.and_then(|path| path.to_str())) else {
        return Err(
            "--hook-pre/--hook-post/--hook-post-on-failure/--hook-timeout/--on-pre-failure/--clear-hooks require --source or --hook-source"
                .to_string(),
        );
    };
    if clear {
        if !pre.is_empty()
            || !post.is_empty()
            || !post_on_failure.is_empty()
            || timeout_secs.is_some()
            || on_pre_failure.is_some()
        {
            return Err("--clear-hooks cannot be combined with other hook flags".to_string());
        }
        return Ok(Some(limnium_cli::ipc::HooksUpdate {
            source: target.to_string(),
            hooks: SourceHooks::default(),
        }));
    }
    let on_pre_failure = match on_pre_failure {
        Some(text) => PreFailurePolicy::parse(text)
            .ok_or_else(|| format!("invalid --on-pre-failure `{text}` (use abort or continue)"))?,
        None => PreFailurePolicy::Abort,
    };
    let hooks = SourceHooks {
        pre: pre.to_vec(),
        post: post.to_vec(),
        post_on_failure: post_on_failure.to_vec(),
        timeout_secs,
        on_pre_failure,
    };
    hooks.validate()?;
    Ok(Some(limnium_cli::ipc::HooksUpdate {
        source: target.to_string(),
        hooks,
    }))
}

/// Build the export-schedule patch from the `--export-*` flags (#209);
/// `Ok(None)` means no export flag was given.
fn export_schedule_patch(
    to: Option<PathBuf>,
    rotate: Option<u32>,
    verify: Option<&str>,
    every: Option<&str>,
    clear: bool,
) -> Result<Option<limnium_cli::ipc::ExportSchedulePatch>, String> {
    let touched = to.is_some() || rotate.is_some() || verify.is_some() || every.is_some();
    if !touched && !clear {
        return Ok(None);
    }
    if clear && touched {
        return Err("--clear-export cannot be combined with --export-* flags".to_string());
    }
    let every_secs = match every {
        Some(text) => Some(
            parse_pause_for_ms(text)
                .ok_or_else(|| format!("invalid --export-every `{text}` (use e.g. 6h, 1d)"))?
                / 1_000,
        ),
        None => None,
    };
    if let Some(0) = every_secs {
        return Err("--export-every must be at least one second".to_string());
    }
    Ok(Some(limnium_cli::ipc::ExportSchedulePatch {
        clear,
        to: to.map(|path| path.to_string_lossy().to_string()),
        rotate,
        verify: verify.map(str::to_string),
        every_secs,
    }))
}

/// Cloud sync fields for `limnium schedule` (#90).
struct ScheduleCloudArgs {
    providers: Vec<String>,
    clear: bool,
    max_objects: Option<usize>,
    bytes_per_second: Option<u64>,
    no_resume: bool,
    allow_archive: bool,
}

impl ScheduleCloudArgs {
    fn touched(&self) -> bool {
        !self.providers.is_empty()
            || self.clear
            || self.max_objects.is_some()
            || self.bytes_per_second.is_some()
            || self.no_resume
            || self.allow_archive
    }
}

/// Parse a `--pause-for` duration (`30m`, `2h`, `1d`, `45s`, or bare
/// seconds) into milliseconds. `None` for empty, zero, or malformed text.
fn parse_pause_for_ms(text: &str) -> Option<u64> {
    let text = text.trim();
    if text.is_empty() {
        return None;
    }
    let (digits, unit_ms) = match text.as_bytes().last()? {
        b's' | b'S' => (&text[..text.len() - 1], 1_000u64),
        b'm' | b'M' => (&text[..text.len() - 1], 60_000u64),
        b'h' | b'H' => (&text[..text.len() - 1], 3_600_000u64),
        b'd' | b'D' => (&text[..text.len() - 1], 86_400_000u64),
        _ => (text, 1_000u64),
    };
    let value: u64 = digits.trim().parse().ok()?;
    if value == 0 {
        return None;
    }
    value.checked_mul(unit_ms)
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
fn schedule(
    vault_dir: &Path,
    source: Option<&Path>,
    remove_source: Option<&Path>,
    rpo: Option<&str>,
    signing_key: Option<&Path>,
    identity: Option<&Path>,
    list: bool,
    limits: Option<limnium_core::RateLimitConfig>,
    continuous: Option<limnium_core::ContinuousSyncConfig>,
    duplicates_monitor: Option<limnium_core::duplicates_monitor::DuplicatesMonitorPatch>,
    apfs: Option<bool>,
    paused: Option<bool>,
    pause_until_ms: Option<u64>,
    cloud: &ScheduleCloudArgs,
    exclusions: Option<&limnium_core::exclusions::ExclusionRules>,
    exclude_source: Option<&Path>,
    hooks: Option<&limnium_cli::ipc::HooksUpdate>,
    export: Option<limnium_cli::ipc::ExportSchedulePatch>,
) -> CmdResult {
    Vault::open(vault_dir)?;
    let changed = source.is_some()
        || remove_source.is_some()
        || rpo.is_some()
        || signing_key.is_some()
        || identity.is_some()
        || continuous.is_some()
        || duplicates_monitor.is_some()
        || exclusions.is_some()
        || exclude_source.is_some()
        || hooks.is_some()
        || export.is_some();
    let limits_changed = limits.is_some();
    let apfs_changed = apfs.is_some();
    let paused_changed = paused.is_some() || pause_until_ms.is_some();
    let cloud_changed = cloud.touched();
    let show =
        list || (!changed && !limits_changed && !cloud_changed && !apfs_changed && !paused_changed);
    let mut cfg = if changed {
        let rpo_secs = rpo.map(config::parse_rpo).transpose()?;
        limnium_cli::setup::apply_schedule_update(
            vault_dir,
            &limnium_cli::setup::ScheduleUpdate {
                rpo_secs,
                source,
                remove_source,
                signing_key,
                identity_key: identity,
                continuous,
                duplicates_monitor,
                exclusions: if exclude_source.is_some() {
                    None
                } else {
                    exclusions.cloned()
                },
                source_exclusions: exclude_source.zip(exclusions.cloned()),
                hooks_update: hooks
                    .as_ref()
                    .map(|update| (update.source.clone(), update.hooks.clone())),
                export,
            },
        )?
    } else {
        DaemonConfig::load(vault_dir)?
    };
    if let Some(limits) = limits {
        limits.validate()?;
        cfg.set_limits(limits);
    }
    if let Some(value) = apfs {
        cfg.apfs_snapshot = value;
    }
    if let Some(until) = pause_until_ms {
        cfg.set_paused_until(Some(until), limnium_core::now_ms());
    } else if let Some(value) = paused {
        cfg.set_paused(value);
    }
    if cloud.clear {
        cfg.set_cloud_sync(None);
    } else if cloud_changed {
        let mut next = cfg.cloud_sync.clone().unwrap_or_default();
        if !cloud.providers.is_empty() {
            let provider_config = limnium_core::provider_route::ProviderConfig::load(vault_dir)?;
            for provider in &cloud.providers {
                if provider_config.endpoint(provider).is_none() {
                    return Err(limnium_core::VaultError::Corrupt(format!(
                        "provider `{provider}` is not configured in providers.json"
                    )));
                }
            }
            next.providers.clone_from(&cloud.providers);
        }
        if next.providers.is_empty() {
            return Err(limnium_core::VaultError::Corrupt(
                "--cloud-sync-providers is required to enable scheduled cloud sync".to_string(),
            ));
        }
        next.enabled = true;
        next.after_snapshot = true;
        if let Some(max_objects) = cloud.max_objects {
            next.max_objects_per_run = Some(max_objects);
        }
        if let Some(rate) = cloud.bytes_per_second {
            next.bytes_per_second = Some(rate);
        }
        if cloud.no_resume {
            next.resume = false;
        }
        if cloud.allow_archive {
            next.allow_archive = true;
        }
        cfg.set_cloud_sync(Some(next));
    }
    if limits_changed || cloud_changed || apfs_changed || paused_changed {
        cfg.save(vault_dir)?;
    }
    if show {
        let value = serde_json::to_value(&cfg)
            .map_err(|e| limnium_core::VaultError::Corrupt(e.to_string()))?;
        return Ok(value);
    }
    Ok(serde_json::json!({
        "sources": cfg.sources.len(),
        "rpo_secs": cfg.rpo_secs,
        "cloud_sync": cfg.cloud_sync,
        "continuous": cfg.continuous,
        "duplicates_monitor": cfg.duplicates_monitor,
        "apfs_snapshot": cfg.apfs_snapshot,
        "paused": cfg.paused,
        "paused_until_ms": cfg.paused_until_ms,
        "exclusions": cfg.exclusions,
        "export": cfg.export,
    }))
}

fn prune_cmd(
    vault_dir: &Path,
    mut policy: RetentionPolicy,
    dry_run: bool,
    identity: Option<&Path>,
) -> CmdResult {
    if policy.is_empty() {
        policy = config::DaemonConfig::load(vault_dir)?
            .retention
            .unwrap_or(RetentionPolicy {
                keep_latest: Some(7),
                ..RetentionPolicy::default()
            });
    }
    with_vault(vault_dir, |vault| -> CmdResult {
        unlock_vault(vault, identity)?;
        if dry_run {
            let preview = vault.prune_preview(&policy)?;
            serde_json::to_value(preview)
                .map_err(|e| limnium_core::VaultError::Corrupt(e.to_string()))
        } else {
            let report = vault.prune_with_policy(&policy)?;
            serde_json::to_value(report)
                .map_err(|e| limnium_core::VaultError::Corrupt(e.to_string()))
        }
    })
}

fn retention_cmd(
    vault_dir: &Path,
    policy_args: PolicyArgs,
    _show: bool,
    clear: bool,
    path: Option<String>,
    clear_paths: bool,
) -> CmdResult {
    let mut cfg = config::DaemonConfig::load(vault_dir)?;
    if clear {
        cfg.retention = None;
        cfg.save(vault_dir)?;
    } else if clear_paths {
        if let Some(retention) = cfg.retention.as_mut() {
            retention.paths.clear();
            if retention.is_empty() {
                cfg.retention = None;
            }
        }
        cfg.save(vault_dir)?;
    } else if let Some(pattern) = path {
        let rule_policy = policy_args.into_policy();
        let mut base = cfg.retention.clone().unwrap_or_default();
        let rule = PathRule {
            path: pattern.clone(),
            policy: rule_policy,
        };
        if let Some(existing) = base.paths.iter_mut().find(|r| r.path == pattern) {
            existing.policy = rule.policy;
        } else {
            base.paths.push(rule);
        }
        base.validate()?;
        cfg.retention = Some(base);
        cfg.save(vault_dir)?;
    } else {
        let policy = policy_args.into_policy();
        if !policy.is_empty() {
            // Setting the global GFS fields keeps any per-path rules.
            let mut next = policy;
            if let Some(existing) = cfg.retention.as_ref() {
                next.paths.clone_from(&existing.paths);
            }
            next.validate()?;
            cfg.retention = Some(next);
            cfg.save(vault_dir)?;
        }
    }
    serde_json::to_value(&cfg.retention)
        .map_err(|e| limnium_core::VaultError::Corrupt(e.to_string()))
}

fn tier_cmd(vault_dir: &Path, action: TierAction, identity: Option<&Path>) -> CmdResult {
    match action {
        TierAction::Plan => with_vault(vault_dir, |vault| -> CmdResult {
            unlock_vault(vault, identity)?;
            let plan = vault.tier_plan()?;
            serde_json::to_value(plan).map_err(|e| limnium_core::VaultError::Corrupt(e.to_string()))
        }),
        TierAction::Apply {
            execute,
            dry_run,
            keep_hot_copy,
        } => with_vault(vault_dir, |vault| -> CmdResult {
            unlock_vault(vault, identity)?;
            if keep_hot_copy && !execute {
                return Err(limnium_core::VaultError::InvalidInput(
                    "tier apply: --keep-hot-copy requires --execute".to_string(),
                ));
            }
            let report = if execute && !dry_run {
                let policy = if keep_hot_copy {
                    limnium_core::HotCopyPolicy::Retain
                } else {
                    limnium_core::HotCopyPolicy::Remove
                };
                vault.tier_apply_execute(policy)?
            } else {
                vault.tier_apply_plan()?
            };
            serde_json::to_value(report)
                .map_err(|e| limnium_core::VaultError::Corrupt(e.to_string()))
        }),
    }
}

#[allow(clippy::fn_params_excessive_bools)]
fn warm_back_cmd(
    vault_dir: &Path,
    all: bool,
    slabs: Vec<String>,
    execute: bool,
    dry_run: bool,
    keep_remote_copy: bool,
    identity: Option<&Path>,
) -> CmdResult {
    let select = match (all, slabs.is_empty()) {
        (true, true) => WarmBackSelect::All,
        (false, false) => WarmBackSelect::Slabs(slabs),
        (true, false) => {
            return Err(limnium_core::VaultError::Corrupt(
                "warm-back: choose either --all or --slab <id>, not both".to_string(),
            ))
        }
        (false, true) => {
            return Err(limnium_core::VaultError::Corrupt(
                "warm-back: select slabs with --all or --slab <id>".to_string(),
            ))
        }
    };
    if keep_remote_copy && !execute {
        return Err(limnium_core::VaultError::InvalidInput(
            "warm-back: --keep-remote-copy requires --execute".to_string(),
        ));
    }
    with_vault(vault_dir, |vault| -> CmdResult {
        unlock_vault(vault, identity)?;
        let report = if execute && !dry_run {
            vault.warm_back_execute(&select, keep_remote_copy)?
        } else {
            vault.warm_back_plan(&select)?
        };
        serde_json::to_value(report).map_err(|e| limnium_core::VaultError::Corrupt(e.to_string()))
    })
}

#[allow(clippy::too_many_lines)]
fn export_cmd(
    vault_dir: &Path,
    json: bool,
    identity: Option<&Path>,
    action: &ExportAction,
) -> CmdResult {
    use limnium_core::airgap;
    match action {
        ExportAction::Sparsebundle { out } => with_vault(vault_dir, |vault| -> CmdResult {
            let report = vault.export_sparsebundle(out)?;
            serde_json::to_value(report)
                .map_err(|e| limnium_core::VaultError::Corrupt(e.to_string()))
        }),
        ExportAction::Init { to } => {
            let media = airgap::init_media(to)?;
            Ok(serde_json::json!({
                "media": media,
                "marker": airgap::EXPORT_MARKER_FILE,
            }))
        }
        ExportAction::Run { to, rotate, verify } => {
            let verify = parse_export_verify(verify)?;
            if *rotate == Some(0) {
                return Err(limnium_core::VaultError::InvalidInput(
                    "--rotate must keep at least one export set".to_string(),
                ));
            }
            ensure_vault_dir(vault_dir)?;
            let now = limnium_core::now_ms();
            let options = airgap::ExportOptions {
                rotate: *rotate,
                verify,
                recovery_kit: true,
                bin_dir: None,
                identity: identity.map(Path::to_path_buf),
                now_ms: now,
                seed: now,
            };
            with_vault(vault_dir, |vault| -> CmdResult {
                unlock_vault(vault, identity)?;
                let report = airgap::export(vault, to, &options)?;
                Ok(serde_json::json!({
                    "manifest": serde_json::to_value(&report.manifest)?,
                    "media": report.media.to_string_lossy(),
                    "rotated": report.rotated,
                }))
            })
        }
        ExportAction::Verify { to, set, verify } => {
            let verify = parse_export_verify(verify)?;
            let verification =
                airgap::verify_set(to, set.as_deref(), verify, limnium_core::now_ms(), identity)?;
            to_json(verification)
        }
        ExportAction::List { to } => {
            let media = airgap::media(to)?;
            let sets = airgap::list_sets(to)?;
            Ok(serde_json::json!({ "media": media, "sets": sets }))
        }
        ExportAction::Nbd {
            snapshot,
            listen,
            auth_token_ref,
            max_retrieval_tier,
            dry_run,
        } => {
            let listen = limnium_core::nbd::NbdListen::parse(listen)?;
            let auth_token = auth_token_ref
                .as_deref()
                .map(limnium_core::target::resolve_token_ref)
                .transpose()?
                .map(limnium_core::credentials::SecretString::new);
            let ceiling = parse_ceiling(max_retrieval_tier.as_deref())?;
            let options = limnium_core::nbd::NbdOptions {
                snapshot: *snapshot,
                listen,
                export_name: limnium_core::nbd::NBD_DEFAULT_EXPORT_NAME.to_string(),
                auth_token,
                max_retrieval_tier: ceiling,
                dry_run: *dry_run,
                identity: identity.map(Path::to_path_buf),
            };
            let server = limnium_core::nbd::NbdServer::start(vault_dir, &options)?;
            let info = serde_json::to_value(server.info())
                .map_err(|error| limnium_core::VaultError::Corrupt(error.to_string()))?;
            if json {
                println!("{info}");
            } else {
                println!("{}", server.info().projected_cost.render());
                println!(
                    "limnium NBD export: snapshot {} · export {} · {} bytes · listen {} (read-only{}{})",
                    server.info().snapshot,
                    server.info().export_name,
                    server.info().size,
                    server.info().listen,
                    if server.info().auth_required {
                        " · bearer auth"
                    } else {
                        ""
                    },
                    if server.info().dry_run {
                        " · dry-run cost gate"
                    } else {
                        ""
                    },
                );
            }
            let _ = std::io::Write::flush(&mut std::io::stdout());
            server.wait();
            Ok(info)
        }
        ExportAction::NbdScripts {
            snapshot,
            listen,
            out,
            auth_token_ref,
            overwrite,
        } => {
            if let Some(reference) = auth_token_ref.as_deref() {
                limnium_core::credentials::CredentialRef::parse(reference).map_err(|error| {
                    limnium_core::VaultError::InvalidInput(format!(
                        "invalid --auth-token-ref: {error}"
                    ))
                })?;
            }
            let config = limnium_core::connect_scripts::NbdConnectConfig {
                listen: listen.clone(),
                export_name: limnium_core::nbd::NBD_DEFAULT_EXPORT_NAME.to_string(),
                auth_required: auth_token_ref.is_some(),
                snapshot: *snapshot,
            };
            let report =
                limnium_core::connect_scripts::write_nbd_client_scripts(out, &config, *overwrite)?;
            serde_json::to_value(report)
                .map_err(|error| limnium_core::VaultError::Corrupt(error.to_string()))
        }
        ExportAction::Bagit {
            snapshot,
            to,
            rocrate,
            source_org,
            contact,
            description,
        } => with_vault(vault_dir, |vault| -> CmdResult {
            unlock_vault(vault, identity)?;
            let report = limnium_core::bagit::export_bagit(
                vault,
                *snapshot,
                to,
                &limnium_core::bagit::BagitOptions {
                    rocrate: *rocrate,
                    source_organization: source_org.clone(),
                    contact: contact.clone(),
                    description: description.clone(),
                },
            )?;
            serde_json::to_value(report)
                .map_err(|error| limnium_core::VaultError::Corrupt(error.to_string()))
        }),
        ExportAction::BagitVerify { dir } => {
            let verification = limnium_core::bagit::verify_bagit(dir)?;
            serde_json::to_value(verification)
                .map_err(|error| limnium_core::VaultError::Corrupt(error.to_string()))
        }
    }
}

fn parse_export_verify(
    text: &str,
) -> Result<limnium_core::airgap::ExportVerify, limnium_core::VaultError> {
    limnium_core::airgap::ExportVerify::parse(text).ok_or_else(|| {
        limnium_core::VaultError::InvalidInput(format!(
            "invalid --verify `{text}` (use sample, full, or none)"
        ))
    })
}

fn providers_cmd(args: &ProvidersArgs) -> CmdResult {
    let parse = limnium_core::VaultError::Corrupt;
    let size_bytes = limnium_core::cost::parse_size(&args.size).map_err(parse)?;
    let profile = limnium_core::cost::Profile::parse(&args.profile).ok_or_else(|| {
        parse(format!(
            "unknown profile `{}` (active | archive | mixed)",
            args.profile
        ))
    })?;
    let redundancy = limnium_core::cost::Redundancy::parse(&args.redundancy).map_err(parse)?;
    let slab_bytes = limnium_core::cost::parse_size(&args.slab_size).map_err(parse)?;
    let retrieval_bytes = match args.retrieval.as_deref() {
        Some(text) => limnium_core::cost::parse_size(text).map_err(parse)?,
        None => 0,
    };
    let egress_bytes = match args.egress.as_deref() {
        Some(text) => limnium_core::cost::parse_size(text).map_err(parse)?,
        None => 0,
    };
    let book = limnium_core::cost::PriceBook::default_2026();
    let request = limnium_core::cost::EstimateRequest {
        size_bytes,
        profile,
        redundancy,
        slab_bytes,
        retrieval_bytes,
        egress_bytes,
    };
    let report = limnium_core::cost::estimate_providers(&book, &request);
    serde_json::to_value(report).map_err(|e| limnium_core::VaultError::Corrupt(e.to_string()))
}

#[allow(clippy::too_many_lines)]
fn source_cmd(vault_dir: &Path, action: SourceAction) -> CmdResult {
    match action {
        SourceAction::Add {
            id,
            kind,
            services,
            token_ref,
            client_id,
            client_secret_ref,
            token_url,
            drive_base,
            gmail_base,
            calendar_base,
            people_base,
            chat_base,
            admin_base,
            calendars,
            graph_base,
            mail_folders,
            api_base,
            credential_ref,
            site,
            organization,
            repositories,
            projects,
            tables,
            channels,
            sync_every_secs,
            endpoint,
            username,
            app_password_ref,
            remote_path,
            chunk_bytes,
            max_attempts,
            retry_delay_ms,
            timeout_secs,
            max_retry_after_ms,
        } => {
            let kind = limnium_core::saas::SourceKind::parse(&kind).ok_or_else(|| {
                limnium_core::VaultError::InvalidInput(format!(
                    "unknown source kind `{kind}` (use google-workspace, microsoft-365, nextcloud,                      salesforce, servicenow, slack, box, dropbox, jira, confluence, github, gitlab)"
                ))
            })?;
            let mut source = limnium_core::saas::SourceEndpoint::new(id, kind);
            source.services = services;
            if let Some(value) = token_ref {
                source.token_ref = value;
            }
            if let Some(value) = client_id {
                source.client_id = value;
            }
            source.client_secret_ref = client_secret_ref;
            source.token_url = token_url;
            source.drive_base = drive_base;
            source.gmail_base = gmail_base;
            source.calendar_base = calendar_base;
            source.people_base = people_base;
            source.chat_base = chat_base;
            source.admin_base = admin_base;
            source.calendars = calendars;
            source.graph_base = graph_base;
            source.mail_folders = mail_folders;
            source.api_base = api_base;
            if let Some(value) = credential_ref {
                source.credential_ref = value;
            }
            source.site = site;
            source.organization = organization;
            source.repositories = repositories;
            source.projects = projects;
            source.tables = tables;
            source.channels = channels;
            source.sync_every_secs = sync_every_secs;
            source.endpoint = endpoint;
            source.username = username;
            source.app_password_ref = app_password_ref;
            source.remote_path = remote_path;
            if let Some(value) = chunk_bytes {
                source.chunk_bytes = value;
            }
            if let Some(value) = max_attempts {
                source.max_attempts = value;
            }
            if let Some(value) = retry_delay_ms {
                source.retry_delay_ms = value;
            }
            if let Some(value) = timeout_secs {
                source.timeout_secs = value;
            }
            if let Some(value) = max_retry_after_ms {
                source.max_retry_after_ms = value;
            }
            with_vault(vault_dir, |vault| -> CmdResult {
                let config = limnium_core::saas::add_source_endpoint(vault.dir(), source)?;
                to_json(config)
            })
        }
        SourceAction::List => with_vault(vault_dir, |vault| -> CmdResult {
            let config = limnium_core::saas::load_source_config(vault.dir())?;
            to_json(config)
        }),
        SourceAction::Remove { id } => with_vault(vault_dir, |vault| -> CmdResult {
            let config = limnium_core::saas::remove_source_endpoint(vault.dir(), &id)?;
            to_json(config)
        }),
        SourceAction::Sync { id, tag } => with_vault(vault_dir, |vault| -> CmdResult {
            let options = limnium_core::saas::SourceSyncOptions { tag };
            match id {
                Some(id) => to_json(limnium_core::saas::sync_source(vault, &id, &options)?),
                None => to_json(limnium_core::saas::sync_all_sources(vault, &options)?),
            }
        }),
        SourceAction::Status { id } => with_vault(vault_dir, |vault| -> CmdResult {
            let statuses = limnium_core::saas::source_status(vault.dir(), id.as_deref())?;
            to_json(statuses)
        }),
        SourceAction::Export {
            id,
            to,
            format,
            dry_run,
            overwrite,
            snapshot,
        } => {
            let format =
                limnium_core::saas::SourceExportFormat::parse(&format).ok_or_else(|| {
                    limnium_core::VaultError::InvalidInput(format!(
                        "unknown export format `{format}` (use native, eml, ics, json, or csv)"
                    ))
                })?;
            let options = limnium_core::saas::SourceExportOptions {
                to,
                format,
                dry_run,
                overwrite,
                snapshot,
            };
            with_vault(vault_dir, |vault| -> CmdResult {
                to_json(limnium_core::saas::export_source(vault, &id, &options)?)
            })
        }
        SourceAction::Verify { id } => with_vault(vault_dir, |vault| -> CmdResult {
            to_json(limnium_core::saas::verify_source(vault, &id)?)
        }),
        SourceAction::Cost { id } => with_vault(vault_dir, |vault| -> CmdResult {
            to_json(limnium_core::saas::estimate_source_cost(vault.dir(), &id)?)
        }),
    }
}

#[allow(clippy::too_many_lines)]
fn db_cmd(vault_dir: &Path, action: DbAction, identity: Option<&Path>) -> CmdResult {
    use limnium_core::db;
    match action {
        DbAction::Add {
            id,
            engine,
            host,
            port,
            database,
            username,
            password_ref,
            tls_mode,
            tls_ca,
            tls_client_cert,
            tls_client_key,
            tls_server_name,
            schedule_secs,
            keep_base,
            keep_logs,
            keep_log_days,
            timeout_secs,
            replication_slot,
            wal_segment_bytes,
            no_lock_tables,
            schema,
            server_id,
            oplog_batch,
            auth_source,
            redis_db,
            backup_dir,
        } => {
            let engine = db::DbEngine::parse(&engine).ok_or_else(|| {
                limnium_core::VaultError::InvalidInput(format!(
                    "unknown db engine `{engine}` (use postgres, mysql, mariadb, sqlserver, mongodb, or redis)"
                ))
            })?;
            let tls_mode = db::DbTlsMode::parse(&tls_mode).ok_or_else(|| {
                limnium_core::VaultError::InvalidInput(format!(
                    "unknown tls mode `{tls_mode}` (use disable, prefer, require, verify-ca, or verify-full)"
                ))
            })?;
            let mut source = db::DbSource::new(id, engine);
            source.host = host;
            source.port = port;
            source.database = database;
            source.username = username;
            source.password_ref = password_ref;
            source.tls = db::DbTlsConfig {
                mode: tls_mode,
                ca_file: tls_ca,
                client_cert: tls_client_cert,
                client_key: tls_client_key,
                server_name: tls_server_name,
            };
            source.schedule_secs = schedule_secs;
            if let Some(value) = keep_base {
                source.retention.keep_base = value;
            }
            if let Some(value) = keep_logs {
                source.retention.keep_logs = value;
            }
            if let Some(value) = keep_log_days {
                source.retention.keep_log_days = value;
            }
            if let Some(value) = timeout_secs {
                source.timeout_secs = value;
            }
            source.options.replication_slot = replication_slot;
            source.options.wal_segment_bytes = wal_segment_bytes;
            if no_lock_tables {
                source.options.lock_tables = Some(false);
            }
            source.options.schema = schema;
            source.options.server_id = server_id;
            source.options.oplog_batch = oplog_batch;
            source.options.auth_source = auth_source;
            source.options.redis_db = redis_db;
            source.options.backup_dir = backup_dir;
            with_vault(vault_dir, |vault| -> CmdResult {
                let config = db::add_source(vault.dir(), source)?;
                to_json(config)
            })
        }
        DbAction::List { id } | DbAction::Status { id } => {
            with_vault(vault_dir, |vault| -> CmdResult {
                to_json(db::list(vault.dir(), id.as_deref())?)
            })
        }
        DbAction::Remove { id } => with_vault(vault_dir, |vault| -> CmdResult {
            let config = db::remove_source(vault.dir(), &id)?;
            to_json(config)
        }),
        DbAction::Backup {
            id,
            kind,
            tag,
            dry_run,
            max_log_records,
            due,
        } => {
            let kind = db::DbBackupKind::parse(&kind).ok_or_else(|| {
                limnium_core::VaultError::InvalidInput(format!(
                    "unknown backup kind `{kind}` (use auto, full, snapshot, differential, or log)"
                ))
            })?;
            let options = db::DbBackupOptions {
                kind,
                tag,
                dry_run,
                max_log_records,
            };
            with_vault(vault_dir, |vault| -> CmdResult {
                unlock_vault(vault, identity)?;
                if due {
                    let backend: std::sync::Arc<dyn limnium_core::credentials::KeychainBackend> =
                        std::sync::Arc::new(limnium_core::credentials::SystemKeychain);
                    return to_json(db::backup_due(vault, limnium_core::now_ms(), backend)?);
                }
                let id = id.ok_or_else(|| {
                    limnium_core::VaultError::InvalidInput(
                        "db backup needs --id <source> (or --due for scheduled sources)"
                            .to_string(),
                    )
                })?;
                to_json(db::backup(vault, &id, &options)?)
            })
        }
        DbAction::Restore {
            id,
            backup,
            to,
            target_time,
            target_lsn,
            overwrite,
            dry_run,
        } => {
            let target_time_ms = target_time
                .as_deref()
                .map(db::parse_target_time)
                .transpose()?;
            let target_lsn = target_lsn.as_deref().map(db::parse_lsn).transpose()?;
            let options = db::DbRestoreOptions {
                backup,
                to,
                target_time_ms,
                target_lsn,
                overwrite,
                dry_run,
            };
            with_vault(vault_dir, |vault| -> CmdResult {
                unlock_vault(vault, identity)?;
                to_json(db::restore(vault, &id, &options)?)
            })
        }
        DbAction::Pitr {
            id,
            target_time,
            target_lsn,
            backup,
            to,
            overwrite,
            dry_run,
        } => {
            let target_time_ms = target_time
                .as_deref()
                .map(db::parse_target_time)
                .transpose()?;
            let target_lsn = target_lsn.as_deref().map(db::parse_lsn).transpose()?;
            let options = db::DbRestoreOptions {
                backup,
                to,
                target_time_ms,
                target_lsn,
                overwrite,
                dry_run,
            };
            with_vault(vault_dir, |vault| -> CmdResult {
                unlock_vault(vault, identity)?;
                to_json(db::pitr(vault, &id, &options)?)
            })
        }
        DbAction::Verify {
            id,
            drill,
            sample,
            seed,
        } => with_vault(vault_dir, |vault| -> CmdResult {
            unlock_vault(vault, identity)?;
            let options = db::DbVerifyOptions {
                drill,
                sample,
                seed,
            };
            let config = db::load_config(vault.dir())?;
            if let Some(id) = id {
                to_json(db::verify(vault, &id, &options)?)
            } else {
                let mut reports = Vec::new();
                for source in &config.sources {
                    reports.push(db::verify(vault, &source.id, &options)?);
                }
                to_json(reports)
            }
        }),
    }
}

#[allow(clippy::too_many_lines)]
fn print_db(value: &serde_json::Value) {
    if let Some(items) = value.as_array() {
        for item in items {
            print_db(item);
        }
        return;
    }
    if let Some(sources) = value.get("sources").and_then(serde_json::Value::as_array) {
        if sources.is_empty() {
            println!("no database sources configured");
        }
        for source in sources {
            let src = &source["source"];
            let state = &source["state"];
            println!(
                "db {} · {} · {}:{} · {} backup(s) · {} segment(s) · checkpoint {}",
                src["id"].as_str().unwrap_or("?"),
                src["engine"].as_str().unwrap_or("?"),
                src["host"].as_str().unwrap_or("?"),
                if src["port"].is_null() {
                    "default".to_string()
                } else {
                    src["port"].to_string()
                },
                state["backups"].as_array().map_or(0, Vec::len),
                state["segments"].as_array().map_or(0, Vec::len),
                if state["checkpoint"].is_null() {
                    "none".to_string()
                } else {
                    state["checkpoint"].to_string()
                },
            );
        }
        if let Some(backups) = value.get("backups").and_then(serde_json::Value::as_array) {
            for backup in backups {
                println!(
                    "  {} · {} · {} · snapshot #{} · {} B · {} file(s) · {} segment(s) · {}",
                    backup["id"].as_str().unwrap_or("?"),
                    backup["kind"].as_str().unwrap_or("?"),
                    backup["created_ms"],
                    backup["snapshot_seq"],
                    backup["bytes"],
                    backup["files"],
                    backup["segments"],
                    backup["position"],
                );
            }
        }
        return;
    }
    if let Some(mode) = value.get("mode").and_then(serde_json::Value::as_str) {
        println!(
            "db {} · source {} · base {} · {} segment(s) · {} file(s) · {} ms{}",
            mode,
            value["source"].as_str().unwrap_or("?"),
            value["base_backup"].as_str().unwrap_or("?"),
            value["segments"].as_array().map_or(0, Vec::len),
            value["files"].as_array().map_or(0, Vec::len),
            value["duration_ms"],
            if value["dry_run"].as_bool().unwrap_or(false) {
                " · dry-run"
            } else {
                ""
            }
        );
        for note in value["notes"].as_array().into_iter().flatten() {
            println!("  {}", note.as_str().unwrap_or(""));
        }
        return;
    }
    if value.get("backup_id").is_some() && value.get("kind").is_some() {
        let estimate = value.get("cost_estimate");
        println!(
            "db backup {}{} · {} · {} · +{} B{}",
            value["backup_id"].as_str().unwrap_or("?"),
            if value["dry_run"].as_bool().unwrap_or(false) {
                " (dry-run)"
            } else {
                ""
            },
            value["kind"].as_str().unwrap_or("?"),
            value["source"].as_str().unwrap_or("?"),
            value["bytes_written"],
            estimate.map_or_else(String::new, |cost| format!(
                " · projected {} B{}",
                cost["projected_total_bytes"],
                cost["monthly_cost_usd"]
                    .as_f64()
                    .map_or_else(String::new, |usd| format!(" · ~${usd:.4}/mo"))
            )),
        );
        if let Some(seq) = value["snapshot"]["seq"].as_u64() {
            println!(
                "  snapshot #{seq} · tag {}",
                value["snapshot"]["tag"].as_str().unwrap_or("?")
            );
        }
        for note in value["notes"].as_array().into_iter().flatten() {
            println!("  {}", note.as_str().unwrap_or(""));
        }
        return;
    }
    if (value.get("ok").is_some() && value.get("corrupted").is_some())
        || value.get("backups_verified").is_some()
    {
        println!(
            "db verify · source {} · {} · {} backup(s) · {} segment(s) · {} file(s) · {} B{}",
            value["source"].as_str().unwrap_or("?"),
            if value["ok"].as_bool().unwrap_or(false) {
                "ok"
            } else {
                "FAILED"
            },
            value["backups_verified"],
            value["segments_verified"],
            value["files_verified"],
            value["bytes_verified"],
            value["drill"]
                .as_object()
                .map_or_else(String::new, |_| " · drill run".to_string()),
        );
        for item in value["corrupted"].as_array().into_iter().flatten() {
            println!(
                "  corrupt {} {}: {}",
                item["kind"].as_str().unwrap_or("?"),
                item["name"].as_str().unwrap_or("?"),
                item["error"].as_str().unwrap_or("?")
            );
        }
        return;
    }
    if value.get("reports").is_some() || value.get("failures").is_some() {
        let reports = value["reports"].as_array().map_or(0, Vec::len);
        let failures = value["failures"].as_array().map_or(0, Vec::len);
        println!("db backup --due · {reports} backup(s) · {failures} failure(s)");
        for item in value["failures"].as_array().into_iter().flatten() {
            println!(
                "  failed {}: {}",
                item["source"].as_str().unwrap_or("?"),
                item["error"].as_str().unwrap_or("?")
            );
        }
        return;
    }
    println!("{value}");
}

#[allow(clippy::too_many_lines)]
fn provider_cmd(vault_dir: &Path, action: ProviderAction, json: bool) -> CmdResult {
    match action {
        ProviderAction::Add {
            id,
            dir,
            url,
            latency_ms,
            storage_class,
            allow_archive,
            s3,
            gcs,
            azure,
            webdav,
            oauth,
            sftp,
            smb,
            tls,
        } => provider_add_cmd(
            vault_dir,
            &id,
            dir.as_deref(),
            url.as_deref(),
            &s3,
            &gcs,
            &azure,
            &webdav,
            &oauth,
            &sftp,
            &smb,
            &tls,
            latency_ms.unwrap_or(0),
            storage_class.as_deref(),
            allow_archive,
        ),
        ProviderAction::OAuth {
            provider,
            client_id,
            client_secret_ref,
            token_file,
            token_ref,
            flow,
            scope,
            token_url,
            device_url,
            auth_url,
            max_wait_secs,
        } => provider_oauth_cmd(
            vault_dir,
            &provider,
            &client_id,
            client_secret_ref.as_deref(),
            token_file.as_deref(),
            token_ref.as_deref(),
            &flow,
            scope.as_deref(),
            token_url.as_deref(),
            device_url.as_deref(),
            auth_url.as_deref(),
            max_wait_secs,
        ),
        ProviderAction::Remove { id } => with_vault(vault_dir, |vault| -> CmdResult {
            let config = limnium_core::cloud::remove_provider_endpoint(vault, &id)?;
            to_json(config)
        }),
        ProviderAction::List => with_vault(vault_dir, |vault| -> CmdResult {
            let config = vault.provider_config()?;
            let stats = vault.provider_stats();
            let ledger = vault.provider_ledger();
            Ok(serde_json::json!({
                "providers": config.providers,
                "allow_archive": config.allow_archive,
                "stats": stats,
                "egress": ledger,
            }))
        }),
        ProviderAction::Place { providers } => {
            if providers.is_empty() {
                return Err(limnium_core::VaultError::Corrupt(
                    "at least one --providers id is required".to_string(),
                ));
            }
            with_vault(vault_dir, |vault| -> CmdResult {
                let report = vault.place_provider_replicas(&providers)?;
                serde_json::to_value(report)
                    .map_err(|e| limnium_core::VaultError::Corrupt(e.to_string()))
            })
        }
        ProviderAction::Test { id, write_probe } => {
            let config = limnium_core::provider_route::ProviderConfig::load(vault_dir)?;
            config.validate()?;
            let endpoint = config.endpoint(&id).cloned().ok_or_else(|| {
                limnium_core::VaultError::Corrupt(format!(
                    "provider `{id}` is not configured in providers.json"
                ))
            })?;
            let report =
                limnium_core::cloud::test_provider_endpoint(vault_dir, &endpoint, write_probe)?;
            to_json(report)
        }
        ProviderAction::Bootstrap { id, create_bucket } => {
            let config = limnium_core::provider_route::ProviderConfig::load(vault_dir)?;
            config.validate()?;
            let endpoint = config.endpoint(&id).cloned().ok_or_else(|| {
                limnium_core::VaultError::Corrupt(format!(
                    "provider `{id}` is not configured in providers.json"
                ))
            })?;
            let report =
                limnium_core::cloud::bootstrap_provider(vault_dir, &endpoint, create_bucket)?;
            if !report.layout_ok {
                return Err(limnium_core::VaultError::Corrupt(format!(
                    "layout validation failed for provider `{id}`: {}",
                    report.warnings.join("; ")
                )));
            }
            to_json(report)
        }
        ProviderAction::Sync {
            providers,
            dry_run,
            no_resume,
            allow_archive,
            max_objects,
            bytes_per_second,
        } => {
            let options = limnium_core::cloud::CloudSyncOptions {
                providers,
                dry_run,
                resume: !no_resume,
                allow_archive,
                max_objects,
                bytes_per_second,
            };
            with_vault(vault_dir, |vault| -> CmdResult {
                if !json && !options.dry_run {
                    let preview_options = limnium_core::cloud::CloudSyncOptions {
                        dry_run: true,
                        ..options.clone()
                    };
                    if let Ok(preview) =
                        limnium_core::cloud::cloud_sync(vault, &preview_options, &mut |_| {})
                    {
                        print_sync_preview_stderr(&preview);
                    }
                }
                let mut progress = |event: &limnium_core::cloud::CloudSyncProgress| {
                    if !json {
                        eprintln!(
                            "  ↑ {} {} ({}) [{}/{}]",
                            event.provider,
                            event.object,
                            fmt_bytes(event.bytes),
                            event.index,
                            event.total
                        );
                    }
                };
                let report = limnium_core::cloud::cloud_sync(vault, &options, &mut progress)?;
                to_json(report)
            })
        }
        ProviderAction::Setup {
            id,
            dir,
            url,
            latency_ms,
            storage_class,
            s3,
            gcs,
            azure,
            webdav,
            oauth,
            sftp,
            smb,
            tls,
            create_bucket,
            no_test,
            no_sync,
            write_probe,
            dry_run,
            no_resume,
            schedule,
            allow_archive,
            max_objects,
            bytes_per_second,
        } => {
            let transport = build_provider_transport(
                &id,
                dir.as_deref(),
                url.as_deref(),
                &s3,
                &gcs,
                &azure,
                &webdav,
                &oauth,
                &sftp,
                &smb,
                &tls,
            )?;
            let latency = latency_ms.unwrap_or(0);
            with_vault(vault_dir, |vault| -> CmdResult {
                let config = apply_provider_endpoint(
                    vault,
                    &id,
                    transport,
                    latency,
                    storage_class.as_deref(),
                    allow_archive,
                )?;
                let endpoint = config.endpoint(&id).cloned().ok_or_else(|| {
                    limnium_core::VaultError::Corrupt(format!("provider `{id}` missing after add"))
                })?;
                let bootstrap = if matches!(
                    endpoint.transport,
                    limnium_core::provider_route::ProviderTransport::Http { .. }
                ) {
                    None
                } else {
                    let report = limnium_core::cloud::bootstrap_provider(
                        vault.dir(),
                        &endpoint,
                        create_bucket,
                    )?;
                    if !report.layout_ok {
                        return Err(limnium_core::VaultError::Corrupt(format!(
                            "layout validation failed for provider `{id}`: {}",
                            report.warnings.join("; ")
                        )));
                    }
                    Some(report)
                };
                let test = if no_test {
                    None
                } else {
                    Some(limnium_core::cloud::test_provider_endpoint(
                        vault.dir(),
                        &endpoint,
                        write_probe,
                    )?)
                };
                let mut sync_report = None;
                if !no_sync {
                    let options = limnium_core::cloud::CloudSyncOptions {
                        providers: vec![id.clone()],
                        dry_run,
                        resume: !no_resume,
                        allow_archive,
                        max_objects,
                        bytes_per_second,
                    };
                    if !json && !options.dry_run {
                        let preview_options = limnium_core::cloud::CloudSyncOptions {
                            dry_run: true,
                            ..options.clone()
                        };
                        if let Ok(preview) =
                            limnium_core::cloud::cloud_sync(vault, &preview_options, &mut |_| {})
                        {
                            print_sync_preview_stderr(&preview);
                        }
                    }
                    let mut progress = |event: &limnium_core::cloud::CloudSyncProgress| {
                        if !json {
                            eprintln!(
                                "  ↑ {} {} ({}) [{}/{}]",
                                event.provider,
                                event.object,
                                fmt_bytes(event.bytes),
                                event.index,
                                event.total
                            );
                        }
                    };
                    let report = limnium_core::cloud::cloud_sync(vault, &options, &mut progress)?;
                    sync_report = Some(report);
                }
                let mut scheduled = false;
                if schedule {
                    let mut daemon = DaemonConfig::load(vault.dir())?;
                    let mut next = daemon.cloud_sync.clone().unwrap_or_default();
                    if !next.providers.contains(&id) {
                        next.providers.push(id.clone());
                    }
                    next.enabled = true;
                    next.after_snapshot = true;
                    next.resume = !no_resume;
                    if allow_archive {
                        next.allow_archive = true;
                    }
                    if max_objects.is_some() {
                        next.max_objects_per_run = max_objects;
                    }
                    if bytes_per_second.is_some() {
                        next.bytes_per_second = bytes_per_second;
                    }
                    daemon.set_cloud_sync(Some(next));
                    daemon.save(vault.dir())?;
                    scheduled = true;
                }
                Ok(serde_json::json!({
                    "provider": endpoint,
                    "test": test,
                    "bootstrap": bootstrap,
                    "sync": sync_report,
                    "scheduled": scheduled,
                    "config": config,
                }))
            })
        }
    }
}

fn build_s3_transport(
    s3: &S3AddArgs,
) -> Result<Option<limnium_core::provider_route::ProviderTransport>, limnium_core::VaultError> {
    use limnium_core::s3::{
        S3CredentialRef, S3RestoreConfig, S3Transport, DEFAULT_MAX_ATTEMPTS,
        DEFAULT_MULTIPART_THRESHOLD, DEFAULT_PART_SIZE, DEFAULT_REGION, DEFAULT_RETRY_DELAY_MS,
    };
    let Some(endpoint) = &s3.endpoint else {
        return Ok(None);
    };
    let bucket = s3.bucket.clone().ok_or_else(|| {
        limnium_core::VaultError::Corrupt("--bucket is required with --s3-endpoint".to_string())
    })?;
    let mut credentials = S3CredentialRef::default();
    if let Some(env) = &s3.access_key_env {
        credentials.access_key_env.clone_from(env);
    }
    if let Some(env) = &s3.secret_key_env {
        credentials.secret_key_env.clone_from(env);
    }
    if let Some(env) = &s3.session_token_env {
        credentials.session_token_env = Some(env.clone());
    }
    credentials
        .credentials_file
        .clone_from(&s3.credentials_file);
    credentials.profile.clone_from(&s3.credentials_profile);
    let restore = if s3.restore_poll_attempts.is_some() || s3.restore_poll_interval_ms.is_some() {
        let mut restore = S3RestoreConfig::default();
        if let Some(attempts) = s3.restore_poll_attempts {
            restore.poll_attempts = attempts;
        }
        if let Some(interval) = s3.restore_poll_interval_ms {
            restore.poll_interval_ms = interval;
        }
        Some(restore)
    } else {
        None
    };
    let transport = S3Transport {
        endpoint: endpoint.clone(),
        bucket,
        region: s3
            .region
            .clone()
            .unwrap_or_else(|| DEFAULT_REGION.to_string()),
        prefix: s3.prefix.clone().unwrap_or_default(),
        path_style: true,
        object_class: s3.object_class.clone(),
        credentials,
        max_attempts: s3.max_attempts.unwrap_or(DEFAULT_MAX_ATTEMPTS),
        retry_delay_ms: s3.retry_delay_ms.unwrap_or(DEFAULT_RETRY_DELAY_MS),
        multipart_threshold: s3
            .multipart_threshold
            .unwrap_or(DEFAULT_MULTIPART_THRESHOLD),
        part_size: s3.part_size.unwrap_or(DEFAULT_PART_SIZE),
        restore,
    };
    transport.validate().map_err(|error| {
        limnium_core::VaultError::Corrupt(format!("invalid S3 transport: {error}"))
    })?;
    Ok(Some(limnium_core::provider_route::ProviderTransport::S3(
        transport,
    )))
}

fn build_gcs_transport(
    gcs: &GcsAddArgs,
) -> Result<Option<limnium_core::provider_route::ProviderTransport>, limnium_core::VaultError> {
    use limnium_core::gcs::{
        GcsCredentialRef, GcsTransport, DEFAULT_CHUNK_SIZE, DEFAULT_ENDPOINT, DEFAULT_MAX_ATTEMPTS,
        DEFAULT_RESUMABLE_THRESHOLD, DEFAULT_RETRY_DELAY_MS,
    };
    let Some(bucket) = &gcs.gcs_bucket else {
        if gcs.gcs_endpoint.is_some() {
            return Err(limnium_core::VaultError::Corrupt(
                "--gcs-bucket is required with --gcs-endpoint".to_string(),
            ));
        }
        return Ok(None);
    };
    let mut credentials = GcsCredentialRef::default();
    if let Some(reference) = &gcs.gcs_credentials_ref {
        credentials.credentials_ref.clone_from(reference);
    }
    credentials
        .subject_token_ref
        .clone_from(&gcs.gcs_subject_token_ref);
    credentials.token_url.clone_from(&gcs.gcs_token_url);
    credentials.sts_url.clone_from(&gcs.gcs_sts_url);
    let transport = GcsTransport {
        endpoint: gcs
            .gcs_endpoint
            .clone()
            .unwrap_or_else(|| DEFAULT_ENDPOINT.to_string()),
        bucket: bucket.clone(),
        prefix: gcs.gcs_prefix.clone().unwrap_or_default(),
        project: gcs.gcs_project.clone(),
        storage_class: gcs.gcs_storage_class.clone(),
        credentials,
        max_attempts: gcs.gcs_max_attempts.unwrap_or(DEFAULT_MAX_ATTEMPTS),
        retry_delay_ms: gcs.gcs_retry_delay_ms.unwrap_or(DEFAULT_RETRY_DELAY_MS),
        resumable_threshold: gcs
            .gcs_resumable_threshold
            .unwrap_or(DEFAULT_RESUMABLE_THRESHOLD),
        chunk_size: gcs.gcs_chunk_size.unwrap_or(DEFAULT_CHUNK_SIZE),
        timeout_secs: limnium_core::gcs::DEFAULT_TIMEOUT_SECS,
    };
    transport.validate().map_err(|error| {
        limnium_core::VaultError::Corrupt(format!("invalid GCS transport: {error}"))
    })?;
    Ok(Some(limnium_core::provider_route::ProviderTransport::Gcs(
        transport,
    )))
}

fn build_azure_transport(
    azure: &AzureAddArgs,
) -> Result<Option<limnium_core::provider_route::ProviderTransport>, limnium_core::VaultError> {
    use limnium_core::azure::{
        AzureCredentialRef, AzureTransport, DEFAULT_BLOCK_SIZE, DEFAULT_BLOCK_THRESHOLD,
        DEFAULT_MAX_ATTEMPTS, DEFAULT_RETRY_DELAY_MS,
    };
    let (Some(account), Some(container)) = (&azure.azure_account, &azure.azure_container) else {
        if azure.azure_account.is_some() || azure.azure_container.is_some() {
            return Err(limnium_core::VaultError::Corrupt(
                "--azure-account and --azure-container are both required for the Azure transport"
                    .to_string(),
            ));
        }
        return Ok(None);
    };
    let mut credentials = AzureCredentialRef::default();
    if let Some(mode) = &azure.azure_auth {
        credentials.mode.clone_from(mode);
    }
    credentials.tenant_id.clone_from(&azure.azure_tenant_id);
    credentials.client_id.clone_from(&azure.azure_client_id);
    credentials
        .client_secret_ref
        .clone_from(&azure.azure_client_secret_ref);
    credentials.sas_ref.clone_from(&azure.azure_sas_ref);
    credentials.token_url.clone_from(&azure.azure_token_url);
    let mut transport = AzureTransport::new(account.clone(), container.clone());
    if let Some(endpoint) = &azure.azure_endpoint {
        transport.endpoint.clone_from(endpoint);
    }
    transport.prefix = azure.azure_prefix.clone().unwrap_or_default();
    transport
        .storage_class
        .clone_from(&azure.azure_storage_class);
    transport.credentials = credentials;
    transport.max_attempts = azure.azure_max_attempts.unwrap_or(DEFAULT_MAX_ATTEMPTS);
    transport.retry_delay_ms = azure.azure_retry_delay_ms.unwrap_or(DEFAULT_RETRY_DELAY_MS);
    transport.block_threshold = azure
        .azure_block_threshold
        .unwrap_or(DEFAULT_BLOCK_THRESHOLD);
    transport.block_size = azure.azure_block_size.unwrap_or(DEFAULT_BLOCK_SIZE);
    transport.validate().map_err(|error| {
        limnium_core::VaultError::Corrupt(format!("invalid Azure transport: {error}"))
    })?;
    Ok(Some(
        limnium_core::provider_route::ProviderTransport::Azure(transport),
    ))
}

fn build_webdav_transport(
    webdav: &WebDavAddArgs,
) -> Result<Option<limnium_core::provider_route::ProviderTransport>, limnium_core::VaultError> {
    use limnium_core::webdav_client::{
        WebDavCredentialRef, WebDavTransport, DEFAULT_MAX_ATTEMPTS, DEFAULT_RETRY_DELAY_MS,
    };
    let Some(endpoint) = &webdav.webdav_url else {
        return Ok(None);
    };
    let mut credentials = WebDavCredentialRef::default();
    if let Some(env) = &webdav.webdav_username_env {
        credentials.username_env.clone_from(env);
    }
    if let Some(env) = &webdav.webdav_password_env {
        credentials.password_env.clone_from(env);
    }
    credentials
        .credentials_file
        .clone_from(&webdav.webdav_credentials_file);
    credentials
        .profile
        .clone_from(&webdav.webdav_credentials_profile);
    let transport = WebDavTransport {
        endpoint: endpoint.clone(),
        prefix: webdav.webdav_prefix.clone().unwrap_or_default(),
        credentials,
        max_attempts: webdav.webdav_max_attempts.unwrap_or(DEFAULT_MAX_ATTEMPTS),
        retry_delay_ms: webdav
            .webdav_retry_delay_ms
            .unwrap_or(DEFAULT_RETRY_DELAY_MS),
    };
    transport.validate().map_err(|error| {
        limnium_core::VaultError::Corrupt(format!("invalid WebDAV transport: {error}"))
    })?;
    Ok(Some(
        limnium_core::provider_route::ProviderTransport::WebDav(transport),
    ))
}

fn build_oauth_transport(
    oauth: &OAuthAddArgs,
) -> Result<Option<limnium_core::provider_route::ProviderTransport>, limnium_core::VaultError> {
    let mut selected: Vec<(&str, &str)> = Vec::new();
    if let Some(token_ref) = oauth.dropbox_token_ref.as_deref() {
        selected.push(("dropbox", token_ref));
    }
    if let Some(token_ref) = oauth.google_drive_token_ref.as_deref() {
        selected.push(("google-drive", token_ref));
    }
    if let Some(token_ref) = oauth.onedrive_token_ref.as_deref() {
        selected.push(("onedrive", token_ref));
    }
    let (kind, token_ref) = match selected.as_slice() {
        [] => return Ok(None),
        [(kind, token_ref)] => (*kind, *token_ref),
        _ => {
            return Err(limnium_core::VaultError::Corrupt(
                "provider needs exactly one consumer token reference \
                 (--dropbox-token-ref, --google-drive-token-ref, or --onedrive-token-ref)"
                    .to_string(),
            ))
        }
    };
    let client_id = oauth.client_id.clone().ok_or_else(|| {
        limnium_core::VaultError::Corrupt(
            "--oauth-client-id is required with a consumer token reference".to_string(),
        )
    })?;
    let prefix = oauth.oauth_prefix.clone().unwrap_or_default();
    match kind {
        "dropbox" => {
            use limnium_core::dropbox::DropboxTransport;
            let mut transport = DropboxTransport::new(token_ref, client_id);
            transport
                .client_secret_ref
                .clone_from(&oauth.client_secret_ref);
            transport.prefix = prefix;
            if let Some(url) = &oauth.token_url {
                transport.token_url.clone_from(url);
            }
            if let Some(base) = &oauth.dropbox_api_base {
                transport.api_base.clone_from(base);
            }
            if let Some(base) = &oauth.dropbox_content_base {
                transport.content_base.clone_from(base);
            }
            transport.validate().map_err(|error| {
                limnium_core::VaultError::Corrupt(format!("invalid Dropbox transport: {error}"))
            })?;
            Ok(Some(
                limnium_core::provider_route::ProviderTransport::Dropbox(transport),
            ))
        }
        "google-drive" => {
            use limnium_core::gdrive::GoogleDriveTransport;
            let mut transport = GoogleDriveTransport::new(token_ref, client_id);
            transport
                .client_secret_ref
                .clone_from(&oauth.client_secret_ref);
            transport.prefix = prefix;
            transport
                .folder_id
                .clone_from(&oauth.google_drive_folder_id);
            if let Some(url) = &oauth.token_url {
                transport.token_url.clone_from(url);
            }
            if let Some(base) = &oauth.google_drive_base {
                transport.drive_base.clone_from(base);
            }
            if let Some(base) = &oauth.google_drive_upload_base {
                transport.upload_base.clone_from(base);
            }
            transport.validate().map_err(|error| {
                limnium_core::VaultError::Corrupt(format!(
                    "invalid Google Drive transport: {error}"
                ))
            })?;
            Ok(Some(
                limnium_core::provider_route::ProviderTransport::GoogleDrive(transport),
            ))
        }
        _ => {
            use limnium_core::onedrive::OneDriveTransport;
            let mut transport = OneDriveTransport::new(token_ref, client_id);
            transport
                .client_secret_ref
                .clone_from(&oauth.client_secret_ref);
            transport.prefix = prefix;
            if let Some(url) = &oauth.token_url {
                transport.token_url.clone_from(url);
            }
            if let Some(base) = &oauth.onedrive_graph_base {
                transport.graph_base.clone_from(base);
            }
            transport.validate().map_err(|error| {
                limnium_core::VaultError::Corrupt(format!("invalid OneDrive transport: {error}"))
            })?;
            Ok(Some(
                limnium_core::provider_route::ProviderTransport::OneDrive(transport),
            ))
        }
    }
}

#[allow(clippy::too_many_lines)]
fn build_sftp_transport(
    sftp: &SftpAddArgs,
) -> Result<Option<limnium_core::provider_route::ProviderTransport>, limnium_core::VaultError> {
    use limnium_core::sftp::{SftpTransport, DEFAULT_PORT};
    use limnium_core::ssh_config::{
        expand_config_path, load_config_ref, parse_proxy_jump_for, SshResolveContext,
    };
    let wants_sftp = sftp.sftp_host.is_some()
        || sftp.sftp_host_alias.is_some()
        || sftp.sftp_config.is_some()
        || sftp.sftp_proxy_jump.is_some()
        || sftp.sftp_agent
        || sftp.sftp_agent_socket.is_some()
        || sftp.sftp_key_cert_ref.is_some();
    if !wants_sftp {
        return Ok(None);
    }
    if sftp.sftp_host.is_none() && sftp.sftp_host_alias.is_none() {
        return Err(limnium_core::VaultError::Corrupt(
            "--sftp-host or --sftp-host-alias with --sftp-config is required for the SFTP transport"
                .to_string(),
        ));
    }
    let config_path = sftp
        .sftp_config
        .as_ref()
        .map(|path| expand_config_path(&path.to_string_lossy()));
    if sftp.sftp_host_alias.is_some() && config_path.is_none() {
        return Err(limnium_core::VaultError::Corrupt(
            "--sftp-host-alias requires --sftp-config".to_string(),
        ));
    }
    let config = match &config_path {
        Some(path) => Some(load_config_ref(&format!("file:{path}")).map_err(|error| {
            limnium_core::VaultError::Corrupt(format!("invalid SSH config: {error}"))
        })?),
        None => None,
    };
    let resolve_context = SshResolveContext {
        user: sftp
            .sftp_username
            .clone()
            .filter(|name| !name.trim().is_empty()),
    };
    let resolved = match (&config, &sftp.sftp_host_alias) {
        (Some(config), Some(alias)) => Some(
            config
                .resolve_effective_with_context(alias, &resolve_context)
                .map_err(|error| {
                    limnium_core::VaultError::Corrupt(format!("invalid SSH config: {error}"))
                })?,
        ),
        _ => None,
    };
    let host = sftp
        .sftp_host
        .clone()
        .or_else(|| resolved.as_ref().map(|host| host.hostname.clone()))
        .ok_or_else(|| {
            limnium_core::VaultError::Corrupt(
                "--sftp-host or --sftp-config with --sftp-host-alias is required".to_string(),
            )
        })?;
    let username = sftp
        .sftp_username
        .clone()
        .or_else(|| resolved.as_ref().and_then(|host| host.user.clone()))
        .ok_or_else(|| {
            limnium_core::VaultError::Corrupt(
                "--sftp-username is required (or set User in the SSH config)".to_string(),
            )
        })?;
    let mut transport = SftpTransport::new(host, username);
    transport.port = sftp
        .sftp_port
        .unwrap_or_else(|| resolved.as_ref().map_or(DEFAULT_PORT, |host| host.port));
    transport.password_ref.clone_from(&sftp.sftp_password_ref);
    transport.key_ref.clone_from(&sftp.sftp_key_ref);
    if transport.key_ref.is_none() {
        if let Some(identity) = resolved
            .as_ref()
            .and_then(|host| host.identity_files.first())
        {
            transport.key_ref = Some(format!("file:{identity}"));
        }
    }
    transport
        .key_passphrase_ref
        .clone_from(&sftp.sftp_key_passphrase_ref);
    transport.key_cert_ref.clone_from(&sftp.sftp_key_cert_ref);
    if transport.key_cert_ref.is_none() {
        if let Some(cert) = resolved
            .as_ref()
            .and_then(|host| host.certificate_file.as_ref())
        {
            transport.key_cert_ref = Some(format!("file:{cert}"));
        }
    }
    if let Some(prefix) = &sftp.sftp_prefix {
        transport.prefix.clone_from(prefix);
    }
    transport
        .host_key_fingerprint
        .clone_from(&sftp.sftp_host_key_fingerprint);
    transport
        .known_hosts_ref
        .clone_from(&sftp.sftp_known_hosts_ref);
    if let Some(timeout) = sftp.sftp_timeout_ms {
        transport.timeout_ms = timeout;
    }
    transport.max_attempts = sftp
        .sftp_max_attempts
        .unwrap_or(limnium_core::sftp::DEFAULT_MAX_ATTEMPTS);
    transport.retry_delay_ms = sftp
        .sftp_retry_delay_ms
        .unwrap_or(limnium_core::sftp::DEFAULT_RETRY_DELAY_MS);
    transport.config_ref = config_path.as_ref().map(|path| format!("file:{path}"));
    transport.host_alias.clone_from(&sftp.sftp_host_alias);
    if let Some(jump) = &sftp.sftp_proxy_jump {
        let trimmed = jump.trim();
        parse_proxy_jump_for(
            trimmed,
            &transport.host,
            transport.port,
            Some(&transport.username),
        )
        .map_err(|error| {
            limnium_core::VaultError::Corrupt(format!("invalid --sftp-proxy-jump: {error}"))
        })?;
        transport.proxy_jump = if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("none") {
            None
        } else {
            Some(trimmed.to_string())
        };
    } else if let Some(host) = &resolved {
        let _ = host.effective_proxy_jump().map_err(|error| {
            limnium_core::VaultError::Corrupt(format!("invalid SSH config: {error}"))
        })?;
        transport.proxy_jump = host
            .proxy_jump
            .as_deref()
            .map(str::trim)
            .filter(|value| !value.is_empty() && !value.eq_ignore_ascii_case("none"))
            .map(str::to_string);
    }
    transport.agent = sftp.sftp_agent;
    transport.agent_socket.clone_from(&sftp.sftp_agent_socket);
    transport.validate().map_err(|error| {
        limnium_core::VaultError::Corrupt(format!("invalid SFTP transport: {error}"))
    })?;
    Ok(Some(limnium_core::provider_route::ProviderTransport::Sftp(
        transport,
    )))
}

fn build_smb_transport(
    smb: &SmbAddArgs,
) -> Result<Option<limnium_core::provider_route::ProviderTransport>, limnium_core::VaultError> {
    use limnium_core::smb::{SmbTransport, DEFAULT_MAX_ATTEMPTS, DEFAULT_RETRY_DELAY_MS};
    let Some(host) = &smb.smb_host else {
        let stray = smb.smb_port.is_some()
            || smb.smb_share.is_some()
            || smb.smb_username.is_some()
            || smb.smb_password_ref.is_some()
            || smb.smb_domain.is_some()
            || smb.smb_prefix.is_some();
        if stray {
            return Err(limnium_core::VaultError::Corrupt(
                "--smb-host is required for the SMB transport".to_string(),
            ));
        }
        return Ok(None);
    };
    let share = smb.smb_share.clone().ok_or_else(|| {
        limnium_core::VaultError::Corrupt("--smb-share is required with --smb-host".to_string())
    })?;
    let username = smb.smb_username.clone().ok_or_else(|| {
        limnium_core::VaultError::Corrupt("--smb-username is required with --smb-host".to_string())
    })?;
    let password_ref = smb.smb_password_ref.clone().ok_or_else(|| {
        limnium_core::VaultError::Corrupt(
            "--smb-password-ref is required (env:VAR, file:PATH, or keychain:SERVICE/ACCOUNT)"
                .to_string(),
        )
    })?;
    let mut transport = SmbTransport::new(host.clone(), share, username, password_ref);
    if let Some(port) = smb.smb_port {
        transport.port = port;
    }
    transport.domain = smb
        .smb_domain
        .as_deref()
        .map(str::trim)
        .filter(|domain| !domain.is_empty())
        .map(str::to_string);
    if let Some(prefix) = &smb.smb_prefix {
        transport.prefix.clone_from(prefix);
    }
    transport.require_signing = smb.smb_require_signing;
    transport.require_encryption = smb.smb_require_encryption;
    if let Some(timeout) = smb.smb_timeout_ms {
        transport.timeout_ms = timeout;
    }
    transport.max_attempts = smb.smb_max_attempts.unwrap_or(DEFAULT_MAX_ATTEMPTS);
    transport.retry_delay_ms = smb.smb_retry_delay_ms.unwrap_or(DEFAULT_RETRY_DELAY_MS);
    transport.validate().map_err(|error| {
        limnium_core::VaultError::Corrupt(format!("invalid SMB transport: {error}"))
    })?;
    Ok(Some(limnium_core::provider_route::ProviderTransport::Smb(
        transport,
    )))
}

#[allow(clippy::too_many_arguments)]
fn build_provider_transport(
    _id: &str,
    dir: Option<&Path>,
    url: Option<&str>,
    s3: &S3AddArgs,
    gcs: &GcsAddArgs,
    azure: &AzureAddArgs,
    webdav: &WebDavAddArgs,
    oauth: &OAuthAddArgs,
    sftp: &SftpAddArgs,
    smb: &SmbAddArgs,
    tls: &TlsClientArgs,
) -> Result<limnium_core::provider_route::ProviderTransport, limnium_core::VaultError> {
    let s3_transport = build_s3_transport(s3)?;
    let gcs_transport = build_gcs_transport(gcs)?;
    let azure_transport = build_azure_transport(azure)?;
    let webdav_transport = build_webdav_transport(webdav)?;
    let oauth_transport = build_oauth_transport(oauth)?;
    let sftp_transport = build_sftp_transport(sftp)?;
    let smb_transport = build_smb_transport(smb)?;
    let tls_options = tls.to_options();
    if !tls_options.is_empty() && url.is_none() {
        return Err(limnium_core::VaultError::Corrupt(
            "--tls-ca/--tls-client-cert/--tls-client-key apply only to an --url HTTP(S) provider endpoint"
                .to_string(),
        ));
    }
    match (
        dir,
        url,
        s3_transport,
        gcs_transport,
        azure_transport,
        webdav_transport,
        oauth_transport,
        sftp_transport,
        smb_transport,
    ) {
        (Some(root), None, None, None, None, None, None, None, None) => {
            Ok(limnium_core::provider_route::ProviderTransport::LocalDir {
                root: root.to_path_buf(),
            })
        }
        (None, Some(base_url), None, None, None, None, None, None, None) => {
            if !base_url.starts_with("http://") && !base_url.starts_with("https://") {
                return Err(limnium_core::VaultError::Corrupt(format!(
                    "provider URL must start with http:// or https://: {base_url}"
                )));
            }
            Ok(limnium_core::provider_route::ProviderTransport::Http {
                base_url: base_url.to_string(),
                ca_file: tls_options.ca_file,
                client_cert: tls_options.client_cert,
                client_key: tls_options.client_key,
            })
        }
        (None, None, Some(transport), None, None, None, None, None, None)
        | (None, None, None, Some(transport), None, None, None, None, None)
        | (None, None, None, None, Some(transport), None, None, None, None)
        | (None, None, None, None, None, Some(transport), None, None, None)
        | (None, None, None, None, None, None, Some(transport), None, None)
        | (None, None, None, None, None, None, None, Some(transport), None)
        | (None, None, None, None, None, None, None, None, Some(transport)) => Ok(transport),
        _ => Err(limnium_core::VaultError::Corrupt(
            "provider needs exactly one of --dir, --url, --s3-endpoint/--bucket, \
             --gcs-bucket, --azure-account/--azure-container, --webdav-url, \
             --dropbox-token-ref, --google-drive-token-ref, --onedrive-token-ref, \
             --sftp-host, or --smb-host"
                .to_string(),
        )),
    }
}

fn apply_provider_endpoint(
    vault: &mut Vault,
    id: &str,
    transport: limnium_core::provider_route::ProviderTransport,
    latency_ms: u32,
    storage_class: Option<&str>,
    allow_archive: bool,
) -> Result<limnium_core::provider_route::ProviderConfig, limnium_core::VaultError> {
    let class = storage_class
        .map(|text| {
            limnium_core::cost::StorageClass::parse(text).ok_or_else(|| {
                limnium_core::VaultError::Corrupt(format!(
                    "unknown storage class `{text}` (hot | warm | cold)"
                ))
            })
        })
        .transpose()?;
    let endpoint = limnium_core::provider_route::ProviderEndpoint {
        id: id.to_string(),
        transport,
        latency_ms,
        storage_class: class,
    };
    limnium_core::cloud::set_provider_endpoint(vault, endpoint, allow_archive)
}

#[allow(clippy::too_many_arguments)]
fn provider_add_cmd(
    vault_dir: &Path,
    id: &str,
    dir: Option<&Path>,
    url: Option<&str>,
    s3: &S3AddArgs,
    gcs: &GcsAddArgs,
    azure: &AzureAddArgs,
    webdav: &WebDavAddArgs,
    oauth: &OAuthAddArgs,
    sftp: &SftpAddArgs,
    smb: &SmbAddArgs,
    tls: &TlsClientArgs,
    latency_ms: u32,
    storage_class: Option<&str>,
    allow_archive: bool,
) -> CmdResult {
    let transport =
        build_provider_transport(id, dir, url, s3, gcs, azure, webdav, oauth, sftp, smb, tls)?;
    with_vault(vault_dir, |vault| -> CmdResult {
        let config = apply_provider_endpoint(
            vault,
            id,
            transport,
            latency_ms,
            storage_class,
            allow_archive,
        )?;
        to_json(config)
    })
}

/// `limnium provider oauth <provider>`: run a device-code or loopback
/// (PKCE) authorization flow, write the token file atomically with
/// `0600`, and print only non-secret metadata.
#[allow(clippy::too_many_arguments)]
fn provider_oauth_cmd(
    vault_dir: &Path,
    provider: &str,
    client_id: &str,
    client_secret_ref: Option<&str>,
    token_file: Option<&Path>,
    token_ref: Option<&str>,
    flow: &str,
    scope: Option<&str>,
    token_url: Option<&str>,
    device_url: Option<&str>,
    auth_url: Option<&str>,
    max_wait_secs: Option<u64>,
) -> CmdResult {
    use limnium_core::oauth;
    let kind = oauth::OAuthProviderKind::parse(provider).ok_or_else(|| {
        limnium_core::VaultError::Corrupt(format!(
            "unknown OAuth provider `{provider}` (dropbox | google-drive | onedrive)"
        ))
    })?;
    if token_file.is_some() && token_ref.is_some() {
        return Err(limnium_core::VaultError::Corrupt(
            "choose either --token-file or --token-ref, not both".to_string(),
        ));
    }
    let path = if let Some(reference) = token_ref {
        oauth::token_ref_path(reference)?
    } else if let Some(path) = token_file {
        path.to_path_buf()
    } else {
        vault_dir
            .join("oauth")
            .join(format!("{}.token.json", kind.as_str()))
    };
    let token_reference = oauth::token_file_ref(&path)?;
    let endpoints = kind.default_endpoints();
    let token_url = token_url.map(str::to_string).unwrap_or(endpoints.token_url);
    let scope = scope.unwrap_or_else(|| kind.default_scope());
    let token = match flow {
        "device-code" => {
            if !kind.supports_device_flow() {
                return Err(limnium_core::VaultError::Corrupt(format!(
                    "provider `{}` does not support the device-code flow; use --flow loopback",
                    kind.as_str()
                )));
            }
            let device_url = device_url
                .map(str::to_string)
                .or(endpoints.device_url)
                .ok_or_else(|| {
                    limnium_core::VaultError::Corrupt(format!(
                        "provider `{}` has no device-code endpoint; pass --device-url",
                        kind.as_str()
                    ))
                })?;
            oauth::run_device_code_flow(
                client_id,
                client_secret_ref,
                scope,
                &device_url,
                &token_url,
                max_wait_secs,
                oauth::DEFAULT_TIMEOUT_SECS,
                &mut |authorization| {
                    eprintln!("{}", oauth::device_prompt_text(authorization));
                },
            )?
        }
        "loopback" => {
            let auth_url = auth_url
                .map(str::to_string)
                .or(endpoints.auth_url)
                .ok_or_else(|| {
                    limnium_core::VaultError::Corrupt(format!(
                        "provider `{}` has no authorization URL; pass --auth-url",
                        kind.as_str()
                    ))
                })?;
            let options = oauth::LoopbackOptions {
                client_id: client_id.to_string(),
                client_secret_ref: client_secret_ref.map(str::to_string),
                scope: scope.to_string(),
                auth_url,
                token_url,
                extra_auth_params: kind.loopback_extra_params(),
                timeout_secs: max_wait_secs.unwrap_or(oauth::DEFAULT_MAX_WAIT_SECS),
                max_attempts: oauth::DEFAULT_MAX_ATTEMPTS,
                retry_delay_ms: oauth::DEFAULT_RETRY_DELAY_MS,
            };
            oauth::run_loopback_flow(&options, &mut |url| {
                eprintln!("Open this URL to authorize Limnium: {url}");
            })?
        }
        other => {
            return Err(limnium_core::VaultError::Corrupt(format!(
                "unknown OAuth flow `{other}` (device-code | loopback)"
            )))
        }
    };
    oauth::save_token_file(&path, &token)?;
    Ok(serde_json::json!({
        "provider": kind.as_str(),
        "flow": flow,
        "token_ref": token_reference,
        "token_file": path.display().to_string(),
        "has_refresh_token": token.refresh_token.is_some(),
        "expires_at_ms": token.expires_at_ms,
    }))
}

fn print_sync_preview_stderr(report: &limnium_core::cloud::CloudSyncReport) {
    eprintln!("cost preview (projected first-month upload cost):");
    for row in &report.cost_preview {
        eprintln!(
            "  · {} ({:?} tier): {} object(s), {} → storage ${:.4} + requests ${:.4} = ${:.4}",
            row.provider,
            row.tier,
            row.objects,
            fmt_bytes(row.bytes),
            row.storage_usd,
            row.request_usd,
            row.total_usd
        );
    }
    eprintln!("  total projected: ${:.4}", report.cost_preview_total_usd);
}

fn costs_cmd(vault_dir: &Path, identity: Option<&Path>) -> CmdResult {
    with_vault(vault_dir, |vault| -> CmdResult {
        unlock_vault(vault, identity)?;
        let mut report = vault.costs()?;
        limnium_cli::health::attach_costs_audit(vault.dir(), &mut report);
        serde_json::to_value(&report).map_err(|e| limnium_core::VaultError::Corrupt(e.to_string()))
    })
}

/// Clap value parser for `--profile`: accept every engine 0.4.13
/// compression profile and reject anything else with the full list.
fn parse_compression_profile(value: &str) -> Result<String, String> {
    limnium_core::profile::validate(value)
        .map(|info| info.name.to_string())
        .map_err(|error| error.to_string())
}

fn parse_ceiling(text: Option<&str>) -> Result<Option<RetrievalTier>, limnium_core::VaultError> {
    text.map(str::parse).transpose()
}

#[derive(clap::Args, Clone, Debug, Default)]
struct PlacementArgs {
    /// Keep only the last N newly written slabs hot (0 = all cold).
    #[arg(long)]
    hot_slabs: Option<usize>,
    /// Storage class for non-hot slabs (`warm` | `cold`).
    #[arg(long)]
    cold_class: Option<String>,
    /// Billable horizon in days for warm slabs (default 90).
    #[arg(long)]
    warm_days: Option<u32>,
    /// Billable horizon in days for cold slabs (default 180).
    #[arg(long)]
    cold_days: Option<u32>,
    /// Persist a retrieval-tier ceiling (`hot` | `warm` | `cold` | `deep`).
    #[arg(long)]
    max_retrieval_tier: Option<String>,
    /// Show the current placement config.
    #[arg(long)]
    show: bool,
}

fn placement_cmd(vault_dir: &Path, args: &PlacementArgs) -> CmdResult {
    let mut vault = Vault::open(vault_dir)?;
    let mut config: TierConfig = vault.tier_config().clone();
    let mut changed = false;
    if let Some(hot) = args.hot_slabs {
        config.hot_slabs = Some(hot);
        changed = true;
    }
    if let Some(class) = args.cold_class.as_deref() {
        config.cold_class = match class.trim().to_ascii_lowercase().as_str() {
            "warm" => limnium_core::tier::STORAGE_CLASS_WARM,
            "cold" => limnium_core::tier::STORAGE_CLASS_COLD,
            other => {
                return Err(limnium_core::VaultError::Corrupt(format!(
                    "unknown cold class `{other}` (warm | cold)"
                )));
            }
        };
        changed = true;
    }
    if let Some(days) = args.warm_days {
        config.horizons.warm_days = days;
        changed = true;
    }
    if let Some(days) = args.cold_days {
        config.horizons.cold_days = days;
        changed = true;
    }
    if let Some(text) = args.max_retrieval_tier.as_deref() {
        config.max_retrieval_tier = Some(text.parse()?);
        changed = true;
    }
    if changed {
        vault.set_tier_config(config)?;
    }
    let _ = args.show;
    let value = serde_json::to_value(vault.tier_config())
        .map_err(|e| limnium_core::VaultError::Corrupt(e.to_string()))?;
    vault.checkpoint()?;
    Ok(value)
}

fn gc_cmd(vault_dir: &Path, execute: bool) -> CmdResult {
    with_vault(vault_dir, |vault| -> CmdResult {
        if execute {
            let report = vault.gc_execute()?;
            serde_json::to_value(report)
                .map_err(|e| limnium_core::VaultError::Corrupt(e.to_string()))
        } else {
            let preview = vault.gc_preview()?;
            serde_json::to_value(preview)
                .map_err(|e| limnium_core::VaultError::Corrupt(e.to_string()))
        }
    })
}

fn cache_cmd(vault_dir: &Path, action: CacheAction) -> CmdResult {
    ensure_vault_dir(vault_dir)?;
    let dir = vault_dir.join("hydration");
    let cache = limnium_core::hydrate::HydrationCache::open(
        &dir,
        limnium_core::vault::DEFAULT_HYDRATION_CAPACITY_BYTES,
    )?;
    match action {
        CacheAction::Purge => {
            let report = cache.purge()?;
            let stats = cache.stats();
            Ok(serde_json::json!({
                "dir": dir.to_string_lossy(),
                "entries_removed": report.entries_removed,
                "bytes_freed": report.bytes_freed,
                "files_removed": report.files_removed,
                "entries": stats.entries,
                "bytes": stats.bytes,
            }))
        }
        CacheAction::Status => {
            let stats = cache.stats();
            Ok(serde_json::json!({
                "dir": dir.to_string_lossy(),
                "capacity_bytes": cache.capacity_bytes(),
                "entries": stats.entries,
                "bytes": stats.bytes,
                "hits": stats.hits,
                "misses": stats.misses,
            }))
        }
    }
}

fn compact_cmd(vault_dir: &Path, dry_run: bool, identity: Option<&Path>) -> CmdResult {
    let mut vault = Vault::open(vault_dir)?;
    unlock_vault(&mut vault, identity)?;
    let report = if dry_run {
        vault.compact_dry_run()?
    } else {
        let report = vault.compact()?;
        vault.checkpoint()?;
        report
    };
    serde_json::to_value(report).map_err(|e| limnium_core::VaultError::Corrupt(e.to_string()))
}

fn verify_frames_cmd(
    vault_dir: &Path,
    seq: Option<u64>,
    sample: Option<usize>,
    seed: u64,
    ceiling: Option<RetrievalTier>,
    identity: Option<&Path>,
) -> CmdResult {
    with_vault(vault_dir, |vault| -> CmdResult {
        unlock_vault(vault, identity)?;
        if let Some(tier) = ceiling {
            vault.set_max_retrieval_tier(Some(tier));
        }
        let report = vault.verify_frames(seq, sample.map(|count| (seed, count)), 8)?;
        limnium_cli::health::record_frame_verify(vault.dir(), &report);
        serde_json::to_value(report).map_err(|e| limnium_core::VaultError::Corrupt(e.to_string()))
    })
}

fn verify_cmd(
    vault_dir: &Path,
    seq: Option<u64>,
    sample: Option<usize>,
    seed: u64,
    ceiling: Option<RetrievalTier>,
    identity: Option<&Path>,
) -> CmdResult {
    with_vault(vault_dir, |vault| -> CmdResult {
        unlock_vault(vault, identity)?;
        if let Some(tier) = ceiling {
            vault.set_max_retrieval_tier(Some(tier));
        }
        let outcome = vault.verify(seq, sample.map(|c| (seed, c)))?;
        let universe = vault.drop_prefix_universe(Some(outcome.snapshot))?;
        let coverage = limnium_cli::health::record_verify(vault.dir(), &outcome, &universe);
        limnium_cli::health::save_scrub_verify(
            vault.dir(),
            outcome.verified,
            outcome.failed.len(),
            sample.is_some(),
            outcome.plaintext_bytes,
            if sample.is_some() { "sample" } else { "full" },
        );
        Ok(serde_json::json!({
            "snapshot": seq,
            "verified": outcome.verified,
            "failed": outcome.failed,
            "plaintext_bytes": outcome.plaintext_bytes,
            "coverage": coverage.coverage,
        }))
    })
}

fn status_cmd(vault_dir: &Path, identity: Option<&Path>) -> CmdResult {
    with_vault(vault_dir, |vault| -> CmdResult {
        unlock_vault(vault, identity)?;
        let mut value = serde_json::to_value(vault.status()?)
            .map_err(|e| limnium_core::VaultError::Corrupt(e.to_string()))?;
        let paused = DaemonConfig::load(vault.dir()).is_ok_and(|cfg| cfg.paused);
        value["schedule_paused"] = serde_json::json!(paused);
        if let Some(config) = limnium_core::redundancy::load_config(vault.dir())? {
            let keys = slab_keys(vault)?;
            let audit = limnium_core::redundancy::audit(&config, &keys);
            value["redundancy"] = serde_json::json!({
                "topology": audit.topology,
                "compliant": audit.compliant,
                "non_compliant": audit.non_compliant.len(),
                "object_lock": audit.object_lock.mode,
            });
        }
        Ok(value)
    })
}

fn scrub_cmd(
    vault_dir: &Path,
    opts: &ScrubOptions,
    ceiling: Option<RetrievalTier>,
    identity: Option<&Path>,
) -> CmdResult {
    with_vault(vault_dir, |vault| -> CmdResult {
        unlock_vault(vault, identity)?;
        if let Some(tier) = ceiling {
            vault.set_max_retrieval_tier(Some(tier));
        }
        let report = vault.scrub(opts)?;
        if !opts.dry_run {
            limnium_cli::health::save_scrub_verify(
                vault.dir(),
                report.verified,
                report.failed.len(),
                report.sampled,
                report.plaintext_bytes,
                &report.mode,
            );
        }
        // Hash-only mode verified no drops: leave the coverage ledger
        // untouched (and never re-parse a manifest it already reported
        // as corrupt).
        let coverage = if opts.dry_run || report.mode == "hashes" {
            limnium_cli::health::load_coverage(vault.dir())
                .map_or(serde_json::Value::Null, |l| serde_json::json!(l.coverage))
        } else {
            let universe = vault.drop_prefix_universe(Some(report.snapshot))?;
            serde_json::json!(
                limnium_cli::health::record_verified(vault.dir(), &report.drops, &universe)
                    .coverage
            )
        };
        let mut value = serde_json::to_value(&report)
            .map_err(|e| limnium_core::VaultError::Corrupt(e.to_string()))?;
        if let Some(obj) = value.as_object_mut() {
            obj.insert("coverage".to_string(), coverage);
        }
        Ok(value)
    })
}

fn parity_create_cmd(vault_dir: &Path, k: u8, m: u8, force: bool) -> CmdResult {
    with_vault(vault_dir, |vault| -> CmdResult {
        let report = vault.parity_create(k, m, force)?;
        serde_json::to_value(report).map_err(|e| limnium_core::VaultError::Corrupt(e.to_string()))
    })
}

fn print_parity_regenerate(value: &serde_json::Value) {
    if value["sidecars"].is_number() {
        let failed = value["failed"].as_array().map_or(0, Vec::len);
        println!(
            "parity regenerate (from parity): checked {} sidecar(s) · rebuilt {} slab(s) ({} shards) · {} healthy · {} failed",
            value["sidecars"],
            value["repaired"],
            value["shards_reconstructed"],
            value["healthy"],
            failed,
        );
    } else {
        println!(
            "parity regenerate (from data): {} slab(s) · {} sidecar(s) rebuilt · {} healthy sidecar(s) skipped (k={} m={})",
            value["slabs"], value["created"], value["skipped"], value["k"], value["m"],
        );
    }
}

fn parity_regenerate_cmd(vault_dir: &Path, from: &str, k: u8, m: u8, force: bool) -> CmdResult {
    match from.trim().to_ascii_lowercase().as_str() {
        "data" => with_vault(vault_dir, |vault| -> CmdResult {
            let report =
                limnium_core::parity::regenerate_from_data(&vault.slab_paths()?, k, m, force)?;
            serde_json::to_value(report)
                .map_err(|e| limnium_core::VaultError::Corrupt(e.to_string()))
        }),
        "parity" => with_vault(vault_dir, |vault| -> CmdResult {
            let report = limnium_core::parity::regenerate_from_parity(vault.dir())?;
            serde_json::to_value(report)
                .map_err(|e| limnium_core::VaultError::Corrupt(e.to_string()))
        }),
        other => Err(limnium_core::VaultError::Corrupt(format!(
            "unknown --from `{other}` (data | parity)"
        ))),
    }
}

fn slab_keys(vault: &Vault) -> Result<Vec<String>, limnium_core::VaultError> {
    Ok(vault
        .slab_paths()?
        .iter()
        .map(|(id, _)| limnium_core::redundancy::slab_key(id))
        .collect())
}

fn load_redundancy(
    vault_dir: &Path,
) -> Result<limnium_core::redundancy::RedundancyConfig, limnium_core::VaultError> {
    limnium_core::redundancy::load_config(vault_dir)?.ok_or_else(|| {
        limnium_core::VaultError::Corrupt(
            "no redundancy policy configured — run `limnium redundancy set` first".into(),
        )
    })
}

fn redundancy_cmd(
    vault_dir: &Path,
    action: &RedundancyAction,
    identity: Option<&Path>,
) -> CmdResult {
    with_vault(vault_dir, |vault| -> CmdResult {
        unlock_vault(vault, identity)?;
        let keys = slab_keys(vault)?;
        match action {
            RedundancyAction::Set {
                topology,
                providers,
                replicas,
                k,
                m,
                hot,
                cold,
                object_lock,
                lock_days,
            } => {
                let topology = limnium_core::redundancy::parse_topology(
                    topology,
                    *replicas,
                    *k,
                    *m,
                    hot.as_deref(),
                    cold.as_deref(),
                )?;
                if providers.is_empty() {
                    return Err(limnium_core::VaultError::Corrupt(
                        "at least one --providers spec is required \
                         (name:domain:media[:local][:object-lock])"
                            .into(),
                    ));
                }
                let mut parsed = Vec::with_capacity(providers.len());
                for spec in providers {
                    parsed.push(limnium_core::redundancy::parse_provider_spec(spec)?);
                }
                let placements =
                    limnium_core::redundancy::plan_placements(&parsed, &topology, &keys)?;
                let config = limnium_core::redundancy::RedundancyConfig {
                    version: 1,
                    providers: parsed,
                    topology,
                    object_lock: limnium_core::redundancy::ObjectLockPolicy {
                        mode: limnium_core::redundancy::ObjectLockMode::parse(object_lock)?,
                        retention_days: *lock_days,
                    },
                    placements,
                };
                limnium_core::redundancy::save_config(vault_dir, &config)?;
                let report = limnium_core::redundancy::audit(&config, &keys);
                let mut value = serde_json::to_value(&config)
                    .map_err(|e| limnium_core::VaultError::Corrupt(e.to_string()))?;
                value["audit"] = serde_json::to_value(&report)
                    .map_err(|e| limnium_core::VaultError::Corrupt(e.to_string()))?;
                Ok(value)
            }
            RedundancyAction::Audit => {
                let config = load_redundancy(vault_dir)?;
                let report = limnium_core::redundancy::audit(&config, &keys);
                serde_json::to_value(&report)
                    .map_err(|e| limnium_core::VaultError::Corrupt(e.to_string()))
            }
            RedundancyAction::RestorePlan { failed } => {
                let config = load_redundancy(vault_dir)?;
                let plan = limnium_core::redundancy::restore_plan(&config, &keys, failed);
                serde_json::to_value(&plan)
                    .map_err(|e| limnium_core::VaultError::Corrupt(e.to_string()))
            }
        }
    })
}

#[derive(clap::Args, Clone, Debug)]
struct AuditCmdArgs {
    /// Percentage of the vault's slabs to sample (default 1%).
    #[arg(long, default_value_t = 1.0)]
    percent: f64,
    /// Deterministic audit seed.
    #[arg(long, default_value_t = 42)]
    seed: u64,
    /// Frames sampled per selected slab.
    #[arg(long = "frames-per-slab", default_value_t = 8)]
    frames_per_slab: usize,
    /// Exported hash-only commitment manifest (third-party auditor mode).
    #[arg(long)]
    manifest: Option<PathBuf>,
    /// Raw slab directory (with `--manifest`; default: current directory).
    #[arg(long)]
    root: Option<PathBuf>,
    /// Audit history file (default: `<vault>/audit-history.json`).
    #[arg(long)]
    history: Option<PathBuf>,
    /// Export the vault's hash-only commitment manifest to this file and exit.
    #[arg(long)]
    export: Option<PathBuf>,
    /// Print a Markdown audit report.
    #[arg(long)]
    markdown: bool,
    /// Retrieval price per GB in USD for the cost estimate.
    #[arg(long = "price-per-gb", default_value_t = 0.01)]
    price_per_gb: f64,
}

fn audit_cmd(vault_dir: &Path, args: &AuditCmdArgs) -> CmdResult {
    if let Some(out) = &args.export {
        let mut vault = Vault::open(vault_dir)?;
        let built = limnium_core::por::build_manifest(&vault.slab_paths()?)?;
        limnium_core::por::write_json_file(out, &built.manifest)?;
        vault.checkpoint()?;
        return Ok(serde_json::json!({
            "exported": out.to_string_lossy(),
            "root": built.manifest.root,
            "frames": built.frames,
            "auditable_slabs": built.auditable_slabs,
            "not_auditable_slabs": built.not_auditable_slabs,
            "not_auditable_drops": built.not_auditable_drops,
        }));
    }

    let (manifest, mut locator, history_file) = if let Some(manifest_file) = &args.manifest {
        let manifest = limnium_core::por::load_manifest(manifest_file)?;
        let root = args.root.clone().unwrap_or_else(|| PathBuf::from("."));
        let locator = limnium_core::por::LocalSlabLocator::new(&root);
        (manifest, locator, args.history.clone())
    } else {
        let mut vault = Vault::open(vault_dir)?;
        let built = limnium_core::por::build_manifest(&vault.slab_paths()?)?;
        vault.checkpoint()?;
        drop(vault);
        let locator = limnium_core::por::LocalSlabLocator::new(vault_dir);
        let history_file = args
            .history
            .clone()
            .unwrap_or_else(|| limnium_core::por::history_path(vault_dir));
        (built.manifest, locator, Some(history_file))
    };

    let mut history = match &history_file {
        Some(path) => limnium_core::por::load_history(path)?,
        None => limnium_core::por::AuditHistory::default(),
    };
    let params = limnium_core::AuditParams {
        percent: args.percent,
        seed: args.seed,
        frames_per_slab: args.frames_per_slab,
        price_per_gb: args.price_per_gb,
    };
    let report = limnium_core::por::audit(&manifest, &mut locator, &params, &mut history)?;
    if let Some(path) = &history_file {
        limnium_core::por::save_history(path, &history)?;
    }
    let mut value = serde_json::to_value(&report)
        .map_err(|e| limnium_core::VaultError::Corrupt(e.to_string()))?;
    if args.markdown {
        value["markdown"] = serde_json::Value::String(limnium_core::por::render_markdown(&report));
    }
    Ok(value)
}

fn merge_seq_opts(seqs: &[u64], opts: &[u64]) -> Vec<u64> {
    let mut out: Vec<u64> = seqs.iter().chain(opts.iter()).copied().collect();
    out.sort_unstable();
    out.dedup();
    out
}

fn load_cleanroom_profile(
    path: Option<&Path>,
) -> Result<limnium_core::resilience::CleanRoomProfile, limnium_core::VaultError> {
    match path {
        Some(path) => {
            let text = std::fs::read_to_string(path)?;
            serde_json::from_str(&text).map_err(|error| {
                limnium_core::VaultError::Corrupt(format!(
                    "cleanroom profile {}: {error}",
                    path.display()
                ))
            })
        }
        None => Ok(limnium_core::resilience::CleanRoomProfile::default()),
    }
}

#[allow(
    clippy::too_many_lines,
    clippy::too_many_arguments,
    clippy::similar_names,
    clippy::fn_params_excessive_bools
)]
fn cleanroom_run_cmd(
    vault_dir: &Path,
    identity: Option<&Path>,
    seq: Option<u64>,
    profile_path: Option<&Path>,
    target: Option<&str>,
    network: Option<&str>,
    host: Option<&str>,
    scratch_dir: Option<&Path>,
    container_image: Option<&str>,
    keep_scratch: bool,
    no_drill: bool,
    verify_paths: &[String],
    max_restore_bytes: Option<u64>,
    seed: u64,
    drift_sample: usize,
    rpo_target: Option<&str>,
    rto_target: Option<&str>,
    dry_run: bool,
    from_airgap: Option<&Path>,
    attest: bool,
    signing_key: Option<&Path>,
    out: Option<&Path>,
    markdown: Option<&Path>,
) -> CmdResult {
    let mut profile = load_cleanroom_profile(profile_path)?;
    if let Some(target) = target {
        profile.target = limnium_core::resilience::CleanRoomTarget::parse(target).ok_or_else(
            || {
                limnium_core::VaultError::InvalidInput(format!(
                    "unknown cleanroom target `{target}` (local-sandbox | qemu-vm | container | mock)"
                ))
            },
        )?;
    }
    if let Some(network) = network {
        profile.network = network.to_string();
    }
    if let Some(host) = host {
        profile.host = Some(host.to_string());
    }
    if let Some(dir) = scratch_dir {
        profile.scratch_parent = Some(dir.to_path_buf());
    }
    if let Some(image) = container_image {
        profile.container_image = Some(image.to_string());
    }
    if keep_scratch {
        profile.keep_scratch = true;
    }
    if no_drill {
        profile.drill = false;
    }
    if !verify_paths.is_empty() {
        profile.verify_paths = verify_paths.to_vec();
    }
    if let Some(limit) = max_restore_bytes {
        profile.max_restore_bytes = Some(limit);
    }
    profile.validate()?;
    if attest && (dry_run || !profile.drill) {
        return Err(limnium_core::VaultError::InvalidInput(
            "--attest needs a real run with the drill enabled (remove --dry-run/--no-drill)"
                .to_string(),
        ));
    }
    let rpo_target_ms = parse_target_ms("rpo-target", rpo_target)?;
    let rto_target_ms = parse_target_ms("rto-target", rto_target)?;
    let now = limnium_core::now_ms();
    let (mut vault, source_label) = if let Some(set_dir) = from_airgap {
        let set_dir = std::fs::canonicalize(set_dir)?;
        let volume = set_dir.parent().ok_or_else(|| {
            limnium_core::VaultError::InvalidInput(
                "air-gap set directory has no parent volume".to_string(),
            )
        })?;
        let set_name = set_dir
            .file_name()
            .and_then(|name| name.to_str())
            .ok_or_else(|| {
                limnium_core::VaultError::InvalidInput(
                    "air-gap set directory has no name".to_string(),
                )
            })?;
        let verification = limnium_core::airgap::verify_set(
            volume,
            Some(set_name),
            limnium_core::airgap::ExportVerify::Sample,
            seed,
            identity,
        )?;
        if !verification.ok {
            return Err(limnium_core::VaultError::Corrupt(format!(
                "air-gap set verification failed: {}",
                verification.errors.join("; ")
            )));
        }
        let vault_dir = set_dir.join(limnium_core::airgap::EXPORT_VAULT_DIR);
        let mut vault = Vault::open_shared(&vault_dir)?;
        unlock_vault(&mut vault, identity)?;
        (vault, set_dir.to_string_lossy().to_string())
    } else {
        let mut vault = Vault::open(vault_dir)?;
        unlock_vault(&mut vault, identity)?;
        (vault, "vault".to_string())
    };
    let opts = limnium_core::resilience::CleanRoomOptions {
        profile,
        seq,
        seed,
        drift_sample,
        rpo_target_ms,
        rto_target_ms,
        dry_run,
        overwrite: true,
        source_label,
        now_ms: now,
    };
    let report = limnium_core::resilience::run_cleanroom(&mut vault, &opts)?;
    let mut value = to_json(&report)?;
    if attest {
        let drill = report.drill.clone().ok_or_else(|| {
            limnium_core::VaultError::Corrupt("cleanroom report has no drill report".to_string())
        })?;
        let key_path = signing_key
            .map(Path::to_path_buf)
            .or_else(|| vault_signing_key_path(vault_dir))
            .ok_or_else(|| {
                limnium_core::VaultError::InvalidInput(
                    "no signing identity: pass --signing-key <PEM> or configure signing_key"
                        .to_string(),
                )
            })?;
        let signer = SigningIdentity::load(&key_path)?;
        let attestation = limnium_core::resilience::attest_drill(
            vault_dir,
            drill,
            Some(&signer),
            limnium_core::now_ms(),
        )?;
        limnium_core::resilience::append_trend(vault_dir, &attestation)?;
        let (default_json, default_markdown) =
            limnium_core::resilience::default_report_paths(vault_dir, attestation.generated_ms);
        let json_path = out.map_or(default_json, Path::to_path_buf);
        let md_path = markdown.map(Path::to_path_buf).or(if out.is_none() {
            Some(default_markdown)
        } else {
            None
        });
        limnium_core::resilience::write_attestation(&json_path, md_path.as_deref(), &attestation)?;
        value["attestation"] = to_json(&attestation)?;
        value["attestation_path"] =
            serde_json::Value::String(json_path.to_string_lossy().to_string());
        if let Some(path) = &md_path {
            value["markdown"] = serde_json::Value::String(path.to_string_lossy().to_string());
        }
        if let Some(event) = limnium_core::resilience::sla_breach_event(&attestation) {
            value["alert"] = raise_cli_alert(vault_dir, &event)?;
        }
    }
    Ok(value)
}

fn canary_cmd(vault_dir: &Path, identity: Option<&Path>, action: &CanaryAction) -> CmdResult {
    match action {
        CanaryAction::Plant { dir, count, seed } => {
            ensure_vault_dir(vault_dir)?;
            let now = limnium_core::now_ms();
            let manifest = limnium_core::resilience::plant_canaries(dir, *count, *seed, now)?;
            limnium_core::resilience::save_canary_manifest(vault_dir, &manifest)?;
            let mut value = to_json(&manifest)?;
            value["written"] = serde_json::json!(manifest.canaries.len());
            value["source_root"] = serde_json::json!(manifest.source_root);
            Ok(value)
        }
        CanaryAction::List => {
            let manifest = limnium_core::resilience::load_canary_manifest(vault_dir)?;
            Ok(serde_json::json!({
                "manifest": manifest,
                "manifest_file": vault_dir.join(limnium_core::resilience::canary::CANARY_MANIFEST_FILE).to_string_lossy(),
            }))
        }
        CanaryAction::Scan {
            seq,
            dir,
            thresholds,
            quarantine,
            no_alert,
            no_anomaly,
            dry_run,
            reason,
        } => {
            let thresholds = load_anomaly_thresholds(vault_dir, thresholds.as_deref())?;
            let manifest = limnium_core::resilience::load_canary_manifest(vault_dir)?;
            let now = limnium_core::now_ms();
            let report = if let Some(dir) = dir {
                limnium_core::resilience::detect_restored(dir, manifest.as_ref(), &thresholds, now)?
            } else {
                let mut vault = Vault::open(vault_dir)?;
                unlock_vault(&mut vault, identity)?;
                let opts = limnium_core::resilience::DetectOptions {
                    seq: *seq,
                    thresholds,
                    now_ms: now,
                    include_anomaly: !*no_anomaly,
                    quarantine: *quarantine,
                    dry_run: *dry_run,
                    reason: reason.clone(),
                    canary_manifest: manifest,
                };
                limnium_core::resilience::detect_snapshot(&mut vault, &opts)?
            };
            let mut value = to_json(&report)?;
            if !*no_alert && !*dry_run {
                if let Some(event) = limnium_core::resilience::canary_alert_event(&report) {
                    ensure_vault_dir(vault_dir)?;
                    value["alert"] = raise_cli_alert(vault_dir, &event)?;
                }
            }
            Ok(value)
        }
    }
}

fn quarantine_cmd(vault_dir: &Path, action: &QuarantineAction) -> CmdResult {
    ensure_vault_dir(vault_dir)?;
    match action {
        QuarantineAction::List => {
            let state = limnium_core::resilience::list_quarantine(vault_dir)?;
            let holds = anomaly::list_holds(vault_dir).unwrap_or_default();
            Ok(serde_json::json!({
                "quarantine": state,
                "holds": holds,
                "state_file": vault_dir.join(limnium_core::resilience::canary::QUARANTINE_FILE).to_string_lossy(),
            }))
        }
        QuarantineAction::Apply {
            seqs,
            seq_opts,
            reason,
            clean_recovery,
            dry_run,
        } => {
            let seqs = merge_seq_opts(seqs, seq_opts);
            let report = limnium_core::resilience::apply_quarantine(
                vault_dir,
                &seqs,
                reason,
                *clean_recovery,
                *dry_run,
                limnium_core::now_ms(),
            )?;
            to_json(report)
        }
        QuarantineAction::Release {
            seqs,
            seq_opts,
            reason,
            dry_run,
        } => {
            let seqs = merge_seq_opts(seqs, seq_opts);
            let report = limnium_core::resilience::release_quarantine(
                vault_dir,
                &seqs,
                reason,
                *dry_run,
                limnium_core::now_ms(),
            )?;
            to_json(report)
        }
    }
}

#[allow(clippy::too_many_lines)]
fn immutable_cmd(vault_dir: &Path, identity: Option<&Path>, action: &ImmutableAction) -> CmdResult {
    match action {
        ImmutableAction::Status => {
            ensure_vault_dir(vault_dir)?;
            let report = limnium_core::resilience::plan_32110(vault_dir, limnium_core::now_ms())?;
            to_json(report)
        }
        ImmutableAction::Configure {
            airgap_volume,
            rotate,
            airgap_verify,
            offline_media,
            independent_copy,
            sla_rto,
            sla_rpo,
            clear_airgap,
        } => {
            ensure_vault_dir(vault_dir)?;
            let mut policy = limnium_core::resilience::load_resilience_policy(vault_dir)?;
            if *clear_airgap {
                policy.airgap_volume = None;
            } else if let Some(volume) = airgap_volume {
                policy.airgap_volume = Some(volume.clone());
            }
            if let Some(rotate) = rotate {
                policy.airgap_rotate = *rotate;
            }
            if let Some(mode) = airgap_verify {
                parse_export_verify(mode)?;
                policy.airgap_verify.clone_from(mode);
            }
            if let Some(label) = offline_media {
                policy.offline_media = Some(label.clone());
            }
            if let Some(copy) = independent_copy {
                policy.independent_copy = Some(copy.clone());
            }
            if let Some(value) = sla_rto {
                policy.sla_rto_ms = parse_target_ms("sla-rto", Some(value.as_str()))?;
            }
            if let Some(value) = sla_rpo {
                policy.sla_rpo_ms = parse_target_ms("sla-rpo", Some(value.as_str()))?;
            }
            limnium_core::resilience::save_resilience_policy(vault_dir, &policy)?;
            let mut value = to_json(&policy)?;
            value["policy_path"] = serde_json::Value::String(
                limnium_core::resilience::immutable::resilience_path(vault_dir)
                    .to_string_lossy()
                    .to_string(),
            );
            Ok(value)
        }
        ImmutableAction::Presets => to_json(limnium_core::resilience::presets()),
        ImmutableAction::Preset { name, apply } => {
            ensure_vault_dir(vault_dir)?;
            let report = limnium_core::resilience::apply_worm_preset(
                vault_dir,
                name,
                *apply,
                limnium_core::now_ms(),
            )?;
            to_json(report)
        }
        ImmutableAction::VerifyMedia {
            to,
            set,
            verify,
            seed,
        } => {
            ensure_vault_dir(vault_dir)?;
            let verify = parse_export_verify(verify)?;
            let report = limnium_core::resilience::verify_airgap_media(
                vault_dir,
                to,
                set.as_deref(),
                verify,
                *seed,
                identity,
                limnium_core::now_ms(),
            )?;
            to_json(report)
        }
        ImmutableAction::RotateMedia { to, keep } => {
            let removed = limnium_core::resilience::rotate_airgap_media(to, *keep)?;
            Ok(serde_json::json!({"removed": removed, "kept": keep}))
        }
        ImmutableAction::Roundtrip {
            to,
            seq,
            rotate,
            verify,
            seed,
            no_locks,
        } => {
            ensure_vault_dir(vault_dir)?;
            let verify = parse_export_verify(verify)?;
            with_vault(vault_dir, |vault| -> CmdResult {
                unlock_vault(vault, identity)?;
                let opts = limnium_core::resilience::RoundTripOptions {
                    seq: *seq,
                    rotate: *rotate,
                    verify,
                    seed: *seed,
                    identity: identity.map(Path::to_path_buf),
                    apply_locks: !*no_locks,
                    now_ms: limnium_core::now_ms(),
                };
                let report = limnium_core::resilience::roundtrip_airgap(vault, to, &opts)?;
                to_json(report)
            })
        }
        ImmutableAction::Runbook { out } => {
            let policy = limnium_core::resilience::load_resilience_policy(vault_dir)?;
            let text =
                limnium_core::resilience::render_airgap_runbook(&policy, limnium_core::now_ms());
            if let Some(path) = out {
                limnium_core::vault::atomic_write(path, text.as_bytes())?;
            }
            let mut value = serde_json::json!({"runbook": text});
            if let Some(path) = out {
                value["out"] = serde_json::Value::String(path.to_string_lossy().to_string());
            }
            Ok(value)
        }
        ImmutableAction::Lock { dry_run } => {
            ensure_vault_dir(vault_dir)?;
            let report = limnium_core::resilience::lock_manifests(
                vault_dir,
                *dry_run,
                limnium_core::now_ms(),
            )?;
            to_json(report)
        }
    }
}

#[allow(clippy::too_many_lines, clippy::too_many_arguments)]
fn identity_add_cmd(
    vault_dir: &Path,
    id: &str,
    kind: &str,
    base_url: Option<&str>,
    bind_dn: Option<&str>,
    password_ref: Option<&str>,
    base_dn: Option<&str>,
    token_ref: Option<&str>,
    client_id: Option<&str>,
    client_secret_ref: Option<&str>,
    token_url: Option<&str>,
    tenant: Option<&str>,
    scope: &[String],
    timeout_secs: Option<u64>,
    apply_enabled: bool,
) -> CmdResult {
    let kind = limnium_core::identity::IdentityKind::parse(kind).ok_or_else(|| {
        limnium_core::VaultError::InvalidInput(format!(
            "unknown identity kind `{kind}` (use ad, entra, okta, or google)"
        ))
    })?;
    let mut source = limnium_core::identity::IdentitySource::new(id, kind);
    if let Some(value) = base_url {
        source.base_url = value.to_string();
    }
    if let Some(value) = bind_dn {
        source.bind_dn = Some(value.to_string());
    }
    if let Some(value) = password_ref {
        source.password_ref = Some(value.to_string());
    }
    if let Some(value) = base_dn {
        source.base_dn = Some(value.to_string());
    }
    if let Some(value) = token_ref {
        source.token_ref = Some(value.to_string());
    }
    if let Some(value) = client_id {
        source.client_id = Some(value.to_string());
    }
    if let Some(value) = client_secret_ref {
        source.client_secret_ref = Some(value.to_string());
    }
    if let Some(value) = token_url {
        source.token_url = Some(value.to_string());
    }
    if let Some(value) = tenant {
        source.tenant = Some(value.to_string());
    }
    if !scope.is_empty() {
        source.scope = scope.to_vec();
    }
    if let Some(timeout) = timeout_secs {
        source.timeout_secs = timeout;
    }
    source.apply_enabled = apply_enabled;
    ensure_vault_dir(vault_dir)?;
    let config = limnium_core::identity::add_identity_source(vault_dir, source)?;
    to_json(config)
}

#[allow(clippy::too_many_lines)]
fn identity_cmd(vault_dir: &Path, identity: Option<&Path>, action: &IdentityAction) -> CmdResult {
    match action {
        IdentityAction::Add {
            id,
            kind,
            base_url,
            bind_dn,
            password_ref,
            base_dn,
            token_ref,
            client_id,
            client_secret_ref,
            token_url,
            tenant,
            scope,
            timeout_secs,
            apply_enabled,
        } => identity_add_cmd(
            vault_dir,
            id,
            kind,
            base_url.as_deref(),
            bind_dn.as_deref(),
            password_ref.as_deref(),
            base_dn.as_deref(),
            token_ref.as_deref(),
            client_id.as_deref(),
            client_secret_ref.as_deref(),
            token_url.as_deref(),
            tenant.as_deref(),
            scope,
            *timeout_secs,
            *apply_enabled,
        ),
        IdentityAction::List => {
            ensure_vault_dir(vault_dir)?;
            to_json(limnium_core::identity::load_identity_config(vault_dir)?)
        }
        IdentityAction::Remove { id } => {
            ensure_vault_dir(vault_dir)?;
            to_json(limnium_core::identity::remove_identity_source(
                vault_dir, id,
            )?)
        }
        IdentityAction::Backup { id, no_snapshot } => {
            ensure_vault_dir(vault_dir)?;
            let config = limnium_core::identity::load_identity_config(vault_dir)?;
            let sources: Vec<limnium_core::identity::IdentitySource> = match id {
                Some(id) => vec![limnium_core::identity::require_source(vault_dir, id)?],
                None => config.sources.clone(),
            };
            if sources.is_empty() {
                return Err(limnium_core::VaultError::InvalidInput(
                    "identity: no sources configured; run `limnium identity add` first".to_string(),
                ));
            }
            with_vault(vault_dir, |vault| -> CmdResult {
                unlock_vault(vault, identity)?;
                let now = limnium_core::now_ms();
                let mut reports = Vec::new();
                for source in &sources {
                    let opts = limnium_core::identity::IdentityBackupOptions {
                        snapshot: !*no_snapshot,
                        now_ms: now,
                        tag: None,
                    };
                    reports.push(limnium_core::identity::backup_identity(
                        vault, source, &opts,
                    )?);
                }
                Ok(serde_json::json!({"backups": reports}))
            })
        }
        IdentityAction::Inventory { id } => {
            ensure_vault_dir(vault_dir)?;
            to_json(limnium_core::identity::identity_inventory(
                vault_dir,
                id.as_deref(),
            )?)
        }
        IdentityAction::Plan {
            id,
            snapshot,
            to,
            out,
            markdown,
        } => {
            ensure_vault_dir(vault_dir)?;
            let source = limnium_core::identity::require_source(vault_dir, id)?;
            let now = limnium_core::now_ms();
            with_vault(vault_dir, |vault| -> CmdResult {
                unlock_vault(vault, identity)?;
                let opts = limnium_core::identity::IdentityPlanOptions {
                    snapshot: *snapshot,
                    target: to.clone(),
                    now_ms: now,
                };
                let plan = limnium_core::identity::plan_identity_restore(vault, &source, &opts)?;
                let mut value = to_json(&plan)?;
                if let Some(path) = out {
                    if let Some(parent) = path.parent() {
                        if !parent.as_os_str().is_empty() {
                            std::fs::create_dir_all(parent)?;
                        }
                    }
                    let text = serde_json::to_string_pretty(&plan)
                        .map_err(|e| limnium_core::VaultError::Corrupt(e.to_string()))?;
                    limnium_core::vault::atomic_write(path, text.as_bytes())?;
                    value["out"] = serde_json::Value::String(path.to_string_lossy().to_string());
                }
                if let Some(path) = markdown {
                    if let Some(parent) = path.parent() {
                        if !parent.as_os_str().is_empty() {
                            std::fs::create_dir_all(parent)?;
                        }
                    }
                    limnium_core::vault::atomic_write(
                        path,
                        limnium_core::identity::render_identity_plan_markdown(&plan).as_bytes(),
                    )?;
                    value["markdown"] =
                        serde_json::Value::String(path.to_string_lossy().to_string());
                }
                Ok(value)
            })
        }
        IdentityAction::Restore {
            id,
            plan,
            confirm,
            apply,
            dry_run,
        } => {
            ensure_vault_dir(vault_dir)?;
            let text = std::fs::read_to_string(plan)?;
            let plan: limnium_core::identity::IdentityRestorePlan = serde_json::from_str(&text)
                .map_err(|e| {
                    limnium_core::VaultError::Corrupt(format!(
                        "identity plan {}: {e}",
                        plan.display()
                    ))
                })?;
            if plan.source_id.as_str() != id.as_str() {
                return Err(limnium_core::VaultError::InvalidInput(format!(
                    "plan is for source `{}`, not `{id}`",
                    plan.source_id
                )));
            }
            if *dry_run {
                let valid = limnium_core::identity::verify_identity_plan_id(&plan);
                return Ok(serde_json::json!({
                    "dry_run": true,
                    "plan": plan,
                    "plan_id_valid": valid,
                    "would_apply": {
                        "creates": plan.impact.creates,
                        "updates": plan.impact.updates,
                        "deletes": plan.impact.deletes,
                        "target": plan.target,
                    },
                }));
            }
            let source = limnium_core::identity::require_source(vault_dir, id)?;
            let now = limnium_core::now_ms();
            with_vault(vault_dir, |vault| -> CmdResult {
                unlock_vault(vault, identity)?;
                let report = limnium_core::identity::apply_identity_restore(
                    vault,
                    &source,
                    &plan,
                    confirm.as_deref(),
                    *apply,
                    now,
                )?;
                to_json(report)
            })
        }
        IdentityAction::VerifyAudit { id } => {
            ensure_vault_dir(vault_dir)?;
            to_json(limnium_core::identity::verify_identity_audit(
                vault_dir, id,
            )?)
        }
    }
}

#[allow(clippy::too_many_lines, clippy::too_many_arguments)]
fn config_add_cmd(
    vault_dir: &Path,
    id: &str,
    kind: &str,
    path: &Path,
    sealed: bool,
    unsealed: bool,
    service: Option<&str>,
    identity_source: Option<&str>,
    depends_on: &[String],
) -> CmdResult {
    let kind = limnium_core::config_backup::ConfigKind::parse(kind).ok_or_else(|| {
        limnium_core::VaultError::InvalidInput(format!(
            "unknown config kind `{kind}` (use git, secrets, certificates, kms, iac, or files)"
        ))
    })?;
    if sealed && unsealed {
        return Err(limnium_core::VaultError::InvalidInput(
            "--sealed and --unsealed are mutually exclusive".to_string(),
        ));
    }
    ensure_vault_dir(vault_dir)?;
    let source = limnium_core::config_backup::ConfigSource {
        id: id.to_string(),
        kind,
        path: path.to_path_buf(),
        sealed: if sealed {
            Some(true)
        } else if unsealed {
            Some(false)
        } else {
            None
        },
        service: service.map(str::to_string),
        identity_source: identity_source.map(str::to_string),
        depends_on: depends_on.to_vec(),
    };
    to_json(limnium_core::config_backup::add_config_source(
        vault_dir, source,
    )?)
}

#[allow(clippy::too_many_lines)]
fn config_cmd(vault_dir: &Path, identity: Option<&Path>, action: &ConfigAction) -> CmdResult {
    match action {
        ConfigAction::Add {
            id,
            kind,
            path,
            sealed,
            unsealed,
            service,
            identity_source,
            depends_on,
        } => config_add_cmd(
            vault_dir,
            id,
            kind,
            path,
            *sealed,
            *unsealed,
            service.as_deref(),
            identity_source.as_deref(),
            depends_on,
        ),
        ConfigAction::List => {
            ensure_vault_dir(vault_dir)?;
            to_json(limnium_core::config_backup::load_config_sources(vault_dir)?)
        }
        ConfigAction::Remove { id } => {
            ensure_vault_dir(vault_dir)?;
            to_json(limnium_core::config_backup::remove_config_source(
                vault_dir, id,
            )?)
        }
        ConfigAction::Backup { id, no_snapshot } => {
            ensure_vault_dir(vault_dir)?;
            let config = limnium_core::config_backup::load_config_sources(vault_dir)?;
            let sources: Vec<limnium_core::config_backup::ConfigSource> = match id {
                Some(id) => {
                    let source = config
                        .sources
                        .iter()
                        .find(|source| source.id.as_str() == id.as_str())
                        .cloned()
                        .ok_or_else(|| {
                            limnium_core::VaultError::InvalidInput(format!(
                                "config: no source named `{id}`"
                            ))
                        })?;
                    vec![source]
                }
                None => config.sources.clone(),
            };
            if sources.is_empty() {
                return Err(limnium_core::VaultError::InvalidInput(
                    "config: no sources configured; run `limnium config add` first".to_string(),
                ));
            }
            with_vault(vault_dir, |vault| -> CmdResult {
                unlock_vault(vault, identity)?;
                let now = limnium_core::now_ms();
                let mut reports = Vec::new();
                for source in &sources {
                    let opts = limnium_core::config_backup::ConfigBackupOptions {
                        snapshot: !*no_snapshot,
                        now_ms: now,
                        identity: identity.map(Path::to_path_buf),
                        tag: None,
                    };
                    reports.push(limnium_core::config_backup::backup_config_source(
                        vault, source, &opts,
                    )?);
                }
                Ok(serde_json::json!({"backups": reports}))
            })
        }
        ConfigAction::Inventory { id } => {
            ensure_vault_dir(vault_dir)?;
            to_json(limnium_core::config_backup::config_inventory(
                vault_dir,
                id.as_deref(),
            )?)
        }
        ConfigAction::Graph { service } => {
            ensure_vault_dir(vault_dir)?;
            to_json(limnium_core::config_backup::config_graph(
                vault_dir,
                service.as_deref(),
            )?)
        }
        ConfigAction::Plan {
            to,
            sources,
            service,
            stages,
            snapshot,
            out,
            markdown,
        } => {
            ensure_vault_dir(vault_dir)?;
            let now = limnium_core::now_ms();
            with_vault(vault_dir, |vault| -> CmdResult {
                unlock_vault(vault, identity)?;
                let opts = limnium_core::config_backup::ConfigPlanOptions {
                    to: to.clone(),
                    sources: sources.clone(),
                    service: service.clone(),
                    stages: stages.clone(),
                    snapshot: *snapshot,
                    now_ms: now,
                };
                let plan = limnium_core::config_backup::plan_config_restore(vault, &opts)?;
                let mut value = to_json(&plan)?;
                if let Some(path) = out {
                    if let Some(parent) = path.parent() {
                        if !parent.as_os_str().is_empty() {
                            std::fs::create_dir_all(parent)?;
                        }
                    }
                    let text = serde_json::to_string_pretty(&plan)
                        .map_err(|e| limnium_core::VaultError::Corrupt(e.to_string()))?;
                    limnium_core::vault::atomic_write(path, text.as_bytes())?;
                    value["out"] = serde_json::Value::String(path.to_string_lossy().to_string());
                }
                if let Some(path) = markdown {
                    if let Some(parent) = path.parent() {
                        if !parent.as_os_str().is_empty() {
                            std::fs::create_dir_all(parent)?;
                        }
                    }
                    limnium_core::vault::atomic_write(
                        path,
                        limnium_core::config_backup::render_config_plan_markdown(&plan).as_bytes(),
                    )?;
                    value["markdown"] =
                        serde_json::Value::String(path.to_string_lossy().to_string());
                }
                Ok(value)
            })
        }
        ConfigAction::Restore {
            plan,
            confirm,
            dry_run,
        } => {
            ensure_vault_dir(vault_dir)?;
            let text = std::fs::read_to_string(plan)?;
            let plan: limnium_core::config_backup::ConfigRestorePlan = serde_json::from_str(&text)
                .map_err(|e| {
                    limnium_core::VaultError::Corrupt(format!(
                        "config plan {}: {e}",
                        plan.display()
                    ))
                })?;
            if *dry_run {
                let valid = limnium_core::config_backup::verify_config_plan_id(&plan);
                return Ok(serde_json::json!({
                    "dry_run": true,
                    "plan": plan,
                    "plan_id_valid": valid,
                    "would_apply": {
                        "items": plan.impact.items,
                        "files": plan.impact.files,
                        "bytes": plan.impact.bytes,
                        "stages": plan.impact.stages,
                    },
                }));
            }
            let now = limnium_core::now_ms();
            with_vault(vault_dir, |vault| -> CmdResult {
                unlock_vault(vault, identity)?;
                let report = limnium_core::config_backup::apply_config_restore(
                    vault,
                    &plan,
                    confirm.as_deref(),
                    identity,
                    now,
                )?;
                to_json(report)
            })
        }
        ConfigAction::VerifyAudit => {
            ensure_vault_dir(vault_dir)?;
            to_json(limnium_core::config_backup::verify_config_audit(vault_dir)?)
        }
    }
}

fn drill_verify_cmd(vault_dir: &Path, file: &Path) -> CmdResult {
    ensure_vault_dir(vault_dir)?;
    let attestation = limnium_core::resilience::load_attestation(file)?;
    let verification = limnium_core::resilience::verify_attestation(vault_dir, &attestation)?;
    let mut value = to_json(&verification)?;
    value["report"] = serde_json::Value::String(file.to_string_lossy().to_string());
    Ok(value)
}

fn drill_trend_cmd(vault_dir: &Path) -> CmdResult {
    let trend = limnium_core::resilience::load_trend(vault_dir)?;
    let summary = limnium_core::resilience::trend_summary(&trend);
    Ok(serde_json::json!({
        "version": trend.version,
        "summary": summary,
        "points": trend.points,
        "trend_file": limnium_core::resilience::trend_path(vault_dir).to_string_lossy(),
    }))
}

fn print_cleanroom(value: &serde_json::Value) {
    let passed = value["passed"].as_bool().unwrap_or(false);
    println!(
        "clean room: {} · snapshot #{} · target {} · network {} · {} file(s) restored · {} drift · {}",
        if value["dry_run"].as_bool().unwrap_or(false) {
            "DRY-RUN"
        } else if passed {
            "PASS"
        } else {
            "FAIL"
        },
        value["snapshot"],
        value["target"].as_str().unwrap_or("?"),
        value["isolation"]["network"].as_str().unwrap_or("?"),
        value["files_restored"].as_u64().unwrap_or(0),
        if value["drift"]["drift"].as_bool().unwrap_or(false) {
            "DRIFT"
        } else {
            "no drift"
        },
        fmt_bytes(value["bytes_restored"].as_u64().unwrap_or(0)),
    );
    if value["scan"]["safe"].as_bool() == Some(false) {
        println!("  restored-tree scan found suspicious artifacts");
    }
    if value["drill"]["passed"].as_bool() == Some(false) {
        println!("  attestation drill FAILED");
    }
    if let Some(path) = value["attestation_path"].as_str() {
        println!("  signed report: {path}");
    }
    if let Some(error) = value["error"].as_str() {
        println!("  error: {error}");
    }
}

fn print_canary(value: &serde_json::Value) {
    if let Some(verdict) = value["verdict"].as_str() {
        println!(
            "canary scan: {} · snapshot #{} · {} indicator(s){}{}",
            verdict.to_uppercase(),
            value["snapshot"],
            value["indicators"].as_array().map_or(0, Vec::len),
            value["recommended_recovery_seq"]
                .as_u64()
                .map_or_else(String::new, |seq| format!(" · clean recovery #{seq}")),
            value["quarantined"]
                .as_object()
                .map_or_else(String::new, |_| " · quarantined".to_string()),
        );
        if let Some(alert) = value.get("alert").filter(|alert| alert.is_object()) {
            println!(
                "  alert: {} (matched {}, delivered {})",
                alert["kind"].as_str().unwrap_or("?"),
                alert["matched"].as_u64().unwrap_or(0),
                alert["delivered"].as_u64().unwrap_or(0),
            );
        }
        for indicator in value["indicators"]
            .as_array()
            .into_iter()
            .flatten()
            .take(10)
        {
            println!(
                "  ! {} {}: {}",
                indicator["kind"].as_str().unwrap_or("?"),
                indicator["subject"].as_str().unwrap_or(""),
                indicator["detail"].as_str().unwrap_or("")
            );
        }
    } else if let Some(canaries) = value["canaries"].as_array() {
        println!(
            "canaries: {} planted in {}",
            canaries.len(),
            value["source_root"].as_str().unwrap_or("?")
        );
        for canary in canaries {
            println!(
                "  {} → {}",
                canary["id"].as_str().unwrap_or("?"),
                canary["path"].as_str().unwrap_or("?")
            );
        }
    } else {
        println!(
            "canary manifest: {} canary/canaries",
            value["manifest"]["canaries"].as_array().map_or(0, Vec::len)
        );
    }
}

fn print_quarantine(value: &serde_json::Value) {
    if let Some(records) = value["quarantine"]["records"].as_array() {
        println!(
            "quarantine: {} record(s) · holds {:?}",
            records.len(),
            value["holds"]
        );
        for record in records {
            println!(
                "  #{} {} ({}) — {}",
                record["seq"],
                if record["released_ms"].is_null() {
                    "quarantined"
                } else {
                    "released"
                },
                record["reason"].as_str().unwrap_or("?"),
                record["clean_recovery_seq"]
                    .as_u64()
                    .map_or_else(String::new, |seq| format!("clean recovery #{seq}")),
            );
        }
        return;
    }
    println!(
        "quarantine {}: applied {} · already {} · released {} · holds {:?}",
        if value["dry_run"].as_bool().unwrap_or(false) {
            "dry-run"
        } else {
            "done"
        },
        value["applied"].as_array().map_or(0, Vec::len),
        value["already_quarantined"].as_array().map_or(0, Vec::len),
        value["released"].as_array().map_or(0, Vec::len),
        value["holds"],
    );
}

#[allow(clippy::too_many_lines)]
fn print_immutable(cmd: &str, value: &serde_json::Value) {
    match cmd {
        "immutable-status" => {
            println!(
                "3-2-1-1-0: {} · {} copy/copies · {} media class(es) · {} offsite · {} offline · {} immutable · {} independent",
                if value["compliant"].as_bool().unwrap_or(false) {
                    "COMPLIANT"
                } else {
                    "NON-COMPLIANT"
                },
                value["copies"],
                value["media_classes"],
                value["offsite"],
                value["offline"],
                value["immutable"],
                value["independent"],
            );
            for check in value["checks"].as_array().into_iter().flatten() {
                println!(
                    "  {} {} — {}",
                    if check["ok"].as_bool().unwrap_or(false) {
                        "ok"
                    } else {
                        "FAIL"
                    },
                    check["id"].as_str().unwrap_or("?"),
                    check["detail"].as_str().unwrap_or("")
                );
            }
            for provider in value["providers"].as_array().into_iter().flatten() {
                println!(
                    "  provider {} ({}): object-lock={}",
                    provider["id"].as_str().unwrap_or("?"),
                    provider["transport"].as_str().unwrap_or("?"),
                    provider["object_lock_capable"].as_bool().unwrap_or(false)
                );
            }
        }
        "immutable-presets" => {
            for preset in value.as_array().into_iter().flatten() {
                println!(
                    "  {} — {}",
                    preset["name"].as_str().unwrap_or("?"),
                    preset["description"].as_str().unwrap_or("")
                );
            }
        }
        "immutable-preset" => {
            println!(
                "WORM preset {}: {} · mode {} · {} day(s) · applied {}",
                value["name"].as_str().unwrap_or("?"),
                if value["applied"].as_bool().unwrap_or(false) {
                    "applied"
                } else {
                    "preview"
                },
                value["mode"].as_str().unwrap_or("?"),
                value["retention_days"],
                value["applied"].as_bool().unwrap_or(false),
            );
        }
        "immutable-verify-media" => {
            println!(
                "air-gap verify {}: {} · {} file(s) · {}",
                value["verification"]["set"].as_str().unwrap_or("?"),
                if value["verification"]["ok"].as_bool().unwrap_or(false) {
                    "OK"
                } else {
                    "FAILED"
                },
                value["verification"]["checked_files"].as_u64().unwrap_or(0),
                fmt_bytes(value["verification"]["bytes"].as_u64().unwrap_or(0)),
            );
        }
        "immutable-roundtrip" => {
            println!(
                "air-gap round-trip: {} · snapshot #{} · set {} · {} file(s) · byte-identical={} · locks {}",
                if value["passed"].as_bool().unwrap_or(false) {
                    "PASS"
                } else {
                    "FAIL"
                },
                value["snapshot"],
                value["set"].as_str().unwrap_or("?"),
                value["restored_files"],
                value["byte_identical"].as_bool().unwrap_or(false),
                value["locks_applied"].as_array().map_or(0, Vec::len),
            );
        }
        "immutable-lock" => {
            println!(
                "WORM manifest locks: {} manifest(s) · mode {} · {} day(s) · chain {:?}",
                value["locked"].as_array().map_or(0, Vec::len),
                value["mode"].as_str().unwrap_or("?"),
                value["retention_days"],
                value["chain_valid"],
            );
        }
        "immutable-runbook" => {
            print!("{}", value["runbook"].as_str().unwrap_or(""));
        }
        "immutable-configure" => {
            println!(
                "resilience policy saved: airgap volume {} · rotate keep {} · verify {}",
                value["airgap_volume"].as_str().unwrap_or("none"),
                value["airgap_rotate"],
                value["airgap_verify"].as_str().unwrap_or("sample")
            );
        }
        "immutable-rotate-media" => {
            println!(
                "air-gap rotate: removed {:?} · kept {}",
                value["removed"], value["kept"]
            );
        }
        _ => println!("{value}"),
    }
}

#[allow(clippy::too_many_lines)]
fn print_identity(cmd: &str, value: &serde_json::Value) {
    match cmd {
        "identity-backup" => {
            for report in value["backups"].as_array().into_iter().flatten() {
                println!(
                    "identity backup `{}` ({}): {} object(s) · +{} ~{} -{} · delta #{} · snapshot {}",
                    report["source_id"].as_str().unwrap_or("?"),
                    report["provider"].as_str().unwrap_or("?"),
                    report["objects_total"],
                    report["added"],
                    report["updated"],
                    report["removed"],
                    report["delta_seq"],
                    report["snapshot"]
                        .as_u64()
                        .map_or_else(|| "none".to_string(), |seq| format!("#{seq}")),
                );
            }
        }
        "identity-plan" => {
            println!(
                "identity restore plan {} · {} create(s), {} update(s), {} delete(s) → {}",
                value["plan_id"].as_str().unwrap_or("?"),
                value["impact"]["creates"],
                value["impact"]["updates"],
                value["impact"]["deletes"],
                value["target"].as_str().unwrap_or("?"),
            );
            for stage in value["stages"].as_array().into_iter().flatten() {
                println!(
                    "  stage {}: {} create, {} update, {} delete",
                    stage["stage"].as_str().unwrap_or("?"),
                    stage["creates"],
                    stage["updates"],
                    stage["deletes"]
                );
            }
        }
        "identity-restore" => {
            println!(
                "identity restore {} · mode {} · {} create(s), {} update(s), {} delete(s) → {} · audit #{}",
                if value["ok"].as_bool().unwrap_or(false) {
                    "OK"
                } else {
                    "FAILED"
                },
                value["mode"].as_str().unwrap_or("?"),
                value["creates"],
                value["updates"],
                value["deletes"],
                value["target"].as_str().unwrap_or("?"),
                value["audit_seq"],
            );
        }
        "identity-inventory" => {
            for source in value["sources"].as_array().into_iter().flatten() {
                println!(
                    "identity `{}` ({}): {} object(s) · delta #{} · {} delta(s) · {} tombstone(s)",
                    source["id"].as_str().unwrap_or("?"),
                    source["kind"].as_str().unwrap_or("?"),
                    source["objects_total"],
                    source["delta_seq"],
                    source["deltas"].as_array().map_or(0, Vec::len),
                    source["tombstones_total"],
                );
            }
        }
        "identity-verify-audit" | "config-verify-audit" => {
            println!(
                "audit chain: {} · {} entry/entries · head {}",
                if value["ok"].as_bool().unwrap_or(false) {
                    "OK"
                } else {
                    "FAILED"
                },
                value["entries"],
                value["head_hash"].as_str().unwrap_or("none"),
            );
            for error in value["errors"].as_array().into_iter().flatten() {
                println!("  ! {}", error.as_str().unwrap_or("?"));
            }
        }
        "identity-add" | "identity-list" | "identity-remove" => {
            let sources: Vec<serde_json::Value> = value["sources"]
                .as_array()
                .cloned()
                .unwrap_or_else(|| value.as_array().cloned().unwrap_or_default());
            println!("identity sources: {}", sources.len());
            for source in sources {
                println!(
                    "  {} ({}){}",
                    source["id"].as_str().unwrap_or("?"),
                    source["kind"].as_str().unwrap_or("?"),
                    if source["apply_enabled"].as_bool().unwrap_or(false) {
                        " · apply-enabled"
                    } else {
                        ""
                    }
                );
            }
        }
        _ => println!("{value}"),
    }
}

#[allow(clippy::too_many_lines)]
fn print_config(cmd: &str, value: &serde_json::Value) {
    match cmd {
        "config-backup" => {
            for report in value["backups"].as_array().into_iter().flatten() {
                println!(
                    "config backup `{}` ({}): {} file(s) · {} · sealed={} · references {} · snapshot {}",
                    report["source_id"].as_str().unwrap_or("?"),
                    report["kind"].as_str().unwrap_or("?"),
                    report["files"],
                    fmt_bytes(report["bytes"].as_u64().unwrap_or(0)),
                    report["sealed"],
                    report["references"],
                    report["snapshot"]
                        .as_u64()
                        .map_or_else(|| "none".to_string(), |seq| format!("#{seq}")),
                );
            }
        }
        "config-inventory" => {
            println!(
                "config inventory: {} source(s) · {} expired · {} expiring soon",
                value["sources"].as_array().map_or(0, Vec::len),
                value["expired_total"],
                value["expiring_soon_total"],
            );
            for source in value["sources"].as_array().into_iter().flatten() {
                println!(
                    "  {} ({}): {} file(s) · {} · sealed={} · certs {} · kms {}",
                    source["id"].as_str().unwrap_or("?"),
                    source["kind"].as_str().unwrap_or("?"),
                    source["files"],
                    fmt_bytes(source["bytes"].as_u64().unwrap_or(0)),
                    source["sealed"],
                    source["certificates"].as_array().map_or(0, Vec::len),
                    source["kms_keys"].as_array().map_or(0, Vec::len),
                );
            }
        }
        "config-graph" => {
            println!(
                "dependency graph: {} node(s) · {} edge(s) · {} service(s)",
                value["nodes"].as_array().map_or(0, Vec::len),
                value["edges"].as_array().map_or(0, Vec::len),
                value["services"].as_array().map_or(0, Vec::len),
            );
            for service in value["services"].as_array().into_iter().flatten() {
                println!(
                    "  {}: identity={:?} secrets={:?} certificates={:?}",
                    service["service"].as_str().unwrap_or("?"),
                    service["identity"],
                    service["secrets"],
                    service["certificates"],
                );
            }
        }
        "config-plan" => {
            println!(
                "config restore plan {} · {} item(s), {} file(s), {} byte(s) → {}",
                value["plan_id"].as_str().unwrap_or("?"),
                value["impact"]["items"],
                value["impact"]["files"],
                value["impact"]["bytes"],
                value["target"].as_str().unwrap_or("?"),
            );
            for stage in value["stages"].as_array().into_iter().flatten() {
                println!(
                    "  stage {}: {}",
                    stage["stage"].as_str().unwrap_or("?"),
                    stage["items"].as_array().map_or(0, Vec::len)
                );
                for item in stage["items"].as_array().into_iter().flatten() {
                    println!(
                        "    {} → {}{}",
                        item["id"].as_str().unwrap_or("?"),
                        item["target"].as_str().unwrap_or("?"),
                        if item["depends_on"]
                            .as_array()
                            .is_some_and(|deps| !deps.is_empty())
                        {
                            format!(" (after {:?})", item["depends_on"])
                        } else {
                            String::new()
                        }
                    );
                }
            }
        }
        "config-restore" => {
            println!(
                "config restore {} · stages {:?} · {} item(s) · {} file(s) · {} · audit #{}",
                if value["ok"].as_bool().unwrap_or(false) {
                    "OK"
                } else {
                    "FAILED"
                },
                value["stages_applied"],
                value["items"].as_array().map_or(0, Vec::len),
                value["files_restored"],
                fmt_bytes(value["bytes_restored"].as_u64().unwrap_or(0)),
                value["audit_seq"],
            );
        }
        "config-add" | "config-list" | "config-remove" => {
            let sources: Vec<serde_json::Value> = value["sources"]
                .as_array()
                .cloned()
                .unwrap_or_else(|| value.as_array().cloned().unwrap_or_default());
            println!("config sources: {}", sources.len());
            for source in sources {
                println!(
                    "  {} ({}) → {}",
                    source["id"].as_str().unwrap_or("?"),
                    source["kind"].as_str().unwrap_or("?"),
                    source["path"].as_str().unwrap_or("?")
                );
            }
        }
        _ => println!("{value}"),
    }
}

struct DrillCliArgs {
    seq: Option<u64>,
    seed: u64,
    sample: usize,
    scratch_dir: Option<PathBuf>,
    keep_scratch: bool,
    rpo_target: Option<String>,
    rto_target: Option<String>,
}

fn parse_target_ms(
    label: &str,
    value: Option<&str>,
) -> Result<Option<u64>, limnium_core::VaultError> {
    match value {
        None => Ok(None),
        Some(text) => config::parse_rpo(text)
            .map(|secs| Some(secs.saturating_mul(1_000)))
            .map_err(|e| limnium_core::VaultError::Corrupt(format!("{label}: {e}"))),
    }
}

fn drill_cmd_args(vault_dir: &Path, identity: Option<&Path>, cmd: &Cmd) -> CmdResult {
    let Cmd::Drill {
        seq,
        seed,
        sample,
        scratch_dir,
        keep_scratch,
        rpo_target,
        rto_target,
        attest,
        signing_key,
        out,
        markdown,
        verify,
        trend,
        schema,
    } = cmd
    else {
        return Err(limnium_core::VaultError::Corrupt(
            "internal: not a drill command".to_string(),
        ));
    };
    if *schema {
        return Ok(limnium_core::resilience::drill_report_schema());
    }
    if *trend {
        return drill_trend_cmd(vault_dir);
    }
    if let Some(file) = verify {
        return drill_verify_cmd(vault_dir, file);
    }
    if !*attest && (out.is_some() || markdown.is_some() || signing_key.is_some()) {
        return Err(limnium_core::VaultError::InvalidInput(
            "--out/--markdown/--signing-key require --attest".to_string(),
        ));
    }
    let report = drill_run(
        vault_dir,
        identity,
        &DrillCliArgs {
            seq: *seq,
            seed: *seed,
            sample: *sample,
            scratch_dir: scratch_dir.clone(),
            keep_scratch: *keep_scratch,
            rpo_target: rpo_target.clone(),
            rto_target: rto_target.clone(),
        },
    )?;
    if !*attest {
        return to_json(report);
    }
    let key_path = signing_key
        .clone()
        .or_else(|| vault_signing_key_path(vault_dir))
        .ok_or_else(|| {
            limnium_core::VaultError::InvalidInput(
                "no signing identity: pass --signing-key <PEM> or configure signing_key"
                    .to_string(),
            )
        })?;
    let signer = SigningIdentity::load(&key_path)?;
    let attestation = limnium_core::resilience::attest_drill(
        vault_dir,
        report,
        Some(&signer),
        limnium_core::now_ms(),
    )?;
    limnium_core::resilience::append_trend(vault_dir, &attestation)?;
    let (default_json, default_markdown) =
        limnium_core::resilience::default_report_paths(vault_dir, attestation.generated_ms);
    let json_path = out.clone().unwrap_or(default_json);
    let md_path = markdown.clone().or(if out.is_none() {
        Some(default_markdown)
    } else {
        None
    });
    limnium_core::resilience::write_attestation(&json_path, md_path.as_deref(), &attestation)?;
    let mut value = to_json(&attestation)?;
    value["out"] = serde_json::Value::String(json_path.to_string_lossy().to_string());
    if let Some(path) = &md_path {
        value["markdown"] = serde_json::Value::String(path.to_string_lossy().to_string());
    }
    if let Some(event) = limnium_core::resilience::sla_breach_event(&attestation) {
        value["alert"] = raise_cli_alert(vault_dir, &event)?;
    }
    Ok(value)
}

fn diagnostics_cmd_args(vault_dir: &Path, identity: Option<&Path>, cmd: &Cmd) -> CmdResult {
    let Cmd::Diagnostics { out, log_lines } = cmd else {
        return Err(limnium_core::VaultError::Corrupt(
            "internal: not a diagnostics command".to_string(),
        ));
    };
    diagnostics_cmd(vault_dir, identity, out.as_deref(), *log_lines)
}

fn drill_run(
    vault_dir: &Path,
    identity: Option<&Path>,
    args: &DrillCliArgs,
) -> Result<limnium_core::DrillReport, limnium_core::VaultError> {
    let opts = limnium_core::DrillOptions {
        seq: args.seq,
        seed: args.seed,
        sample_count: args.sample,
        scratch_parent: args.scratch_dir.clone(),
        keep_scratch: args.keep_scratch,
        rpo_target_ms: parse_target_ms("rpo-target", args.rpo_target.as_deref())?,
        rto_target_ms: parse_target_ms("rto-target", args.rto_target.as_deref())?,
    };
    // Read-only: no vault checkpoint is issued after the drill.
    let mut vault = Vault::open(vault_dir)?;
    unlock_vault(&mut vault, identity)?;
    limnium_core::run_drill(&mut vault, &opts)
}

fn diagnostics_cmd(
    vault_dir: &Path,
    identity: Option<&Path>,
    out: Option<&Path>,
    log_lines: usize,
) -> CmdResult {
    let bundle = limnium_cli::diagnostics::collect_bundle(vault_dir, identity, log_lines)?;
    let mut value = serde_json::to_value(&bundle)
        .map_err(|e| limnium_core::VaultError::Corrupt(e.to_string()))?;
    if let Some(out) = out {
        let written = limnium_core::write_bundle(out, &bundle)?;
        if let Some(object) = value.as_object_mut() {
            object.insert(
                "out_path".to_string(),
                serde_json::json!(written.to_string_lossy()),
            );
        }
    }
    Ok(value)
}

fn consolidate_cmd(
    vault_dir: &Path,
    action: ConsolidateAction,
    identity: Option<&Path>,
) -> CmdResult {
    match action {
        ConsolidateAction::Analyze { seqs, min_jaccard } => {
            with_vault(vault_dir, |vault| -> CmdResult {
                unlock_vault(vault, identity)?;
                let report = limnium_core::analyze(vault, &seqs, min_jaccard)?;
                serde_json::to_value(report)
                    .map_err(|e| limnium_core::VaultError::Corrupt(e.to_string()))
            })
        }
        ConsolidateAction::Reconstruct {
            recovered,
            oracles,
            min_jaccard,
        } => with_vault(vault_dir, |vault| -> CmdResult {
            unlock_vault(vault, identity)?;
            let plan = limnium_core::reconstruct(vault, recovered, &oracles, min_jaccard)?;
            serde_json::to_value(plan).map_err(|e| limnium_core::VaultError::Corrupt(e.to_string()))
        }),
        ConsolidateAction::Merge {
            seqs,
            policy,
            to,
            min_jaccard,
        } => {
            let policy = match policy.as_str() {
                "newest-wins" => limnium_core::MergePolicy::NewestWins,
                "largest-wins" => limnium_core::MergePolicy::LargestWins,
                "keep-all" => limnium_core::MergePolicy::KeepAll,
                other => {
                    return Err(limnium_core::VaultError::Corrupt(format!(
                        "unknown merge policy `{other}` (newest-wins | largest-wins | keep-all)"
                    )));
                }
            };
            with_vault(vault_dir, |vault| -> CmdResult {
                unlock_vault(vault, identity)?;
                let report = limnium_core::merge(vault, &seqs, policy, &to, min_jaccard)?;
                serde_json::to_value(report)
                    .map_err(|e| limnium_core::VaultError::Corrupt(e.to_string()))
            })
        }
    }
}

fn copy_cmd(
    from_vault: &Path,
    to: &Path,
    snapshots: &[String],
    dry_run: bool,
    signing_key: Option<&Path>,
) -> CmdResult {
    let signing = signing_key.map(SigningIdentity::load).transpose()?;
    let report = limnium_core::replicate::copy_snapshots(
        from_vault,
        to,
        &limnium_core::replicate::CopyOptions {
            snapshots: snapshots.to_vec(),
            dry_run,
            signing,
        },
    )?;
    serde_json::to_value(&report).map_err(|e| limnium_core::VaultError::Corrupt(e.to_string()))
}

fn print_copy(value: &serde_json::Value) {
    let dry_run = value["dry_run"].as_bool().unwrap_or(false);
    println!(
        "copy{}: {} snapshot(s) · {} {} · {} already present · {} slab(s) · {} · target cost ${:.6}/month",
        if dry_run { " (dry run)" } else { "" },
        value["snapshots_total"].as_u64().unwrap_or(0),
        value["snapshots_copied"].as_u64().unwrap_or(0),
        if dry_run { "to copy" } else { "copied" },
        value["snapshots_skipped"].as_u64().unwrap_or(0),
        value["slabs_transferred"].as_u64().unwrap_or(0),
        fmt_bytes(value["bytes_transferred"].as_u64().unwrap_or(0)),
        value["target_monthly_usd"].as_f64().unwrap_or(0.0),
    );
    for snapshot in value["snapshots"].as_array().into_iter().flatten() {
        println!(
            "  #{} → {} · {} · {} slab(s) · {}",
            snapshot["source_seq"],
            snapshot["target_seq"]
                .as_u64()
                .map_or_else(|| "?".to_string(), |seq| format!("#{seq}")),
            snapshot["action"].as_str().unwrap_or("?"),
            snapshot["slabs_transferred"].as_u64().unwrap_or(0),
            fmt_bytes(snapshot["bytes_transferred"].as_u64().unwrap_or(0)),
        );
    }
    for conflict in value["conflicts"].as_array().into_iter().flatten() {
        println!(
            "  conflict [{}] {}: {}",
            conflict["kind"].as_str().unwrap_or("?"),
            conflict["subject"].as_str().unwrap_or("?"),
            conflict["message"].as_str().unwrap_or("?"),
        );
    }
}

fn print_consolidate(value: &serde_json::Value) {
    if value["matched_exact"].is_number() {
        println!(
            "reconstructed snapshot #{}: {} exact (known), {} near (inferred), {} unmatched (untrusted)",
            value["recovered_seq"],
            value["matched_exact"],
            value["matched_near"],
            value["unmatched"],
        );
    } else if value["materialized_files"].is_number() {
        let decisions = value["decisions"].as_array().map_or(0, Vec::len);
        println!(
            "merged {} file(s) into {} · {} cluster decision(s) recorded",
            value["materialized_files"],
            value["dest"].as_str().unwrap_or("?"),
            decisions,
        );
    } else {
        let exact = value["exact_groups"].as_array().map_or(0, Vec::len);
        let near = value["near_clusters"].as_array().map_or(0, Vec::len);
        println!(
            "analyzed {} snapshot(s), {} files · {} exact-dup group(s) ({} reclaimable) · {} near-dup cluster(s)",
            value["snapshots_scanned"],
            value["files_scanned"],
            exact,
            fmt_bytes(value["reclaimable_exact_bytes"].as_u64().unwrap_or(0)),
            near,
        );
    }
}

fn parse_size_option(text: &str, what: &str) -> Result<u64, limnium_core::VaultError> {
    limnium_core::parse_size(text)
        .map_err(|error| limnium_core::VaultError::InvalidInput(format!("{what}: {error}")))
}

fn with_existing_vault<T>(
    vault_dir: &Path,
    multi_host: bool,
    identity: Option<&Path>,
    f: impl FnOnce(&mut Vault) -> Result<T, limnium_core::VaultError>,
) -> Result<T, limnium_core::VaultError> {
    ensure_vault_dir(vault_dir)?;
    let mut vault = if multi_host {
        Vault::open_multi_host(vault_dir)?
    } else {
        Vault::open(vault_dir)?
    };
    unlock_vault(&mut vault, identity)?;
    let value = f(&mut vault)?;
    vault.checkpoint()?;
    Ok(value)
}

fn read_candidate_list(
    candidates_file: Option<&Path>,
    inline: &[String],
    reason: Option<&str>,
) -> Result<Vec<CleanupCandidate>, limnium_core::VaultError> {
    let mut candidates = Vec::new();
    if let Some(path) = candidates_file {
        let text = std::fs::read_to_string(path).map_err(|error| {
            limnium_core::VaultError::InvalidInput(format!(
                "candidates file {}: {error}",
                path.display()
            ))
        })?;
        for line in text.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            candidates.push(CleanupCandidate::new(trimmed, reason.unwrap_or("")));
        }
    }
    for path in inline {
        candidates.push(CleanupCandidate::new(path.clone(), reason.unwrap_or("")));
    }
    Ok(candidates)
}

static NEXT_PLAN_TMP: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

fn write_plan_file(
    path: &Path,
    plan_value: &serde_json::Value,
) -> Result<(), limnium_core::VaultError> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
        }
    }
    let text = serde_json::to_string_pretty(plan_value)
        .map_err(|error| limnium_core::VaultError::Corrupt(error.to_string()))?;
    // Atomic replace: write a sibling temp file, then rename over the
    // destination so a crash never leaves a truncated plan behind.
    let n = NEXT_PLAN_TMP.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let file_name = path.file_name().map_or_else(
        || "plan".to_string(),
        |name| name.to_string_lossy().into_owned(),
    );
    let tmp_path = path.with_file_name(format!(".{file_name}.tmp-{}-{n}", std::process::id()));
    if let Err(error) = std::fs::write(&tmp_path, text) {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(error.into());
    }
    if let Err(error) = std::fs::rename(&tmp_path, path) {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(error.into());
    }
    Ok(())
}

fn parse_junk_categories(
    values: &[String],
) -> Result<Vec<limnium_core::junk::JunkCategory>, limnium_core::VaultError> {
    let mut categories = Vec::new();
    for value in values {
        for part in value.split(',') {
            let trimmed = part.trim();
            if trimmed.is_empty() {
                continue;
            }
            let Some(category) = limnium_core::junk::JunkCategory::parse(trimmed) else {
                return Err(limnium_core::VaultError::InvalidInput(format!(
                    "unknown junk category `{trimmed}` (cache | temp | logs | installer | old_large | empty)"
                )));
            };
            categories.push(category);
        }
    }
    categories.sort();
    categories.dedup();
    Ok(categories)
}

fn junk_options_from_args(
    min_age_days: u64,
    large_bytes: Option<&str>,
    max_entries: Option<usize>,
    max_depth: Option<usize>,
    categories: &[String],
    no_hidden: bool,
    now_ms: Option<u64>,
) -> Result<limnium_core::junk::JunkOptions, limnium_core::VaultError> {
    let large_file_bytes = match large_bytes {
        Some(text) => parse_size_option(text, "--large-bytes")?,
        None => limnium_core::junk::DEFAULT_LARGE_FILE_BYTES,
    };
    Ok(limnium_core::junk::JunkOptions {
        now_ms: now_ms.unwrap_or_else(limnium_core::now_ms),
        min_age_days,
        large_file_bytes,
        max_entries,
        max_depth,
        categories: parse_junk_categories(categories)?,
        include_hidden: !no_hidden,
    })
}

fn load_cleanup_plan(path: &Path) -> Result<CleanupPlan, limnium_core::VaultError> {
    let text = std::fs::read_to_string(path).map_err(|error| {
        limnium_core::VaultError::InvalidInput(format!("cleanup plan {}: {error}", path.display()))
    })?;
    serde_json::from_str::<CleanupPlan>(&text).map_err(|error| {
        limnium_core::VaultError::InvalidInput(format!(
            "cleanup plan {} is not valid JSON: {error}",
            path.display()
        ))
    })
}

fn scan_opts_from(
    summary_depth: Option<usize>,
    top: usize,
    max_depth: Option<usize>,
    max_entries: Option<usize>,
) -> ScanOptions {
    ScanOptions {
        max_depth,
        max_entries,
        summary_depth: summary_depth.unwrap_or(limnium_core::space::DEFAULT_SUMMARY_DEPTH),
        top,
    }
}

#[allow(clippy::too_many_lines)]
fn space_cmd(vault_dir: &Path, action: SpaceAction, identity: Option<&Path>) -> CmdResult {
    match action {
        SpaceAction::Scan {
            path,
            summary_depth,
            top,
            max_depth,
            max_entries,
            json_out,
        } => {
            let opts = scan_opts_from(summary_depth, top, max_depth, max_entries);
            let report = limnium_core::space::scan_directory(&path, &opts)?;
            let value = to_json(report)?;
            if let Some(out) = json_out.as_deref() {
                write_json_atomic(out, &value)?;
            }
            Ok(value)
        }
        SpaceAction::History { source, limit } => {
            with_existing_vault(vault_dir, false, identity, |vault| {
                to_json(limnium_core::space::snapshot_history(
                    vault,
                    source.as_deref(),
                    limit,
                )?)
            })
        }
        SpaceAction::Diff {
            from,
            to,
            path,
            top,
        } => with_existing_vault(vault_dir, false, identity, |vault| {
            to_json(limnium_core::space::time_travel_diff(
                vault,
                from,
                to,
                path.as_deref(),
                top,
            )?)
        }),
        SpaceAction::Snapshot {
            seq,
            summary_depth,
            top,
        } => with_existing_vault(vault_dir, false, identity, |vault| {
            let seq = match seq {
                Some(seq) => seq,
                None => vault.latest().map(|entry| entry.seq).ok_or_else(|| {
                    limnium_core::VaultError::InvalidInput(
                        "no snapshots in vault; run `limnium backup` first".to_string(),
                    )
                })?,
            };
            let opts = scan_opts_from(summary_depth, top, None, None);
            to_json(limnium_core::space::scan_snapshot(vault, seq, &opts)?)
        }),
        SpaceAction::Overview {
            path,
            summary_depth,
            top,
        } => with_existing_vault(vault_dir, false, identity, |vault| {
            let opts = scan_opts_from(summary_depth, top, None, None);
            let live = match path.as_deref() {
                Some(path) => Some(limnium_core::space::scan_directory(path, &opts)?),
                None => None,
            };
            let history = limnium_core::space::snapshot_history(vault, None, None)?;
            let status = vault.status()?;
            let snapshot = match vault.latest() {
                Some(entry) => Some(limnium_core::space::scan_snapshot(vault, entry.seq, &opts)?),
                None => None,
            };
            let latest = vault.latest().cloned();
            let latest_logical_bytes = history.sources.iter().fold(0u64, |sum, source| {
                sum.saturating_add(source.latest_logical_bytes)
            });
            let stored_bytes = status.slab_bytes;
            let dedup_savings_bytes = latest_logical_bytes.saturating_sub(stored_bytes);
            let logical_to_stored_ratio = if stored_bytes > 0 {
                latest_logical_bytes as f64 / stored_bytes as f64
            } else {
                0.0
            };
            Ok(serde_json::json!({
                "vault": {
                    "dir": status.dir,
                    "snapshots": status.snapshots,
                    "slabs": status.slabs,
                    "slab_bytes": stored_bytes,
                    "hot_bytes": status.hot_bytes,
                    "warm_bytes": status.warm_bytes,
                    "cold_bytes": status.cold_bytes,
                    "pending_reclaim_bytes": status.pending_reclaim_bytes,
                    "logical_bytes": latest_logical_bytes,
                    "dedup_savings_bytes": dedup_savings_bytes,
                    "logical_to_stored_ratio": logical_to_stored_ratio,
                    "latest": latest,
                },
                "history": history,
                "snapshot": snapshot,
                "live": live,
            }))
        }),
        SpaceAction::Libraries { home } => {
            let home = config::resolve_home_dir(home.as_deref())?;
            to_json(limnium_core::libraries::discover_media_libraries_report(
                &home,
            ))
        }
        SpaceAction::Junk {
            paths,
            min_age_days,
            large_bytes,
            max_entries,
            max_depth,
            categories,
            no_hidden,
            plan_out,
            backup,
            tag,
            now_ms,
        } => {
            if paths.is_empty() {
                return Err(limnium_core::VaultError::InvalidInput(
                    "space junk requires at least one --path".to_string(),
                ));
            }
            if backup && plan_out.is_none() {
                return Err(limnium_core::VaultError::InvalidInput(
                    "--backup requires --plan-out".to_string(),
                ));
            }
            if plan_out.is_some() && paths.len() != 1 {
                return Err(limnium_core::VaultError::InvalidInput(
                    "space junk --plan-out requires exactly one --path".to_string(),
                ));
            }
            let opts = junk_options_from_args(
                min_age_days,
                large_bytes.as_deref(),
                max_entries,
                max_depth,
                &categories,
                no_hidden,
                now_ms,
            )?;
            let report = limnium_core::junk::scan_junk(&paths, &opts)?;
            if let Some(out) = plan_out.as_deref() {
                let root = &paths[0];
                let plan = if backup {
                    with_existing_vault(vault_dir, false, identity, |vault| {
                        limnium_core::junk::plan_junk_cleanup(
                            Some(vault),
                            root,
                            &report,
                            Some(&tag),
                        )
                    })?
                } else {
                    limnium_core::junk::plan_junk_cleanup(None, root, &report, None)?
                };
                let value = serde_json::json!({"report": report, "plan": plan});
                write_plan_file(out, &value["plan"])?;
                Ok(value)
            } else {
                to_json(report)
            }
        }
    }
}

#[allow(clippy::too_many_lines)]
fn reclaim_cmd(vault_dir: &Path, action: ReclaimAction, identity: Option<&Path>) -> CmdResult {
    match action {
        ReclaimAction::Simulate {
            policy,
            hot_days,
            warm_days,
            source,
            candidates,
            candidates_file,
            free,
            capacity,
            growth_window,
            now_ms,
            dry_run,
        } => {
            let _ = dry_run;
            let retention = policy.into_policy();
            let candidates = read_candidate_list(candidates_file.as_deref(), &candidates, None)?;
            let free_bytes = free
                .as_deref()
                .map(|text| parse_size_option(text, "--free"))
                .transpose()?;
            let capacity_bytes = capacity
                .as_deref()
                .map(|text| parse_size_option(text, "--capacity"))
                .transpose()?;
            with_existing_vault(vault_dir, false, identity, |vault| {
                let tier_policy = match (hot_days, warm_days) {
                    (None, None) => Some(VaultConfig::load_or_default(vault.dir())?.tiers),
                    (Some(hot_days), Some(warm_days)) => {
                        let policy = limnium_core::tierpolicy::TierPolicy {
                            hot_days,
                            warm_days,
                        };
                        policy.validate()?;
                        Some(policy)
                    }
                    _ => {
                        return Err(limnium_core::VaultError::InvalidInput(
                            "--hot-days and --warm-days must be given together".to_string(),
                        ));
                    }
                };
                let opts = ReclaimOptions {
                    retention,
                    cleanup_source: source,
                    cleanup_candidates: candidates,
                    tier_policy,
                    now_ms: now_ms.unwrap_or_else(limnium_core::now_ms),
                    free_bytes,
                    capacity_bytes,
                    growth_window,
                };
                to_json(limnium_core::space::simulate_reclaim(vault, &opts)?)
            })
        }
        ReclaimAction::Cleanup {
            source,
            candidates,
            candidates_file,
            reason,
            backup,
            tag,
            out,
            dry_run,
        } => {
            let candidates =
                read_candidate_list(candidates_file.as_deref(), &candidates, reason.as_deref())?;
            let plan = if backup && !dry_run {
                with_existing_vault(vault_dir, false, identity, |vault| {
                    limnium_core::space::plan_cleanup_with_backup(
                        Some(vault),
                        &source,
                        &candidates,
                        "manual",
                        Some(&tag),
                    )
                })?
            } else {
                let mut plan = limnium_core::space::build_cleanup_plan(
                    &source,
                    &candidates,
                    "manual",
                    None,
                    None,
                )?;
                if backup && dry_run {
                    plan.notes
                        .push("dry run: no vault backup snapshot was created".to_string());
                }
                plan
            };
            let value = to_json(plan)?;
            if let Some(out) = out.as_deref() {
                write_plan_file(out, &value)?;
            }
            Ok(value)
        }
        ReclaimAction::Execute {
            plan,
            confirm,
            trash_dir,
            dry_run,
        } => {
            let plan = load_cleanup_plan(&plan)?;
            let report = limnium_core::space::execute_cleanup_plan(
                &plan,
                confirm.as_deref(),
                trash_dir.as_deref(),
                dry_run,
            )?;
            to_json(report)
        }
        ReclaimAction::Undo {
            plan,
            to,
            path,
            overwrite,
        } => {
            let plan = load_cleanup_plan(&plan)?;
            with_existing_vault(vault_dir, false, identity, |vault| {
                let report = limnium_core::space::restore_cleanup_backup(
                    vault,
                    &plan,
                    &to,
                    path.as_deref(),
                    overwrite,
                )?;
                let mut value = to_json(report)?;
                if let Some(object) = value.as_object_mut() {
                    object.insert(
                        "plan_id".to_string(),
                        serde_json::Value::String(plan.plan_id.clone()),
                    );
                    if let Some(seq) = plan.backup_seq {
                        object.insert("backup_seq".to_string(), serde_json::json!(seq));
                    }
                }
                Ok(value)
            })
        }
    }
}

fn duplicate_options_from_args(
    args: &DuplicatesScanArgs,
) -> Result<DuplicateOptions, limnium_core::VaultError> {
    let chunk_sizes = match args.chunk_kb {
        Some(kb) => {
            let avg = (kb as usize).checked_mul(1024).ok_or_else(|| {
                limnium_core::VaultError::InvalidInput(format!("--chunk-kb {kb} overflows"))
            })?;
            ChunkSizes::from_avg(avg)?
        }
        None => ChunkSizes::default(),
    };
    let min_file_size = args
        .min_size
        .as_deref()
        .map(|text| parse_size_option(text, "--min-size"))
        .transpose()?
        .unwrap_or(0);
    let max_file_size = args
        .max_size
        .as_deref()
        .map(|text| parse_size_option(text, "--max-size"))
        .transpose()?;
    Ok(DuplicateOptions {
        min_jaccard: args.min_jaccard,
        chunk_sizes,
        min_file_size,
        max_file_size,
        extensions: args.extensions.clone(),
        perceptual: !args.no_perceptual,
        perceptual_max_distance: args.perceptual_distance,
        max_files: args.max_files,
        ..DuplicateOptions::default()
    })
}

fn run_duplicate_scan(
    vault_dir: &Path,
    args: &DuplicatesScanArgs,
    identity: Option<&Path>,
) -> Result<DuplicateReport, limnium_core::VaultError> {
    let opts = duplicate_options_from_args(args)?;
    let live_paths: Vec<PathBuf> = if args.from_snapshots && !args.include_snapshots {
        Vec::new()
    } else {
        args.paths.clone()
    };
    let scan_vault = args.from_snapshots || args.include_snapshots || !args.seqs.is_empty();
    if args.from_snapshots && !args.include_snapshots && !args.paths.is_empty() {
        return Err(limnium_core::VaultError::InvalidInput(
            "--from-snapshots scans snapshots instead of live paths; drop --path or add --include-snapshots"
                .to_string(),
        ));
    }
    if live_paths.is_empty() && !scan_vault {
        return Err(limnium_core::VaultError::InvalidInput(
            "pass at least one --path or --from-snapshots".to_string(),
        ));
    }
    if scan_vault {
        with_existing_vault(vault_dir, args.multi_host, identity, |vault| {
            limnium_core::duplicates::scan_duplicates(Some(&*vault), &live_paths, &args.seqs, &opts)
        })
    } else {
        limnium_core::duplicates::scan_duplicates(None, &live_paths, &[], &opts)
    }
}

#[allow(clippy::too_many_lines)]
fn duplicates_cmd(
    vault_dir: &Path,
    action: DuplicatesAction,
    identity: Option<&Path>,
) -> CmdResult {
    match action {
        DuplicatesAction::Scan { args } => {
            let mut report = run_duplicate_scan(vault_dir, &args, identity)?;
            if args.only_exact {
                report.near_clusters.clear();
                report.perceptual_clusters.clear();
            }
            if let Some(top) = args.top_clusters {
                report.exact_clusters.truncate(top);
                report.near_clusters.truncate(top);
                report.perceptual_clusters.truncate(top);
            }
            to_json(report)
        }
        DuplicatesAction::Cleanup {
            scan,
            policy,
            backup,
            tag,
            out,
            dry_run,
        } => {
            if scan.from_snapshots || scan.include_snapshots || !scan.seqs.is_empty() {
                return Err(limnium_core::VaultError::InvalidInput(
                    "duplicates cleanup scans live --path directories only; snapshot flags are not supported"
                        .to_string(),
                ));
            }
            if scan.paths.len() != 1 {
                return Err(limnium_core::VaultError::InvalidInput(
                    "duplicates cleanup requires exactly one --path".to_string(),
                ));
            }
            let policy = DuplicatePolicy::parse(&policy).ok_or_else(|| {
                limnium_core::VaultError::InvalidInput(format!(
                    "unknown duplicate policy `{policy}` (newest-wins | largest-wins | keep-all | decide-later)"
                ))
            })?;
            let opts = duplicate_options_from_args(&scan)?;
            let report = limnium_core::duplicates::scan_live_duplicates(&scan.paths, &opts)?;
            let selection = limnium_core::duplicates::select_exact_cleanup(&report, policy);
            let source = scan.paths[0].clone();
            let selector = format!("duplicates:exact:{}", policy.as_str());
            let plan = if backup && !dry_run {
                let snapshot_options = SnapshotOptions {
                    avg_chunk_size: Some(u32::try_from(opts.chunk_sizes.avg).unwrap_or(u32::MAX)),
                    ..SnapshotOptions::default()
                };
                with_existing_vault(vault_dir, false, identity, |vault| {
                    limnium_core::space::plan_cleanup_with_backup_options(
                        Some(vault),
                        &source,
                        &selection.candidates,
                        &selector,
                        Some(&tag),
                        &snapshot_options,
                    )
                })?
            } else {
                let mut plan = limnium_core::space::build_cleanup_plan(
                    &source,
                    &selection.candidates,
                    &selector,
                    None,
                    None,
                )?;
                if backup && dry_run {
                    plan.notes
                        .push("dry run: no vault backup snapshot was created".to_string());
                }
                plan
            };
            let plan_value = serde_json::to_value(&plan)
                .map_err(|error| limnium_core::VaultError::Corrupt(error.to_string()))?;
            if let Some(out) = out.as_deref() {
                write_plan_file(out, &plan_value)?;
            }
            Ok(serde_json::json!({
                "plan": plan_value,
                "selected": selection,
                "summary": {
                    "files_scanned": report.files_scanned,
                    "bytes_scanned": report.bytes_scanned,
                    "exact_clusters": report.exact_clusters.len(),
                    "near_clusters": report.near_clusters.len(),
                    "perceptual_clusters": report.perceptual_clusters.len(),
                    "exact_reclaimable_bytes": report.exact_reclaimable_bytes,
                    "similar_potential_bytes": report.similar_potential_bytes,
                }
            }))
        }
        DuplicatesAction::Monitor { force, now_ms } => {
            let daemon_config = DaemonConfig::load(vault_dir)?;
            let monitor = &daemon_config.duplicates_monitor;
            if !monitor.enabled {
                return Err(limnium_core::VaultError::InvalidInput(
                    "duplicates monitor is disabled; enable it with `limnium schedule --duplicates-monitor <secs>`"
                        .to_string(),
                ));
            }
            let now = now_ms.unwrap_or_else(limnium_core::now_ms);
            let outcome = if force {
                limnium_core::duplicates_monitor::run_duplicates_monitor_forced(
                    vault_dir, monitor, now,
                )?
            } else {
                limnium_core::duplicates_monitor::run_duplicates_monitor(vault_dir, monitor, now)?
            };
            if let Some(alert) = &outcome.alert {
                let record = alert.to_record(now);
                let mut alerts = limnium_core::notify::load_alerts(vault_dir);
                limnium_core::notify::push_alert(&mut alerts, record.clone());
                limnium_core::notify::save_alerts(vault_dir, &alerts)?;
                if !daemon_config.notifications.matching(alert.kind).is_empty() {
                    let _ = limnium_core::notify::deliver_record(
                        &daemon_config.notifications,
                        &record,
                        &limnium_core::notify::HttpWebhookTransport,
                    );
                }
            }
            to_json(outcome.report)
        }
    }
}

#[allow(clippy::too_many_lines)]
fn ai_cmd(vault_dir: &Path, identity: Option<&Path>, json: bool, action: AiAction) -> CmdResult {
    match action {
        AiAction::Config {
            endpoint,
            model,
            key_env,
            key_file,
            key_ref,
            clear_key,
            max_output_tokens,
            timeout_secs,
            input_cost_per_million,
            output_cost_per_million,
            allow_insecure_http,
            no_allow_insecure_http,
            json_mode,
            no_json_mode,
            max_requests_per_call,
        } => {
            let key_actions = usize::from(key_env.is_some())
                + usize::from(key_file.is_some())
                + usize::from(key_ref.is_some())
                + usize::from(clear_key);
            if key_actions > 1 {
                return Err(limnium_core::VaultError::InvalidInput(
                    "pass only one of --key-env, --key-file, --key-ref, or --clear-key".to_string(),
                ));
            }
            if json_mode && no_json_mode {
                return Err(limnium_core::VaultError::InvalidInput(
                    "--json-mode and --no-json-mode are mutually exclusive".to_string(),
                ));
            }
            if allow_insecure_http && no_allow_insecure_http {
                return Err(limnium_core::VaultError::InvalidInput(
                    "--allow-insecure-http and --no-allow-insecure-http are mutually exclusive"
                        .to_string(),
                ));
            }
            let config_path = vault_dir.join(limnium_core::ai::AI_CONFIG_FILE);
            let mut config = limnium_core::ai::AiConfig::load(vault_dir)?;
            let mut changed = false;
            if let Some(value) = endpoint {
                config.endpoint = value.trim().to_string();
                changed = true;
            }
            if let Some(value) = model {
                config.model = value.trim().to_string();
                changed = true;
            }
            if let Some(variable) = key_env {
                config.api_key_ref = Some(limnium_core::target::env_token_ref(&variable)?);
                changed = true;
            }
            if let Some(file) = key_file {
                config.api_key_ref = Some(limnium_core::target::file_token_ref(&file)?);
                changed = true;
            }
            if let Some(reference) = key_ref {
                config.api_key_ref = Some(reference.trim().to_string());
                changed = true;
            }
            if clear_key {
                config.api_key_ref = None;
                changed = true;
            }
            if let Some(value) = max_output_tokens {
                config.max_output_tokens = value;
                changed = true;
            }
            if let Some(value) = timeout_secs {
                config.timeout_secs = value;
                changed = true;
            }
            if let Some(value) = input_cost_per_million {
                config.input_cost_per_million_usd = Some(value);
                changed = true;
            }
            if let Some(value) = output_cost_per_million {
                config.output_cost_per_million_usd = Some(value);
                changed = true;
            }
            if allow_insecure_http {
                config.allow_insecure_http = true;
                changed = true;
            }
            if no_allow_insecure_http {
                config.allow_insecure_http = false;
                changed = true;
            }
            if json_mode {
                config.json_mode = true;
                changed = true;
            }
            if no_json_mode {
                config.json_mode = false;
                changed = true;
            }
            if let Some(value) = max_requests_per_call {
                config.max_requests_per_call = value;
                changed = true;
            }
            if changed {
                config.validate()?;
                config.save(vault_dir)?;
            }
            let validation = config.validate();
            let mut value = to_json(config.clone())?;
            if let Some(object) = value.as_object_mut() {
                object.insert(
                    "endpoint".to_string(),
                    serde_json::json!(limnium_core::ai::redact_endpoint(&config.endpoint)),
                );
                object.insert(
                    "config_path".to_string(),
                    serde_json::json!(config_path.display().to_string()),
                );
                object.insert("changed".to_string(), serde_json::json!(changed));
                object.insert(
                    "configured".to_string(),
                    serde_json::json!(config.is_configured()),
                );
                object.insert("valid".to_string(), serde_json::json!(validation.is_ok()));
                if let Err(error) = &validation {
                    object.insert(
                        "validation_error".to_string(),
                        serde_json::json!(error.to_string()),
                    );
                }
            }
            Ok(value)
        }
        AiAction::Test { dry_run } => {
            let config = limnium_core::ai::AiConfig::load(vault_dir)?;
            to_json(limnium_core::ai::test_connection(&config, dry_run)?)
        }
        AiAction::Ask {
            question,
            dry_run,
            context,
            path,
            stream,
            tools,
            history_file,
        } => ai_ask_cmd(
            vault_dir,
            identity,
            json,
            &AiAskCliOptions {
                question: question.join(" "),
                dry_run,
                include_vault: context,
                path,
                stream,
                tools,
                history_file,
            },
        ),
        AiAction::Chat { .. } => Err(limnium_core::VaultError::Corrupt(
            "internal: ai chat is dispatched before the single-command pipeline".to_string(),
        )),
        AiAction::Duplicates {
            paths,
            from_snapshots,
            include_snapshots,
            seqs,
            min_size,
            no_perceptual,
            max_clusters,
            dry_run,
            review_out,
        } => ai_duplicates_cmd(
            vault_dir,
            identity,
            &paths,
            from_snapshots,
            include_snapshots,
            &seqs,
            min_size.as_deref(),
            no_perceptual,
            max_clusters,
            dry_run,
            review_out.as_deref(),
        ),
        AiAction::Organize { action } => ai_organize_cmd(vault_dir, identity, action),
    }
}

#[allow(clippy::struct_excessive_bools)]
struct AiAskCliOptions {
    question: String,
    dry_run: bool,
    include_vault: bool,
    path: Option<PathBuf>,
    stream: bool,
    tools: bool,
    history_file: Option<PathBuf>,
}

#[allow(clippy::struct_excessive_bools)]
struct AiChatCliOptions {
    include_vault: bool,
    path: Option<PathBuf>,
    dry_run: bool,
    stream: bool,
    tools: bool,
}

fn build_ask_context(
    vault_dir: &Path,
    identity: Option<&Path>,
    include_vault: bool,
    path: Option<&Path>,
) -> Result<limnium_core::ai::AskContext, limnium_core::VaultError> {
    let mut context = limnium_core::ai::AskContext::default();
    if include_vault {
        ensure_vault_dir(vault_dir)?;
        let mut vault = Vault::open(vault_dir)?;
        unlock_vault(&mut vault, identity)?;
        let status = vault.status()?;
        let snapshots = vault.snapshots().to_vec();
        context.vault = Some(limnium_core::ai::ask_vault_context(&status, &snapshots));
    }
    if let Some(dir) = path {
        let scan_opts = limnium_core::space::ScanOptions {
            max_entries: Some(5_000),
            summary_depth: 1,
            top: 5,
            ..limnium_core::space::ScanOptions::default()
        };
        let scan = limnium_core::space::scan_directory(dir, &scan_opts)?;
        context.space = Some(limnium_core::ai::ask_space_context(&scan));
    }
    Ok(context)
}

fn load_ai_history_file(path: &Path) -> Result<Vec<limnium_core::ai::AskHistoryTurn>, String> {
    let text = std::fs::read_to_string(path)
        .map_err(|error| format!("cannot read --history-file {}: {error}", path.display()))?;
    let value: serde_json::Value = serde_json::from_str(&text).map_err(|error| {
        format!(
            "--history-file {} is not valid JSON: {error}",
            path.display()
        )
    })?;
    let array = value.as_array().ok_or_else(|| {
        format!(
            "--history-file {} must be a JSON array of {{question, answer}} objects",
            path.display()
        )
    })?;
    let mut turns = Vec::with_capacity(array.len());
    for (index, item) in array.iter().enumerate() {
        let object = item.as_object().ok_or_else(|| {
            format!(
                "--history-file {} entry {index} must be an object with string question and answer",
                path.display()
            )
        })?;
        for key in object.keys() {
            if key != "question" && key != "answer" {
                return Err(format!(
                    "--history-file {} entry {index} has unexpected key `{key}`",
                    path.display()
                ));
            }
        }
        let question = object
            .get("question")
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| {
                format!(
                    "--history-file {} entry {index} needs a string `question`",
                    path.display()
                )
            })?;
        let answer = object
            .get("answer")
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| {
                format!(
                    "--history-file {} entry {index} needs a string `answer`",
                    path.display()
                )
            })?;
        turns.push(limnium_core::ai::AskHistoryTurn {
            question: question.to_string(),
            answer: answer.to_string(),
        });
    }
    limnium_core::ai::bound_ask_history(&turns)
        .map_err(|error| format!("--history-file {}: {error}", path.display()))
}

/// Streams response deltas to stderr as progress under `--json` (so
/// stdout stays one valid JSON report) or to stdout otherwise.
struct StreamPrinter {
    json: bool,
    active: bool,
    wrote: bool,
}

impl StreamPrinter {
    fn new(json: bool, active: bool) -> Self {
        Self {
            json,
            active,
            wrote: false,
        }
    }

    fn emit(&mut self, delta: &str) {
        if !self.active || delta.is_empty() {
            return;
        }
        self.wrote = true;
        if self.json {
            eprint!("{delta}");
            let _ = std::io::stderr().flush();
        } else {
            print!("{delta}");
            let _ = std::io::stdout().flush();
        }
    }

    fn finish(&mut self) {
        if self.active && self.wrote {
            if self.json {
                eprintln!();
            } else {
                println!();
            }
        }
    }
}

fn ai_ask_cmd(
    vault_dir: &Path,
    identity: Option<&Path>,
    json: bool,
    options: &AiAskCliOptions,
) -> CmdResult {
    let config = limnium_core::ai::AiConfig::load(vault_dir)?;
    let context = build_ask_context(
        vault_dir,
        identity,
        options.include_vault,
        options.path.as_deref(),
    )?;
    let history = match &options.history_file {
        Some(path) => load_ai_history_file(path).map_err(limnium_core::VaultError::InvalidInput)?,
        None => Vec::new(),
    };
    let ask_options = limnium_core::ai::AskOptions {
        history,
        tools: options.tools,
        stream: options.stream,
    };
    let mut printer = StreamPrinter::new(json, options.stream && !options.dry_run);
    let result = limnium_core::ai::answer_question_with_options(
        &config,
        &options.question,
        &context,
        &ask_options,
        options.dry_run,
        &mut |delta| printer.emit(delta),
    );
    printer.finish();
    to_json(result?)
}

fn print_cli_error(json: bool, message: &str) {
    if json {
        println!("{}", serde_json::json!({"ok": false, "error": message}));
    } else {
        eprintln!("{}", error_line(message));
    }
}

/// Interactive multi-turn read-only Q&A: reads questions line by line
/// from stdin until EOF or `/exit`/`/quit`; `/clear` resets history.
/// Each turn is one `ai-ask` request (direct or over daemon IPC) with
/// the accumulated bounded history. Under `--json` each turn prints one
/// JSON report per line (NDJSON, deterministically ordered by input).
#[allow(clippy::too_many_lines)]
fn run_ai_chat(
    vault_dir: &Path,
    identity: Option<&Path>,
    json: bool,
    daemon: bool,
    chat: &AiChatCliOptions,
) -> ExitCode {
    let direct = if daemon {
        None
    } else {
        let config = match limnium_core::ai::AiConfig::load(vault_dir) {
            Ok(config) => config,
            Err(error) => {
                print_cli_error(json, &error.to_string());
                return ExitCode::FAILURE;
            }
        };
        let context = match build_ask_context(
            vault_dir,
            identity,
            chat.include_vault,
            chat.path.as_deref(),
        ) {
            Ok(context) => context,
            Err(error) => {
                print_cli_error(json, &error.to_string());
                return ExitCode::FAILURE;
            }
        };
        Some((config, context))
    };
    let mut history: Vec<limnium_core::ai::AskHistoryTurn> = Vec::new();
    let mut had_error = false;
    let stdin = std::io::stdin();
    let mut line = String::new();
    loop {
        line.clear();
        match stdin.lock().read_line(&mut line) {
            Ok(0) => break,
            Ok(_) => {}
            Err(error) => {
                print_cli_error(json, &format!("cannot read standard input: {error}"));
                return ExitCode::FAILURE;
            }
        }
        let question = line.trim();
        if question.is_empty() {
            continue;
        }
        if question == "/exit" || question == "/quit" {
            break;
        }
        if question == "/clear" {
            history.clear();
            if !json {
                println!("conversation cleared");
            }
            continue;
        }
        let ask_options = limnium_core::ai::AskOptions {
            history: history.clone(),
            tools: chat.tools,
            stream: chat.stream,
        };
        let outcome: Result<serde_json::Value, String> = if let Some((config, context)) = &direct {
            let mut printer = StreamPrinter::new(json, chat.stream && !chat.dry_run);
            let result = limnium_core::ai::answer_question_with_options(
                config,
                question,
                context,
                &ask_options,
                chat.dry_run,
                &mut |delta| printer.emit(delta),
            );
            printer.finish();
            result
                .map_err(|error| error.to_string())
                .and_then(|report| to_json(report).map_err(|error| error.to_string()))
        } else {
            let request = Request::AiAsk {
                question: question.to_string(),
                include_vault: chat.include_vault,
                path: chat
                    .path
                    .as_ref()
                    .map(|dir| dir.to_string_lossy().to_string()),
                dry_run: chat.dry_run,
                history: ask_options.history.clone(),
                tools: chat.tools,
                stream: chat.stream,
            };
            let reply = if chat.stream {
                let mut printer = StreamPrinter::new(json, !chat.dry_run);
                let result = ipc::call_streaming(vault_dir, &request, &mut |delta| {
                    printer.emit(delta);
                });
                printer.finish();
                result
            } else {
                ipc::call(vault_dir, &request)
            };
            match reply {
                Ok(reply) if reply.ok => Ok(reply.result.unwrap_or_else(|| serde_json::json!({}))),
                Ok(reply) => Err(reply.error.unwrap_or_default()),
                Err(error) => Err(daemon_not_reachable_line(&error.to_string())),
            }
        };
        match outcome {
            Ok(value) => {
                if let Ok(report) =
                    serde_json::from_value::<limnium_core::ai::AiAskReport>(value.clone())
                {
                    if !chat.dry_run && report.sent && !report.answer.is_empty() {
                        let mut next = history.clone();
                        next.push(limnium_core::ai::AskHistoryTurn {
                            question: report.question.clone(),
                            answer: report.answer.clone(),
                        });
                        if let Ok(bounded) = limnium_core::ai::bound_ask_history(&next) {
                            history = bounded;
                        }
                    }
                }
                if json {
                    println!("{value}");
                } else {
                    print_ai_ask(&value);
                }
            }
            Err(message) => {
                had_error = true;
                print_cli_error(json, &message);
            }
        }
    }
    if had_error {
        ExitCode::FAILURE
    } else {
        ExitCode::SUCCESS
    }
}

#[allow(clippy::too_many_arguments, clippy::fn_params_excessive_bools)]
fn ai_duplicates_cmd(
    vault_dir: &Path,
    identity: Option<&Path>,
    paths: &[PathBuf],
    from_snapshots: bool,
    include_snapshots: bool,
    seqs: &[u64],
    min_size: Option<&str>,
    no_perceptual: bool,
    max_clusters: Option<usize>,
    dry_run: bool,
    review_out: Option<&Path>,
) -> CmdResult {
    let live_paths: Vec<PathBuf> = if from_snapshots && !include_snapshots {
        Vec::new()
    } else {
        paths.to_vec()
    };
    let scan_vault = from_snapshots || include_snapshots || !seqs.is_empty();
    if from_snapshots && !include_snapshots && !paths.is_empty() {
        return Err(limnium_core::VaultError::InvalidInput(
            "--from-snapshots scans snapshots instead of live paths; drop --path or add --include-snapshots"
                .to_string(),
        ));
    }
    if live_paths.is_empty() && !scan_vault {
        return Err(limnium_core::VaultError::InvalidInput(
            "ai duplicates requires at least one --path <dir> or --from-snapshots".to_string(),
        ));
    }
    let min_file_size = min_size
        .map(|text| parse_size_option(text, "--min-size"))
        .transpose()?
        .unwrap_or(0);
    let opts = limnium_core::duplicates::DuplicateOptions {
        min_file_size,
        perceptual: !no_perceptual,
        ..limnium_core::duplicates::DuplicateOptions::default()
    };
    let report = if scan_vault {
        with_existing_vault(vault_dir, false, identity, |vault| {
            limnium_core::duplicates::scan_duplicates(Some(&*vault), &live_paths, seqs, &opts)
        })?
    } else {
        limnium_core::duplicates::scan_duplicates(None, &live_paths, &[], &opts)?
    };
    let config = limnium_core::ai::AiConfig::load(vault_dir)?;
    let review_opts = limnium_core::ai::AiDuplicateReviewOptions {
        max_clusters: max_clusters.unwrap_or(limnium_core::ai::DEFAULT_DUPLICATE_REVIEW_CLUSTERS),
        ..limnium_core::ai::AiDuplicateReviewOptions::default()
    };
    let review = limnium_core::ai::review_duplicates(&config, &report, &review_opts, dry_run)?;
    let value = to_json(&review)?;
    if let Some(out) = review_out {
        write_json_atomic(out, &value)?;
    }
    Ok(value)
}

fn ai_organize_cmd(vault_dir: &Path, identity: Option<&Path>, action: OrganizeAction) -> CmdResult {
    match action {
        OrganizeAction::Plan {
            dir,
            max_files,
            dry_run,
            plan_out,
        } => {
            let config = limnium_core::ai::AiConfig::load(vault_dir)?;
            let max_files = max_files.unwrap_or(limnium_core::organize::DEFAULT_ORGANIZE_MAX_FILES);
            let mut report =
                limnium_core::organize::plan_organize(&config, &dir, max_files, dry_run)?;
            if dry_run && plan_out.is_some() {
                report
                    .notes
                    .push("dry run: --plan-out was not written (no plan was built)".to_string());
            }
            let value = to_json(&report)?;
            if let (Some(out), Some(plan)) = (plan_out.as_deref(), report.plan.as_ref()) {
                let plan_value = to_json(plan)?;
                write_json_atomic(out, &plan_value)?;
            }
            Ok(value)
        }
        OrganizeAction::Apply {
            plan: plan_path,
            confirm,
            no_backup,
            tag,
        } => {
            let plan = load_organize_plan(&plan_path)?;
            let apply_opts = limnium_core::organize::OrganizeApplyOptions {
                confirm: Some(&confirm),
                journal_dir: vault_dir,
                backup_tag: &tag,
                no_backup,
                plan_file: Some(&plan_path),
            };
            let report = if no_backup {
                limnium_core::organize::apply_organize_plan(&plan, None, &apply_opts)?
            } else {
                ensure_vault_dir(vault_dir)?;
                let mut vault = Vault::open(vault_dir)?;
                unlock_vault(&mut vault, identity)?;
                let report = limnium_core::organize::apply_organize_plan(
                    &plan,
                    Some(&mut vault),
                    &apply_opts,
                )?;
                vault.checkpoint()?;
                report
            };
            to_json(report)
        }
        OrganizeAction::Undo { plan: plan_path } => {
            let plan = load_organize_plan(&plan_path)?;
            let report = limnium_core::organize::undo_organize_plan(&plan, vault_dir)?;
            to_json(report)
        }
    }
}

fn load_organize_plan(
    path: &Path,
) -> Result<limnium_core::organize::OrganizePlan, limnium_core::VaultError> {
    let text = std::fs::read_to_string(path).map_err(|error| {
        limnium_core::VaultError::InvalidInput(format!("organize plan {}: {error}", path.display()))
    })?;
    serde_json::from_str(&text).map_err(|error| {
        limnium_core::VaultError::InvalidInput(format!(
            "organize plan {} is not valid JSON: {error}",
            path.display()
        ))
    })
}

fn write_json_atomic(
    path: &Path,
    value: &serde_json::Value,
) -> Result<(), limnium_core::VaultError> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
        }
    }
    let text = serde_json::to_string_pretty(value)
        .map_err(|error| limnium_core::VaultError::Corrupt(error.to_string()))?;
    limnium_core::vault::atomic_write(path, text.as_bytes())
}

fn daemon_service(vault_dir: &Path, action: DaemonAction) -> CmdResult {
    let service = limnium_cli::service::Service::detect();
    let message = match action {
        DaemonAction::Install => {
            // The service must run the daemon, not this client binary:
            // take `limniumd` from the same directory the invoked
            // `limnium` lives in. (An install pointing at the client
            // would loop uselessly under launchd/systemd/SCM.)
            let client_exe = std::env::current_exe()?;
            let daemon_exe = client_exe
                .parent()
                .map(|dir| dir.join(format!("limniumd{}", std::env::consts::EXE_SUFFIX)))
                .filter(|path| path.is_file())
                .ok_or_else(|| {
                    limnium_core::VaultError::Corrupt(format!(
                        "limniumd{} not found next to {} — install the daemon binary first",
                        std::env::consts::EXE_SUFFIX,
                        client_exe.display()
                    ))
                })?;
            service.install(&daemon_exe, vault_dir)?
        }
        DaemonAction::Uninstall => service.uninstall()?,
        DaemonAction::Status => {
            let (installed, state) = service.status();
            format!(
                "service {}: {}",
                if installed {
                    "installed"
                } else {
                    "not installed"
                },
                state
            )
        }
    };
    Ok(serde_json::json!({"message": message}))
}

fn default_vault_dir() -> PathBuf {
    config::default_vault_dir()
}

fn print_human(cmd: &str, value: &serde_json::Value) {
    match cmd {
        "init" => {
            println!("vault ready at {}", value["dir"].as_str().unwrap_or("?"));
            if let Some(count) = value["key_recipients"].as_u64() {
                println!(
                    "master key wrapped to {count} recipient(s) · generation {}",
                    value["generation"]
                );
            }
        }
        "key" | "rewrap" => print_key_report(value),
        "crypto-inventory" => print_crypto_inventory(value),
        "crypto-migrate-plan" => print_crypto_migrate_plan(value),
        "crypto-migrate" => print_crypto_migrate(value),
        "crypto-profile-show" | "crypto-profile-set" => print_crypto_profile(value),
        "backup" => {
            println!(
                "snapshot #{} · tag {} · {} files · +{} new drops · {} logical · {} ms",
                value["seq"],
                value["tag"].as_str().unwrap_or("?"),
                value["regular_files"],
                value["new_drops"],
                fmt_bytes(value["logical_bytes"].as_u64().unwrap_or(0)),
                value["duration_ms"],
            );
            if let Some(name) = value["apfs_snapshot"]["snapshot"].as_str() {
                println!("apfs local snapshot: {name}");
            }
        }
        "snapshots" => print_snapshot_table(value),
        "versions" => print_versions(value),
        "find" => print_find(value),
        "index-build" | "index-status" | "index-clear" => print_index(value),
        "index-extract" => print_index_extract(value),
        "index-semantic-fetch" => print_semantic_fetch(value),
        "index-semantic-build" => print_semantic_build(value),
        "index-semantic-status" => print_semantic_status(value),
        "index-semantic-clear" => print_semantic_clear(value),
        "classify-scan" => print_classify_scan(value),
        "classify-status" => print_classify_status(value),
        "classify-report" => print_classify_report(value),
        "classify-redact" => println!("{}", value["text"].as_str().unwrap_or("")),
        "mcp-token" => print_mcp_token(value),
        "mcp-audit" | "agent-audit" => print_agent_audit(value),
        "agent-inventory" => print_agent_inventory(value),
        "agent-guard" | "agent-status" => print_agent_checkpoint(value),
        "agent-diff" => print_agent_diff(value),
        "agent-rewind" => print_agent_rewind(value),
        "import" => print_import(value),
        "export-bagit" => print_bagit(value),
        "export-bagit-verify" => print_bagit_verify(value),
        "custody-report" | "custody-seal" | "custody-verify" | "custody-proof" => {
            print_custody(cmd, value);
        }
        "legacy-create" | "legacy-verify" => print_legacy(cmd, value),
        "status" => print_status(value),
        "providers" => print_providers(value),
        "costs" => print_vault_costs(value),
        "copy" => print_copy(value),
        "recovery" => print_recovery(value),
        "target" => print_target(value),
        "setup" => print_setup(value),
        "source" | "source-verify" | "source-export" | "source-cost" => print_source(value),
        "admin" | "authz" | "companion" | "plugin" => print_admin_report(value),
        "workload" | "workload-backup" | "workload-restore" | "workload-export"
        | "workload-inventory" | "workload-preview" | "workload-verify" => print_workload(value),
        "cleanroom" => print_cleanroom(value),
        "canary-plant" | "canary-list" | "canary-scan" => print_canary(value),
        "quarantine-list" | "quarantine-apply" | "quarantine-release" => print_quarantine(value),
        "immutable-status"
        | "immutable-presets"
        | "immutable-preset"
        | "immutable-verify-media"
        | "immutable-roundtrip"
        | "immutable-lock"
        | "immutable-runbook"
        | "immutable-configure"
        | "immutable-rotate-media" => print_immutable(cmd, value),
        "identity-add"
        | "identity-list"
        | "identity-remove"
        | "identity-backup"
        | "identity-inventory"
        | "identity-plan"
        | "identity-restore"
        | "identity-verify-audit" => print_identity(cmd, value),
        "config-add"
        | "config-list"
        | "config-remove"
        | "config-backup"
        | "config-inventory"
        | "config-graph"
        | "config-plan"
        | "config-restore"
        | "config-verify-audit" => print_config(cmd, value),
        "db" => print_db(value),
        other => print_report(other, value),
    }
    let _ = std::io::stdout().flush();
}

fn print_admin_report(value: &serde_json::Value) {
    match serde_json::to_string_pretty(value) {
        Ok(text) => println!("{text}"),
        Err(_) => println!("{value}"),
    }
}

fn print_recovery(value: &serde_json::Value) {
    if value.get("bytes_written").is_some() && value.get("plan").is_some() {
        print_recovery_media_report(value);
        return;
    }
    if value.get("image_sha256").is_some() && value.get("plan_id").is_some() {
        print_recovery_media_plan(value);
        return;
    }
    if value.get("vault_path").is_some() {
        println!(
            "recovery plan · vault {} · {} snapshot(s) · latest {}",
            value["vault_path"].as_str().unwrap_or("?"),
            value["catalog"]["snapshots"],
            value["catalog"]["latest_seq"]
                .as_u64()
                .map_or_else(|| "none".to_string(), |seq| format!("#{seq}")),
        );
        println!(
            "  restore: {}",
            value["commands"]["restore_latest"].as_str().unwrap_or("?")
        );
        println!(
            "  verify: {}",
            value["commands"]["verify_latest"].as_str().unwrap_or("?")
        );
        println!(
            "  drill: {}",
            value["commands"]["drill_latest"].as_str().unwrap_or("?")
        );
        let targets = value["targets"].as_array().map_or(0, Vec::len);
        println!("  targets: {targets} configured");
        if let Some(warnings) = value["warnings"].as_array() {
            for warning in warnings {
                if let Some(text) = warning.as_str() {
                    println!("  warning: {text}");
                }
            }
        }
        return;
    }
    if value.get("files_checked").is_some() {
        let ok = value["ok"].as_bool().unwrap_or(false);
        println!(
            "recovery kit verify: {} · {}/{} file(s) ok",
            if ok { "OK" } else { "FAILED" },
            value["files_ok"],
            value["files_checked"],
        );
        for name in value["missing"].as_array().into_iter().flatten() {
            println!("  missing: {name}");
        }
        for name in value["mismatches"].as_array().into_iter().flatten() {
            println!("  checksum mismatch: {name}");
        }
        for error in value["errors"].as_array().into_iter().flatten() {
            println!("  error: {error}");
        }
        return;
    }
    if value.get("bundle").is_some() {
        println!(
            "recovery kit written to {} · {} file(s) · latest snapshot {}",
            value["bundle"].as_str().unwrap_or("?"),
            value["files"].as_array().map_or(0, Vec::len),
            value["latest_seq"]
                .as_u64()
                .map_or_else(|| "none".to_string(), |seq| format!("#{seq}")),
        );
        return;
    }
    if let Some(status) = value.get("status").and_then(serde_json::Value::as_str) {
        match value.get("snapshot").and_then(serde_json::Value::as_str) {
            Some(name) => println!("apfs local snapshot: {status} ({name})"),
            None => println!("apfs local snapshot: {status}"),
        }
        if let Some(list) = value.get("snapshots").and_then(serde_json::Value::as_array) {
            for name in list {
                if let Some(name) = name.as_str() {
                    println!("  {name}");
                }
            }
        }
    }
}

fn print_recovery_media_plan(value: &serde_json::Value) {
    let plan_id = value["plan_id"].as_str().unwrap_or("?");
    println!("recovery media plan · {plan_id}");
    println!(
        "  image: {} ({} byte(s) · sha256 {})",
        value["image"].as_str().unwrap_or("?"),
        value["image_bytes"],
        value["image_sha256"].as_str().unwrap_or("?"),
    );
    let capacity = value["target_capacity_bytes"]
        .as_u64()
        .map_or_else(|| "unknown".to_string(), |bytes| format!("{bytes} byte(s)"));
    println!(
        "  target: {} ({} · capacity {capacity})",
        value["target"].as_str().unwrap_or("?"),
        value["target_kind"].as_str().unwrap_or("?"),
    );
    println!(
        "  kit: {}",
        value["kit_to"]
            .as_str()
            .map_or_else(|| "none".to_string(), ToString::to_string)
    );
    if let Some(warnings) = value["warnings"].as_array() {
        for warning in warnings {
            if let Some(text) = warning.as_str() {
                println!("  warning: {text}");
            }
        }
    }
    println!("  re-run with --confirm {plan_id} to write");
}

fn print_recovery_media_report(value: &serde_json::Value) {
    let ok = value["ok"].as_bool().unwrap_or(false);
    println!(
        "recovery media write: {} · {} byte(s) written · sha256 {}",
        if ok { "OK" } else { "FAILED" },
        value["bytes_written"],
        value["sha256"].as_str().unwrap_or("?"),
    );
    if value["verified"].as_bool().unwrap_or(false) {
        println!(
            "  verified: yes · read back {}",
            value["verified_sha256"].as_str().unwrap_or("?")
        );
    } else if let Some(actual) = value["verified_sha256"].as_str() {
        println!("  verified: NO · read back {actual}");
    } else {
        println!("  verified: skipped");
    }
    if let Some(kit) = value.get("kit").filter(|kit| !kit.is_null()) {
        println!(
            "  recovery kit: {} · {} file(s) · latest snapshot {}",
            kit["bundle"].as_str().unwrap_or("?"),
            kit["files"].as_array().map_or(0, Vec::len),
            kit["latest_seq"]
                .as_u64()
                .map_or_else(|| "none".to_string(), |seq| format!("#{seq}")),
        );
    }
    if let Some(warnings) = value["warnings"].as_array() {
        for warning in warnings {
            if let Some(text) = warning.as_str() {
                println!("  warning: {text}");
            }
        }
    }
}

fn print_target(value: &serde_json::Value) {
    if let Some(targets) = value.get("targets").and_then(serde_json::Value::as_array) {
        if targets.is_empty() {
            println!("targets: none configured");
        }
        for target in targets {
            println!(
                "target {} · {} · {} · scheduled={}",
                target["id"].as_str().unwrap_or("?"),
                target["kind"].as_str().unwrap_or("?"),
                target["endpoint_redacted"].as_str().unwrap_or("-"),
                target["scheduled"],
            );
        }
        return;
    }
    if let Some(id) = value.get("id").and_then(serde_json::Value::as_str) {
        let ok = value["ok"].as_bool().unwrap_or(false);
        println!(
            "target {id} · {} · {} · {}",
            value["kind"].as_str().unwrap_or("?"),
            if ok { "OK" } else { "FAILED" },
            value["message"].as_str().unwrap_or(""),
        );
        return;
    }
    if let Some(target) = value.get("target") {
        println!(
            "target {} · {} · {} · scheduled={}",
            target["id"].as_str().unwrap_or("?"),
            target["kind"].as_str().unwrap_or("?"),
            target["endpoint_redacted"].as_str().map_or_else(
                || target["root"].as_str().unwrap_or("-").to_string(),
                str::to_string,
            ),
            value["scheduled"],
        );
        if let Some(test) = value.get("test").filter(|test| test.is_object()) {
            println!(
                "  test: {} · {}",
                if test["ok"].as_bool().unwrap_or(false) {
                    "OK"
                } else {
                    "FAILED"
                },
                test["message"].as_str().unwrap_or(""),
            );
        }
        return;
    }
    if let Some(removed) = value.get("removed") {
        println!(
            "removed target {} · provider_removed={} · schedule_updated={}",
            removed["id"].as_str().unwrap_or("?"),
            value["provider_removed"],
            value["schedule_updated"],
        );
    }
}

#[allow(clippy::too_many_lines)]
fn workload_cmd(vault_dir: &Path, action: WorkloadAction) -> CmdResult {
    use limnium_core::workloads::{
        add_workload_endpoint, backup_workload, export_workload, inventory_workload,
        load_workload_config, preview_workload_cost, remove_workload_endpoint, restore_workload,
        verify_workload, workload_status, PreFailurePolicy, QuiescePolicy, WorkloadBackupOptions,
        WorkloadEndpoint, WorkloadKind, WorkloadRestoreOptions,
    };
    match action {
        WorkloadAction::Add {
            id,
            kind,
            credential_ref,
            api_base,
            scope,
            namespace,
            root_path,
            include,
            pre_hook,
            post_hook,
            post_failure_hook,
            export_hook,
            hook_timeout_secs,
            on_pre_failure,
            max_attempts,
            retry_delay_ms,
            timeout_secs,
            max_retry_after_ms,
        } => {
            let kind = WorkloadKind::parse(&kind).ok_or_else(|| {
                limnium_core::VaultError::InvalidInput(format!(
                    "unknown workload kind `{kind}` (use aws, azure, gcp, vmware, proxmox,                      hyper-v, libvirt, or kubernetes)"
                ))
            })?;
            let on_pre_failure = match on_pre_failure {
                Some(value) => PreFailurePolicy::parse(&value).ok_or_else(|| {
                    limnium_core::VaultError::InvalidInput(format!(
                        "invalid --on-pre-failure `{value}` (use abort or continue)"
                    ))
                })?,
                None => PreFailurePolicy::Abort,
            };
            let mut endpoint = WorkloadEndpoint::new(id, kind);
            if let Some(value) = credential_ref {
                endpoint.credential_ref = value;
            }
            endpoint.api_base = api_base;
            endpoint.scope = scope;
            endpoint.namespace = namespace;
            endpoint.root_path = root_path;
            endpoint.include = include;
            endpoint.export_hooks = export_hook;
            endpoint.hooks = QuiescePolicy {
                pre: pre_hook,
                post: post_hook,
                post_on_failure: post_failure_hook,
                timeout_secs: hook_timeout_secs,
                on_pre_failure,
            };
            if let Some(value) = max_attempts {
                endpoint.max_attempts = value;
            }
            if let Some(value) = retry_delay_ms {
                endpoint.retry_delay_ms = value;
            }
            if let Some(value) = timeout_secs {
                endpoint.timeout_secs = value;
            }
            if let Some(value) = max_retry_after_ms {
                endpoint.max_retry_after_ms = value;
            }
            with_vault(vault_dir, |vault| -> CmdResult {
                let config = add_workload_endpoint(vault.dir(), endpoint)?;
                to_json(config)
            })
        }
        WorkloadAction::List => with_vault(vault_dir, |vault| -> CmdResult {
            to_json(load_workload_config(vault.dir())?)
        }),
        WorkloadAction::Remove { id } => with_vault(vault_dir, |vault| -> CmdResult {
            to_json(remove_workload_endpoint(vault.dir(), &id)?)
        }),
        WorkloadAction::Inventory { id } => with_vault(vault_dir, |vault| -> CmdResult {
            to_json(inventory_workload(vault.dir(), &id)?)
        }),
        WorkloadAction::Preview { id } => with_vault(vault_dir, |vault| -> CmdResult {
            to_json(preview_workload_cost(vault.dir(), &id)?)
        }),
        WorkloadAction::Backup {
            id,
            confirm,
            preview_only,
            tag,
        } => with_vault(vault_dir, |vault| -> CmdResult {
            let options = WorkloadBackupOptions {
                confirm,
                preview_only,
                tag,
            };
            to_json(backup_workload(vault, &id, &options)?)
        }),
        WorkloadAction::Restore {
            id,
            to,
            format,
            overwrite,
            apply,
        } => {
            let format =
                limnium_core::workloads::WorkloadImageFormat::parse(&format).ok_or_else(|| {
                    limnium_core::VaultError::InvalidInput(format!(
                        "unknown image format `{format}` (use raw, qcow2, vmdk, or vhdx)"
                    ))
                })?;
            let options = WorkloadRestoreOptions {
                to,
                format,
                overwrite,
                apply,
            };
            with_vault(vault_dir, |vault| -> CmdResult {
                to_json(restore_workload(vault, &id, &options)?)
            })
        }
        WorkloadAction::Export {
            id,
            to,
            format,
            overwrite,
        } => {
            let format =
                limnium_core::workloads::WorkloadImageFormat::parse(&format).ok_or_else(|| {
                    limnium_core::VaultError::InvalidInput(format!(
                        "unknown image format `{format}` (use raw, qcow2, vmdk, or vhdx)"
                    ))
                })?;
            let options = WorkloadRestoreOptions {
                to,
                format,
                overwrite,
                apply: false,
            };
            with_vault(vault_dir, |vault| -> CmdResult {
                to_json(export_workload(vault, &id, &options)?)
            })
        }
        WorkloadAction::Verify { id } => {
            let report = verify_workload(vault_dir, &id)?;
            to_json(report)
        }
        WorkloadAction::Status { id } => {
            let statuses = workload_status(vault_dir, id.as_deref())?;
            to_json(statuses)
        }
    }
}

#[allow(clippy::too_many_lines)]
fn print_workload(value: &serde_json::Value) {
    if let Some(endpoints) = value.get("endpoints").and_then(serde_json::Value::as_array) {
        if endpoints.is_empty() {
            println!("no workload endpoints configured");
        }
        for endpoint in endpoints {
            let credential = endpoint["credential_ref"]
                .as_str()
                .filter(|reference| !reference.is_empty())
                .unwrap_or("none");
            println!(
                "workload {} · {} · {} · credential {}",
                endpoint["id"].as_str().unwrap_or("?"),
                endpoint["kind"].as_str().unwrap_or("?"),
                endpoint["api_base"]
                    .as_str()
                    .or_else(|| endpoint["root_path"].as_str())
                    .unwrap_or("?"),
                credential,
            );
        }
        return;
    }
    if value.get("hot_monthly_usd").is_some() && value.get("total_bytes").is_some() {
        println!(
            "workload preview {} ({}) · {} item(s) · {} bytes · hot ${:.4}/mo · warm ${:.4}/mo · cold ${:.4}/mo",
            value["endpoint"].as_str().unwrap_or("?"),
            value["kind"].as_str().unwrap_or("?"),
            value["items"].as_u64().unwrap_or(0),
            value["total_bytes"].as_u64().unwrap_or(0),
            value["hot_monthly_usd"].as_f64().unwrap_or(0.0),
            value["warm_monthly_usd"].as_f64().unwrap_or(0.0),
            value["cold_monthly_usd"].as_f64().unwrap_or(0.0),
        );
        return;
    }
    if let Some(items) = value.get("items").and_then(serde_json::Value::as_array) {
        println!(
            "workload inventory {} ({}) · {} item(s) · {} bytes",
            value["endpoint"].as_str().unwrap_or("?"),
            value["kind"].as_str().unwrap_or("?"),
            items.len(),
            value["total_bytes"].as_u64().unwrap_or(0),
        );
        for item in items {
            println!(
                "  {} {} · {} · {} bytes",
                item["kind"].as_str().unwrap_or("?"),
                item["id"].as_str().unwrap_or("?"),
                item["name"].as_str().unwrap_or("?"),
                item["size_bytes"].as_u64().unwrap_or(0),
            );
        }
        return;
    }
    if value.get("executed").is_some() && value.get("preview").is_some() {
        let preview = &value["preview"];
        let executed = value["executed"].as_bool() == Some(true);
        println!(
            "workload backup {} ({}) · {} · {} item(s) · preview {} bytes · hot ${:.4}/mo{}",
            value["endpoint"].as_str().unwrap_or("?"),
            value["kind"].as_str().unwrap_or("?"),
            if executed {
                "executed"
            } else {
                "preview only (pass --confirm)"
            },
            preview["items"].as_u64().unwrap_or(0),
            preview["total_bytes"].as_u64().unwrap_or(0),
            preview["hot_monthly_usd"].as_f64().unwrap_or(0.0),
            if value["aborted"].is_string() {
                " · ABORTED"
            } else if value["crash_consistent"].as_bool() == Some(true) && executed {
                " · crash-consistent"
            } else if value["app_consistent"].as_bool() == Some(true) && executed {
                " · app-consistent"
            } else {
                ""
            },
        );
        if let Some(aborted) = value["aborted"].as_str() {
            println!("aborted: {aborted}");
        }
        for hook in value["hooks"].as_array().into_iter().flatten() {
            println!(
                "  hook {} `{}` · {}",
                hook["phase"].as_str().unwrap_or("?"),
                hook["command"].as_str().unwrap_or("?"),
                if hook["ok"].as_bool() == Some(true) {
                    "ok"
                } else {
                    "FAILED"
                },
            );
        }
        return;
    }
    if value.get("restored").is_some() {
        println!(
            "workload {} {} ({}) · {} item(s) · {} bytes{}",
            if value["applied"].as_bool() == Some(true) {
                "restore"
            } else {
                "export"
            },
            value["endpoint"].as_str().unwrap_or("?"),
            value["format"].as_str().unwrap_or("?"),
            value["restored"].as_array().map_or(0, Vec::len),
            value["bytes_restored"].as_u64().unwrap_or(0),
            if value["verified"].as_bool() == Some(true) {
                " · verified"
            } else {
                " · FAILED"
            },
        );
        if let Some(apply) = value.get("k8s_apply").filter(|v| !v.is_null()) {
            println!(
                "  k8s applied {} object(s) · {} volume(s) · {} redacted secret(s) skipped",
                apply["applied"].as_u64().unwrap_or(0),
                apply["volumes_restored"].as_u64().unwrap_or(0),
                apply["skipped_secrets"].as_u64().unwrap_or(0),
            );
        }
        return;
    }
    if value.get("missing_snapshots").is_some() || value.get("checked_bytes").is_some() {
        println!(
            "workload verify {} · {} item(s) · {} bytes · {}",
            value["endpoint"].as_str().unwrap_or("?"),
            value["items"].as_u64().unwrap_or(0),
            value["checked_bytes"].as_u64().unwrap_or(0),
            if value["ok"].as_bool() == Some(true) {
                "ok"
            } else {
                "FAILED"
            },
        );
        return;
    }
    if let Some(statuses) = value.as_array() {
        for status in statuses {
            if let Some(endpoint) = status.get("endpoint").filter(|e| e.get("id").is_some()) {
                println!(
                    "workload {} · {} · {}",
                    endpoint["id"].as_str().unwrap_or("?"),
                    endpoint["kind"].as_str().unwrap_or("?"),
                    status["state"]["last_backup_ms"].as_u64().map_or_else(
                        || "never backed up".to_string(),
                        |ms| format!("last backup {ms}")
                    ),
                );
            }
        }
        if !value.as_array().is_some_and(Vec::is_empty) {
            return;
        }
    }
    println!(
        "{}",
        serde_json::to_string_pretty(value).unwrap_or_default()
    );
}

#[allow(clippy::too_many_lines)]
fn print_source(value: &serde_json::Value) {
    if let Some(sources) = value.get("sources").and_then(serde_json::Value::as_array) {
        if sources.is_empty() {
            println!("no SaaS sources configured");
        }
        for source in sources {
            let credential = source["token_ref"]
                .as_str()
                .filter(|reference| !reference.is_empty())
                .or_else(|| source["app_password_ref"].as_str())
                .or_else(|| source["credential_ref"].as_str())
                .unwrap_or("?");
            println!(
                "source {} · {} · credential {}",
                source["id"].as_str().unwrap_or("?"),
                source["kind"].as_str().unwrap_or("?"),
                credential,
            );
        }
        return;
    }
    if let Some(items) = value.as_array() {
        for item in items {
            print_source(item);
        }
        return;
    }
    if value.get("snapshot").is_some() {
        println!(
            "synced source {} ({}) · snapshot #{} · tag {} · {} written · {} unchanged · {} deleted · {} tombstone(s) · {} retries",
            value["source"].as_str().unwrap_or("?"),
            value["kind"].as_str().unwrap_or("?"),
            value["snapshot"]["seq"].as_u64().unwrap_or(0),
            value["tag"].as_str().unwrap_or("?"),
            value["files_written"].as_u64().unwrap_or(0),
            value["files_unchanged"].as_u64().unwrap_or(0),
            value["files_deleted"].as_u64().unwrap_or(0),
            value["tombstones_recorded"].as_u64().unwrap_or(0),
            value["rate_limit_retries"].as_u64().unwrap_or(0),
        );
        return;
    }
    if value.get("destination").is_some() && value.get("files_exported").is_some() {
        println!(
            "exported source {} snapshot #{} ({}) to {} · {} file(s) · {} unchanged · {} conflict(s){}",
            value["source"].as_str().unwrap_or("?"),
            value["snapshot"].as_u64().unwrap_or(0),
            value["format"].as_str().unwrap_or("?"),
            value["destination"].as_str().unwrap_or("?"),
            value["files_exported"].as_u64().unwrap_or(0),
            value["files_unchanged"].as_u64().unwrap_or(0),
            value["conflicts"].as_array().map_or(0, Vec::len),
            if value["dry_run"].as_bool() == Some(true) {
                " · dry-run"
            } else {
                ""
            }
        );
        return;
    }
    if value.get("mirror_files").is_some() && value.get("ok").is_some() {
        println!(
            "verify source {} snapshot #{} · {} file(s) · {} tracked · {} · {}",
            value["source"].as_str().unwrap_or("?"),
            value["snapshot"].as_u64().unwrap_or(0),
            value["mirror_files"].as_u64().unwrap_or(0),
            value["tracked_items"].as_u64().unwrap_or(0),
            value["checked_bytes"].as_u64().unwrap_or(0),
            if value["ok"].as_bool() == Some(true) {
                "ok"
            } else {
                "FAILED"
            }
        );
        return;
    }
    if value.get("hot_monthly_usd").is_some() && value.get("source").is_some() {
        println!(
            "source {} · {} file(s) · {} bytes · hot ${:.4}/mo · warm ${:.4}/mo · cold ${:.4}/mo",
            value["source"].as_str().unwrap_or("?"),
            value["files"].as_u64().unwrap_or(0),
            value["bytes"].as_u64().unwrap_or(0),
            value["hot_monthly_usd"].as_f64().unwrap_or(0.0),
            value["warm_monthly_usd"].as_f64().unwrap_or(0.0),
            value["cold_monthly_usd"].as_f64().unwrap_or(0.0),
        );
        return;
    }
    if value.get("mirror_dir").is_some() {
        let state = &value["state"];
        println!(
            "source {} · {} · mirror {} · {} tombstone(s){}",
            value["source"]["id"].as_str().unwrap_or("?"),
            value["source"]["kind"].as_str().unwrap_or("?"),
            value["mirror_dir"].as_str().unwrap_or("?"),
            state["tombstones"].as_array().map_or(0, Vec::len),
            state["last_sync_ms"]
                .as_u64()
                .map_or_else(String::new, |ms| format!(" · last sync {ms}"))
        );
        return;
    }
    println!(
        "{}",
        serde_json::to_string_pretty(value).unwrap_or_default()
    );
}

fn print_setup(value: &serde_json::Value) {
    println!(
        "local preset ready · vault {} · RPO {}s · {} source(s)",
        value["vault"].as_str().unwrap_or("?"),
        value["rpo_secs"],
        value["sources"].as_array().map_or(0, Vec::len),
    );
    for source in value["sources"].as_array().into_iter().flatten() {
        println!(
            "  source {} (tag {})",
            source["path"].as_str().unwrap_or("?"),
            source["tag"].as_str().unwrap_or("?")
        );
    }
    if let Some(retention) = value["retention"].as_object() {
        println!("  retention: {retention:?}");
    }
    println!(
        "  health notifications: {} webhook(s)",
        value["notifications"]["webhooks"]
    );
}

fn print_legacy(cmd: &str, value: &serde_json::Value) {
    if cmd == "legacy-verify" {
        let ok = value["ok"].as_bool().unwrap_or(false);
        println!(
            "legacy verify: {} · {}-of-{} · {} file(s) checked · bundle {} · manifest {} · shares {}",
            if ok { "PASS" } else { "FAIL" },
            value["threshold"],
            value["shares_total"],
            value["files_checked"],
            if value["recovery_bundle_ok"].as_bool().unwrap_or(false) { "ok" } else { "FAIL" },
            if value["manifest_valid"].as_bool().unwrap_or(false) { "ok" } else { "FAIL" },
            if value["shares_valid"].as_bool().unwrap_or(false) { "ok" } else { "FAIL" },
        );
        if let Some(warnings) = value["warnings"].as_array() {
            for warning in warnings.iter().filter_map(serde_json::Value::as_str) {
                println!("  warning: {warning}");
            }
        }
        if let Some(errors) = value["errors"].as_array() {
            for error in errors.iter().filter_map(serde_json::Value::as_str) {
                println!("  error: {error}");
            }
        }
    } else {
        println!(
            "legacy kit: {} · {}-of-{} · {} file(s) + {} share(s) · bundle {}",
            value["label"].as_str().unwrap_or("legacy-kit"),
            value["threshold"],
            value["shares_total"],
            value["files"].as_array().map_or(0, std::vec::Vec::len),
            value["shares"].as_array().map_or(0, std::vec::Vec::len),
            if value["recovery_bundle_ok"].as_bool().unwrap_or(false) {
                "ok"
            } else {
                "FAIL"
            },
        );
        if let Some(kit) = value["kit"].as_str() {
            println!("  kit: {kit}");
        }
        for warning in value["warnings"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(serde_json::Value::as_str)
        {
            println!("  warning: {warning}");
        }
    }
}

fn print_custody(cmd: &str, value: &serde_json::Value) {
    match cmd {
        "custody-verify" => {
            let ok = value["ok"].as_bool().unwrap_or(false);
            println!(
                "custody verify: {} · snapshot root {} · signature {}",
                if ok { "PASS" } else { "FAIL" },
                if value["snapshot_root_matches"].as_bool().unwrap_or(false) {
                    "matches"
                } else {
                    "MISMATCH"
                },
                if value["signature_valid"].as_bool().unwrap_or(false) {
                    "valid"
                } else {
                    "invalid"
                },
            );
            if let Some(warnings) = value["warnings"].as_array() {
                for warning in warnings.iter().filter_map(serde_json::Value::as_str) {
                    println!("  warning: {warning}");
                }
            }
            if let Some(errors) = value["errors"].as_array() {
                for error in errors.iter().filter_map(serde_json::Value::as_str) {
                    println!("  error: {error}");
                }
            }
        }
        "custody-proof" => {
            println!(
                "custody proof: snapshot #{} · {} · {}",
                value["seq"],
                value["path"].as_str().unwrap_or("?"),
                value["out"].as_str().unwrap_or("(stdout)"),
            );
        }
        _ => {
            let case = value["case_id"].as_str().unwrap_or("-");
            let signature = if value["signature"].is_string() {
                "signed"
            } else {
                "unsigned"
            };
            println!(
                "custody report: case {} · snapshot #{} · {} entries · held {} · {}",
                case,
                value["snapshot"]["seq"],
                value["entries"]["entries"],
                value["holds"]["snapshot_held"].as_bool().unwrap_or(false),
                signature,
            );
            println!(
                "  manifest root: {}",
                value["snapshot"]["root"].as_str().unwrap_or("?")
            );
            if let Some(path) = value["out"].as_str() {
                println!("  report: {path}");
            }
        }
    }
}

fn print_bagit(value: &serde_json::Value) {
    println!(
        "bagit: snapshot #{} -> {} · {} payload file(s) · {} · {} tag file(s) · {}",
        value["snapshot"],
        value["bag"].as_str().unwrap_or("?"),
        value["payload_files"],
        fmt_bytes(value["payload_bytes"].as_u64().unwrap_or(0)),
        value["tag_files"],
        if value["rocrate"].as_bool().unwrap_or(false) {
            "RO-Crate 1.1"
        } else {
            "BagIt 1.0"
        }
    );
}

fn print_bagit_verify(value: &serde_json::Value) {
    let ok = value["ok"].as_bool().unwrap_or(false);
    println!(
        "bagit verify: {} · {} payload file(s) · {} · {} tag file(s)",
        if ok { "PASS" } else { "FAIL" },
        value["payload_files"],
        fmt_bytes(value["payload_bytes"].as_u64().unwrap_or(0)),
        value["tag_files"]
    );
    if let Some(errors) = value["errors"].as_array() {
        for error in errors {
            if let Some(text) = error.as_str() {
                println!("  error: {text}");
            }
        }
    }
}

fn print_import(value: &serde_json::Value) {
    if value.get("copied_files").is_some() && value.get("duplicate_files").is_some() {
        println!(
            "takeout: staged {} file(s) · {} · {} duplicate(s) omitted · {} timestamp(s) recovered · {} album(s)",
            value["copied_files"],
            fmt_bytes(value["copied_bytes"].as_u64().unwrap_or(0)),
            value["duplicate_files"],
            value["timestamps_recovered"],
            value["albums"].as_array().map_or(0, std::vec::Vec::len),
        );
        if let Some(path) = value["destination"].as_str() {
            println!("  library: {path}");
        }
        if let Some(warnings) = value["warnings"].as_array() {
            for warning in warnings {
                if let Some(text) = warning.as_str() {
                    println!("  warning: {text}");
                }
            }
        }
        return;
    }
    let kind = value["kind"].as_str().unwrap_or("restic");
    if let Some(list) = value["snapshots"].as_array() {
        println!(
            "{kind} repository {} ({} snapshot(s))",
            value["repository_id"].as_str().unwrap_or("?"),
            list.len()
        );
        for snapshot in list {
            let tags = snapshot["tags"]
                .as_array()
                .map(|items| {
                    items
                        .iter()
                        .filter_map(|item| item.as_str())
                        .collect::<Vec<_>>()
                        .join(",")
                })
                .filter(|tags| !tags.is_empty())
                .or_else(|| snapshot["name"].as_str().map(str::to_string))
                .unwrap_or_default();
            println!(
                "  {}  {}  {}  {}",
                snapshot["id"].as_str().unwrap_or("?"),
                snapshot["time"].as_str().unwrap_or("?"),
                snapshot["hostname"].as_str().unwrap_or(""),
                tags
            );
        }
    }
    if let Some(attachment) = value.get("attachment") {
        println!(
            "attached as {} ({})",
            attachment["name"].as_str().unwrap_or("?"),
            attachment["repo"].as_str().unwrap_or("?")
        );
    }
    if let Some(imported) = value.get("imported") {
        let snapshot_id = imported["restic_snapshot"]
            .as_str()
            .or_else(|| imported["borg_snapshot"].as_str())
            .or_else(|| imported["time_machine_snapshot"].as_str())
            .unwrap_or("?");
        println!(
            "imported {kind} snapshot {snapshot_id} as vault snapshot #{} ({} files, {} new drops)",
            imported["seq"], imported["regular_files"], imported["new_drops"]
        );
    }
    if let Some(detached) = value.get("detached") {
        println!(
            "detached {} ({})",
            detached["name"].as_str().unwrap_or("?"),
            detached["repo"].as_str().unwrap_or("?")
        );
    } else if let Some(list) = value
        .get("attachments")
        .and_then(serde_json::Value::as_array)
    {
        if list.is_empty() {
            println!("no attached repositories");
        } else {
            for attachment in list {
                println!(
                    "  {} {} ({})",
                    attachment["kind"].as_str().unwrap_or("?"),
                    attachment["name"].as_str().unwrap_or("?"),
                    attachment["repo"].as_str().unwrap_or("?")
                );
            }
        }
    }
}

fn print_snapshot_table(value: &serde_json::Value) {
    let Some(list) = value.as_array() else {
        return;
    };
    println!(
        "{:<4} {:<20} {:<10} {:>7} {:>12} {:>10}",
        "#", "created", "tag", "files", "logical", "new drops"
    );
    for entry in list {
        println!(
            "{:<4} {:<20} {:<10} {:>7} {:>12} {:>10}",
            entry["seq"],
            limnium_cli::fmtutil::fmt_time(entry["created_ms"].as_u64().unwrap_or(0)),
            entry["tag"].as_str().unwrap_or("?"),
            entry["regular_files"],
            fmt_bytes(entry["logical_bytes"].as_u64().unwrap_or(0)),
            entry["new_drops"],
        );
    }
}

#[allow(clippy::too_many_lines)]
fn print_key_report(value: &serde_json::Value) {
    if value.get("recipients").is_none() && value.get("generation").is_some() {
        if let Some(per_drop) = value["per_drop_keys"].as_bool() {
            println!(
                "per-drop key envelopes: {} (generation {})",
                if per_drop { "enabled" } else { "disabled" },
                value["generation"],
            );
            return;
        }
    }
    if let Some(recovery) = value["recovery"].as_str() {
        let bound = value["bound"].as_bool().unwrap_or(false);
        let exportable = value["exportable"].as_bool().unwrap_or(false);
        let custody = if bound {
            "hardware-bound (non-exportable)"
        } else if exportable {
            "software identities (exportable)"
        } else {
            "no keys"
        };
        println!(
            "key custody: {} · {custody} · {}",
            value["provider"].as_str().unwrap_or("?"),
            if exportable {
                "exportable"
            } else {
                "non-exportable"
            },
        );
        if let Some(reference) = value["key_reference"].as_str() {
            println!("  hardware key: {reference}");
        }
        if let Some(available) = value["hardware_available"].as_bool() {
            if available {
                println!("  hardware on this host: available");
            } else if let Some(error) = value["hardware_error"].as_str() {
                println!("  hardware on this host: unavailable ({error})");
            }
        }
        let providers: Vec<&str> = value["platform_providers"]
            .as_array()
            .map_or_else(Vec::new, |list| {
                list.iter().filter_map(serde_json::Value::as_str).collect()
            });
        if !providers.is_empty() {
            println!("  platform providers: {}", providers.join(", "));
        }
        println!("  recovery: {recovery}");
        return;
    }
    if value["hardware_key_created"].is_boolean() {
        println!(
            "bound vault key to {} hardware custody ({}) · {} recipient(s) · generation {} · {} written",
            value["provider"].as_str().unwrap_or("?"),
            value["key_reference"].as_str().unwrap_or("?"),
            value["recipients"].as_array().map_or(0, Vec::len),
            value["generation"],
            fmt_bytes(value["bytes_written"].as_u64().unwrap_or(0)),
        );
        return;
    }
    if value["hardware_key_deleted"].is_boolean() {
        println!(
            "unbound vault key from {} hardware custody · re-wrapped to {} · generation {} · {} written",
            value["provider"].as_str().unwrap_or("?"),
            value["recipient"].as_str().unwrap_or("?"),
            value["generation"],
            fmt_bytes(value["bytes_written"].as_u64().unwrap_or(0)),
        );
        return;
    }
    if let Some(sealed) = value["sealed_after"].as_bool() {
        let mode = if value["rollback"].as_bool().unwrap_or(false) {
            "rollback"
        } else {
            "seal"
        };
        let prefix = if value["dry_run"].as_bool().unwrap_or(false) {
            "dry run: "
        } else {
            ""
        };
        println!(
            "{prefix}metadata {mode}: sealed_after={sealed} · manifests {} ({} changed, {} skipped) · catalog_changed={} · state_changed={}",
            value["manifests_total"],
            value["manifests_changed"],
            value["manifests_skipped"],
            value["catalog_changed"].as_bool().unwrap_or(false),
            value["state_changed"].as_bool().unwrap_or(false),
        );
        return;
    }
    if let Some(key) = value["master_key"].as_str() {
        println!(
            "master key for {} (generation {}): {key}",
            value["recipient"].as_str().unwrap_or("?"),
            value["generation"],
        );
        return;
    }
    if let Some(path) = value["master_key_file"].as_str() {
        println!(
            "master key for {} (generation {}) written to {path}",
            value["recipient"].as_str().unwrap_or("?"),
            value["generation"],
        );
        return;
    }
    if let Some(identity) = value["identity"].as_object() {
        println!(
            "recipient {}\nidentity (KEEP SECRET): {identity:?}",
            value["public_key"].as_str().unwrap_or("?")
        );
        return;
    }
    if let Some(pem) = value["pem"].as_str() {
        println!(
            "signing public key {}\n{pem}",
            value["public_key"].as_str().unwrap_or("?")
        );
        return;
    }
    if let Some(path) = value["identity_file"].as_str() {
        println!(
            "public key {} · identity saved to {path}",
            value["public_key"].as_str().unwrap_or("?")
        );
        return;
    }
    if value["enabled"].is_boolean() {
        if !value["enabled"].as_bool().unwrap_or(false) {
            println!("vault keys: none (unencrypted vault)");
            return;
        }
        let recipients = value["recipients"].as_array().map_or(0, Vec::len);
        println!(
            "vault keys: generation {} · {} · {} · {recipients} recipient(s){}",
            value["generation"],
            value["aead"].as_str().unwrap_or("?"),
            value["key_wrap"].as_str().unwrap_or("?"),
            if value["per_drop_keys"].as_bool() == Some(true) {
                " · per-drop key envelopes"
            } else {
                ""
            },
        );
        if let Some(list) = value["recipients"].as_array() {
            for entry in list {
                let algorithm = entry["algorithm"]
                    .as_str()
                    .map_or_else(String::new, |name| format!(" · {name}"));
                println!(
                    "  · {} (id {}) · generation {} · created {}{} · {}",
                    entry["recipient"].as_str().unwrap_or("?"),
                    entry["recipient_id"].as_str().unwrap_or("?"),
                    entry["generation"],
                    entry["created_ms"],
                    algorithm,
                    entry["wrap_algorithm"].as_str().unwrap_or("?"),
                );
            }
        }
        return;
    }
    if let Some(recipients) = value["recipients"].as_array() {
        let removed = value["removed"]
            .as_str()
            .map_or_else(String::new, |r| format!(" · removed {r}"));
        println!(
            "generation {} · {} recipient(s){removed} · {} written to keys/",
            value["generation"],
            recipients.len(),
            fmt_bytes(value["bytes_written"].as_u64().unwrap_or(0)),
        );
        for recipient in recipients {
            if let Some(text) = recipient.as_str() {
                println!("  · {text}");
            }
        }
    }
}

fn print_status(value: &serde_json::Value) {
    println!(
        "vault {} · {} snapshots · {} slabs · {} on disk",
        value["dir"].as_str().unwrap_or("?"),
        value["snapshots"],
        value["slabs"],
        fmt_bytes(value["slab_bytes"].as_u64().unwrap_or(0)),
    );
    let pending = value["pending_reclaim_bytes"].as_u64().unwrap_or(0);
    if pending > 0 {
        println!(
            "pending reclaim: {} ({} tombstone(s))",
            fmt_bytes(pending),
            value["tombstones"],
        );
    }
    if value["schedule_paused"].as_bool().unwrap_or(false) {
        println!("scheduled snapshots: paused (run `limnium schedule --resume` to resume)");
    }
    let latest = &value["latest"];
    print_status_tiers(value);
    if !latest.is_object() {
        return;
    }
    let logical = latest["logical_bytes"].as_u64().unwrap_or(0);
    let stored = value["slab_bytes"].as_u64().unwrap_or(0);
    let ratio = stored
        .checked_sub(0)
        .filter(|s| *s > 0)
        .map_or_else(String::new, |_| {
            format!(" ({:.1}×)", logical as f64 / stored as f64)
        });
    println!(
        "latest #{} ({}) · {} files · {} logical · {} stored on disk{ratio}",
        latest["seq"],
        latest["tag"].as_str().unwrap_or("?"),
        latest["regular_files"],
        fmt_bytes(logical),
        fmt_bytes(stored),
    );
    if value["redundancy"].is_object() {
        println!(
            "redundancy {} · {}/{} slab(s) compliant · object lock: {}",
            value["redundancy"]["topology"].as_str().unwrap_or("?"),
            value["redundancy"]["compliant"],
            value["slabs"],
            value["redundancy"]["object_lock"]
                .as_str()
                .unwrap_or("none"),
        );
    }
}

fn print_status_tiers(value: &serde_json::Value) {
    let tiers = &value["tiers"];
    let totals = &tiers["totals"];
    if !totals.is_object() {
        return;
    }
    let policy = &tiers["policy"];
    let hot_days = policy["hot_days"].as_u64().unwrap_or(0);
    let warm_days = policy["warm_days"].as_u64().unwrap_or(0);
    println!(
        "tiers: {} hot ({} B) · {} warm ({} B) · {} cold ({} B) · schedule hot ≤ {}d, warm ≤ {}d, cold > {}d · projected ${:.4}/mo",
        totals["hot_slabs"],
        totals["hot_bytes"],
        totals["warm_slabs"],
        totals["warm_bytes"],
        totals["cold_slabs"],
        totals["cold_bytes"],
        hot_days,
        warm_days,
        warm_days,
        tiers["projected_monthly_usd"].as_f64().unwrap_or(0.0),
    );
}

fn print_tier(value: &serde_json::Value) {
    // `tier apply` wraps the plan under "plan"; `tier plan` is the plan.
    let (plan, applied) = match value.get("plan") {
        Some(plan) => (plan, value["applied"].as_u64()),
        None => (value, None),
    };
    let policy = &plan["policy"];
    let hot_days = policy["hot_days"].as_u64().unwrap_or(0);
    let warm_days = policy["warm_days"].as_u64().unwrap_or(0);
    println!("tier schedule: hot ≤ {hot_days}d · warm ≤ {warm_days}d · cold > {warm_days}d");
    let transitions = plan["transitions"]
        .as_array()
        .map_or(&[][..], Vec::as_slice);
    let dry_run = value["dry_run"].as_bool();
    if dry_run == Some(true) {
        println!("mode: dry-run (pass --execute to transfer slabs)");
    }
    println!(
        "proposed transitions: {} slab(s){}",
        transitions.len(),
        match (dry_run, applied) {
            (Some(true), _) => " · planned".to_string(),
            (_, Some(n)) => format!(" · {n} applied"),
            _ => String::new(),
        }
    );
    for t in transitions.iter().take(20) {
        println!(
            "  · {} ({}): {} → {} ({}d old)",
            t["label"].as_str().unwrap_or("?"),
            fmt_bytes(t["bytes"].as_u64().unwrap_or(0)),
            t["from"].as_str().unwrap_or("?"),
            t["to"].as_str().unwrap_or("?"),
            t["age_days"],
        );
    }
    if transitions.len() > 20 {
        println!("  … {} more", transitions.len() - 20);
    }
    println!(
        "projected monthly storage: ${:.4} → ${:.4}",
        plan["projected"]["before_monthly_usd"]
            .as_f64()
            .unwrap_or(0.0),
        plan["projected"]["after_monthly_usd"]
            .as_f64()
            .unwrap_or(0.0),
    );
    if let Some(projected) = value
        .get("projected")
        .filter(|_| value.get("transfers").is_some())
    {
        println!(
            "projected transfer: ${:.4} · target storage (first month): ${:.4} · total: ${:.4}",
            projected["transfer_usd"].as_f64().unwrap_or(0.0),
            projected["target_storage_usd"].as_f64().unwrap_or(0.0),
            projected["total_usd"].as_f64().unwrap_or(0.0),
        );
    }
    for t in value["transfers"].as_array().into_iter().flatten() {
        if let Some(provider) = t["provider"].as_str() {
            println!(
                "  → {} @ {} ({}) ${:.4}",
                t["label"].as_str().unwrap_or("?"),
                provider,
                t["object"].as_str().unwrap_or("?"),
                t["total_usd"].as_f64().unwrap_or(0.0),
            );
        } else if let Some(error) = t["error"].as_str() {
            println!("  ! {}: {}", t["label"].as_str().unwrap_or("?"), error);
        }
    }
    for failure in value["failures"].as_array().into_iter().flatten() {
        println!(
            "  failed: {}: {}",
            failure["label"].as_str().unwrap_or("?"),
            failure["error"].as_str().unwrap_or("?")
        );
    }
}

fn print_warm_back(value: &serde_json::Value) {
    let dry_run = value["dry_run"].as_bool().unwrap_or(false);
    let restored = value["restored"].as_u64().unwrap_or(0);
    let planned = value["planned"].as_u64().unwrap_or(restored).max(restored);
    let count = if dry_run { planned } else { restored };
    if count == 0 {
        println!("warm-back: no tiered slabs matched");
    } else if dry_run {
        println!(
            "warm-back: {} slab(s) planned (dry run; pass --execute to fetch) · estimated retrieval cost ${:.4}",
            count,
            value["estimated_retrieval_cost_usd"]
                .as_f64()
                .unwrap_or(0.0),
        );
    } else {
        println!(
            "warm-back: restored {} slab(s) · estimated retrieval cost ${:.4}",
            count,
            value["estimated_retrieval_cost_usd"]
                .as_f64()
                .unwrap_or(0.0),
        );
    }
    for slab in value["slabs"].as_array().map_or(&[][..], Vec::as_slice) {
        println!(
            "  · {} ({}): {} → {}",
            slab["label"].as_str().unwrap_or("?"),
            fmt_bytes(slab["bytes"].as_u64().unwrap_or(0)),
            slab["from"].as_str().unwrap_or("?"),
            slab["to"].as_str().unwrap_or("?"),
        );
    }
    for failure in value["failures"].as_array().into_iter().flatten() {
        println!(
            "  failed: {}: {}",
            failure["label"].as_str().unwrap_or("?"),
            failure["error"].as_str().unwrap_or("?")
        );
    }
}

fn redundancy_label(value: &serde_json::Value) -> String {
    if let Some(text) = value.as_str() {
        return text.to_string();
    }
    if value["mirror"].is_object() {
        return format!(
            "mirror {}x",
            value["mirror"]["replicas"].as_u64().unwrap_or(1)
        );
    }
    if value["ec"].is_object() {
        return format!(
            "ec {}+{}",
            value["ec"]["data"].as_u64().unwrap_or(0),
            value["ec"]["parity"].as_u64().unwrap_or(0)
        );
    }
    "?".to_string()
}

fn print_providers(value: &serde_json::Value) {
    let size = value["size_bytes"].as_u64().unwrap_or(0);
    let billable = value["billable_bytes"].as_u64().unwrap_or(0);
    let factor = value["redundancy_factor"].as_f64().unwrap_or(1.0);
    println!(
        "size {} · profile {} · redundancy {} ({factor:.2}x) · {} billable · {} slab target",
        limnium_core::cost::format_size(size),
        value["profile"].as_str().unwrap_or("?"),
        redundancy_label(&value["redundancy"]),
        limnium_core::cost::format_size(billable),
        limnium_core::cost::format_size(value["slab_bytes"].as_u64().unwrap_or(0)),
    );
    let Some(estimates) = value["estimates"].as_array() else {
        return;
    };
    for estimate in estimates {
        println!(
            "  {:<24} {:>10}  (storage ${:.2} · requests ${:.2} · full restore ${:.2})",
            estimate["id"].as_str().unwrap_or("?"),
            format_usd(estimate["monthly_usd"].as_f64().unwrap_or(0.0)),
            estimate["storage_usd"].as_f64().unwrap_or(0.0),
            estimate["request_usd"].as_f64().unwrap_or(0.0),
            estimate["full_restore_usd"].as_f64().unwrap_or(0.0),
        );
        for warning in estimate["warnings"].as_array().into_iter().flatten() {
            println!("      ! {}", warning.as_str().unwrap_or(""));
        }
    }
    if let Some(warnings) = value["warnings"].as_array() {
        println!("notes:");
        for warning in warnings {
            println!("  - {}", warning.as_str().unwrap_or(""));
        }
    }
}

fn format_usd(amount: f64) -> String {
    format!("${amount:.2}/mo")
}

fn print_vault_costs(value: &serde_json::Value) {
    let stored = value["stored_bytes"].as_u64().unwrap_or(0);
    let Some(snapshot) = value["snapshot"].as_u64() else {
        println!("no snapshots yet — nothing to cost");
        return;
    };
    println!(
        "vault snapshot #{snapshot} · {} stored",
        limnium_core::cost::format_size(stored)
    );
    if let Some(codecs) = value["per_codec_bytes"].as_object() {
        let mut parts: Vec<String> = codecs
            .iter()
            .map(|(name, bytes)| {
                format!(
                    "{name} {}",
                    limnium_core::cost::format_size(bytes.as_u64().unwrap_or(0))
                )
            })
            .collect();
        parts.sort();
        if !parts.is_empty() {
            println!("  codecs: {}", parts.join(" · "));
        }
    }
    for tier in value["tiers"].as_array().into_iter().flatten() {
        println!(
            "  {:<5} {:<28} {:>10}  ${:.4}/mo  ({} slab(s) · storage ${:.4} · requests ${:.4})",
            tier["tier"].as_str().unwrap_or("?"),
            tier["provider_name"].as_str().unwrap_or("?"),
            limnium_core::cost::format_size(tier["bytes"].as_u64().unwrap_or(0)),
            tier["month_usd"].as_f64().unwrap_or(0.0),
            tier["slabs"].as_u64().unwrap_or(0),
            tier["storage_usd"].as_f64().unwrap_or(0.0),
            tier["request_usd"].as_f64().unwrap_or(0.0),
        );
    }
    println!(
        "projected ${:.2}/month · month to date ${:.2}",
        value["projected_month_usd"].as_f64().unwrap_or(0.0),
        value["month_to_date_usd"].as_f64().unwrap_or(0.0),
    );
    for warning in value["warnings"].as_array().into_iter().flatten() {
        println!("  ! {}", warning.as_str().unwrap_or(""));
    }
}

fn print_prune_report(value: &serde_json::Value) {
    if let Some(delete) = value["delete"].as_array() {
        let keep = value["keep"].as_array().map_or(0, Vec::len);
        println!(
            "dry-run: would prune {} snapshot(s), keep {} · would reclaim {} ({} drops, {} slabs)",
            delete.len(),
            keep,
            fmt_bytes(value["reclaimed_bytes"].as_u64().unwrap_or(0)),
            value["dead_drops"],
            value["dead_slabs"],
        );
        for entry in delete {
            println!(
                "  - #{} ({}, tag {})",
                entry["seq"],
                limnium_cli::fmtutil::fmt_time(entry["created_ms"].as_u64().unwrap_or(0)),
                entry["tag"].as_str().unwrap_or("?"),
            );
        }
    } else {
        println!(
            "pruned {} snapshots · reclaimed {} · {} drops, {} slabs removed",
            value["pruned_snapshots"],
            fmt_bytes(value["reclaimed_bytes"].as_u64().unwrap_or(0)),
            value["dead_drops"],
            value["dead_slabs"],
        );
    }
}

fn print_gc_report(value: &serde_json::Value) {
    if value["executed"].as_bool() == Some(true) {
        let failed = value["failed"].as_array().map_or(0, Vec::len);
        println!(
            "gc: {} due · {} slab(s) reclaimed ({}) · {} tombstone(s) remain ({} pending) · {} failed",
            value["due_slabs"],
            value["reclaimed_slabs"],
            fmt_bytes(value["reclaimed_bytes"].as_u64().unwrap_or(0)),
            value["remaining_tombstones"],
            fmt_bytes(value["pending_reclaim_bytes"].as_u64().unwrap_or(0)),
            failed,
        );
    } else {
        let due = value["due"].as_array().map_or(0, Vec::len);
        let pending = value["pending"].as_array().map_or(0, Vec::len);
        println!(
            "gc dry-run: {} due slab(s) ({}) · {} pending ({}) — pass --execute to delete",
            due,
            fmt_bytes(value["due_bytes"].as_u64().unwrap_or(0)),
            pending,
            fmt_bytes(value["pending_reclaim_bytes"].as_u64().unwrap_or(0)),
        );
    }
}

fn print_compact_report(value: &serde_json::Value) {
    let dry_run = value["dry_run"].as_bool() == Some(true);
    let verb = if dry_run {
        "would be rewritten"
    } else {
        "rewritten"
    };
    println!(
        "compact{}: {} slab(s) {} · reclaimed {} · {} skipped",
        if dry_run { " dry-run" } else { "" },
        value["compacted_slabs"],
        verb,
        fmt_bytes(value["reclaimed_bytes"].as_u64().unwrap_or(0)),
        value["skipped_slabs"],
    );
    let retrieval = &value["retrieval"];
    println!(
        "  projected retrieval cost: ${:.6} ({} byte(s), {} request(s))",
        retrieval["total_usd"].as_f64().unwrap_or(0.0),
        retrieval["bytes"],
        retrieval["requests"],
    );
    for line in retrieval["lines"].as_array().into_iter().flatten() {
        println!(
            "    tier {}: {} slab(s) · {} · ${:.6}",
            line["tier"].as_str().unwrap_or("?"),
            line["slabs"],
            fmt_bytes(line["bytes"].as_u64().unwrap_or(0)),
            line["usd"].as_f64().unwrap_or(0.0),
        );
    }
    if value["tombstoned_slabs"].as_u64().unwrap_or(0) > 0 {
        println!(
            "  tombstoned {} slab(s) ({} pending reclaim)",
            value["tombstoned_slabs"],
            fmt_bytes(value["pending_reclaim_bytes"].as_u64().unwrap_or(0)),
        );
    }
    if value["recovered_entries"].as_u64().unwrap_or(0) > 0 {
        println!(
            "  resumed {} interrupted compaction entry/entries",
            value["recovered_entries"],
        );
    }
    for skip in value["skipped"].as_array().into_iter().flatten() {
        println!(
            "  skipped {}: {}",
            skip["slab_id"].as_str().unwrap_or("?"),
            skip["reason"].as_str().unwrap_or("?"),
        );
    }
}

fn print_signed_bytes(delta: i64) -> String {
    if delta >= 0 {
        format!("+{}", fmt_bytes(delta.unsigned_abs()))
    } else {
        format!("-{}", fmt_bytes(delta.unsigned_abs()))
    }
}

fn print_space_scan(value: &serde_json::Value) {
    let root = value["root"].as_str().unwrap_or("?");
    if let Some(seq) = value["snapshot_seq"].as_u64() {
        println!("snapshot #{seq} tree · {root}");
    } else {
        println!("space scan · {root}");
    }
    println!(
        "  {} logical · {} unique (hardlink-aware) · {} allocated · {} files · {} dirs · {} symlinks",
        fmt_bytes(value["logical_bytes"].as_u64().unwrap_or(0)),
        fmt_bytes(value["unique_bytes"].as_u64().unwrap_or(0)),
        fmt_bytes(value["allocated_bytes"].as_u64().unwrap_or(0)),
        value["files"].as_u64().unwrap_or(0),
        value["dirs"].as_u64().unwrap_or(0),
        value["symlinks"].as_u64().unwrap_or(0),
    );
    let hardlinks = value["hardlink_duplicates"].as_u64().unwrap_or(0);
    if hardlinks > 0 {
        println!(
            "  hardlinks: {hardlinks} duplicate path(s) · {} not double-counted",
            fmt_bytes(value["hardlink_saved_bytes"].as_u64().unwrap_or(0))
        );
    }
    if value["truncated"].as_bool().unwrap_or(false) {
        println!("  (truncated: entry limit reached)");
    }
    if value["depth_limited"].as_bool().unwrap_or(false) {
        println!("  (depth limited: subdirectories beyond --max-depth were skipped)");
    }
    if let Some(dirs) = value["top_directories"].as_array() {
        if !dirs.is_empty() {
            println!("top directories:");
            for dir in dirs {
                println!(
                    "  {:>10}  {}",
                    fmt_bytes(dir["logical_bytes"].as_u64().unwrap_or(0)),
                    dir["path"].as_str().unwrap_or("?")
                );
            }
        }
    }
    if let Some(files) = value["largest_files"].as_array() {
        if !files.is_empty() {
            println!("largest files:");
            for file in files {
                let hardlink = if file["hardlink_duplicate"].as_bool().unwrap_or(false) {
                    " (hardlink duplicate)"
                } else {
                    ""
                };
                println!(
                    "  {:>10}  {}{}",
                    fmt_bytes(file["size"].as_u64().unwrap_or(0)),
                    file["path"].as_str().unwrap_or("?"),
                    hardlink
                );
            }
        }
    }
    if let Some(errors) = value["errors"].as_array() {
        if !errors.is_empty() {
            println!("{} unreadable path(s):", errors.len());
            for issue in errors.iter().take(5) {
                println!(
                    "  · {}: {}",
                    issue["path"].as_str().unwrap_or("?"),
                    issue["error"].as_str().unwrap_or("?")
                );
            }
        }
    }
    if let Some(hint) = value["privilege_hint"].as_str() {
        if !hint.is_empty() {
            println!("  privilege hint: {hint}");
        }
    }
}

fn print_space_history(value: &serde_json::Value) {
    let rows = value["snapshots"].as_array().map_or(&[][..], Vec::as_slice);
    println!("snapshot history ({} row(s)):", rows.len());
    println!(
        "{:<4} {:<20} {:<12} {:>12} {:>12}  source",
        "#", "created", "tag", "logical", "delta"
    );
    for row in rows {
        println!(
            "{:<4} {:<20} {:<12} {:>12} {:>12}  {}",
            row["seq"].as_u64().unwrap_or(0),
            limnium_cli::fmtutil::fmt_time(row["created_ms"].as_u64().unwrap_or(0)),
            row["tag"].as_str().unwrap_or("?"),
            fmt_bytes(row["logical_bytes"].as_u64().unwrap_or(0)),
            print_signed_bytes(row["delta_logical_bytes"].as_i64().unwrap_or(0)),
            row["source"].as_str().unwrap_or("?"),
        );
    }
    if let Some(sources) = value["sources"].as_array() {
        if !sources.is_empty() {
            println!("sources:");
            for source in sources {
                println!(
                    "  {} · {} snapshot(s) · {} → {} ({})",
                    source["source"].as_str().unwrap_or("?"),
                    source["snapshots"].as_u64().unwrap_or(0),
                    fmt_bytes(source["first_logical_bytes"].as_u64().unwrap_or(0)),
                    fmt_bytes(source["latest_logical_bytes"].as_u64().unwrap_or(0)),
                    print_signed_bytes(source["growth_bytes"].as_i64().unwrap_or(0)),
                );
            }
        }
    }
}

fn print_space_diff(value: &serde_json::Value) {
    println!(
        "time travel: #{} → #{} · {} bytes · +{} added · -{} removed · ~{} changed",
        value["from"].as_u64().unwrap_or(0),
        value["to"].as_u64().unwrap_or(0),
        print_signed_bytes(value["delta_bytes"].as_i64().unwrap_or(0)),
        value["added"].as_u64().unwrap_or(0),
        value["removed"].as_u64().unwrap_or(0),
        value["changed"].as_u64().unwrap_or(0),
    );
    println!(
        "  added {} · removed {} · grown {} · shrunk {}",
        fmt_bytes(value["added_bytes"].as_u64().unwrap_or(0)),
        fmt_bytes(value["removed_bytes"].as_u64().unwrap_or(0)),
        fmt_bytes(value["grown_bytes"].as_u64().unwrap_or(0)),
        fmt_bytes(value["shrunk_bytes"].as_u64().unwrap_or(0)),
    );
    if let Some(entries) = value["top_growth"].as_array() {
        if !entries.is_empty() {
            println!("top growth:");
            for entry in entries {
                println!(
                    "  {:>12}  {} ({})",
                    print_signed_bytes(entry["delta_bytes"].as_i64().unwrap_or(0)),
                    entry["path"].as_str().unwrap_or("?"),
                    entry["change"].as_str().unwrap_or("?"),
                );
            }
        }
    }
    if let Some(entries) = value["top_removed"].as_array() {
        if !entries.is_empty() {
            println!("top removed:");
            for entry in entries {
                println!(
                    "  {:>12}  {}",
                    fmt_bytes(entry["old_size"].as_u64().unwrap_or(0)),
                    entry["path"].as_str().unwrap_or("?"),
                );
            }
        }
    }
    if let Some(folders) = value["top_folders"].as_array() {
        if !folders.is_empty() {
            println!("top folders:");
            for folder in folders {
                println!(
                    "  {:>12}  {} ({} changed entr{})",
                    print_signed_bytes(folder["delta_bytes"].as_i64().unwrap_or(0)),
                    folder["path"].as_str().unwrap_or("?"),
                    folder["changed_entries"].as_u64().unwrap_or(0),
                    if folder["changed_entries"].as_u64().unwrap_or(0) == 1 {
                        "y"
                    } else {
                        "ies"
                    },
                );
            }
        }
    }
    if let Some(files) = value["largest_files"].as_array() {
        if !files.is_empty() {
            println!("largest files in #{}:", value["to"].as_u64().unwrap_or(0));
            for file in files {
                println!(
                    "  {:>10}  {}",
                    fmt_bytes(file["size"].as_u64().unwrap_or(0)),
                    file["path"].as_str().unwrap_or("?"),
                );
            }
        }
    }
}

fn print_space_overview(value: &serde_json::Value) {
    let vault = &value["vault"];
    println!(
        "vault {} · {} snapshots · {} slabs · {} on disk · {} latest logical",
        vault["dir"].as_str().unwrap_or("?"),
        vault["snapshots"].as_u64().unwrap_or(0),
        vault["slabs"].as_u64().unwrap_or(0),
        fmt_bytes(vault["slab_bytes"].as_u64().unwrap_or(0)),
        fmt_bytes(vault["logical_bytes"].as_u64().unwrap_or(0)),
    );
    println!(
        "  dedup+compression savings: {} · {:.1}× logical/stored",
        fmt_bytes(vault["dedup_savings_bytes"].as_u64().unwrap_or(0)),
        vault["logical_to_stored_ratio"].as_f64().unwrap_or(0.0),
    );
    if value["live"].is_object() {
        println!();
        print_space_scan(&value["live"]);
    }
    if value["snapshot"].is_object() {
        println!();
        print_space_scan(&value["snapshot"]);
    }
    if value["history"].is_object() {
        println!();
        print_space_history(&value["history"]);
    }
}

fn print_space_libraries(value: &serde_json::Value) {
    let home = value["home"].as_str().unwrap_or("?");
    let libraries = value["libraries"].as_array().map_or(&[][..], Vec::as_slice);
    if libraries.is_empty() {
        println!("no media libraries found under {home}");
        return;
    }
    println!("media libraries under {home}:");
    for library in libraries {
        println!(
            "  {}  {} · {}",
            library["kind"].as_str().unwrap_or("?"),
            library["label"].as_str().unwrap_or("?"),
            library["path"].as_str().unwrap_or("?"),
        );
    }
}

fn print_space_junk(value: &serde_json::Value) {
    let report = value.get("report").unwrap_or(value);
    let roots = report["roots"].as_array().map_or(&[][..], Vec::as_slice);
    let roots_text = roots
        .iter()
        .filter_map(serde_json::Value::as_str)
        .collect::<Vec<_>>()
        .join(", ");
    println!("space junk (read-only) · roots: {roots_text}");
    let total_entries = report["total_entries"].as_u64().unwrap_or(0);
    println!(
        "  {} reclaimable in {} entr{} · symlinks skipped {} · truncated {} · depth limited {}",
        fmt_bytes(report["total_reclaimable_bytes"].as_u64().unwrap_or(0)),
        total_entries,
        if total_entries == 1 { "y" } else { "ies" },
        report["skipped_symlinks"].as_u64().unwrap_or(0),
        report["truncated"].as_bool().unwrap_or(false),
        report["depth_limited"].as_bool().unwrap_or(false),
    );
    if let Some(categories) = report["categories"].as_array() {
        for row in categories {
            let count = row["count"].as_u64().unwrap_or(0);
            if count == 0 {
                continue;
            }
            println!(
                "  {:<9} {:>5} entr{}  {}",
                row["category"].as_str().unwrap_or("?"),
                count,
                if count == 1 { "y" } else { "ies" },
                fmt_bytes(row["bytes"].as_u64().unwrap_or(0)),
            );
        }
    }
    if let Some(entries) = report["entries"].as_array() {
        if !entries.is_empty() {
            println!("entries:");
            for entry in entries {
                let display = if roots.len() == 1 {
                    entry["path"].as_str().unwrap_or("?").to_string()
                } else {
                    format!(
                        "{}/{}",
                        entry["root"].as_str().unwrap_or("?"),
                        entry["path"].as_str().unwrap_or("?")
                    )
                };
                let dir = if entry["is_dir"].as_bool().unwrap_or(false) {
                    " (dir)"
                } else {
                    ""
                };
                println!(
                    "  [{:<9}] {:>10}  {}{} — {}",
                    entry["category"].as_str().unwrap_or("?"),
                    fmt_bytes(entry["size_bytes"].as_u64().unwrap_or(0)),
                    display,
                    dir,
                    entry["reason"].as_str().unwrap_or(""),
                );
            }
        }
    }
    if let Some(issues) = report["issues"].as_array() {
        if !issues.is_empty() {
            println!("{} issue(s):", issues.len());
            for issue in issues.iter().take(10) {
                println!(
                    "  · [{}] {}: {}",
                    issue["kind"].as_str().unwrap_or("?"),
                    issue["path"].as_str().unwrap_or("?"),
                    issue["error"].as_str().unwrap_or("?"),
                );
            }
        }
    }
    if let Some(hint) = report["privilege_hint"].as_str() {
        if !hint.is_empty() {
            println!("  privilege hint: {hint}");
        }
    }
    if let Some(plan) = value.get("plan") {
        println!();
        print_cleanup_plan(plan);
        if let Some(plan_id) = plan["plan_id"].as_str() {
            println!(
                "review the plan, then run `limnium reclaim execute --plan <file> --confirm {plan_id}` to move these files to Trash (nothing is deleted automatically)"
            );
        }
    }
}

#[allow(clippy::too_many_lines)]
fn print_reclaim_simulate(value: &serde_json::Value) {
    println!(
        "reclaim simulation (read-only) · now {} ms",
        value["now_ms"].as_u64().unwrap_or(0)
    );
    let retention = &value["retention"];
    println!(
        "retention: {} · keep {} / delete {} snapshot(s) · {} reclaimable now · {} deferred ({} tombstoned slab(s))",
        if retention["policy_applied"].as_bool().unwrap_or(false) {
            "applied"
        } else {
            "not applied (empty policy)"
        },
        retention["snapshots_kept"].as_u64().unwrap_or(0),
        retention["snapshots_deleted"].as_u64().unwrap_or(0),
        fmt_bytes(retention["reclaimed_bytes_now"].as_u64().unwrap_or(0)),
        fmt_bytes(retention["pending_reclaim_bytes"].as_u64().unwrap_or(0)),
        retention["tombstoned_slabs"].as_u64().unwrap_or(0),
    );
    if let Some(seqs) = retention["deleted_seqs"].as_array() {
        if !seqs.is_empty() {
            let text = seqs
                .iter()
                .map(|seq| seq.as_u64().unwrap_or(0).to_string())
                .collect::<Vec<_>>()
                .join(", ");
            println!("  would prune snapshots: {text}");
        }
    }
    println!(
        "restore epochs: {} affected · {} remaining",
        value["restore_epochs_affected"].as_u64().unwrap_or(0),
        value["restore_epochs_remaining"].as_u64().unwrap_or(0),
    );
    let cleanup = &value["cleanup"];
    println!(
        "cleanup candidates: {} eligible ({}), {} rejected, {} missing",
        cleanup["eligible_count"].as_u64().unwrap_or(0),
        fmt_bytes(cleanup["eligible_bytes"].as_u64().unwrap_or(0)),
        cleanup["rejected_count"].as_u64().unwrap_or(0),
        cleanup["missing_count"].as_u64().unwrap_or(0),
    );
    if let Some(candidates) = cleanup["candidates"].as_array() {
        for candidate in candidates.iter().filter(|c| c["status"] == "eligible") {
            println!(
                "  · {} ({})",
                candidate["path"].as_str().unwrap_or("?"),
                fmt_bytes(candidate["reclaimable_bytes"].as_u64().unwrap_or(0))
            );
        }
    }
    if value["tier"].is_object() {
        let tier = &value["tier"];
        println!(
            "tier projection: {} transition(s), {} moved · ${:.4} → ${:.4}/mo (Δ ${:+.4})",
            tier["transitions"].as_u64().unwrap_or(0),
            fmt_bytes(tier["moved_bytes"].as_u64().unwrap_or(0)),
            tier["before_monthly_usd"].as_f64().unwrap_or(0.0),
            tier["after_monthly_usd"].as_f64().unwrap_or(0.0),
            tier["monthly_delta_usd"].as_f64().unwrap_or(0.0),
        );
    }
    let costs = &value["costs"];
    println!(
        "monthly cost: ${:.4} → ${:.4} (save ${:.4}) · {} stored bytes · {} reclaimed slab bytes",
        costs["current_monthly_usd"].as_f64().unwrap_or(0.0),
        costs["projected_monthly_usd"].as_f64().unwrap_or(0.0),
        costs["monthly_savings_usd"].as_f64().unwrap_or(0.0),
        fmt_bytes(costs["stored_bytes"].as_u64().unwrap_or(0)),
        fmt_bytes(costs["vault_bytes_reclaimed"].as_u64().unwrap_or(0)),
    );
    println!(
        "reclaimable now: live {} + vault {} = {} · deferred vault {}",
        fmt_bytes(value["live_bytes_reclaimable_now"].as_u64().unwrap_or(0)),
        fmt_bytes(value["vault_bytes_reclaimable_now"].as_u64().unwrap_or(0)),
        fmt_bytes(value["total_bytes_reclaimable_now"].as_u64().unwrap_or(0)),
        fmt_bytes(
            value["vault_bytes_reclaimable_deferred"]
                .as_u64()
                .unwrap_or(0)
        ),
    );
    if let Some(growth) = value["growth"].as_array() {
        for row in growth {
            println!(
                "  growth {} · {} snapshot(s) · {} over {} ms · {:.0} bytes/day",
                row["source"].as_str().unwrap_or("?"),
                row["snapshots"].as_u64().unwrap_or(0),
                print_signed_bytes(row["bytes_grown"].as_i64().unwrap_or(0)),
                row["elapsed_ms"].as_u64().unwrap_or(0),
                row["bytes_per_day"].as_f64().unwrap_or(0.0),
            );
        }
    }
    let fill = &value["fill"];
    match fill["days_to_full"].as_f64() {
        Some(days) => println!(
            "disk fill forecast: {:.1} day(s) to full ({} free · {:.0} bytes/day)",
            days,
            fmt_bytes(fill["free_bytes"].as_u64().unwrap_or(0)),
            fill["observed_bytes_per_day"].as_f64().unwrap_or(0.0),
        ),
        None => println!(
            "disk fill forecast: unavailable ({} free · {:.0} bytes/day)",
            fill["free_bytes"]
                .as_u64()
                .map_or_else(|| "unknown".to_string(), fmt_bytes),
            fill["observed_bytes_per_day"].as_f64().unwrap_or(0.0),
        ),
    }
    if let Some(notes) = value["notes"].as_array() {
        for note in notes {
            println!("  note: {}", note.as_str().unwrap_or("?"));
        }
    }
}

fn print_cleanup_plan(value: &serde_json::Value) {
    let plan_id = value["plan_id"].as_str().unwrap_or("?");
    let files = value["files"].as_array().map_or(&[][..], Vec::as_slice);
    println!(
        "cleanup plan {plan_id} · {} file(s) · {} · source {}",
        files.len(),
        fmt_bytes(value["total_bytes"].as_u64().unwrap_or(0)),
        value["source"].as_str().unwrap_or("?"),
    );
    if let Some(seq) = value["backup_seq"].as_u64() {
        println!(
            "  vault backup: snapshot #{seq} ({})",
            value["backup_tag"].as_str().unwrap_or("?")
        );
    }
    for file in files {
        println!(
            "  {:>10}  {}  [{}] {}",
            fmt_bytes(file["size"].as_u64().unwrap_or(0)),
            file["path"].as_str().unwrap_or("?"),
            file["fingerprint"]
                .as_str()
                .unwrap_or("?")
                .chars()
                .take(12)
                .collect::<String>(),
            file["reason"].as_str().unwrap_or(""),
        );
    }
    if let Some(notes) = value["notes"].as_array() {
        for note in notes {
            println!("  note: {}", note.as_str().unwrap_or("?"));
        }
    }
}

fn print_reclaim_cleanup(value: &serde_json::Value) {
    print_cleanup_plan(value);
    if let Some(plan_id) = value["plan_id"].as_str() {
        println!(
            "review the plan, then run `limnium reclaim execute --plan <file> --confirm {plan_id}` to move these files to Trash (nothing is deleted automatically)"
        );
    }
}

fn print_reclaim_execute(value: &serde_json::Value) {
    let moved = value["moved"].as_array().map_or(&[][..], Vec::as_slice);
    let state = if value["executed"].as_bool().unwrap_or(false) {
        "executed"
    } else if value["dry_run"].as_bool().unwrap_or(false) {
        "dry run"
    } else {
        "not executed"
    };
    println!(
        "cleanup execute ({state}) · plan {} · {} file(s) · {}",
        value["plan_id"].as_str().unwrap_or("?"),
        moved.len(),
        fmt_bytes(value["total_bytes"].as_u64().unwrap_or(0)),
    );
    for item in moved {
        println!(
            "  {} → {} ({})",
            item["from"].as_str().unwrap_or("?"),
            item["to"].as_str().unwrap_or("?"),
            fmt_bytes(item["size"].as_u64().unwrap_or(0)),
        );
    }
    if let Some(notes) = value["notes"].as_array() {
        for note in notes {
            println!("  note: {}", note.as_str().unwrap_or("?"));
        }
    }
}

fn print_reclaim_undo(value: &serde_json::Value) {
    println!(
        "cleanup undo · plan {} · restored snapshot #{} to {} file(s), {} directories, {}",
        value["plan_id"].as_str().unwrap_or("?"),
        value["backup_seq"].as_u64().unwrap_or(0),
        value["files"].as_u64().unwrap_or(0),
        value["directories"].as_u64().unwrap_or(0),
        fmt_bytes(value["bytes"].as_u64().unwrap_or(0)),
    );
    if let Some(skipped) = value["skipped"].as_array() {
        if !skipped.is_empty() {
            println!(
                "  {} path(s) skipped (pass --overwrite to replace)",
                skipped.len()
            );
        }
    }
}

fn print_duplicate_clusters(value: &serde_json::Value, key: &str, label: &str) {
    let Some(clusters) = value[key].as_array() else {
        return;
    };
    if clusters.is_empty() {
        return;
    }
    println!("{label} ({}):", clusters.len());
    for cluster in clusters {
        println!(
            "  {} · {} member(s) · {} potential · suggested {} — {}",
            cluster["id"].as_str().unwrap_or("?"),
            cluster["members"].as_array().map_or(0, Vec::len),
            fmt_bytes(cluster["reclaimable_bytes"].as_u64().unwrap_or(0)),
            cluster["suggested_policy"].as_str().unwrap_or("?"),
            cluster["policy_reason"].as_str().unwrap_or(""),
        );
        if let Some(evidence) = cluster["evidence"].as_array() {
            for item in evidence {
                println!(
                    "    evidence [{}]: {}",
                    item["kind"].as_str().unwrap_or("?"),
                    item["detail"].as_str().unwrap_or("?"),
                );
            }
        }
        if let Some(keep) = cluster["suggested_keep"].as_array() {
            if !keep.is_empty() {
                let text = keep
                    .iter()
                    .filter_map(serde_json::Value::as_str)
                    .collect::<Vec<_>>()
                    .join(", ");
                println!("    suggested keep: {text}");
            }
        }
        if let Some(members) = cluster["members"].as_array() {
            for member in members.iter().take(8) {
                let scope = match member["origin"]["kind"].as_str().unwrap_or("?") {
                    "snapshot" => format!(
                        "snapshot #{} ({})",
                        member["origin"]["seq"].as_u64().unwrap_or(0),
                        member["origin"]["tag"].as_str().unwrap_or("?")
                    ),
                    _ => "live".to_string(),
                };
                println!(
                    "    {:>10}  {} · {} · {}",
                    fmt_bytes(member["size"].as_u64().unwrap_or(0)),
                    member["path"].as_str().unwrap_or("?"),
                    scope,
                    limnium_cli::fmtutil::fmt_time(member["modified_ms"].as_u64().unwrap_or(0)),
                );
            }
            if members.len() > 8 {
                println!("    … {} more", members.len() - 8);
            }
        }
    }
}

fn print_ai_preview(preview: &serde_json::Value) {
    println!(
        "  dry run: would POST {} · model {} · auth {} · {} prompt chars · digest {}",
        preview["endpoint"].as_str().unwrap_or("?"),
        preview["model"].as_str().unwrap_or("?"),
        preview["authorization"].as_str().unwrap_or("?"),
        preview["total_prompt_chars"].as_u64().unwrap_or(0),
        preview["prompt_digest"].as_str().unwrap_or("?"),
    );
}

fn print_ai_usage(value: &serde_json::Value) {
    let usage = &value["usage"];
    let prompt = usage["prompt_tokens"].as_u64();
    let completion = usage["completion_tokens"].as_u64();
    let total = usage["total_tokens"].as_u64();
    let tokens = match (prompt, completion, total) {
        (Some(p), Some(c), Some(t)) => format!("tokens: {p} prompt + {c} completion = {t}"),
        (_, _, Some(t)) => format!("tokens: {t} total"),
        _ => "tokens: not reported".to_string(),
    };
    match value["estimated_cost_usd"].as_f64() {
        Some(cost) => println!("  {tokens} · estimated cost ${cost:.6}"),
        None => println!("  {tokens} · estimated cost: not configured"),
    }
}

fn print_ai_notes(value: &serde_json::Value) {
    for note in value["notes"].as_array().into_iter().flatten() {
        if let Some(text) = note.as_str() {
            println!("  note: {text}");
        }
    }
}

fn print_ai_config(value: &serde_json::Value) {
    println!(
        "ai config: {} · endpoint {} · model {} · key {} · max_output_tokens {} · timeout {}s · json_mode {} · cost {}/{} per M",
        if value["configured"].as_bool().unwrap_or(false) {
            "configured"
        } else {
            "not configured"
        },
        value["endpoint"]
            .as_str()
            .filter(|text| !text.is_empty())
            .unwrap_or("(none)"),
        value["model"]
            .as_str()
            .filter(|text| !text.is_empty())
            .unwrap_or("(none)"),
        value["api_key_ref"].as_str().unwrap_or("(none)"),
        value["max_output_tokens"],
        value["timeout_secs"],
        value["json_mode"],
        value["input_cost_per_million_usd"]
            .as_f64()
            .map_or_else(|| "(unset)".to_string(), |v| format!("${v}")),
        value["output_cost_per_million_usd"]
            .as_f64()
            .map_or_else(|| "(unset)".to_string(), |v| format!("${v}")),
    );
    if value["changed"].as_bool().unwrap_or(false) {
        println!(
            "  saved to {}",
            value["config_path"].as_str().unwrap_or("?")
        );
    }
    if let Some(error) = value["validation_error"].as_str() {
        println!("  not valid yet: {error}");
    }
}

fn print_ai_test(value: &serde_json::Value) {
    if value["dry_run"].as_bool().unwrap_or(false) {
        println!("ai test (dry run): no request sent");
        print_ai_preview(&value["preview"]);
        return;
    }
    let ok = value["ok"].as_bool().unwrap_or(false);
    println!(
        "ai test: {} · endpoint {} · model {}",
        if ok { "OK" } else { "FAILED" },
        value["endpoint"].as_str().unwrap_or("?"),
        value["model"].as_str().unwrap_or("?"),
    );
    if let Some(reply) = value.get("reply") {
        println!("  reply: {reply}");
    }
    print_ai_usage(value);
    print_ai_notes(value);
}

fn print_ai_ask(value: &serde_json::Value) {
    if value["dry_run"].as_bool().unwrap_or(false) {
        println!("ai ask (dry run): no request sent");
        if let Some(turns) = value["history_turns"].as_u64() {
            if turns > 0 {
                println!("  history: {turns} prior turn(s)");
            }
        }
        print_ai_preview(&value["preview"]);
        if let Some(digest) = value["context_digest"].as_str() {
            println!(
                "  context: {} bytes · digest {digest}",
                value["context_bytes"]
            );
        }
        return;
    }
    println!("ai ask · model {}", value["model"].as_str().unwrap_or("?"));
    if let Some(turns) = value["history_turns"].as_u64() {
        if turns > 0 {
            println!("history: {turns} prior turn(s)");
        }
    }
    for call in value["tool_calls"].as_array().into_iter().flatten() {
        let name = call["name"].as_str().unwrap_or("?");
        if let Some(error) = call["error"].as_str() {
            println!("tool: {name} -> error: {error}");
        } else {
            println!(
                "tool: {name} -> {} bytes",
                call["result_bytes"].as_u64().unwrap_or(0)
            );
        }
    }
    if !value["streamed"].as_bool().unwrap_or(false) {
        println!("{}", value["answer"].as_str().unwrap_or(""));
    }
    print_ai_usage(value);
}

fn print_ai_duplicates(value: &serde_json::Value) {
    if value["dry_run"].as_bool().unwrap_or(false) {
        println!(
            "ai duplicates (dry run): {} cluster(s) would be sent of {} scanned · digest {}",
            value["clusters_sent"],
            value["clusters_in_scan"],
            value["prompt_digest"].as_str().unwrap_or("?"),
        );
        print_ai_preview(&value["preview"]);
        return;
    }
    println!(
        "ai duplicates: {} suggestion(s) · {} cluster(s) sent of {} · model {}",
        value["suggestions"].as_array().map_or(0, Vec::len),
        value["clusters_sent"],
        value["clusters_in_scan"],
        value["model"].as_str().unwrap_or("?"),
    );
    for suggestion in value["suggestions"].as_array().into_iter().flatten() {
        println!(
            "  [{} · trust {} · confidence {:.2}] {} keep: {} · delete: {} · {}",
            suggestion["cluster_id"].as_str().unwrap_or("?"),
            suggestion["trust"].as_str().unwrap_or("?"),
            suggestion["confidence"].as_f64().unwrap_or(0.0),
            suggestion["kind"].as_str().unwrap_or("?"),
            suggestion["keep"].as_array().map_or(0, Vec::len),
            suggestion["delete"].as_array().map_or(0, Vec::len),
            suggestion["reason"].as_str().unwrap_or(""),
        );
    }
    print_ai_usage(value);
    print_ai_notes(value);
}

fn print_ai_organize_plan(value: &serde_json::Value) {
    if value["dry_run"].as_bool().unwrap_or(false) {
        println!(
            "ai organize plan (dry run): {} file(s) inventoried{} · digest {}",
            value["files_in_inventory"],
            if value["inventory_truncated"].as_bool().unwrap_or(false) {
                " (truncated)"
            } else {
                ""
            },
            value["prompt_digest"].as_str().unwrap_or("?"),
        );
        print_ai_preview(&value["preview"]);
        return;
    }
    let plan = &value["plan"];
    println!(
        "ai organize plan: {} move(s) proposed · plan_id {} · root {}",
        value["moves_proposed"],
        plan["plan_id"].as_str().unwrap_or("?"),
        plan["root"].as_str().unwrap_or("?"),
    );
    for item in plan["moves"].as_array().into_iter().flatten() {
        println!(
            "  {} -> {} ({})",
            item["from"].as_str().unwrap_or("?"),
            item["to"].as_str().unwrap_or("?"),
            item["reason"].as_str().unwrap_or(""),
        );
    }
    print_ai_usage(value);
    print_ai_notes(value);
}

fn print_ai_organize_apply(value: &serde_json::Value) {
    println!(
        "ai organize apply: {} · {} move(s) applied · plan_id {}",
        value["status"].as_str().unwrap_or("?"),
        value["applied"].as_array().map_or(0, Vec::len),
        value["plan_id"].as_str().unwrap_or("?"),
    );
    if let Some(seq) = value["backup_seq"].as_u64() {
        println!(
            "  backup snapshot: #{seq} ({})",
            value["backup_tag"].as_str().unwrap_or("?")
        );
    }
    println!(
        "  journal: {}",
        value["journal_path"].as_str().unwrap_or("?")
    );
    if let Some(error) = value["error"].as_str() {
        println!("  error: {error}");
    }
    for item in value["applied"].as_array().into_iter().flatten() {
        println!(
            "  {} -> {}",
            item["from"].as_str().unwrap_or("?"),
            item["to"].as_str().unwrap_or("?"),
        );
    }
    println!("  undo: {}", value["undo_command"].as_str().unwrap_or("?"));
    print_ai_notes(value);
}

fn print_ai_organize_undo(value: &serde_json::Value) {
    println!(
        "ai organize undo: {} · {} move(s) reversed · {} director(y/ies) removed",
        value["status"].as_str().unwrap_or("?"),
        value["reversed"].as_array().map_or(0, Vec::len),
        value["removed_dirs"].as_array().map_or(0, Vec::len),
    );
    println!(
        "  journal: {}",
        value["journal_path"].as_str().unwrap_or("?")
    );
    if let Some(error) = value["error"].as_str() {
        println!("  error: {error}");
    }
    print_ai_notes(value);
}

fn print_duplicates_scan(value: &serde_json::Value) {
    println!(
        "duplicates: {} file(s) scanned · {} bytes · {} exact cluster(s) ({} reclaimable) · {} near · {} perceptual ({} potential, review required)",
        value["files_scanned"].as_u64().unwrap_or(0),
        fmt_bytes(value["bytes_scanned"].as_u64().unwrap_or(0)),
        value["exact_clusters"].as_array().map_or(0, Vec::len),
        fmt_bytes(value["exact_reclaimable_bytes"].as_u64().unwrap_or(0)),
        value["near_clusters"].as_array().map_or(0, Vec::len),
        value["perceptual_clusters"].as_array().map_or(0, Vec::len),
        fmt_bytes(value["similar_potential_bytes"].as_u64().unwrap_or(0)),
    );
    if value["truncated"].as_bool().unwrap_or(false) {
        println!("  (truncated: scan or candidate-pair limit reached)");
    }
    let skipped = format!(
        "skipped: {} symlink(s), {} hardlink alias(es), {} oversized, {} filtered",
        value["skipped_symlinks"].as_u64().unwrap_or(0),
        value["skipped_hardlinks"].as_u64().unwrap_or(0),
        value["skipped_oversized"].as_u64().unwrap_or(0),
        value["skipped_filtered"].as_u64().unwrap_or(0),
    );
    println!("  {skipped}");
    if let Some(roots) = value["roots"].as_array() {
        if !roots.is_empty() {
            let text = roots
                .iter()
                .filter_map(serde_json::Value::as_str)
                .collect::<Vec<_>>()
                .join(", ");
            println!("  roots: {text}");
        }
    }
    if let Some(seqs) = value["snapshots_scanned"].as_array() {
        if !seqs.is_empty() {
            let text = seqs
                .iter()
                .map(|seq| seq.as_u64().unwrap_or(0).to_string())
                .collect::<Vec<_>>()
                .join(", ");
            println!("  snapshots: {text}");
        }
    }
    if let Some(errors) = value["errors"].as_array() {
        if !errors.is_empty() {
            println!("  {} scan issue(s):", errors.len());
            for issue in errors.iter().take(5) {
                println!(
                    "    · {}: {}",
                    issue["path"].as_str().unwrap_or("?"),
                    issue["error"].as_str().unwrap_or("?")
                );
            }
        }
    }
    print_duplicate_clusters(
        value,
        "exact_clusters",
        "exact duplicates (auto-selectable)",
    );
    print_duplicate_clusters(value, "near_clusters", "near duplicates (review required)");
    print_duplicate_clusters(
        value,
        "perceptual_clusters",
        "perceptually similar images (review required)",
    );
}

fn print_duplicates_monitor(value: &serde_json::Value) {
    let state = if value["ran"].as_bool().unwrap_or(false) {
        if value["first_run"].as_bool().unwrap_or(false) {
            "baseline"
        } else {
            "scanned"
        }
    } else if value["due"].as_bool().unwrap_or(false) {
        "not enabled"
    } else {
        "not due"
    };
    println!(
        "duplicates monitor: {state} · {} file(s) scanned · {} cluster(s) ({} exact · {} near · {} perceptual) · {} new · {} reclaimable (exact) · {} potential (review)",
        value["scanned_files"].as_u64().unwrap_or(0),
        value["clusters"].as_u64().unwrap_or(0),
        value["exact_clusters"].as_u64().unwrap_or(0),
        value["near_clusters"].as_u64().unwrap_or(0),
        value["perceptual_clusters"].as_u64().unwrap_or(0),
        value["new_clusters"].as_u64().unwrap_or(0),
        fmt_bytes(value["bytes_reclaimable"].as_u64().unwrap_or(0)),
        fmt_bytes(value["similar_potential_bytes"].as_u64().unwrap_or(0)),
    );
    if let Some(next) = value["next_run_ms"].as_u64() {
        println!(
            "  next run at {} (now {})",
            limnium_cli::fmtutil::fmt_time(next),
            limnium_cli::fmtutil::fmt_time(value["now_ms"].as_u64().unwrap_or(0)),
        );
    }
    if let Some(errors) = value["errors"].as_array() {
        if !errors.is_empty() {
            println!("  {} issue(s):", errors.len());
            for issue in errors.iter().take(5) {
                println!(
                    "    · {}: {}",
                    issue["path"].as_str().unwrap_or("?"),
                    issue["error"].as_str().unwrap_or("?")
                );
            }
        }
    }
}

fn print_duplicates_cleanup(value: &serde_json::Value) {
    let selected = &value["selected"];
    let summary = &value["summary"];
    println!(
        "duplicates cleanup · policy {} · {} cluster(s) selected · {} review-only cluster(s) · {} selected bytes",
        selected["policy"].as_str().unwrap_or("?"),
        selected["clusters_selected"].as_u64().unwrap_or(0),
        selected["review_only_clusters"].as_u64().unwrap_or(0),
        fmt_bytes(selected["bytes_selected"].as_u64().unwrap_or(0)),
    );
    println!(
        "  scanned {} file(s) · exact {} · near {} · perceptual {}",
        summary["files_scanned"].as_u64().unwrap_or(0),
        summary["exact_clusters"].as_u64().unwrap_or(0),
        summary["near_clusters"].as_u64().unwrap_or(0),
        summary["perceptual_clusters"].as_u64().unwrap_or(0),
    );
    if let Some(notes) = selected["notes"].as_array() {
        for note in notes {
            println!("  note: {}", note.as_str().unwrap_or("?"));
        }
    }
    if value["plan"].is_object() {
        print_cleanup_plan(&value["plan"]);
        if let Some(plan_id) = value["plan"]["plan_id"].as_str() {
            println!(
                "review the plan, then run `limnium reclaim execute --plan <file> --confirm {plan_id}` to move these files to Trash (nothing is deleted automatically)"
            );
        }
    }
}

fn print_secret(value: &serde_json::Value) {
    let reference = value["reference"].as_str().unwrap_or("?");
    if value.get("stored").is_some() {
        println!("stored OS keychain entry {reference}");
    } else {
        println!(
            "OS keychain entry {reference}: {}",
            if value["deleted"].as_bool().unwrap_or(false) {
                "deleted"
            } else {
                "not found"
            }
        );
    }
}

#[allow(clippy::too_many_lines)]
fn print_report(cmd: &str, value: &serde_json::Value) {
    match cmd {
        "restore" => print_restore(value),
        "ls" => print_ls(value),
        "diff" => print_diff(value),
        "sync" => print_sync(value),
        "prune" => print_prune_report(value),
        "gc" => print_gc_report(value),
        "cache" => {
            if let Some(removed) = value["entries_removed"].as_u64() {
                println!(
                    "hydration cache purged · {removed} entry(ies) · {} freed · {} file(s) removed",
                    fmt_bytes(value["bytes_freed"].as_u64().unwrap_or(0)),
                    value["files_removed"].as_u64().unwrap_or(0),
                );
            } else {
                println!(
                    "hydration cache · {} entry(ies) · {} of {} capacity at {}",
                    value["entries"].as_u64().unwrap_or(0),
                    fmt_bytes(value["bytes"].as_u64().unwrap_or(0)),
                    fmt_bytes(value["capacity_bytes"].as_u64().unwrap_or(0)),
                    value["dir"].as_str().unwrap_or("?"),
                );
            }
        }
        "compact" => print_compact_report(value),
        "placement" => println!("placement config: {value}"),
        "provider" => print_provider(value),
        "retention" => {
            if value.is_null() {
                println!("retention: none configured");
            } else {
                println!("retention: {value}");
            }
        }
        "tier" => print_tier(value),
        "policy-show" | "policy-reload" => print_policy_show(value),
        "policy-apply" => print_policy_apply(value),
        "policy-run" => print_policy_run(value),
        "policy-validate" => print_policy_validate(value),
        "policy-explain" => print_policy_explain(value),
        "policy-plan" => print_policy_projection(&value["plan"]),
        "policy-migrate" => println!(
            "policy migrate: written={} · files={:?}",
            value["written"], value["migration"]["files"]
        ),
        "anomalies" => print_anomalies(value),
        "hold" => print_hold(value),
        "worm" => print_worm(value),
        "anchor-show" | "anchor-sign" | "anchor-verify" => print_anchor(value),
        "anchor-witness" => print_anchor_witness(value),
        "prove" => print_prove(value),
        "prove-verify" => print_prove_verify(value),
        "storage-anchor" => print_storage_anchor(value),
        "storage-anchor-verify" => print_storage_anchor_verify(value),
        "por-challenge" => print_por_challenge(value),
        "por-respond" => print_por_respond(value),
        "por-verify" => print_por_verify(value),
        "erase" => print_erase(value),
        "verify-erasure" => print_verify_erasure(value),
        "compliance-report" => print_compliance_report(value),
        "compliance-verify" => print_compliance_verify(value),
        "compliance-pack" => print_compliance_pack(value),
        "compliance-verify-pack" => print_compliance_verify_pack(value),
        "residency-apply" | "residency-show" | "residency-check" | "residency-report"
        | "residency-verify" => print_residency(value),
        "dsr-search" => print_dsr_search(value),
        "dsr-export" => print_dsr_export(value),
        "dsr-delete" => print_dsr_delete(value),
        "dsr-verify" => print_dsr_verify(value),
        "device-inspect" => print_ios_info(value),
        "device-import" => print_ios_import(value),
        "disk-backup" => print_disk_backup(value),
        "disk-restore" => print_disk_restore(value),
        "disk-export" => print_disk_export(value),
        "disk-info" => print_disk_info(value),
        "photos-inspect" => print_photos_info(value),
        "photos-backup" => print_photos_backup(value),
        "photos-export" => print_photos_export(value),
        "warm-back" => print_warm_back(value),
        "export" => print_export(value),
        "export-nbd" => {
            println!(
                "NBD export: snapshot {} · {} bytes · listen {}",
                value["snapshot"],
                value["size"],
                value["listen"].as_str().unwrap_or("?")
            );
        }
        "export-init" => print_export_init(value),
        "export-run" => print_export_run(value),
        "export-verify" => print_export_verify(value),
        "export-list" => print_export_list(value),
        "cancel" => print_cancel(value),
        "verify" => print_verify(value),
        "consolidate" => print_consolidate(value),
        "drill" | "device-verify" => print_drill(value),
        "diagnostics" => print_diagnostics(value),
        "space-scan" | "space-snapshot" => print_space_scan(value),
        "space-history" => print_space_history(value),
        "space-diff" => print_space_diff(value),
        "space-overview" => print_space_overview(value),
        "space-libraries" => print_space_libraries(value),
        "space-junk" => print_space_junk(value),
        "reclaim-simulate" => print_reclaim_simulate(value),
        "reclaim-cleanup" => print_reclaim_cleanup(value),
        "reclaim-execute" => print_reclaim_execute(value),
        "reclaim-undo" => print_reclaim_undo(value),
        "duplicates-scan" => print_duplicates_scan(value),
        "duplicates-cleanup" => print_duplicates_cleanup(value),
        "ai-config" => print_ai_config(value),
        "ai-test" => print_ai_test(value),
        "ai-ask" => print_ai_ask(value),
        "ai-duplicates" => print_ai_duplicates(value),
        "ai-organize-plan" => print_ai_organize_plan(value),
        "ai-organize-apply" => print_ai_organize_apply(value),
        "ai-organize-undo" => print_ai_organize_undo(value),
        "duplicates-monitor" => print_duplicates_monitor(value),
        "secret" => print_secret(value),
        "notify" | "alerts-list" | "alerts-heartbeat" | "alerts-test" => print_notify(value),
        "parity" => {
            println!(
                "parity: {} slab(s) protected (k={} m={}) · {} sidecar(s) written · {} up to date",
                value["slabs"], value["k"], value["m"], value["created"], value["skipped"],
            );
        }
        "parity-regenerate" => print_parity_regenerate(value),
        "redundancy" => print_redundancy(value),
        "audit" => print_audit(value),
        "repair" => {
            let failed = value["failed"].as_array().map_or(0, Vec::len);
            println!(
                "repair: checked {} sidecar(s) · repaired {} slab(s) ({} shards reconstructed) · {} healthy · {} failed",
                value["sidecars"],
                value["repaired"],
                value["shards_reconstructed"],
                value["healthy"],
                failed,
            );
        }
        "daemon" => {
            println!("{}", value["message"].as_str().unwrap_or("?"));
        }
        "agent" => print_agent_report(value),
        "schedule" => print_schedule(value),
        _ => {}
    }
}

#[allow(clippy::too_many_lines)]
fn print_drill(value: &serde_json::Value) {
    if value.get("$schema").is_some() {
        println!(
            "drill attestation schema: {}",
            value["$id"].as_str().unwrap_or("?")
        );
        return;
    }
    if value.get("summary").is_some() {
        let summary = &value["summary"];
        println!(
            "drill trend: {} run(s) · {}/{} passed · {} SLA breach(es) · RTO latest {} ms (max {}, avg {}) · RPO age latest {} ms · trends rto={} rpo={}",
            summary["runs"],
            summary["passed"],
            summary["runs"],
            summary["sla_breaches"],
            summary["latest_rto_ms"],
            summary["max_rto_ms"],
            summary["avg_rto_ms"],
            summary["latest_rpo_age_ms"],
            summary["rto_trend"].as_str().unwrap_or("?"),
            summary["rpo_trend"].as_str().unwrap_or("?"),
        );
        return;
    }
    if value.get("signature_valid").is_some() {
        println!(
            "drill attestation verify: {} · signature_valid={} · digest_valid={} · signer {} · passed={} · sla_breach={}",
            if value["ok"].as_bool().unwrap_or(false) { "OK" } else { "FAILED" },
            value["signature_valid"],
            value["digest_valid"],
            value["signer"].as_str().unwrap_or("none"),
            value["passed"],
            value["sla_breach"],
        );
        for error in value["errors"].as_array().into_iter().flatten() {
            println!("  ! {}", error.as_str().unwrap_or("?"));
        }
        return;
    }
    let view = if value
        .get("report")
        .is_some_and(serde_json::Value::is_object)
    {
        &value["report"]
    } else {
        value
    };
    let value = view;
    let passed = value["passed"].as_bool().unwrap_or(false);
    println!(
        "restore drill: {} · snapshot #{} · {}/{} file(s) verified · {} restored · {}",
        if passed { "PASS" } else { "FAIL" },
        value["snapshot"],
        value["files_passed"].as_u64().unwrap_or(0),
        value["files_selected"].as_u64().unwrap_or(0),
        fmt_bytes(value["bytes_verified"].as_u64().unwrap_or(0)),
        if value["rpo_compliant"].as_bool().unwrap_or(true) {
            "RPO ok"
        } else {
            "RPO breach"
        },
    );
    println!(
        "  rto {} ms{} · rpo age {} ms · seed {} · scratch {}",
        value["rto_ms"].as_u64().unwrap_or(0),
        value["rto_target_ms"]
            .as_u64()
            .map_or_else(String::new, |target| format!(" (target {target} ms)")),
        value["rpo_age_ms"].as_u64().unwrap_or(0),
        value["seed"],
        if value["scratch_cleaned"].as_bool().unwrap_or(false) {
            "cleaned"
        } else {
            "retained"
        },
    );
    if let Some(erofs) = value.get("erofs_verification").filter(|v| v.is_object()) {
        println!(
            "  erofs: {} · {} · {} entries · sha256 {}",
            if erofs["verified"].as_bool().unwrap_or(false) {
                "verified"
            } else {
                "FAILED"
            },
            fmt_bytes(erofs["bytes"].as_u64().unwrap_or(0)),
            erofs["entries"].as_u64().unwrap_or(0),
            erofs["sha256"].as_str().unwrap_or("?"),
        );
        if let Some(error) = erofs["error"].as_str() {
            println!("    error: {error}");
        }
    }
    if let Some(files) = value["files"].as_array() {
        for file in files {
            if file["passed"].as_bool().unwrap_or(false) {
                continue;
            }
            let errors = file["errors"].as_array().map_or_else(String::new, |list| {
                list.iter()
                    .filter_map(|entry| entry.as_str())
                    .collect::<Vec<_>>()
                    .join("; ")
            });
            println!(
                "  FAIL {}: {}",
                file["path"].as_str().unwrap_or("?"),
                errors
            );
        }
    }
    if let Some(error) = value["error"].as_str() {
        println!("  error: {error}");
    }
    if let Some(path) = value["scratch_path"].as_str() {
        println!("  scratch kept at {path}");
    }
}

fn print_notify(value: &serde_json::Value) {
    if let Some(results) = value["results"].as_array() {
        let event = value["event"].as_str().unwrap_or("test");
        let delivered = value["delivered"].as_u64().unwrap_or(0);
        let failed = value["failed"].as_u64().unwrap_or(0);
        if results.is_empty() {
            println!("notify test ({event}): no enabled webhooks matched");
        } else {
            println!("notify test ({event}): {delivered} delivered, {failed} failed");
        }
        for result in results {
            let label = result["webhook"].as_str().unwrap_or("?");
            if result["ok"].as_bool().unwrap_or(false) {
                println!(
                    "  ok {label} · HTTP {}",
                    result["status"].as_u64().unwrap_or(0)
                );
            } else {
                println!(
                    "  FAIL {label}: {}",
                    result["error"].as_str().unwrap_or("unknown error")
                );
            }
        }
        return;
    }
    let webhooks = value["webhooks"].as_array().cloned().unwrap_or_default();
    if webhooks.is_empty() {
        println!("no webhooks configured (alerts stay local)");
    }
    for webhook in &webhooks {
        let events = if webhook["all_events"].as_bool().unwrap_or(false) {
            "all events".to_string()
        } else {
            webhook["events"]
                .as_array()
                .map(|list| {
                    list.iter()
                        .filter_map(serde_json::Value::as_str)
                        .collect::<Vec<_>>()
                        .join(", ")
                })
                .unwrap_or_default()
        };
        println!(
            "webhook {} · events: {} · {}",
            webhook["webhook"].as_str().unwrap_or("?"),
            events,
            if webhook["enabled"].as_bool().unwrap_or(true) {
                "enabled"
            } else {
                "disabled"
            }
        );
    }
    if !value["heartbeat"].is_null() {
        println!(
            "heartbeat {} · style {} · {}",
            value["heartbeat"]["webhook"].as_str().unwrap_or("?"),
            value["heartbeat"]["style"].as_str().unwrap_or("?"),
            if value["heartbeat"]["enabled"].as_bool().unwrap_or(true) {
                "enabled"
            } else {
                "disabled"
            }
        );
    }
    let alerts = value["alerts"].as_array().cloned().unwrap_or_default();
    if !alerts.is_empty() {
        println!("recent alerts:");
        for alert in alerts.iter().rev().take(5) {
            println!(
                "  {} · {} · {}",
                alert["title"].as_str().unwrap_or("?"),
                alert["message"].as_str().unwrap_or(""),
                limnium_cli::fmtutil::fmt_time(alert["ts_ms"].as_u64().unwrap_or(0))
            );
        }
    }
}

/// Drop the raw webhook config (URLs may carry secrets) from a daemon
/// `notify` reply before the CLI prints it; the redacted `webhooks`
/// summaries and `alerts` stay.
fn sanitize_notify_reply(mut value: serde_json::Value) -> serde_json::Value {
    if let Some(object) = value.as_object_mut() {
        object.remove("config");
    }
    value
}

fn print_diagnostics(value: &serde_json::Value) {
    let versions = &value["versions"];
    println!(
        "diagnostics bundle (schema {}) · app {} · engine {} · {} {}",
        value["schema"],
        versions["app"].as_str().unwrap_or("?"),
        versions["engine"].as_str().unwrap_or("?"),
        versions["os"].as_str().unwrap_or("?"),
        versions["arch"].as_str().unwrap_or("?"),
    );
    let vault = &value["vault"];
    println!(
        "  vault: {} snapshot(s) · {} slab(s) · {} · last verify: {} failed drop(s)",
        vault["snapshots"],
        vault["slabs"],
        fmt_bytes(vault["slab_bytes"].as_u64().unwrap_or(0)),
        vault["health"]["failed"].as_u64().unwrap_or(0),
    );
    let daemon = &value["daemon"];
    println!(
        "  daemon: {} · service {}",
        if daemon["reachable"].as_bool().unwrap_or(false) {
            "reachable"
        } else {
            "not reachable"
        },
        daemon["service_state"].as_str().unwrap_or("unknown"),
    );
    println!(
        "  schedule: {} source(s) · rpo {}s · journal {} pending entr{}",
        value["schedule"]["sources"],
        value["schedule"]["rpo_secs"],
        value["journal"]["pending_entries"],
        if value["journal"]["pending_entries"].as_u64() == Some(1) {
            "y"
        } else {
            "ies"
        },
    );
    if let Some(out) = value["out_path"].as_str() {
        println!("  written to {out}");
    }
    if let Some(warnings) = value["warnings"].as_array() {
        for warning in warnings.iter().filter_map(|entry| entry.as_str()) {
            println!("  warning: {warning}");
        }
    }
}

fn print_cloud_sync_report(value: &serde_json::Value) {
    if let Some(rows) = value["cost_preview"].as_array() {
        println!(
            "cost preview (projected first-month upload cost, total ${:.4}):",
            value["cost_preview_total_usd"].as_f64().unwrap_or(0.0)
        );
        for row in rows {
            println!(
                "  · {} [{}] · {} object(s), {} → storage ${:.4} + requests ${:.4} = ${:.4}",
                row["provider"].as_str().unwrap_or("?"),
                row["tier"].as_str().unwrap_or("?"),
                row["objects"].as_u64().unwrap_or(0),
                fmt_bytes(row["bytes"].as_u64().unwrap_or(0)),
                row["storage_usd"].as_f64().unwrap_or(0.0),
                row["request_usd"].as_f64().unwrap_or(0.0),
                row["total_usd"].as_f64().unwrap_or(0.0),
            );
        }
    }
    println!(
        "cloud sync{}: {} slab(s), planned {} replica(s) ({}), written {}, skipped {}, deferred {}, {} uploaded",
        if value["dry_run"].as_bool().unwrap_or(false) {
            " (dry run)"
        } else {
            ""
        },
        value["slabs_total"].as_u64().unwrap_or(0),
        value["replicas_planned"].as_u64().unwrap_or(0),
        fmt_bytes(value["bytes_planned"].as_u64().unwrap_or(0)),
        value["replicas_written"].as_u64().unwrap_or(0),
        value["replicas_skipped"].as_u64().unwrap_or(0),
        value["replicas_deferred"].as_u64().unwrap_or(0),
        fmt_bytes(value["bytes_written"].as_u64().unwrap_or(0)),
    );
    println!(
        "metadata policy: {} (manifests and the vault index stay on the hot vault tier)",
        value["metadata_policy"].as_str().unwrap_or("slabs-only")
    );
    for failure in value["failures"].as_array().into_iter().flatten() {
        println!(
            "  ! upload failed: {} @ {}: {}",
            failure["slab"].as_str().unwrap_or("?"),
            failure["provider"].as_str().unwrap_or("?"),
            failure["error"].as_str().unwrap_or("?")
        );
    }
    for warning in value["warnings"].as_array().into_iter().flatten() {
        if let Some(text) = warning.as_str() {
            println!("  ! {text}");
        }
    }
    if value["complete"].as_bool().unwrap_or(false) {
        println!("complete");
    } else {
        println!("incomplete — rerun to resume");
    }
}

fn print_connection_report(value: &serde_json::Value) {
    println!(
        "connection test {}: {} ({}, {} object(s) seen, {} ms) — {}",
        value["provider"].as_str().unwrap_or("?"),
        if value["ok"].as_bool().unwrap_or(false) {
            "ok"
        } else {
            "failed"
        },
        value["transport"].as_str().unwrap_or("?"),
        value["objects_seen"].as_u64().unwrap_or(0),
        value["latency_ms"].as_u64().unwrap_or(0),
        value["message"].as_str().unwrap_or(""),
    );
    for warning in value["warnings"].as_array().into_iter().flatten() {
        if let Some(text) = warning.as_str() {
            println!("  ! {text}");
        }
    }
}

fn print_bootstrap_report(value: &serde_json::Value) {
    println!(
        "bootstrap {}: {} {}/{} · {} existing object(s) ({}), layout {}",
        value["provider"].as_str().unwrap_or("?"),
        value["transport"].as_str().unwrap_or("?"),
        value["bucket"].as_str().unwrap_or("?"),
        value["prefix"].as_str().unwrap_or(""),
        value["existing_objects"].as_u64().unwrap_or(0),
        fmt_bytes(value["existing_bytes"].as_u64().unwrap_or(0)),
        if value["layout_ok"].as_bool().unwrap_or(false) {
            "ok"
        } else {
            "INVALID"
        },
    );
    if value["bucket_created"].as_bool().unwrap_or(false) {
        println!("  bucket created");
    }
    for warning in value["warnings"].as_array().into_iter().flatten() {
        if let Some(text) = warning.as_str() {
            println!("  ! {text}");
        }
    }
}

#[allow(clippy::too_many_lines)]
fn print_provider(value: &serde_json::Value) {
    if value.get("token_ref").is_some() && value.get("flow").is_some() {
        println!(
            "OAuth token saved · provider {} · flow {} · refresh_token: {} → {}",
            value["provider"].as_str().unwrap_or("?"),
            value["flow"].as_str().unwrap_or("?"),
            if value["has_refresh_token"].as_bool().unwrap_or(false) {
                "yes"
            } else {
                "no"
            },
            value["token_ref"].as_str().unwrap_or("?"),
        );
        return;
    }
    if value.get("slabs_total").is_some() && value.get("metadata_policy").is_some() {
        print_cloud_sync_report(value);
        return;
    }
    if value.get("scheduled").is_some() && value.get("provider").is_some() {
        if let Some(test) = value.get("test").filter(|test| !test.is_null()) {
            print_connection_report(test);
        }
        if let Some(bootstrap) = value.get("bootstrap").filter(|b| !b.is_null()) {
            print_bootstrap_report(bootstrap);
        }
        if let Some(sync) = value.get("sync").filter(|s| !s.is_null()) {
            print_cloud_sync_report(sync);
        }
        println!(
            "provider setup complete · scheduled cloud sync: {}",
            if value["scheduled"].as_bool().unwrap_or(false) {
                "enabled"
            } else {
                "not configured"
            }
        );
        return;
    }
    if value.get("objects_seen").is_some() && value.get("ok").is_some() {
        print_connection_report(value);
        return;
    }
    if value.get("layout_ok").is_some() {
        print_bootstrap_report(value);
        return;
    }
    if let Some(list) = value["providers"].as_array() {
        if list.is_empty() {
            println!("no providers configured");
            return;
        }
        for endpoint in list {
            let id = endpoint["id"].as_str().unwrap_or("?");
            let transport = endpoint["transport"].as_object();
            let location = transport.map_or_else(
                || "?".to_string(),
                |transport| {
                    if let Some(root) = transport
                        .get("local-dir")
                        .and_then(|value| value.get("root"))
                        .and_then(|value| value.as_str())
                    {
                        format!("local dir {root}")
                    } else if let Some(url) = transport
                        .get("http")
                        .and_then(|value| value.get("base_url"))
                        .and_then(|value| value.as_str())
                    {
                        format!("http {url}")
                    } else if let Some(s3) = transport.get("s3") {
                        format!(
                            "s3 {}/{} (prefix {}, region {})",
                            s3["endpoint"].as_str().unwrap_or("?"),
                            s3["bucket"].as_str().unwrap_or("?"),
                            s3["prefix"].as_str().unwrap_or(""),
                            s3["region"].as_str().unwrap_or("?"),
                        )
                    } else if let Some(webdav) = transport.get("webdav") {
                        format!(
                            "webdav {} (prefix {})",
                            webdav["endpoint"].as_str().unwrap_or("?"),
                            webdav["prefix"].as_str().unwrap_or(""),
                        )
                    } else if let Some(dropbox) = transport.get("dropbox") {
                        format!(
                            "dropbox {} (prefix {})",
                            dropbox["api_base"].as_str().unwrap_or("?"),
                            dropbox["prefix"].as_str().unwrap_or(""),
                        )
                    } else if let Some(drive) = transport.get("google-drive") {
                        format!(
                            "google-drive {} (prefix {})",
                            drive["drive_base"].as_str().unwrap_or("?"),
                            drive["prefix"].as_str().unwrap_or(""),
                        )
                    } else if let Some(onedrive) = transport.get("onedrive") {
                        format!(
                            "onedrive {} (prefix {})",
                            onedrive["graph_base"].as_str().unwrap_or("?"),
                            onedrive["prefix"].as_str().unwrap_or(""),
                        )
                    } else if let Some(sftp) = transport.get("sftp") {
                        format!(
                            "sftp {}@{}:{} (prefix {})",
                            sftp["username"].as_str().unwrap_or("?"),
                            sftp["host"].as_str().unwrap_or("?"),
                            sftp["port"].as_u64().unwrap_or(22),
                            sftp["prefix"].as_str().unwrap_or(""),
                        )
                    } else if let Some(smb) = transport.get("smb") {
                        format!(
                            "smb {}@{}:{} (share {}, prefix {})",
                            smb["username"].as_str().unwrap_or("?"),
                            smb["host"].as_str().unwrap_or("?"),
                            smb["port"].as_u64().unwrap_or(445),
                            smb["share"].as_str().unwrap_or("?"),
                            smb["prefix"].as_str().unwrap_or(""),
                        )
                    } else if let Some(gcs) = transport.get("gcs") {
                        format!(
                            "gcs {} (bucket {}, prefix {})",
                            gcs["endpoint"].as_str().unwrap_or("?"),
                            gcs["bucket"].as_str().unwrap_or("?"),
                            gcs["prefix"].as_str().unwrap_or(""),
                        )
                    } else if let Some(azure) = transport.get("azure") {
                        format!(
                            "azure {} (account {}, container {}, prefix {})",
                            azure["endpoint"].as_str().unwrap_or("?"),
                            azure["account"].as_str().unwrap_or("?"),
                            azure["container"].as_str().unwrap_or("?"),
                            azure["prefix"].as_str().unwrap_or(""),
                        )
                    } else {
                        "?".to_string()
                    }
                },
            );
            let stats = &value["stats"][id];
            println!(
                "provider {id} -> {location} · {} read(s), {} fetched, {} written, {} failure(s)",
                stats["requests"].as_u64().unwrap_or(0),
                fmt_bytes(stats["bytes_fetched"].as_u64().unwrap_or(0)),
                fmt_bytes(stats["bytes_written"].as_u64().unwrap_or(0)),
                stats["failures"].as_u64().unwrap_or(0),
            );
        }
        if let Some(cloud) = value.get("cloud_sync").filter(|cloud| !cloud.is_null()) {
            let ids = cloud["providers"]
                .as_array()
                .map(|ids| {
                    ids.iter()
                        .filter_map(|id| id.as_str())
                        .collect::<Vec<_>>()
                        .join(", ")
                })
                .unwrap_or_default();
            println!(
                "cloud sync schedule: {} · providers {}",
                if cloud["enabled"].as_bool().unwrap_or(false) {
                    "enabled"
                } else {
                    "disabled"
                },
                ids
            );
        }
        return;
    }
    if value.get("slabs").is_some() {
        let providers = value["providers"]
            .as_array()
            .map(|ids| {
                ids.iter()
                    .filter_map(|value| value.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            })
            .unwrap_or_default();
        println!(
            "placed {} replica(s) of {} slab(s) ({} copied) on {}",
            value["replicas_written"],
            value["slabs"],
            fmt_bytes(value["bytes_written"].as_u64().unwrap_or(0)),
            providers,
        );
    }
}

#[allow(clippy::too_many_lines)]
fn print_schedule(value: &serde_json::Value) {
    let sources = value["sources"].as_array();
    let count = sources.map_or(value["sources"].as_u64().unwrap_or(0), |a| a.len() as u64);
    println!("schedule: every {} s, {count} source(s)", value["rpo_secs"]);
    if value["paused"].as_bool().unwrap_or(false) {
        println!("scheduled snapshots: paused (run `limnium schedule --resume` to resume)");
    }
    if let Some(cloud) = value.get("cloud_sync").filter(|cloud| !cloud.is_null()) {
        let providers = cloud["providers"]
            .as_array()
            .map(|ids| {
                ids.iter()
                    .filter_map(|id| id.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            })
            .unwrap_or_default();
        println!(
            "cloud sync: {} · providers {}{}",
            if cloud["enabled"].as_bool().unwrap_or(false) {
                "enabled"
            } else {
                "disabled"
            },
            providers,
            if cloud["resume"].as_bool().unwrap_or(true) {
                ""
            } else {
                " · no-resume"
            },
        );
    }
    if let Some(continuous) = value.get("continuous").filter(|c| c.is_object()) {
        if continuous["enabled"].as_bool().unwrap_or(false) {
            println!(
                "continuous sync: enabled · debounce {} s · max delay {} s · min interval {} s",
                continuous["debounce_secs"],
                continuous["max_delay_secs"],
                continuous["min_interval_secs"],
            );
        }
    }
    if let Some(export) = value.get("export").filter(|e| e.is_object()) {
        let last_run = export["last_run_ms"]
            .as_u64()
            .map_or_else(String::new, |ms| {
                format!(" · last run {}", limnium_core::iso8601_utc(ms))
            });
        println!(
            "air-gap export: to {} · every {} s · rotate {} · verify {}{}",
            export["to"].as_str().unwrap_or("?"),
            export["every_secs"],
            export["rotate"]
                .as_u64()
                .map_or("never".to_string(), |n| n.to_string()),
            export["verify"].as_str().unwrap_or("sample"),
            last_run
        );
    }
    if let Some(monitor) = value.get("duplicates_monitor").filter(|m| m.is_object()) {
        if monitor["enabled"].as_bool().unwrap_or(false) {
            println!(
                "duplicates monitor: enabled · every {} s · {} path(s)",
                monitor["interval_secs"],
                monitor["paths"].as_array().map_or(0, Vec::len),
            );
        }
    }
    for source in sources.into_iter().flatten() {
        println!(
            "  · {} (tag {})",
            source["path"].as_str().unwrap_or("?"),
            source["tag"].as_str().unwrap_or("?")
        );
        if let Some(hooks) = source.get("hooks").filter(|hooks| hooks.is_object()) {
            let count = |list: &str| hooks[list].as_array().map_or(0, Vec::len);
            let (pre, post, post_on_failure) =
                (count("pre"), count("post"), count("post_on_failure"));
            if pre + post + post_on_failure > 0 {
                println!(
                    "      hooks: {pre} pre · {post} post · {post_on_failure} post-on-failure · timeout {} s · on pre failure {}",
                    hooks["timeout_secs"]
                        .as_u64()
                        .unwrap_or(limnium_cli::hooks::DEFAULT_HOOK_TIMEOUT_SECS),
                    hooks["on_pre_failure"].as_str().unwrap_or("abort")
                );
            }
        }
    }
    if let Some(retention) = value.get("retention").filter(|r| r.is_object()) {
        let field = |name: &str| {
            retention
                .get(name)
                .and_then(serde_json::Value::as_u64)
                .map_or("∞".to_string(), |n| n.to_string())
        };
        println!(
            "retention: hourly {} · daily {} · weekly {} · monthly {} · yearly {} · keep-latest {}",
            field("hourly"),
            field("daily"),
            field("weekly"),
            field("monthly"),
            field("yearly"),
            field("keep_latest"),
        );
    }
    if let Some(policy) = value["power_policy"].as_str() {
        println!("power policy: {policy}");
    }
    if let Some(mode) = value["throttle"]["mode"].as_str() {
        let applied = value["throttle"]["applied"]
            .as_array()
            .map(|list| {
                list.iter()
                    .filter_map(serde_json::Value::as_str)
                    .collect::<Vec<_>>()
                    .join(", ")
            })
            .unwrap_or_default();
        println!("throttle: {mode} · applied: {applied}");
    }
}

fn print_cancel(value: &serde_json::Value) {
    if value["cancelled"].as_bool().unwrap_or(false) {
        println!(
            "cancel requested for snapshot of {}",
            value["source"].as_str().unwrap_or("?")
        );
    } else {
        println!("nothing in flight — no snapshot to cancel");
    }
}

fn print_restore(value: &serde_json::Value) {
    if value["format"] == "docker-volume" {
        println!(
            "exported docker volume: snapshot #{} · {} file(s) ({}) · {} · manifest {}",
            value["snapshot"],
            value["files"],
            fmt_bytes(value["logical_bytes"].as_u64().unwrap_or(0)),
            if value["archive"].as_bool().unwrap_or(false) {
                "tar archive"
            } else {
                "directory"
            },
            value["manifest_file"].as_str().unwrap_or("?"),
        );
        println!("  target: {}", value["target"].as_str().unwrap_or("?"));
        println!(
            "  use: docker run --rm -v <extracted-dir>:/data <image> sh  (or docker cp / named-volume tar import)"
        );
        return;
    }
    if value.get("erofs_bytes").is_some() {
        println!(
            "exported {} disk image: snapshot #{} · {} file(s) · {} (virtual {}) · {}",
            value["format"].as_str().unwrap_or("?"),
            value["snapshot"],
            value["files"],
            fmt_bytes(value["file_size"].as_u64().unwrap_or(0)),
            fmt_bytes(value["virtual_size"].as_u64().unwrap_or(0)),
            value["target"].as_str().unwrap_or("?"),
        );
        if let Some(erofs) = value.get("erofs_verification").filter(|v| v.is_object()) {
            println!(
                "  erofs: {} · {} · {} entries · sha256 {}",
                if erofs["verified"].as_bool().unwrap_or(false) {
                    "verified"
                } else {
                    "FAILED"
                },
                fmt_bytes(erofs["bytes"].as_u64().unwrap_or(0)),
                erofs["entries"].as_u64().unwrap_or(0),
                erofs["sha256"].as_str().unwrap_or("?"),
            );
        }
        return;
    }
    let skipped = value["skipped"].as_array().map_or(0, Vec::len);
    let hardlinks = value["hardlinks"].as_u64().unwrap_or(0);
    println!(
        "restored {} files ({}) · {} skipped{}",
        value["files"],
        fmt_bytes(value["bytes"].as_u64().unwrap_or(0)),
        skipped,
        if hardlinks > 0 {
            format!(" · {hardlinks} hard link(s)")
        } else {
            String::new()
        },
    );
    let Some(fidelity) = value.get("fidelity").filter(|f| f.is_object()) else {
        return;
    };
    let lossless = fidelity["lossless"].as_bool().unwrap_or(false);
    let losses = fidelity["losses"].as_array().map_or(0, Vec::len);
    println!(
        "fidelity ({}): {} of {} entries lossless · {} unsupported field(s)",
        fidelity["target"].as_str().unwrap_or("?"),
        fidelity["lossless_entries"],
        fidelity["entries"],
        losses,
    );
    if !lossless {
        if let Some(entries) = fidelity["losses"].as_array() {
            for loss in entries.iter().take(10) {
                println!(
                    "  ! {}: {} ({})",
                    loss["path"].as_str().unwrap_or("?"),
                    loss["attribute"].as_str().unwrap_or("?"),
                    loss["reason"].as_str().unwrap_or("?"),
                );
            }
        }
    }
}

fn print_ls(value: &serde_json::Value) {
    let Some(rows) = value["entries"].as_array() else {
        return;
    };
    for row in rows {
        let kind = if row["kind"] == "Dir" { "d" } else { "-" };
        println!(
            "{kind} {:>12}  {}",
            fmt_bytes(row["size"].as_u64().unwrap_or(0)),
            row["path"].as_str().unwrap_or("?"),
        );
    }
}

fn print_diff(value: &serde_json::Value) {
    println!(
        "diff #{} → #{}: +{} added · -{} removed · ~{} changed · Δ {} bytes",
        value["from"],
        value["to"],
        value["added"],
        value["removed"],
        value["changed"],
        value["delta_bytes"],
    );
    if let Some(entries) = value["entries"].as_array() {
        for entry in entries {
            println!(
                "  {:<7} {} ({}, Δ {} bytes)",
                entry["change"].as_str().unwrap_or("?"),
                entry["path"].as_str().unwrap_or("?"),
                if entry["kind"] == "Dir" {
                    "dir"
                } else {
                    "file"
                },
                entry["delta_bytes"],
            );
        }
    }
}

fn print_sync(value: &serde_json::Value) {
    if value.get("ok").and_then(serde_json::Value::as_bool) == Some(false) {
        if let Some(error) = value["error"].as_str() {
            eprintln!("{}", error_line(error));
        }
        return;
    }
    let percent = value["write_ratio"].as_f64().unwrap_or(0.0) * 100.0;
    println!(
        "synced #{} → #{} into {} · wrote {} file(s) ({}, {:.2}% of {}) · skipped {} file(s) ({})",
        value["from"],
        value["to"],
        value["dest"].as_str().unwrap_or("?"),
        value["files_written"],
        fmt_bytes(value["bytes_written"].as_u64().unwrap_or(0)),
        percent,
        fmt_bytes(value["total_bytes"].as_u64().unwrap_or(0)),
        value["files_skipped"],
        fmt_bytes(value["bytes_skipped"].as_u64().unwrap_or(0)),
    );
    let removed_left = value["removed_left"].as_u64().unwrap_or(0);
    if removed_left > 0 {
        println!(
            "  {removed_left} path(s) removed in --to left in place (pass --delete to remove them)"
        );
    }
    let deleted = value["deleted"].as_u64().unwrap_or(0);
    if deleted > 0 {
        println!("  deleted {deleted} path(s) tracked in --from");
    }
    let remote = &value["remote"];
    let attempts = remote["locator_attempts"].as_array().map_or(0, Vec::len);
    if attempts > 0 {
        let failed = remote["locator_attempts"].as_array().map_or(0, |list| {
            list.iter()
                .filter(|attempt| attempt["ok"].as_bool() != Some(true))
                .count()
        });
        println!(
            "  remote: {attempts} locator attempt(s) ({failed} failed) · {} fetched · cache {}",
            fmt_bytes(remote["bytes_fetched"].as_u64().unwrap_or(0)),
            remote["cache_dir"].as_str().unwrap_or("off"),
        );
    }
}

fn print_export_init(value: &serde_json::Value) {
    println!(
        "export volume marked: {} (id {})",
        value["media"]["path"].as_str().unwrap_or("?"),
        value["media"]["id"].as_str().unwrap_or("?")
    );
}

fn print_export_run(value: &serde_json::Value) {
    let manifest = &value["manifest"];
    println!(
        "air-gap export set `{}` written to {} · {} file(s) · {} bytes · verify {} · sealed {}",
        manifest["set"].as_str().unwrap_or("?"),
        value["media"].as_str().unwrap_or("?"),
        manifest["files"],
        manifest["bytes"],
        match manifest["verify_ok"].as_bool() {
            Some(true) => "ok",
            Some(false) => "FAILED",
            None => "checksums only",
        },
        if manifest["encrypted"].as_bool().unwrap_or(false) {
            "yes"
        } else {
            "no"
        }
    );
    if let Some(note) = manifest["verify_note"].as_str() {
        println!("  verify: {note}");
    }
    if let Some(error) = manifest["recovery_kit_error"].as_str() {
        println!("  recovery kit: {error}");
    }
    for rotated in value["rotated"].as_array().into_iter().flatten() {
        println!("  rotated out: {}", rotated.as_str().unwrap_or("?"));
    }
}

fn print_export_verify(value: &serde_json::Value) {
    println!(
        "export verify: {} · set `{}` · {} file(s) · {} bytes",
        if value["ok"].as_bool().unwrap_or(false) {
            "ok"
        } else {
            "FAILED"
        },
        value["set"].as_str().unwrap_or("?"),
        value["checked_files"],
        value["bytes"]
    );
    if let Some(sample) = value.get("sample").filter(|sample| sample.is_object()) {
        println!(
            "  restore sample: snapshot #{} · {} verified · {} failed",
            sample["snapshot"], sample["verified"], sample["failed"]
        );
    }
    for path in value["mismatched"].as_array().into_iter().flatten() {
        println!("  mismatch: {}", path.as_str().unwrap_or("?"));
    }
    for path in value["missing"].as_array().into_iter().flatten() {
        println!("  missing: {}", path.as_str().unwrap_or("?"));
    }
    for path in value["extra"].as_array().into_iter().flatten() {
        println!("  unexpected file: {}", path.as_str().unwrap_or("?"));
    }
    for error in value["errors"].as_array().into_iter().flatten() {
        println!("  ! {}", error.as_str().unwrap_or("?"));
    }
}

fn print_export_list(value: &serde_json::Value) {
    let media = &value["media"];
    if media.is_null() {
        println!("export sets: not a marked Limnium export volume");
        return;
    }
    println!(
        "export volume {} (id {})",
        media["path"].as_str().unwrap_or("?"),
        media["id"].as_str().unwrap_or("?")
    );
    let sets = value["sets"].as_array();
    let count = sets.map_or(0, Vec::len);
    if count == 0 {
        println!("  no export sets yet");
    }
    for set in sets.into_iter().flatten() {
        let created = set["created_ms"].as_u64().map_or_else(String::new, |ms| {
            format!(" · {}", limnium_core::iso8601_utc(ms))
        });
        println!(
            "  · {} · {} file(s) · {} bytes · {}{}",
            set["name"].as_str().unwrap_or("?"),
            set["files"],
            set["bytes"],
            if set["complete"].as_bool().unwrap_or(false) {
                "complete"
            } else {
                "INCOMPLETE"
            },
            created
        );
    }
}

fn print_export(value: &serde_json::Value) {
    println!(
        "sparsebundle: {} band(s) · {} slab(s) · {} · wrote {}",
        value["bands"],
        value["slabs"],
        fmt_bytes(value["total_bytes"].as_u64().unwrap_or(0)),
        value["out"].as_str().unwrap_or("?"),
    );
}

fn print_redundancy(value: &serde_json::Value) {
    if value.get("audit").is_some() {
        println!(
            "redundancy {} configured · {} provider(s) · placements for {} slab(s) · object lock: {}",
            value["topology"]["kind"].as_str().unwrap_or("?"),
            value["providers"].as_array().map_or(0, Vec::len),
            value["placements"].as_array().map_or(0, Vec::len),
            value["object_lock"]["mode"].as_str().unwrap_or("none"),
        );
        print_redundancy_audit(&value["audit"]);
    } else if value.get("failed_providers").is_some() {
        println!(
            "restore plan: {} slab(s) restorable, {} unrecoverable · failed provider(s): {}",
            value["restorable"],
            value["unrecoverable"].as_array().map_or(0, Vec::len),
            value["failed_providers"]
                .as_array()
                .map_or_else(String::new, |list| {
                    list.iter()
                        .filter_map(|v| v.as_str())
                        .collect::<Vec<_>>()
                        .join(", ")
                }),
        );
        for slab in value["slabs"].as_array().into_iter().flatten() {
            let name = slab["slab"].as_str().unwrap_or("?");
            match slab["action"].as_str().unwrap_or("?") {
                "replica" => println!(
                    "  {} → replica from {}",
                    name,
                    slab["provider"].as_str().unwrap_or("?")
                ),
                "reconstruct" => println!(
                    "  {} → reconstruct from {} shard(s), missing {:?}",
                    name,
                    slab["available_shards"].as_array().map_or(0, Vec::len),
                    slab["missing_shards"],
                ),
                other => println!(
                    "  {} → {} (available shards {:?})",
                    name, other, slab["available_shards"]
                ),
            }
        }
    } else {
        print_redundancy_audit(value);
    }
}

fn print_redundancy_audit(audit: &serde_json::Value) {
    println!(
        "{} audit: {}/{} slab(s) compliant",
        audit["topology"].as_str().unwrap_or("?"),
        audit["compliant"],
        audit["slabs"],
    );
    for slab in audit["non_compliant"].as_array().into_iter().flatten() {
        let reasons: Vec<&str> = slab["reasons"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|r| r.as_str())
            .collect();
        println!(
            "  ! {} — {}",
            slab["slab"].as_str().unwrap_or("?"),
            reasons.join("; ")
        );
    }
}

fn print_por_challenge(value: &serde_json::Value) {
    let drops = value["drops"].as_array().map_or(0, Vec::len);
    let frames: usize = value["drops"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|drop| drop["indices"].as_array().map_or(0, Vec::len))
        .sum();
    println!(
        "por challenge: seed {} · {drops} drop(s) · {frames} frame(s) challenged",
        value["seed"].as_str().unwrap_or("?")
    );
    for drop in value["drops"].as_array().into_iter().flatten() {
        let indices: Vec<String> = drop["indices"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|index| index.as_u64().map(|n| n.to_string()))
            .collect();
        println!(
            "  drop {} frames={} indices=[{}]",
            drop["drop_id"].as_str().unwrap_or("?"),
            drop["frame_count"],
            indices.join(", ")
        );
    }
}

fn print_por_respond(value: &serde_json::Value) {
    let drops = value["drops"].as_array().map_or(0, Vec::len);
    let frames: usize = value["drops"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|drop| drop["frames"].as_array().map_or(0, Vec::len))
        .sum();
    println!(
        "por respond: seed {} · {drops} drop(s) · {frames} frame(s) answered",
        value["seed"].as_str().unwrap_or("?")
    );
}

fn print_por_verify(value: &serde_json::Value) {
    let ok = value["ok"].as_bool().unwrap_or(false);
    let drops = value["drops"].as_array().map_or(0, Vec::len);
    let verified = value["frames_verified"].as_u64().unwrap_or(0);
    let failed = value["failed_frames"].as_u64().unwrap_or(0);
    println!(
        "por verify: {} — {verified} frame(s) verified, {failed} failed across {drops} drop(s)",
        if ok { "OK" } else { "FAILED" }
    );
    for drop in value["drops"].as_array().into_iter().flatten() {
        if drop["ok"].as_bool() == Some(false) {
            println!(
                "  ! drop {} failed frames {:?}",
                drop["drop_id"].as_str().unwrap_or("?"),
                drop["failed_frames"]
            );
        }
    }
}

fn print_erase(value: &serde_json::Value) {
    let warnings: Vec<&str> = value["warnings"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|warning| warning.as_str())
        .collect();
    if value.get("result").is_some() {
        let erased = value["result"]["erased"].as_array().map_or(0, Vec::len);
        let already = value["result"]["already_erased"]
            .as_array()
            .map_or(0, Vec::len);
        let record_hash = value["result"]["record"]["hash"].as_str().unwrap_or("?");
        println!(
            "erased {erased} drop(s) ({already} already without envelope) · {} audit record(s) · plan {} · record {}",
            value["audit_records"],
            value["plan_id"].as_str().unwrap_or("?"),
            record_hash,
        );
        println!(
            "storage reclaimed: {} · provider requests: {} · local only: {}",
            value["slab_bytes_freed"], value["provider_operations"], value["local_only"],
        );
        for warning in warnings {
            println!("  note: {warning}");
        }
        return;
    }
    let drops = value["drops"].as_array().map_or(0, Vec::len);
    println!(
        "erase plan {} · {drops} drop(s) · {} envelope(s) present · {} missing",
        value["plan_id"].as_str().unwrap_or("?"),
        value["envelopes_present"],
        value["envelopes_missing"],
    );
    let blocked: Vec<&str> = value["blocked_reasons"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|reason| reason.as_str())
        .collect();
    for reason in &blocked {
        println!("  blocked: {reason}");
    }
    for warning in warnings {
        println!("  note: {warning}");
    }
    if blocked.is_empty() {
        println!(
            "re-run with --confirm {} to destroy the key envelopes",
            value["plan_id"].as_str().unwrap_or("?")
        );
    }
}

fn print_verify_erasure(value: &serde_json::Value) {
    let clean = value["clean"].as_bool().unwrap_or(false);
    println!(
        "erasure audit: {} · {} record(s) · {} erased drop(s) · {} remaining key envelope(s)",
        if clean { "clean" } else { "FAILED" },
        value["report"]["records"],
        value["report"]["erased_drops"],
        value["report"]["remaining_key_envelopes"]
            .as_array()
            .map_or(0, Vec::len),
    );
    for remaining in value["report"]["remaining_key_envelopes"]
        .as_array()
        .into_iter()
        .flatten()
    {
        println!(
            "  ! key envelope still present: {}",
            remaining.as_str().unwrap_or("?")
        );
    }
    if value["log_present"].as_bool() == Some(false) {
        println!("  no erasure.log yet (nothing erased)");
    }
}

fn print_audit(value: &serde_json::Value) {
    if let Some(markdown) = value["markdown"].as_str() {
        print!("{markdown}");
        return;
    }
    let failed = value["failed"].as_array().map_or(0, Vec::len);
    println!(
        "PoR-lite audit (seed {}, run {}): {} slab(s) · {} frame(s) sampled, {} verified, {} merkle · {} failed",
        value["seed"],
        value["run"],
        value["slabs_sampled"],
        value["frames_sampled"],
        value["frames_verified"],
        value["merkle_verified"],
        failed,
    );
    println!(
        "fetched {} in {} ranged GET(s) ({:.4}% of vault) · estimated retrieval ${:.4}",
        fmt_bytes(value["bytes_fetched"].as_u64().unwrap_or(0)),
        value["gets"],
        value["fraction_fetched"].as_f64().unwrap_or(0.0) * 100.0,
        value["estimated_cost_usd"].as_f64().unwrap_or(0.0),
    );
    for failure in value["failed"].as_array().into_iter().flatten() {
        println!("  ! {}", failure.as_str().unwrap_or("?"));
    }
}

fn print_verify(value: &serde_json::Value) {
    if value["frames_verified"].is_number() {
        let failed = value["failed_frames"].as_array().map_or(0, Vec::len);
        println!(
            "frame-audited {} drop(s) · {} frame(s) verified ({}) · {} failed · {} not frame-auditable",
            value["drops_audited"],
            value["frames_verified"],
            fmt_bytes(value["plaintext_bytes"].as_u64().unwrap_or(0)),
            failed,
            value["not_auditable"],
        );
        return;
    }
    let failed = value["failed"].as_array().map_or_else(
        || usize::try_from(value["failed"].as_u64().unwrap_or(0)).unwrap_or(0),
        Vec::len,
    );
    if let Some(mode) = value["mode"].as_str() {
        if mode == "hashes" {
            println!(
                "scrub hashes: checked manifest chain for snapshot #{} · {} failed",
                value["snapshot"], failed
            );
            return;
        }
        let planned = value["drops"].as_array().map_or(0, Vec::len);
        if value["dry_run"].as_bool().unwrap_or(false) {
            println!("dry-run scrub {mode}: would verify {planned} drop(s) · {failed} failed");
        } else {
            println!(
                "verified {} drops ({}) · {} failed · scrub {mode}",
                value["verified"],
                fmt_bytes(value["plaintext_bytes"].as_u64().unwrap_or(0)),
                failed,
            );
        }
        let gb = value["retrieval_gb"].as_f64().unwrap_or(0.0);
        let usd = value["projected_cost_usd"].as_f64().unwrap_or(0.0);
        let deferred = value["deferred_budget"].as_u64().unwrap_or(0);
        let cap = value["max_retrieval_gb"]
            .as_f64()
            .map_or_else(String::new, |c| format!(" · cap {c:.4} GB"));
        println!(
            "  retrieval {gb:.4} GB · projected ${usd:.2} · {deferred} deferred by budget{cap}"
        );
        if value["deep"].is_object() {
            let deep = &value["deep"];
            println!(
                "  deep: {}/{} slab(s) ok, {} repaired, {} unrepairable · {} drop(s), {} frame(s) verified{}",
                deep["slabs_ok"],
                deep["slabs_total"],
                deep["slabs_repaired"],
                deep["slabs_unrepairable"],
                deep["drops_verified"],
                deep["frames_verified"],
                if deep["read_only"].as_bool().unwrap_or(true) {
                    " · read-only"
                } else {
                    ""
                },
            );
        }
        return;
    }
    println!(
        "verified {} drops ({}) · {} failed",
        value["verified"],
        fmt_bytes(value["plaintext_bytes"].as_u64().unwrap_or(0)),
        failed,
    );
}

fn print_agent(json: bool, report: &limnium_core::AgentReport) {
    if json {
        match serde_json::to_string(report) {
            Ok(text) => println!("{text}"),
            Err(_) => println!("{{}}"),
        }
        return;
    }
    println!(
        "agent: snapshot #{} → {} · pushed {} manifest(s) ({} slab(s), {}) · {} already present · {} deduped ({})",
        report.latest_seq.unwrap_or(0),
        report.remote,
        report.pushed_manifests,
        report.uploaded_slabs,
        fmt_bytes(report.uploaded_bytes),
        report.skipped_manifests,
        report.deduped_slabs,
        fmt_bytes(report.deduped_bytes),
    );
    let _ = std::io::stdout().flush();
}

fn print_agent_report(value: &serde_json::Value) {
    println!(
        "agent: snapshot #{} → {} · pushed {} manifest(s) ({} slab(s), {}) · {} already present · {} deduped ({})",
        value["latest_seq"],
        value["remote"].as_str().unwrap_or("?"),
        value["pushed_manifests"],
        value["uploaded_slabs"],
        fmt_bytes(value["uploaded_bytes"].as_u64().unwrap_or(0)),
        value["skipped_manifests"],
        value["deduped_slabs"].as_u64().unwrap_or(0),
        fmt_bytes(value["deduped_bytes"].as_u64().unwrap_or(0)),
    );
}

fn policy_plan_options(
    vault_dir: &Path,
    years: u32,
    growth: &str,
    restore: &str,
) -> Result<policy_engine::PlanOptions, limnium_core::VaultError> {
    let parse = limnium_core::VaultError::Corrupt;
    let annual_growth_bytes = limnium_core::cost::parse_size(growth).map_err(parse)?;
    let annual_restore_bytes = limnium_core::cost::parse_size(restore).map_err(parse)?;
    let current = if vault_dir.join("vault.idx").exists() || vault_dir.join("catalog.json").exists()
    {
        let vault = Vault::open(vault_dir)?;
        let status = vault.status()?;
        policy_engine::TierBytes {
            hot: status.hot_bytes,
            warm: status.warm_bytes,
            cold: status.cold_bytes,
        }
    } else {
        policy_engine::TierBytes::default()
    };
    let options = policy_engine::PlanOptions {
        years,
        now_ms: limnium_core::now_ms(),
        current,
        annual_growth_bytes,
        annual_restore_bytes,
        ..policy_engine::PlanOptions::default()
    };
    options.validate()?;
    Ok(options)
}

#[allow(clippy::too_many_lines)] // one arm per policy action, kept together
fn policy_cmd(vault_dir: &Path, identity: Option<&Path>, action: &PolicyAction) -> CmdResult {
    match action {
        PolicyAction::Show {
            years,
            growth,
            restore,
        } => {
            let resolved = policy_engine::resolve_policy(vault_dir)?;
            let options = policy_plan_options(vault_dir, *years, growth, restore)?;
            let explanation = resolved.policy.explain(&options)?;
            let maintenance = limnium_cli::maintenance::MaintenanceState::load(vault_dir);
            // Command hooks live in daemon.json (policy.json stays
            // data-only, #196); list them so `policy show` is the single
            // place an operator sees what runs around snapshots.
            let source_hooks: Vec<serde_json::Value> = DaemonConfig::load(vault_dir).map_or_else(
                |_| Vec::new(),
                |config| {
                    config
                        .sources
                        .iter()
                        .filter(|source| !source.hooks.is_empty())
                        .map(|source| {
                            serde_json::json!({
                                "path": source.path.display().to_string(),
                                "tag": source.tag,
                                "hooks": source.hooks,
                            })
                        })
                        .collect()
                },
            );
            Ok(serde_json::json!({
                "source": resolved.source,
                "migration": resolved.migration,
                "policy_file": policy_engine::Policy::path(vault_dir).exists(),
                "policy": explanation.policy,
                "sections": explanation.sections,
                "projection": explanation.projection,
                "guardrails": explanation.projection.guardrails,
                "maintenance": limnium_cli::maintenance::status_view(&maintenance),
                "source_hooks": source_hooks,
            }))
        }
        PolicyAction::Validate => {
            let resolved = policy_engine::resolve_policy(vault_dir)?;
            Ok(serde_json::json!({
                "valid": true,
                "source": resolved.source,
                "policy": resolved.policy,
                "migration": resolved.migration,
            }))
        }
        PolicyAction::Explain {
            years,
            growth,
            restore,
        } => {
            let resolved = policy_engine::resolve_policy(vault_dir)?;
            let options = policy_plan_options(vault_dir, *years, growth, restore)?;
            let explanation = resolved.policy.explain(&options)?;
            Ok(serde_json::json!({
                "source": resolved.source,
                "migration": resolved.migration,
                "explanation": explanation,
            }))
        }
        PolicyAction::Plan {
            years,
            growth,
            restore,
            enforce,
        } => {
            let resolved = policy_engine::resolve_policy(vault_dir)?;
            let options = policy_plan_options(vault_dir, *years, growth, restore)?;
            let projection = resolved.policy.plan(&options)?;
            if *enforce {
                resolved.policy.enforce_guardrails(&projection)?;
            }
            Ok(serde_json::json!({
                "source": resolved.source,
                "migration": resolved.migration,
                "dry_run": true,
                "plan": projection,
            }))
        }
        PolicyAction::Apply { dry_run, file } => {
            let policy = match file {
                Some(path) => {
                    let text = std::fs::read_to_string(path)?;
                    policy_engine::Policy::parse(&text)?
                }
                None => policy_engine::resolve_policy(vault_dir)?.policy,
            };
            let report = limnium_cli::policy_apply::apply_policy_direct(
                vault_dir,
                &policy,
                limnium_core::now_ms(),
                *dry_run,
            )?;
            serde_json::to_value(&report)
                .map_err(|e| limnium_core::VaultError::Corrupt(e.to_string()))
        }
        PolicyAction::Reload => {
            let resolved = policy_engine::resolve_policy(vault_dir)?;
            resolved.policy.validate()?;
            let options = policy_plan_options(vault_dir, 3, "0", "0")?;
            let explanation = resolved.policy.explain(&options)?;
            let maintenance = limnium_cli::maintenance::MaintenanceState::load(vault_dir);
            Ok(serde_json::json!({
                "reloaded": true,
                "source": resolved.source,
                "migration": resolved.migration,
                "policy_file": policy_engine::Policy::path(vault_dir).exists(),
                "policy": explanation.policy,
                "sections": explanation.sections,
                "projection": explanation.projection,
                "guardrails": explanation.projection.guardrails,
                "maintenance": limnium_cli::maintenance::status_view(&maintenance),
            }))
        }
        PolicyAction::Run {
            dry_run,
            force,
            confirm_destructive,
            now_ms,
        } => {
            let mut vault = Vault::open(vault_dir)?;
            unlock_vault(&mut vault, identity)?;
            let resolved = policy_engine::resolve_policy(vault_dir)?;
            resolved.policy.validate()?;
            let vault_dir_owned = vault.dir().to_path_buf();
            let mut daemon = limnium_cli::config::DaemonConfig::load(&vault_dir_owned)?;
            let mut state = limnium_cli::maintenance::MaintenanceState::load(&vault_dir_owned);
            let options = limnium_cli::maintenance::MaintenanceOptions {
                dry_run: *dry_run,
                force: *force,
                confirm_destructive: *confirm_destructive,
                now_ms: *now_ms,
            };
            let outcome = limnium_cli::maintenance::run_maintenance(
                &mut vault,
                &vault_dir_owned,
                &resolved.policy,
                &mut daemon,
                &mut state,
                &options,
            );
            if !*dry_run {
                state.save(&vault_dir_owned)?;
            }
            serde_json::to_value(&outcome.report)
                .map_err(|e| limnium_core::VaultError::Corrupt(e.to_string()))
        }
        PolicyAction::Migrate { write } => {
            if policy_engine::Policy::path(vault_dir).exists() {
                return Err(limnium_core::VaultError::Corrupt(format!(
                    "{}: policy already exists; refusing to overwrite",
                    policy_engine::POLICY_FILE
                )));
            }
            let migration = policy_engine::migrate_from_vault(vault_dir)?;
            let written = if *write {
                migration.policy.save(vault_dir)?;
                true
            } else {
                false
            };
            Ok(serde_json::json!({
                "written": written,
                "policy": migration.policy,
                "migration": migration.report,
            }))
        }
    }
}

fn load_anomaly_thresholds(
    vault_dir: &Path,
    override_path: Option<&Path>,
) -> Result<anomaly::AnomalyThresholds, limnium_core::VaultError> {
    if let Some(path) = override_path {
        let text = std::fs::read_to_string(path)?;
        let thresholds: anomaly::AnomalyThresholds = serde_json::from_str(&text)?;
        thresholds.validate()?;
        return Ok(thresholds);
    }
    policy_engine::load_anomaly_thresholds(vault_dir)
}

fn anomalies_cmd(vault_dir: &Path, identity: Option<&Path>, args: &AnomaliesArgs) -> CmdResult {
    let thresholds = load_anomaly_thresholds(vault_dir, args.thresholds.as_deref())?;
    if let Some(dir) = &args.scan {
        let scan = anomaly::scan_restore_target(dir, &thresholds)?;
        return Ok(serde_json::to_value(scan)?);
    }
    let resolved = policy_engine::resolve_policy(vault_dir)?;
    let now = limnium_core::now_ms();
    let mut vault = Vault::open(vault_dir)?;
    unlock_vault(&mut vault, identity)?;
    let report = anomaly::analyze_vault(&mut vault, &thresholds, now)?;
    let pin = if args.no_pin {
        None
    } else {
        Some(anomaly::apply_recommended_holds(
            vault_dir,
            &report,
            args.dry_run,
        )?)
    };
    let worm_audit = worm::audit_vault(
        vault_dir,
        &resolved.policy.worm,
        &resolved.policy.placement.providers,
        now,
    )?;
    let safe_restore = if let Some(dest) = &args.restore_to {
        Some(anomaly::safe_restore(
            &mut vault,
            &report,
            dest,
            args.overwrite,
            &thresholds,
        )?)
    } else {
        None
    };
    vault.checkpoint()?;
    let mut value = serde_json::to_value(&report)?;
    value["source"] = serde_json::to_value(resolved.source)?;
    value["dry_run"] = serde_json::Value::Bool(args.dry_run);
    value["pin"] = match pin {
        Some(pin) => serde_json::to_value(pin)?,
        None => serde_json::Value::Null,
    };
    value["worm"] = serde_json::to_value(&worm_audit)?;
    if let Some(safe_restore) = safe_restore {
        value["safe_restore"] = serde_json::to_value(&safe_restore)?;
    }
    Ok(value)
}

fn hold_merged_seqs(seqs: &[u64], seq_opts: &[u64]) -> Vec<u64> {
    let mut out: Vec<u64> = seqs.iter().chain(seq_opts.iter()).copied().collect();
    out.sort_unstable();
    out.dedup();
    out
}

fn hold_daemon_request(action: Option<&HoldAction>) -> Result<Request, String> {
    match action {
        None | Some(HoldAction::List) => Ok(Request::Holds),
        Some(HoldAction::Add {
            seqs,
            seq_opts,
            dry_run,
        }) => {
            let seqs = hold_merged_seqs(seqs, seq_opts);
            if seqs.is_empty() {
                return Err("hold add requires at least one snapshot sequence number".to_string());
            }
            Ok(Request::HoldsSet {
                add: seqs,
                remove: Vec::new(),
                dry_run: *dry_run,
            })
        }
        Some(HoldAction::Remove {
            seqs,
            seq_opts,
            dry_run,
        }) => {
            let seqs = hold_merged_seqs(seqs, seq_opts);
            if seqs.is_empty() {
                return Err(
                    "hold remove requires at least one snapshot sequence number".to_string()
                );
            }
            Ok(Request::HoldsSet {
                add: Vec::new(),
                remove: seqs,
                dry_run: *dry_run,
            })
        }
        Some(HoldAction::SyncProviders { .. }) => Err(
            "hold sync-providers is a direct-only vault admin operation; run it without --daemon"
                .to_string(),
        ),
    }
}

fn hold_cmd(vault_dir: &Path, identity: Option<&Path>, action: Option<&HoldAction>) -> CmdResult {
    match action {
        None | Some(HoldAction::List) => {
            let holds = anomaly::list_holds(vault_dir)?;
            Ok(serde_json::json!({
                "holds": holds,
                "config_file": vault_dir
                    .join(anomaly::DAEMON_CONFIG_FILE)
                    .to_string_lossy(),
            }))
        }
        Some(HoldAction::Add {
            seqs,
            seq_opts,
            dry_run,
        }) => {
            let seqs = hold_merged_seqs(seqs, seq_opts);
            if seqs.is_empty() {
                return Err(limnium_core::VaultError::Corrupt(
                    "hold add requires at least one snapshot sequence number".to_string(),
                ));
            }
            let report = anomaly::pin_snapshots(vault_dir, &seqs, *dry_run)?;
            let mut value = serde_json::to_value(report)
                .map_err(|e| limnium_core::VaultError::Corrupt(e.to_string()))?;
            if !*dry_run {
                let event = limnium_core::notify::AlertEvent::new(
                    limnium_core::notify::AlertKind::HoldChange,
                    format!(
                        "Legal hold applied to snapshot(s) {}",
                        seqs.iter()
                            .map(u64::to_string)
                            .collect::<Vec<_>>()
                            .join(", ")
                    ),
                )
                .with_detail("action", "add")
                .with_detail("seqs", seqs.clone());
                value["alert"] = raise_cli_alert(vault_dir, &event)?;
            }
            Ok(value)
        }
        Some(HoldAction::Remove {
            seqs,
            seq_opts,
            dry_run,
        }) => {
            let seqs = hold_merged_seqs(seqs, seq_opts);
            if seqs.is_empty() {
                return Err(limnium_core::VaultError::Corrupt(
                    "hold remove requires at least one snapshot sequence number".to_string(),
                ));
            }
            let report = anomaly::unpin_snapshots(vault_dir, &seqs, *dry_run)?;
            let mut value = serde_json::to_value(report)
                .map_err(|e| limnium_core::VaultError::Corrupt(e.to_string()))?;
            if !*dry_run {
                let event = limnium_core::notify::AlertEvent::new(
                    limnium_core::notify::AlertKind::HoldChange,
                    format!(
                        "Legal hold released from snapshot(s) {}",
                        seqs.iter()
                            .map(u64::to_string)
                            .collect::<Vec<_>>()
                            .join(", ")
                    ),
                )
                .with_detail("action", "remove")
                .with_detail("seqs", seqs.clone());
                value["alert"] = raise_cli_alert(vault_dir, &event)?;
            }
            Ok(value)
        }
        Some(HoldAction::SyncProviders { providers, dry_run }) => {
            with_existing_vault(vault_dir, false, identity, |vault| {
                let options = worm::ProviderHoldSyncOptions {
                    providers: providers.clone(),
                    dry_run: *dry_run,
                };
                let report = worm::sync_provider_holds(vault, &options, limnium_core::now_ms())?;
                serde_json::to_value(report)
                    .map_err(|e| limnium_core::VaultError::Corrupt(e.to_string()))
            })
        }
    }
}

fn vault_signing_key_path(vault_dir: &Path) -> Option<PathBuf> {
    if let Ok(text) = std::fs::read_to_string(vault_dir.join("daemon.json")) {
        if let Ok(doc) = serde_json::from_str::<serde_json::Value>(&text) {
            if let Some(path) = doc.get("signing_key").and_then(serde_json::Value::as_str) {
                return Some(PathBuf::from(path));
            }
        }
    }
    policy_engine::Policy::load(vault_dir)
        .ok()
        .flatten()
        .and_then(|policy| policy.encryption.signing_key)
}

fn legacy_cmd(vault_dir: &Path, identity: Option<&Path>, action: &LegacyAction) -> CmdResult {
    use limnium_core::legacy;
    match action {
        LegacyAction::Create {
            out,
            threshold,
            shares,
            bin_dir,
            force,
            label,
        } => {
            ensure_vault_dir(vault_dir)?;
            let report = legacy::create_legacy_kit(
                vault_dir,
                out,
                &legacy::LegacyOptions {
                    threshold: *threshold,
                    shares: *shares,
                    bin_dir: bin_dir.clone(),
                    force: *force,
                    label: label.clone(),
                    identity: identity.map(Path::to_path_buf),
                },
                limnium_core::now_ms(),
            )?;
            to_json(report)
        }
        LegacyAction::Verify { dir } => {
            let verification = legacy::verify_legacy_kit(dir)?;
            to_json(verification)
        }
    }
}

fn resolve_signing_identity(
    vault_dir: &Path,
    signing_key: Option<&PathBuf>,
    sign: bool,
) -> Result<Option<SigningIdentity>, limnium_core::VaultError> {
    if !sign {
        return Ok(None);
    }
    let key_path = signing_key
        .cloned()
        .or_else(|| vault_signing_key_path(vault_dir))
        .ok_or_else(|| {
            limnium_core::VaultError::InvalidInput(
                "no signing identity: pass --signing-key <PEM> or configure signing_key"
                    .to_string(),
            )
        })?;
    Ok(Some(SigningIdentity::load(&key_path)?))
}

#[allow(clippy::too_many_lines)]
fn custody_cmd(vault_dir: &Path, identity: Option<&Path>, action: &CustodyAction) -> CmdResult {
    use limnium_core::custody;
    match action {
        CustodyAction::Report {
            snapshot,
            out,
            markdown,
            case_id,
            note,
            storage_anchor,
            sign,
            signing_key,
        } => {
            ensure_vault_dir(vault_dir)?;
            let signing = resolve_signing_identity(vault_dir, signing_key.as_ref(), *sign)?;
            let now_ms = limnium_core::now_ms();
            let options = custody::CustodyOptions {
                case_id: case_id.clone(),
                note: note.clone(),
                storage_anchor: storage_anchor.clone(),
            };
            with_vault(vault_dir, |vault| -> CmdResult {
                unlock_vault(vault, identity)?;
                let mut report = custody::build_report(vault, *snapshot, &options, now_ms)?;
                if let Some(identity) = &signing {
                    custody::sign_report(vault_dir, &mut report, identity)?;
                }
                write_custody_outputs(&report, out.as_deref(), markdown.as_deref())?;
                to_json(report)
            })
        }
        CustodyAction::Seal {
            snapshot,
            hold,
            anchor_out,
            out,
            markdown,
            case_id,
            note,
            sign,
            signing_key,
        } => {
            ensure_vault_dir(vault_dir)?;
            let signing = resolve_signing_identity(vault_dir, signing_key.as_ref(), *sign)?;
            let now_ms = limnium_core::now_ms();
            with_vault(vault_dir, |vault| -> CmdResult {
                unlock_vault(vault, identity)?;
                if *hold {
                    limnium_core::anomaly::pin_snapshots(vault.dir(), &[*snapshot], false)?;
                }
                let storage_anchor = if let Some(path) = anchor_out {
                    let anchor = limnium_core::disclosure::storage_anchor(
                        vault,
                        Some(*snapshot),
                        None,
                        now_ms / 1_000,
                    )?;
                    let text = serde_json::to_string_pretty(&anchor.proof)
                        .map_err(|error| limnium_core::VaultError::Corrupt(error.to_string()))?;
                    limnium_core::vault::atomic_write(path, text.as_bytes())?;
                    Some(path.clone())
                } else {
                    None
                };
                let options = custody::CustodyOptions {
                    case_id: case_id.clone(),
                    note: note.clone(),
                    storage_anchor,
                };
                let mut report = custody::build_report(vault, *snapshot, &options, now_ms)?;
                if let Some(identity) = &signing {
                    custody::sign_report(vault_dir, &mut report, identity)?;
                }
                write_custody_outputs(&report, out.as_deref(), markdown.as_deref())?;
                to_json(report)
            })
        }
        CustodyAction::Verify { report } => {
            let bytes = std::fs::read(report)?;
            let report = custody::parse_report(&bytes)?;
            let verification = custody::verify_report(vault_dir, &report)?;
            to_json(verification)
        }
        CustodyAction::Proof {
            snapshot,
            path,
            predicate,
            content_hash,
            case_report,
            case_id,
            out,
        } => {
            ensure_vault_dir(vault_dir)?;
            let case_report = case_report
                .as_deref()
                .map(std::fs::read)
                .transpose()?
                .map(|bytes| custody::parse_report(&bytes))
                .transpose()?;
            let binding = if case_report.is_some() || case_id.is_some() {
                Some(custody::CustodyProofBinding {
                    case_id: case_id.clone().or_else(|| {
                        case_report
                            .as_ref()
                            .and_then(|report| report.case_id.clone())
                    }),
                    report_blake3: case_report
                        .as_ref()
                        .and_then(|report| report.report_blake3.clone()),
                    report_seq: case_report.as_ref().map(|report| report.snapshot.seq),
                    report_root: case_report
                        .as_ref()
                        .map(|report| report.snapshot.root.clone()),
                })
            } else {
                None
            };
            with_vault(vault_dir, |vault| -> CmdResult {
                unlock_vault(vault, identity)?;
                let mut value = custody::build_proof(
                    vault,
                    *snapshot,
                    path,
                    predicate,
                    content_hash.as_deref(),
                    binding.as_ref(),
                )?;
                if let Some(out_path) = out {
                    let text = serde_json::to_string_pretty(&value)
                        .map_err(|error| limnium_core::VaultError::Corrupt(error.to_string()))?;
                    limnium_core::vault::atomic_write(out_path, text.as_bytes())?;
                    if let Some(object) = value.as_object_mut() {
                        object.insert(
                            "out".to_string(),
                            serde_json::Value::String(out_path.to_string_lossy().to_string()),
                        );
                    }
                }
                Ok(value)
            })
        }
    }
}

fn write_custody_outputs(
    report: &limnium_core::custody::CustodyReport,
    out: Option<&Path>,
    markdown: Option<&Path>,
) -> Result<(), limnium_core::VaultError> {
    if let Some(path) = out {
        let text = serde_json::to_string_pretty(report)
            .map_err(|error| limnium_core::VaultError::Corrupt(error.to_string()))?;
        limnium_core::vault::atomic_write(path, format!("{text}\n").as_bytes())?;
    }
    if let Some(path) = markdown {
        let text = limnium_core::custody::render_markdown(report);
        limnium_core::vault::atomic_write(path, text.as_bytes())?;
    }
    Ok(())
}

fn worm_cmd(vault_dir: &Path, identity: Option<&Path>, action: &WormAction) -> CmdResult {
    match action {
        WormAction::Verify {
            require_signature,
            signing_key,
        } => {
            let ledger = worm::WormLedger::load(vault_dir)?;
            let key_path = signing_key
                .clone()
                .or_else(|| vault_signing_key_path(vault_dir));
            let trusted_signer = match key_path {
                Some(path) => {
                    let identity = SigningIdentity::load(&path)?;
                    Some(identity.public_key_hex())
                }
                None => None,
            };
            let options = worm::ChainVerifyOptions {
                trusted_signer: trusted_signer.clone(),
                require_signature: *require_signature,
            };
            let verification = ledger.verify_chain_with(&options);
            let mut value = serde_json::to_value(&verification)
                .map_err(|e| limnium_core::VaultError::Corrupt(e.to_string()))?;
            value["ok"] = serde_json::Value::Bool(verification.valid);
            value["trusted_signer"] = serde_json::to_value(&trusted_signer)
                .map_err(|e| limnium_core::VaultError::Corrupt(e.to_string()))?;
            Ok(value)
        }
        WormAction::Audit => {
            let resolved = policy_engine::resolve_policy(vault_dir)?;
            let now = limnium_core::now_ms();
            let report = worm::audit_vault(
                vault_dir,
                &resolved.policy.worm,
                &resolved.policy.placement.providers,
                now,
            )?;
            let mut value = serde_json::to_value(&report)
                .map_err(|e| limnium_core::VaultError::Corrupt(e.to_string()))?;
            value["source"] = serde_json::to_value(resolved.source)
                .map_err(|e| limnium_core::VaultError::Corrupt(e.to_string()))?;
            Ok(value)
        }
        WormAction::SyncManifests { providers, dry_run } => {
            with_existing_vault(vault_dir, false, identity, |vault| {
                let options = worm::ManifestSyncOptions {
                    providers: providers.clone(),
                    dry_run: *dry_run,
                };
                let report = worm::sync_manifests(vault, &options, limnium_core::now_ms())?;
                serde_json::to_value(report)
                    .map_err(|e| limnium_core::VaultError::Corrupt(e.to_string()))
            })
        }
    }
}

#[allow(clippy::too_many_lines)]
fn compliance_cmd(vault_dir: &Path, action: &ComplianceAction) -> CmdResult {
    match action {
        ComplianceAction::Report {
            period,
            out,
            markdown,
            pdf,
            sign,
            signing_key,
        } => {
            ensure_vault_dir(vault_dir)?;
            let period_days = limnium_cli::compliance::parse_period_days(period)
                .map_err(limnium_core::VaultError::InvalidInput)?;
            let mut report = limnium_cli::compliance::build_report(
                vault_dir,
                &limnium_cli::compliance::ReportOptions {
                    period_days,
                    now_ms: limnium_core::now_ms(),
                },
            )?;
            if *sign {
                let key_path = signing_key
                    .clone()
                    .or_else(|| vault_signing_key_path(vault_dir))
                    .ok_or_else(|| {
                        limnium_core::VaultError::InvalidInput(
                            "no signing identity: pass --signing-key <PEM> or configure signing_key"
                                .to_string(),
                        )
                    })?;
                let identity = SigningIdentity::load(&key_path)?;
                limnium_cli::compliance::sign_report(vault_dir, &mut report, &identity)?;
            }
            let out_path = out
                .clone()
                .unwrap_or_else(|| vault_dir.join(limnium_cli::compliance::COMPLIANCE_REPORT_FILE));
            let text = serde_json::to_string_pretty(&report)
                .map_err(|e| limnium_core::VaultError::Corrupt(e.to_string()))?;
            limnium_core::vault::atomic_write(&out_path, text.as_bytes())?;
            if let Some(path) = markdown {
                limnium_core::vault::atomic_write(
                    path,
                    limnium_cli::compliance::render_markdown(&report).as_bytes(),
                )?;
            }
            if let Some(path) = pdf {
                #[cfg(feature = "pdf")]
                limnium_core::vault::atomic_write(
                    path,
                    &limnium_cli::compliance::render_pdf(&report),
                )?;
                #[cfg(not(feature = "pdf"))]
                {
                    let _ = path;
                    return Err(limnium_core::VaultError::InvalidInput(
                        "--pdf requires a build with the `pdf` feature".to_string(),
                    ));
                }
            }
            let mut value = serde_json::to_value(&report)?;
            value["out"] = serde_json::Value::String(out_path.to_string_lossy().to_string());
            if let Some(path) = markdown {
                value["markdown"] = serde_json::Value::String(path.to_string_lossy().to_string());
            }
            if let Some(path) = pdf {
                value["pdf"] = serde_json::Value::String(path.to_string_lossy().to_string());
            }
            Ok(value)
        }
        ComplianceAction::Verify { report } => {
            ensure_vault_dir(vault_dir)?;
            let bytes = std::fs::read(report)?;
            let parsed: limnium_cli::compliance::ComplianceReport = serde_json::from_slice(&bytes)
                .map_err(|e| {
                    limnium_core::VaultError::Corrupt(format!("compliance report: {e}"))
                })?;
            let verification = limnium_cli::compliance::verify_report(vault_dir, &parsed)?;
            let mut value = serde_json::to_value(verification)?;
            value["report"] = serde_json::Value::String(report.to_string_lossy().to_string());
            Ok(value)
        }
        ComplianceAction::Pack {
            framework,
            period,
            out,
            markdown,
            pdf,
            sign,
            signing_key,
            at,
        } => {
            ensure_vault_dir(vault_dir)?;
            let period_days = limnium_cli::compliance::parse_period_days(period)
                .map_err(limnium_core::VaultError::InvalidInput)?;
            let now_ms = at.unwrap_or_else(limnium_core::now_ms);
            let mut pack = limnium_cli::compliance_pack::build_pack(
                vault_dir,
                framework,
                &limnium_cli::compliance_pack::PackOptions {
                    period_days,
                    now_ms,
                },
            )?;
            if *sign {
                let key_path = signing_key
                    .clone()
                    .or_else(|| vault_signing_key_path(vault_dir))
                    .ok_or_else(|| {
                        limnium_core::VaultError::InvalidInput(
                            "no signing identity: pass --signing-key <PEM> or configure signing_key"
                                .to_string(),
                        )
                    })?;
                let identity = SigningIdentity::load(&key_path)?;
                limnium_cli::compliance_pack::sign_pack(vault_dir, &mut pack, &identity)?;
            }
            let framework_id = pack.framework.id.clone();
            let out_path = out.clone().unwrap_or_else(|| {
                vault_dir.join(format!(
                    "{}{}.json",
                    limnium_cli::compliance_pack::COMPLIANCE_PACK_FILE_PREFIX,
                    framework_id
                ))
            });
            let text = serde_json::to_string_pretty(&pack)
                .map_err(|e| limnium_core::VaultError::Corrupt(e.to_string()))?;
            limnium_core::vault::atomic_write(&out_path, format!("{text}\n").as_bytes())?;
            if let Some(path) = markdown {
                limnium_core::vault::atomic_write(
                    path,
                    limnium_cli::compliance_pack::render_pack_markdown(&pack).as_bytes(),
                )?;
            }
            if let Some(path) = pdf {
                #[cfg(feature = "pdf")]
                limnium_core::vault::atomic_write(
                    path,
                    &limnium_cli::compliance_pack::render_pack_pdf(&pack),
                )?;
                #[cfg(not(feature = "pdf"))]
                {
                    let _ = path;
                    return Err(limnium_core::VaultError::InvalidInput(
                        "--pdf requires a build with the `pdf` feature".to_string(),
                    ));
                }
            }
            let mut value = serde_json::to_value(&pack)?;
            value["out"] = serde_json::Value::String(out_path.to_string_lossy().to_string());
            if let Some(path) = markdown {
                value["markdown"] = serde_json::Value::String(path.to_string_lossy().to_string());
            }
            if let Some(path) = pdf {
                value["pdf"] = serde_json::Value::String(path.to_string_lossy().to_string());
            }
            Ok(value)
        }
        ComplianceAction::VerifyPack { bundle } => {
            let bytes = std::fs::read(bundle)?;
            let parsed: limnium_cli::compliance_pack::CompliancePack =
                serde_json::from_slice(&bytes).map_err(|e| {
                    limnium_core::VaultError::Corrupt(format!("compliance pack: {e}"))
                })?;
            let live = if vault_dir.join("catalog.json").is_file() {
                Some(vault_dir)
            } else {
                None
            };
            let verification = limnium_cli::compliance_pack::verify_pack(live, &parsed)?;
            let mut value = serde_json::to_value(verification)?;
            value["bundle"] = serde_json::Value::String(bundle.to_string_lossy().to_string());
            Ok(value)
        }
    }
}

fn dsr_query(
    args: &DsrQueryArgs,
) -> Result<limnium_core::search::SearchQuery, limnium_core::VaultError> {
    let min_size = args
        .min_size
        .as_deref()
        .map(|text| parse_search_size("--min-size", text))
        .transpose()?;
    let max_size = args
        .max_size
        .as_deref()
        .map(|text| parse_search_size("--max-size", text))
        .transpose()?;
    let since_ms = args
        .since
        .as_deref()
        .map(|text| limnium_core::search::parse_time_ms(text, false))
        .transpose()?;
    let until_ms = args
        .until
        .as_deref()
        .map(|text| limnium_core::search::parse_time_ms(text, true))
        .transpose()?;
    let content_max_file_bytes = args
        .content_max_file_bytes
        .as_deref()
        .map(|text| parse_search_size("--content-max-file-bytes", text))
        .transpose()?;
    let content_budget_bytes = args
        .content_budget
        .as_deref()
        .map(|text| parse_search_size("--content-budget", text))
        .transpose()?;
    Ok(limnium_core::search::SearchQuery {
        query: args.query.clone(),
        source: args.source.clone(),
        tag: args.tag.clone(),
        seq_from: args.from,
        seq_to: args.to,
        since_ms,
        until_ms,
        min_size,
        max_size,
        kind: args.kind.map(|kind| match kind {
            KindArg::File => limnium_core::search::SearchKind::File,
            KindArg::Dir => limnium_core::search::SearchKind::Dir,
        }),
        extension: args.extension.clone(),
        path: args.path.clone(),
        metadata: false,
        content: args.content,
        semantic: false,
        semantic_threshold: None,
        include_secrets: args.include_secrets,
        classification: Vec::new(),
        exclude: args.exclude.clone(),
        limit: args.limit,
        content_max_file_bytes,
        content_budget_bytes,
    })
}

fn dsr_cmd(vault_dir: &Path, identity: Option<&Path>, action: &DsrAction) -> CmdResult {
    match action {
        DsrAction::Search { query } => {
            let query = dsr_query(query)?;
            with_vault(vault_dir, |vault| -> CmdResult {
                unlock_vault(vault, identity)?;
                let report = limnium_core::dsr::dsr_search(vault, &query, limnium_core::now_ms())?;
                serde_json::to_value(&report)
                    .map_err(|e| limnium_core::VaultError::Corrupt(e.to_string()))
            })
        }
        DsrAction::Export {
            query,
            dest,
            metadata_only,
            dry_run,
        } => {
            let query = dsr_query(query)?;
            with_vault(vault_dir, |vault| -> CmdResult {
                unlock_vault(vault, identity)?;
                let report = limnium_core::dsr::dsr_export(
                    vault,
                    &query,
                    dest,
                    *metadata_only,
                    *dry_run,
                    limnium_core::now_ms(),
                )?;
                serde_json::to_value(&report)
                    .map_err(|e| limnium_core::VaultError::Corrupt(e.to_string()))
            })
        }
        DsrAction::Delete {
            query,
            confirm,
            override_legal_hold,
            justification,
        } => {
            let query = dsr_query(query)?;
            with_vault(vault_dir, |vault| -> CmdResult {
                unlock_vault(vault, identity)?;
                let report = limnium_core::dsr::dsr_delete(
                    vault,
                    &query,
                    confirm.as_deref(),
                    *override_legal_hold,
                    justification.as_deref(),
                    limnium_core::now_ms(),
                )?;
                serde_json::to_value(&report)
                    .map_err(|e| limnium_core::VaultError::Corrupt(e.to_string()))
            })
        }
        DsrAction::Verify => {
            ensure_vault_dir(vault_dir)?;
            let verification = limnium_core::dsr::verify_dsr_ledger(vault_dir)?;
            let summary = limnium_core::dsr::dsr_ledger_summary(vault_dir)?;
            Ok(serde_json::json!({
                "verification": verification,
                "summary": summary,
            }))
        }
    }
}

fn residency_cmd(vault_dir: &Path, action: &ResidencyAction) -> CmdResult {
    use limnium_core::residency::{
        self, Direction, ResidencyEnforcer, ResidencyPolicy, ResidencyRequest,
    };
    match action {
        ResidencyAction::Apply { policy } => {
            ensure_vault_dir(vault_dir)?;
            let text = std::fs::read_to_string(policy)?;
            let parsed = ResidencyPolicy::parse(&text)?;
            parsed.save(vault_dir)?;
            let digest = parsed.digest()?;
            Ok(serde_json::json!({
                "applied": true,
                "path": vault_dir.join(residency::RESIDENCY_POLICY_FILE).to_string_lossy(),
                "digest": digest,
                "policy": parsed,
            }))
        }
        ResidencyAction::Show => {
            ensure_vault_dir(vault_dir)?;
            let policy = ResidencyPolicy::load(vault_dir)?;
            let digest = policy.as_ref().map(ResidencyPolicy::digest).transpose()?;
            Ok(serde_json::json!({
                "present": policy.is_some(),
                "digest": digest,
                "policy": policy,
            }))
        }
        ResidencyAction::Check {
            provider,
            direction,
            source,
            bytes,
            dry_run,
            strict,
        } => {
            ensure_vault_dir(vault_dir)?;
            let direction = Direction::parse(direction).ok_or_else(|| {
                limnium_core::VaultError::InvalidInput(format!(
                    "unknown residency direction `{direction}` (use read or write)"
                ))
            })?;
            let policy = ResidencyPolicy::load(vault_dir)?.ok_or_else(|| {
                limnium_core::VaultError::InvalidInput(
                    "no residency policy configured (`limnium residency apply <policy.json>`)"
                        .to_string(),
                )
            })?;
            let request =
                ResidencyRequest::new(provider.clone(), direction, source.as_deref(), *bytes);
            let now = limnium_core::now_ms();
            let decision = if *dry_run {
                residency::evaluate_operation(vault_dir, &policy, &request, now)?
            } else {
                ResidencyEnforcer::new(vault_dir, policy).enforce(&request, now)?
            };
            if *strict && !decision.allowed {
                return Err(limnium_core::VaultError::PolicyRefused(format!(
                    "residency policy refused {} on provider `{provider}`: {}",
                    direction.as_str(),
                    decision.reason
                )));
            }
            Ok(serde_json::json!({
                "dry_run": dry_run,
                "recorded": !dry_run,
                "decision": decision,
            }))
        }
        ResidencyAction::Report { out, markdown } => {
            ensure_vault_dir(vault_dir)?;
            let report = residency::residency_report(vault_dir, limnium_core::now_ms())?;
            let mut value = serde_json::to_value(&report)?;
            if let Some(path) = out {
                let text = serde_json::to_string_pretty(&report)
                    .map_err(|e| limnium_core::VaultError::Corrupt(e.to_string()))?;
                limnium_core::vault::atomic_write(path, format!("{text}\n").as_bytes())?;
                value["out"] = serde_json::Value::String(path.to_string_lossy().to_string());
            }
            if let Some(path) = markdown {
                limnium_core::vault::atomic_write(path, report.render_markdown().as_bytes())?;
                value["markdown"] = serde_json::Value::String(path.to_string_lossy().to_string());
            }
            Ok(value)
        }
        ResidencyAction::Verify => {
            ensure_vault_dir(vault_dir)?;
            let verification = residency::verify_egress_ledger(vault_dir)?;
            Ok(serde_json::json!({
                "policy_present": ResidencyPolicy::load(vault_dir)?.is_some(),
                "ledger": verification,
            }))
        }
    }
}

fn print_compliance_pack(value: &serde_json::Value) {
    println!(
        "compliance pack: {} · {} control(s) · overall {} · signed {}",
        value["framework"]["id"].as_str().unwrap_or("?"),
        value["summary"]["total"].as_u64().unwrap_or(0),
        value["summary"]["overall"]
            .as_str()
            .unwrap_or("?")
            .to_uppercase(),
        if value["signature"].is_string() {
            "yes"
        } else {
            "no"
        },
    );
    println!(
        "  controls: {} pass · {} warn · {} fail · {} gap · {} attestation",
        value["summary"]["pass"],
        value["summary"]["warn"],
        value["summary"]["fail"],
        value["summary"]["gap"],
        value["summary"]["attestation"],
    );
    println!("  written to {}", value["out"].as_str().unwrap_or("?"));
    for gap in value["gaps"].as_array().into_iter().flatten() {
        println!("  gap: {}", gap.as_str().unwrap_or("?"));
    }
}

fn print_compliance_verify_pack(value: &serde_json::Value) {
    println!(
        "compliance verify-pack: {} · {} · signature_valid={} · digest_valid={} · signer {}",
        if value["ok"].as_bool().unwrap_or(false) {
            "ok"
        } else {
            "FAILED"
        },
        if value["offline"].as_bool().unwrap_or(false) {
            "offline"
        } else {
            "live vault"
        },
        value["signature_valid"],
        value["digest_valid"],
        value["signer"].as_str().unwrap_or("none"),
    );
    for entry in value["drift"].as_array().into_iter().flatten() {
        println!("  drift: {}", entry.as_str().unwrap_or("?"));
    }
    for error in value["errors"].as_array().into_iter().flatten() {
        println!("  ! {}", error.as_str().unwrap_or("?"));
    }
}

fn print_residency(value: &serde_json::Value) {
    if let Some(present) = value.get("present").and_then(serde_json::Value::as_bool) {
        println!(
            "residency policy: {} · digest {}",
            if present { "configured" } else { "absent" },
            value["digest"].as_str().unwrap_or("none")
        );
        return;
    }
    if let Some(decision) = value.get("decision") {
        println!(
            "residency check: {} · {} on {} · {} byte(s) — {}",
            if decision["allowed"].as_bool().unwrap_or(false) {
                "ALLOWED"
            } else {
                "REFUSED"
            },
            decision["direction"].as_str().unwrap_or("?"),
            decision["provider"].as_str().unwrap_or("?"),
            decision["bytes"],
            decision["reason"].as_str().unwrap_or("")
        );
        return;
    }
    if let Some(ledger) = value.get("ledger") {
        if ledger.get("entries").is_some() && value.get("policy").is_none() {
            println!(
                "residency ledger: {} · {} entries · chain valid={}",
                if ledger["valid"].as_bool().unwrap_or(false) {
                    "ok"
                } else {
                    "FAILED"
                },
                ledger["entries"],
                ledger["valid"]
            );
            for error in ledger["errors"].as_array().into_iter().flatten() {
                println!("  ! {}", error.as_str().unwrap_or("?"));
            }
            return;
        }
    }
    println!(
        "residency: policy {} · {} ledger entries ({} allowed, {} denied), chain valid={}",
        if value["policy_present"].as_bool().unwrap_or(false) {
            "configured"
        } else {
            "absent"
        },
        value["ledger"]["entries"].as_u64().unwrap_or(0),
        value["ledger"]["allowed"].as_u64().unwrap_or(0),
        value["ledger"]["denied"].as_u64().unwrap_or(0),
        value["ledger"]["valid"]
    );
    if value["applied"].as_bool() == Some(true) {
        println!(
            "  applied; digest {}",
            value["digest"].as_str().unwrap_or("?")
        );
    }
    for denial in value["denials"].as_array().into_iter().flatten() {
        println!(
            "  denied: {} on {} — {}",
            denial["direction"].as_str().unwrap_or("?"),
            denial["provider"].as_str().unwrap_or("?"),
            denial["reason"].as_str().unwrap_or("?")
        );
    }
}

fn print_dsr_search(value: &serde_json::Value) {
    let report = &value["report"];
    println!(
        "dsr search: {} hit(s) ({} returned, {} snapshot(s) scanned) · audit {}",
        report["total_hits"],
        report["returned"],
        report["snapshots_scanned"],
        value["audit"]["hash"].as_str().unwrap_or("?")
    );
}

fn print_dsr_export(value: &serde_json::Value) {
    println!(
        "dsr export: {} · {} file(s) exported ({} planned), {} byte(s){} · {}",
        if value["dry_run"].as_bool().unwrap_or(false) {
            "plan"
        } else {
            "done"
        },
        value["files_exported"],
        value["files_planned"],
        value["bytes_exported"],
        if value["metadata_only"].as_bool().unwrap_or(false) {
            " (metadata only)"
        } else {
            ""
        },
        value["destination"].as_str().unwrap_or("?")
    );
    for warning in value["warnings"].as_array().into_iter().flatten() {
        println!("  ! {}", warning.as_str().unwrap_or("?"));
    }
}

fn print_dsr_delete(value: &serde_json::Value) {
    let plan = &value["plan"];
    let status = if value["executed"].as_bool().unwrap_or(false) {
        "EXECUTED"
    } else if value["refused"].as_bool().unwrap_or(false) {
        "REFUSED"
    } else {
        "PLAN"
    };
    println!(
        "dsr delete: {} · plan {} · {} hit(s) · {} drop(s) · {}",
        status,
        plan["plan_id"].as_str().unwrap_or("?"),
        plan["total_hits"],
        plan["drops"].as_array().map_or(0, Vec::len),
        if value["override_used"].as_bool().unwrap_or(false) {
            "override used"
        } else {
            "no override"
        }
    );
    if let Some(reason) = value["refused_reason"].as_str() {
        println!("  refused: {reason}");
    }
    for line in value["decision_report"].as_array().into_iter().flatten() {
        println!("  {}", line.as_str().unwrap_or("?"));
    }
    for warning in value["warnings"].as_array().into_iter().flatten() {
        println!("  ! {}", warning.as_str().unwrap_or("?"));
    }
}

fn print_dsr_verify(value: &serde_json::Value) {
    let verification = &value["verification"];
    println!(
        "dsr ledger: {} · {} entries · chain valid={}",
        if verification["valid"].as_bool().unwrap_or(false) {
            "ok"
        } else {
            "FAILED"
        },
        verification["entries"],
        verification["valid"]
    );
    for error in verification["errors"].as_array().into_iter().flatten() {
        println!("  ! {}", error.as_str().unwrap_or("?"));
    }
}

fn print_compliance_report(value: &serde_json::Value) {
    println!(
        "compliance report: {} · {} check(s) · period {} day(s) · signed {}",
        value["overall"].as_str().unwrap_or("?").to_uppercase(),
        value["checks"].as_array().map_or(0, Vec::len),
        value["period_days"],
        if value["signature"].is_string() {
            "yes"
        } else {
            "no"
        },
    );
    println!("  written to {}", value["out"].as_str().unwrap_or("?"));
    for check in value["checks"].as_array().into_iter().flatten() {
        println!(
            "  {}  {} — {}",
            check["status"].as_str().unwrap_or("?").to_uppercase(),
            check["id"].as_str().unwrap_or("?"),
            check["detail"].as_str().unwrap_or("")
        );
    }
}

fn print_compliance_verify(value: &serde_json::Value) {
    println!(
        "compliance verify: {} · signature_valid={} · signer {} · report {} · now {}",
        if value["ok"].as_bool().unwrap_or(false) {
            "ok"
        } else {
            "FAILED"
        },
        value["signature_valid"],
        value["signer"].as_str().unwrap_or("none"),
        value["report_overall"].as_str().unwrap_or("?"),
        value["current_overall"].as_str().unwrap_or("?"),
    );
    let drift = value["drift"].as_array().map_or(0, Vec::len);
    if drift == 0 {
        println!("  no drift since the report");
    }
    for entry in value["drift"].as_array().into_iter().flatten() {
        println!("  drift: {}", entry.as_str().unwrap_or("?"));
    }
    for error in value["errors"].as_array().into_iter().flatten() {
        println!("  ! {}", error.as_str().unwrap_or("?"));
    }
}

#[allow(clippy::too_many_lines)]
fn anchor_cmd(vault_dir: &Path, action: &AnchorAction, identity: Option<&Path>) -> CmdResult {
    ensure_vault_dir(vault_dir)?;
    let metadata_key = metadata_key_for_identity(vault_dir, identity)?;
    match action {
        AnchorAction::Show => {
            let anchor = limnium_core::load_catalog_anchor(vault_dir)?.ok_or_else(|| {
                limnium_core::VaultError::Corrupt(
                    "no catalog anchor found; run `limnium anchor sign`".to_string(),
                )
            })?;
            to_json(anchor)
        }
        AnchorAction::Sign { signing_key, out } => {
            let key_path = signing_key
                .clone()
                .or_else(|| vault_signing_key_path(vault_dir))
                .ok_or_else(|| {
                    limnium_core::VaultError::InvalidInput(
                        "no signing identity: pass --signing-key <PEM> or configure signing_key"
                            .to_string(),
                    )
                })?;
            let identity = SigningIdentity::load(&key_path)?;
            let anchor = limnium_core::sign_catalog_anchor_with_key(
                vault_dir,
                &identity,
                limnium_core::now_ms(),
                metadata_key.as_ref(),
            )?;
            if let Some(out_path) = out {
                let text = serde_json::to_string_pretty(&anchor)
                    .map_err(|e| limnium_core::VaultError::Corrupt(e.to_string()))?;
                limnium_core::vault::atomic_write(out_path, text.as_bytes())?;
            }
            let mut value = to_json(anchor)?;
            if let Some(out_path) = out {
                value["out"] = serde_json::Value::String(out_path.to_string_lossy().to_string());
            }
            Ok(value)
        }
        AnchorAction::Verify {
            file,
            witness,
            witness_key,
        } => {
            let (anchor, source) = if let Some(path) = file {
                let bytes = std::fs::read(path)?;
                let anchor = limnium_core::parse_catalog_anchor(&bytes)?;
                (anchor, path.to_string_lossy().to_string())
            } else {
                let anchor = limnium_core::load_catalog_anchor(vault_dir)?.ok_or_else(|| {
                    limnium_core::VaultError::Corrupt(
                        "no catalog anchor found; run `limnium anchor sign`".to_string(),
                    )
                })?;
                (
                    anchor,
                    vault_dir
                        .join(limnium_core::CATALOG_ANCHOR_FILE)
                        .to_string_lossy()
                        .to_string(),
                )
            };
            let verification = limnium_core::verify_catalog_anchor_with_key(
                vault_dir,
                &anchor,
                metadata_key.as_ref(),
            )?;
            let mut value = to_json(&verification)?;
            value["source"] = serde_json::Value::String(source.clone());
            if !verification.ok {
                // A tampered, rolled-back, or modified catalog head is a real
                // event: record it and fan it out to the webhooks (#211).
                let event = limnium_core::notify::AlertEvent::new(
                    limnium_core::notify::AlertKind::AnchorRollback,
                    format!(
                        "Catalog anchor verification failed (status {:?}): {}",
                        verification.status,
                        verification.errors.join("; ")
                    ),
                )
                .with_detail("source", source.clone())
                .with_detail("anchor_status", format!("{:?}", verification.status))
                .with_detail("catalog_digest", verification.catalog_digest.clone())
                .with_detail("anchor_digest", verification.anchor_digest.clone());
                value["alert"] = raise_cli_alert(vault_dir, &event)?;
            }
            if let Some(witness) = witness {
                let local_ok = verification.ok;
                let source = limnium_core::witness::open_witness(witness)?;
                let report = limnium_core::witness::verify_witness(
                    vault_dir,
                    source.as_ref(),
                    Some(&anchor),
                    witness_key.as_deref(),
                )?;
                if let Some(object) = value.as_object_mut() {
                    object.insert("local_ok".to_string(), serde_json::Value::Bool(local_ok));
                    object.insert(
                        "ok".to_string(),
                        serde_json::Value::Bool(local_ok && report.ok),
                    );
                    object.insert("witness".to_string(), to_json(&report)?);
                }
            }
            Ok(value)
        }
        AnchorAction::Witness { url, dir } => {
            let report = match (url, dir) {
                (Some(url), None) => limnium_core::witness::submit_to_url(vault_dir, url)?,
                (None, Some(dir)) => {
                    limnium_core::witness::submit_to_dir(vault_dir, dir, limnium_core::now_ms())?
                }
                _ => {
                    return Err(limnium_core::VaultError::InvalidInput(
                        "`limnium anchor witness` requires exactly one of --url <URL> or --dir <DIR>"
                            .to_string(),
                    ));
                }
            };
            to_json(report)
        }
    }
}

fn prove_cmd(
    vault_dir: &Path,
    seq: u64,
    path: &str,
    predicates: &[String],
    content_hash: Option<&str>,
    out: Option<&Path>,
) -> CmdResult {
    ensure_vault_dir(vault_dir)?;
    with_vault(vault_dir, |vault| -> CmdResult {
        let report =
            limnium_core::disclosure::prove_snapshot(vault, seq, path, predicates, content_hash)?;
        if let Some(out_path) = out {
            let text = serde_json::to_string_pretty(&report.document)
                .map_err(|e| limnium_core::VaultError::Corrupt(e.to_string()))?;
            limnium_core::vault::atomic_write(out_path, text.as_bytes())?;
        }
        let mut value = to_json(report)?;
        if let Some(out_path) = out {
            value["out"] = serde_json::Value::String(out_path.to_string_lossy().to_string());
        }
        Ok(value)
    })
}

fn prove_verify_cmd(vault_dir: &Path, file: &Path, root: Option<&str>) -> CmdResult {
    ensure_vault_dir(vault_dir)?;
    let bytes = std::fs::read(file)?;
    let verification = limnium_core::disclosure::verify_proof_document(&bytes, root)?;
    to_json(verification)
}

fn storage_anchor_cmd(
    vault_dir: &Path,
    seq: Option<u64>,
    calendar: Option<&str>,
    out: Option<&Path>,
    ots_out: Option<&Path>,
) -> CmdResult {
    ensure_vault_dir(vault_dir)?;
    with_vault(vault_dir, |vault| -> CmdResult {
        let report = limnium_core::disclosure::storage_anchor(
            vault,
            seq,
            calendar,
            limnium_core::now_ms() / 1_000,
        )?;
        if let Some(out_path) = out {
            let text = serde_json::to_string_pretty(&report.proof)
                .map_err(|e| limnium_core::VaultError::Corrupt(e.to_string()))?;
            limnium_core::vault::atomic_write(out_path, text.as_bytes())?;
        }
        if let Some(ots_path) = ots_out {
            let bytes = limnium_core::disclosure::storage_anchor_ots(&report)?;
            limnium_core::vault::atomic_write(ots_path, &bytes)?;
        }
        let mut value = to_json(&report)?;
        if let Some(out_path) = out {
            value["out"] = serde_json::Value::String(out_path.to_string_lossy().to_string());
        }
        if let Some(ots_path) = ots_out {
            value["ots_out"] = serde_json::Value::String(ots_path.to_string_lossy().to_string());
        }
        Ok(value)
    })
}

fn storage_anchor_verify_cmd(
    file: &Path,
    root: Option<&str>,
    header: Option<&str>,
    header_file: Option<&Path>,
) -> CmdResult {
    let proof = limnium_core::disclosure::load_storage_anchor(file)?;
    let header_bytes = match header_file {
        Some(path) => Some(std::fs::read(path)?),
        None => None,
    };
    let verification = limnium_core::disclosure::verify_storage_anchor(
        &proof,
        root,
        header_bytes.as_deref(),
        header,
    )?;
    to_json(verification)
}

fn read_cli_input(path: &Path) -> Result<Vec<u8>, limnium_core::VaultError> {
    if path == Path::new("-") {
        let mut bytes = Vec::new();
        std::io::stdin().read_to_end(&mut bytes)?;
        Ok(bytes)
    } else {
        Ok(std::fs::read(path)?)
    }
}

fn por_cmd(vault_dir: &Path, action: &PorAction, identity: Option<&Path>) -> CmdResult {
    ensure_vault_dir(vault_dir)?;
    match action {
        PorAction::Challenge {
            drops,
            seq,
            sample,
            frames,
            seed,
            out,
        } => {
            let parsed = drops
                .iter()
                .map(|text| limnium_core::parse_drop_id(text))
                .collect::<Result<Vec<_>, _>>()?;
            let seed = match seed {
                Some(text) => limnium_core::parse_seed(text)?,
                None => limnium_core::random_por_seed()?,
            };
            let mut vault = Vault::open(vault_dir)?;
            unlock_vault(&mut vault, identity)?;
            let explicit = if drops.is_empty() {
                None
            } else {
                Some(parsed.as_slice())
            };
            let outcome = limnium_core::por_challenge(
                &vault,
                *seq,
                explicit,
                sample.map(|count| (limnium_core::por_protocol::sampling_seed(&seed), count)),
                &seed,
                *frames,
            )?;
            if let Some(path) = out {
                let text = limnium_core::por_protocol::challenge_json(&outcome.challenge)?;
                limnium_core::vault::atomic_write(path, text.as_bytes())?;
            }
            to_json(outcome.challenge)
        }
        PorAction::Respond { challenge, out } => {
            let bytes = read_cli_input(challenge)?;
            let challenge = limnium_core::por_protocol::parse_challenge_json(&bytes)?;
            let mut vault = Vault::open(vault_dir)?;
            unlock_vault(&mut vault, identity)?;
            let response = limnium_core::por_respond(&vault, &challenge)?;
            if let Some(path) = out {
                let text = limnium_core::por_protocol::response_json(&response)?;
                limnium_core::vault::atomic_write(path, text.as_bytes())?;
            }
            to_json(response)
        }
        PorAction::Verify {
            challenge,
            response,
        } => {
            let challenge_bytes = read_cli_input(challenge)?;
            let response_bytes = read_cli_input(response)?;
            let challenge = limnium_core::por_protocol::parse_challenge_json(&challenge_bytes)?;
            let response = limnium_core::por_protocol::parse_response_json(&response_bytes)?;
            let mut vault = Vault::open(vault_dir)?;
            unlock_vault(&mut vault, identity)?;
            let report = limnium_core::por_verify(&vault, &challenge, &response)?;
            to_json(report)
        }
    }
}

fn erase_cmd(
    vault_dir: &Path,
    drops: &[String],
    dry_run: bool,
    confirm: Option<&str>,
    identity: Option<&Path>,
) -> CmdResult {
    if dry_run && confirm.is_some() {
        return Err(limnium_core::VaultError::InvalidInput(
            "erase: --dry-run and --confirm are mutually exclusive".to_string(),
        ));
    }
    ensure_vault_dir(vault_dir)?;
    let parsed = drops
        .iter()
        .map(|text| limnium_core::parse_drop_id(text))
        .collect::<Result<Vec<_>, _>>()?;
    let mut vault = Vault::open(vault_dir)?;
    unlock_vault(&mut vault, identity)?;
    let now = limnium_core::now_ms();
    if let Some(token) = confirm {
        let report = limnium_core::erase_confirmed(&vault, &parsed, token, now)?;
        to_json(report)
    } else {
        let plan = limnium_core::plan_erase(&vault, &parsed, now)?;
        to_json(plan)
    }
}

fn verify_erasure_cmd(vault_dir: &Path) -> CmdResult {
    ensure_vault_dir(vault_dir)?;
    to_json(limnium_core::verify_erasure(vault_dir)?)
}

fn parse_verify_mode(
    text: &str,
    sample: usize,
) -> Result<limnium_core::VerifyMode, limnium_core::VaultError> {
    limnium_core::VerifyMode::parse(text, sample).ok_or_else(|| {
        limnium_core::VaultError::InvalidInput(format!(
            "invalid --verify mode `{text}` (expected sample, full, or none)"
        ))
    })
}

fn device_cmd(vault_dir: &Path, identity: Option<&Path>, action: &DeviceAction) -> CmdResult {
    match action {
        DeviceAction::Inspect { backup_dir } => {
            let info = limnium_core::mobile_backup::inspect_ios_backup(backup_dir)?;
            to_json(info)
        }
        DeviceAction::Import {
            backup_dir,
            tag,
            verify,
            sample,
            seed,
            scratch_dir,
        } => {
            let verify = parse_verify_mode(verify, *sample)?;
            let opts = limnium_core::mobile_backup::IosImportOptions {
                tag: tag.clone(),
                verify,
                seed: *seed,
                scratch_parent: scratch_dir.clone(),
                ..limnium_core::mobile_backup::IosImportOptions::default()
            };
            with_existing_vault(vault_dir, false, identity, |vault| {
                let report =
                    limnium_core::mobile_backup::import_ios_backup(vault, backup_dir, &opts)?;
                serde_json::to_value(&report)
                    .map_err(|e| limnium_core::VaultError::Corrupt(e.to_string()))
            })
        }
        DeviceAction::Verify {
            seq,
            sample,
            full,
            seed,
            scratch_dir,
        } => with_existing_vault(vault_dir, false, identity, |vault| {
            let opts = limnium_core::DrillOptions {
                seq: *seq,
                seed: *seed,
                sample_count: if *full { usize::MAX } else { *sample },
                scratch_parent: scratch_dir.clone(),
                ..limnium_core::DrillOptions::default()
            };
            let report = limnium_core::run_drill(vault, &opts)?;
            serde_json::to_value(&report)
                .map_err(|e| limnium_core::VaultError::Corrupt(e.to_string()))
        }),
    }
}

fn parse_disk_backup_format(
    text: &str,
) -> Result<Option<limnium_core::DeviceImageFormat>, limnium_core::VaultError> {
    if text.eq_ignore_ascii_case("auto") {
        return Ok(None);
    }
    limnium_core::DeviceImageFormat::parse(text)
        .map(Some)
        .ok_or_else(|| {
            limnium_core::VaultError::InvalidInput(format!(
                "unknown --format `{text}` (expected auto, raw, or qcow2)"
            ))
        })
}

fn disk_cmd(vault_dir: &Path, identity: Option<&Path>, action: &DiskAction) -> CmdResult {
    match action {
        DiskAction::Backup {
            source,
            tag,
            format,
            changed_bitmap,
        } => {
            let format = parse_disk_backup_format(format)?;
            let options = limnium_core::DeviceBackupOptions {
                format,
                changed_bitmap: changed_bitmap.clone(),
                sector_size: None,
            };
            with_existing_vault(vault_dir, false, identity, |vault| {
                let snapshot_opts = SnapshotOptions::default();
                let report = vault.snapshot_device(source, tag, &snapshot_opts, &options)?;
                to_json(report)
            })
        }
        DiskAction::Restore {
            seq,
            to,
            overwrite,
            confirm_block_device,
        } => with_existing_vault(vault_dir, false, identity, |vault| {
            let options = limnium_core::DeviceRestoreOptions {
                overwrite: *overwrite,
                confirm_block_device: *confirm_block_device,
            };
            let report = vault.restore_device(*seq, to, &options)?;
            to_json(report)
        }),
        DiskAction::Export {
            seq,
            to,
            format,
            overwrite,
        } => {
            let format = limnium_core::DeviceExportFormat::parse(format).ok_or_else(|| {
                limnium_core::VaultError::InvalidInput(format!(
                    "unknown --format `{format}` (expected raw or qcow2)"
                ))
            })?;
            let options = limnium_core::DeviceExportOptions {
                format,
                overwrite: *overwrite,
            };
            with_existing_vault(vault_dir, false, identity, |vault| {
                let report = vault.export_device(*seq, to, &options)?;
                to_json(report)
            })
        }
        DiskAction::Info { seq } => with_existing_vault(vault_dir, false, identity, |vault| {
            let metadata = vault.device_info(*seq)?;
            to_json(metadata)
        }),
    }
}

fn print_disk_backup(value: &serde_json::Value) {
    println!(
        "disk backup: snapshot #{} · {} · {} · {} sector · {} partition table {}",
        value["snapshot"],
        value["format"].as_str().unwrap_or("?"),
        fmt_bytes(value["virtual_size"].as_u64().unwrap_or(0)),
        value["sector_size"],
        value["partition_table"].as_str().unwrap_or("?"),
        value["partition_table_hash"].as_str().unwrap_or("?"),
    );
    println!(
        "  source: {} · data {} · sparse {} · new slabs {} · new drops {} ({})",
        value["source"].as_str().unwrap_or("?"),
        fmt_bytes(value["data_bytes"].as_u64().unwrap_or(0)),
        fmt_bytes(value["sparse_bytes"].as_u64().unwrap_or(0)),
        value["new_slabs"],
        value["new_drops"],
        fmt_bytes(value["logical_bytes"].as_u64().unwrap_or(0)),
    );
}

fn print_disk_restore(value: &serde_json::Value) {
    println!(
        "disk restore: snapshot #{} -> {} ({}) · {} · data {} · sparse {} · partition table {}",
        value["seq"],
        value["target"].as_str().unwrap_or("?"),
        value["target_kind"].as_str().unwrap_or("?"),
        fmt_bytes(value["virtual_size"].as_u64().unwrap_or(0)),
        fmt_bytes(value["data_bytes"].as_u64().unwrap_or(0)),
        fmt_bytes(value["sparse_bytes"].as_u64().unwrap_or(0)),
        if value["partition_table_verified"].as_bool() == Some(true) {
            "verified"
        } else {
            "unverified"
        },
    );
}

fn print_disk_export(value: &serde_json::Value) {
    println!(
        "disk export: snapshot #{} -> {} ({}) · {} · data {} · sparse {} · partition table {}",
        value["seq"],
        value["target"].as_str().unwrap_or("?"),
        value["format"].as_str().unwrap_or("?"),
        fmt_bytes(value["file_size"].as_u64().unwrap_or(0)),
        fmt_bytes(value["data_bytes"].as_u64().unwrap_or(0)),
        fmt_bytes(value["sparse_bytes"].as_u64().unwrap_or(0)),
        if value["partition_table_verified"].as_bool() == Some(true) {
            "verified"
        } else {
            "unverified"
        },
    );
}

fn print_disk_info(value: &serde_json::Value) {
    println!(
        "device snapshot: {} · {} · {} sector · {} partition table {}",
        value["format"].as_str().unwrap_or("?"),
        fmt_bytes(value["virtual_size"].as_u64().unwrap_or(0)),
        value["sector_size"],
        value["partition_table"].as_str().unwrap_or("?"),
        value["partition_table_hash"].as_str().unwrap_or("?"),
    );
}

fn photos_cmd(vault_dir: &Path, identity: Option<&Path>, action: &PhotosAction) -> CmdResult {
    match action {
        PhotosAction::Inspect { path } => {
            let info = limnium_core::photos::inspect_photos_library(path)?;
            to_json(info)
        }
        PhotosAction::Backup { path, tag } => {
            with_existing_vault(vault_dir, false, identity, |vault| {
                let opts = limnium_core::photos::PhotosBackupOptions {
                    tag: tag.clone(),
                    ..limnium_core::photos::PhotosBackupOptions::default()
                };
                let report = limnium_core::photos::backup_photos_library(vault, path, &opts)?;
                to_json(report)
            })
        }
        PhotosAction::Export {
            seq,
            dest,
            originals_only,
            overwrite,
        } => with_existing_vault(vault_dir, false, identity, |vault| {
            let opts = limnium_core::photos::PhotosExportOptions {
                originals_only: *originals_only,
                overwrite: *overwrite,
            };
            let report = limnium_core::photos::export_photos_with(vault, *seq, dest, &opts)?;
            to_json(report)
        }),
    }
}

fn print_ios_info(value: &serde_json::Value) {
    println!(
        "iOS backup: {} · device {} · {} {} (build {}) · udid {} · serial {} · encrypted {}",
        value["path"].as_str().unwrap_or("?"),
        value["device_name"].as_str().unwrap_or("(unknown)"),
        value["product_type"].as_str().unwrap_or("?"),
        value["product_version"].as_str().unwrap_or("?"),
        value["build_version"].as_str().unwrap_or("?"),
        value["unique_identifier"].as_str().unwrap_or("?"),
        value["serial_number"].as_str().unwrap_or("?"),
        match value["is_encrypted"].as_bool() {
            Some(true) => "yes",
            Some(false) => "no",
            None => "unknown",
        },
    );
    println!(
        "  hashed tree: {} file(s) ({}) · total {} file(s) ({}) · Manifest.db {}",
        value["hashed_files"],
        fmt_bytes(value["hashed_bytes"].as_u64().unwrap_or(0)),
        value["total_files"],
        fmt_bytes(value["total_bytes"].as_u64().unwrap_or(0)),
        if value["manifest_db_present"].as_bool().unwrap_or(false) {
            "present"
        } else {
            "absent"
        },
    );
    for warning in value["warnings"].as_array().into_iter().flatten() {
        println!("  ! {}", warning.as_str().unwrap_or("?"));
    }
}

fn print_ios_import(value: &serde_json::Value) {
    let verification = &value["verification"];
    println!(
        "snapshot #{} · tag {} · iOS backup {} · {} hashed file(s) · verified {} ({}: {}/{} file(s), {})",
        value["snapshot"]["seq"],
        value["tag"].as_str().unwrap_or("?"),
        value["info"]["device_name"].as_str().unwrap_or("(unknown)"),
        value["info"]["hashed_files"],
        value["verified"],
        verification["mode"].as_str().unwrap_or("?"),
        verification["files_verified"],
        verification["files_checked"],
        fmt_bytes(verification["bytes_verified"].as_u64().unwrap_or(0)),
    );
    for warning in value["info"]["warnings"].as_array().into_iter().flatten() {
        println!("  ! {}", warning.as_str().unwrap_or("?"));
    }
    for error in verification["errors"].as_array().into_iter().flatten() {
        println!("  ! {}", error.as_str().unwrap_or("?"));
    }
}

fn print_photos_info(value: &serde_json::Value) {
    let extensions = value["assets_by_extension"]
        .as_object()
        .map(|map| {
            map.iter()
                .map(|(extension, count)| format!("{extension}:{count}"))
                .collect::<Vec<_>>()
                .join(", ")
        })
        .unwrap_or_default();
    println!(
        "Photos library: {} · {} asset(s) ({}) · extensions [{}] · resources {} · database {} file(s) ({}) · total {} file(s) ({})",
        value["path"].as_str().unwrap_or("?"),
        value["asset_files"],
        fmt_bytes(value["asset_bytes"].as_u64().unwrap_or(0)),
        extensions,
        value["resource_files"],
        value["database_files"].as_array().map_or(0, Vec::len),
        fmt_bytes(value["database_bytes"].as_u64().unwrap_or(0)),
        value["total_files"],
        fmt_bytes(value["total_bytes"].as_u64().unwrap_or(0)),
    );
}

fn print_photos_backup(value: &serde_json::Value) {
    let extensions = value["info"]["assets_by_extension"]
        .as_object()
        .map(|map| {
            map.iter()
                .map(|(extension, count)| format!("{extension}:{count}"))
                .collect::<Vec<_>>()
                .join(", ")
        })
        .unwrap_or_default();
    println!(
        "snapshot #{} · tag {} · Photos library · {} asset(s) ({}) [{}]",
        value["snapshot"]["seq"],
        value["tag"].as_str().unwrap_or("?"),
        value["info"]["asset_files"],
        fmt_bytes(value["info"]["asset_bytes"].as_u64().unwrap_or(0)),
        extensions,
    );
}

fn print_photos_export(value: &serde_json::Value) {
    println!(
        "exported snapshot #{} to {} · {} file(s) ({}) · {} · verified {}",
        value["seq"],
        value["dest"].as_str().unwrap_or("?"),
        value["restore"]["files"],
        fmt_bytes(value["restore"]["bytes"].as_u64().unwrap_or(0)),
        if value["originals_only"].as_bool().unwrap_or(false) {
            "originals only"
        } else {
            "full library"
        },
        value["verified"],
    );
    for error in value["verification"]["errors"]
        .as_array()
        .into_iter()
        .flatten()
    {
        println!("  ! {}", error.as_str().unwrap_or("?"));
    }
}

fn print_hold(value: &serde_json::Value) {
    if value.get("objects_desired").is_some() {
        println!(
            "provider legal holds{}: holds {:?} · {} object(s) desired · adds {} · removes {} · unchanged {} · missing {} · complete={}",
            if value["dry_run"].as_bool().unwrap_or(false) {
                " (dry-run)"
            } else {
                ""
            },
            value["holds"],
            value["objects_desired"],
            value["adds"],
            value["removes"],
            value["unchanged"],
            value["missing"],
            value["complete"],
        );
        for warning in value["warnings"].as_array().into_iter().flatten() {
            println!("  ! {}", warning.as_str().unwrap_or("?"));
        }
        for failure in value["failures"].as_array().into_iter().flatten() {
            println!(
                "  ! {} on {}: {}",
                failure["object"].as_str().unwrap_or("?"),
                failure["provider"].as_str().unwrap_or("?"),
                failure["error"].as_str().unwrap_or("?"),
            );
        }
        return;
    }
    println!("holds: {:?}", value["holds"]);
    if value.get("added").is_some() {
        println!(
            "hold change: dry_run={} added={:?} removed={:?} already_held={:?} not_held={:?} written={}",
            value["dry_run"],
            value["added"],
            value["removed"],
            value["already_held"],
            value["not_held"],
            value["written"],
        );
    }
}

fn print_worm(value: &serde_json::Value) {
    if value.get("manifests_total").is_some() {
        println!(
            "worm manifest sync{}: {} manifest(s) · {} planned upload(s) ({}) · {} uploaded ({}) · {} skipped · complete={}",
            if value["dry_run"].as_bool().unwrap_or(false) {
                " (dry-run)"
            } else {
                ""
            },
            value["manifests_total"],
            value["planned_uploads"],
            fmt_bytes(value["bytes_planned"].as_u64().unwrap_or(0)),
            value["uploaded"],
            fmt_bytes(value["bytes_uploaded"].as_u64().unwrap_or(0)),
            value["skipped"],
            value["complete"],
        );
        for line in value["cost_preview"].as_array().into_iter().flatten() {
            println!(
                "  provider {}: {} object(s) ({}) · ${:.4}",
                line["provider"].as_str().unwrap_or("?"),
                line["objects"],
                fmt_bytes(line["bytes"].as_u64().unwrap_or(0)),
                line["total_usd"].as_f64().unwrap_or(0.0),
            );
        }
        for warning in value["warnings"].as_array().into_iter().flatten() {
            println!("  ! {}", warning.as_str().unwrap_or("?"));
        }
        for failure in value["failures"].as_array().into_iter().flatten() {
            println!(
                "  ! {} on {}: {}",
                failure["manifest"].as_str().unwrap_or("?"),
                failure["provider"].as_str().unwrap_or("?"),
                failure["error"].as_str().unwrap_or("?"),
            );
        }
        return;
    }
    if value.get("valid").is_some() {
        println!(
            "worm audit chain: {} entry(ies), {} signed · valid={} legacy={} · head {}",
            value["entries"],
            value["signed_entries"],
            value["valid"],
            value["legacy"],
            value["head_hash"].as_str().unwrap_or("(empty)"),
        );
        for error in value["errors"].as_array().into_iter().flatten() {
            println!("  ! {}", error.as_str().unwrap_or("?"));
        }
    } else {
        println!(
            "worm audit: mode {} · {} eligible provider(s) · {} ledger object(s) · {} active lock(s) · audit chain valid={} ({} entries)",
            value["mode_name"].as_str().unwrap_or("?"),
            value["eligible_providers"].as_array().map_or(0, Vec::len),
            value["ledger_objects"],
            value["active_locks"],
            value["audit_chain_valid"],
            value["audit_entries"],
        );
        for warning in value["warnings"].as_array().into_iter().flatten() {
            println!("  ! {}", warning.as_str().unwrap_or("?"));
        }
    }
}

fn print_anchor(value: &serde_json::Value) {
    if value.get("status").is_some() {
        println!(
            "catalog anchor: {} ({}) · signature_valid={} · signer {}",
            value["status"].as_str().unwrap_or("?"),
            if value["ok"].as_bool().unwrap_or(false) {
                "ok"
            } else {
                "FAILED"
            },
            value["signature_valid"],
            value["signer"].as_str().unwrap_or("none"),
        );
        println!(
            "  catalog: {} snapshot(s) · max seq {} · digest {}",
            value["snapshots"],
            value["max_seq"],
            value["catalog_digest"].as_str().unwrap_or("?"),
        );
        println!(
            "  anchor:  {} snapshot(s) · max seq {} · digest {} · created {} ms",
            value["anchor_snapshots"],
            value["anchor_max_seq"],
            value["anchor_digest"].as_str().unwrap_or("?"),
            value["anchor_created_ms"],
        );
        for error in value["errors"].as_array().into_iter().flatten() {
            println!("  ! {}", error.as_str().unwrap_or("?"));
        }
        if let Some(witness) = value.get("witness").filter(|v| v.is_object()) {
            println!(
                "  witness: {} ({}) · tree size {} · key {} · receipts {} · source {}",
                witness["status"].as_str().unwrap_or("?"),
                if witness["ok"].as_bool().unwrap_or(false) {
                    "ok"
                } else {
                    "FAILED"
                },
                witness["witness_tree_size"],
                witness["witness_public_key"].as_str().unwrap_or("none"),
                witness["receipts"],
                witness["source"].as_str().unwrap_or("?"),
            );
            if let Some(latest) = witness
                .get("latest_witnessed")
                .filter(|value| value.is_object())
            {
                println!(
                    "    witnessed: max seq {} · {} snapshot(s) · leaf {} of tree size {} · digest {}",
                    latest["max_seq"],
                    latest["snapshots"],
                    latest["leaf_index"],
                    latest["tree_size"],
                    latest["anchor_digest"].as_str().unwrap_or("?"),
                );
            }
            for error in witness["errors"].as_array().into_iter().flatten() {
                println!("  ! {}", error.as_str().unwrap_or("?"));
            }
        }
        return;
    }
    println!(
        "catalog anchor: {} snapshot(s) · max seq {} · digest {} · created {} ms · signed={}",
        value["snapshots"],
        value["max_seq"],
        value["catalog_digest"].as_str().unwrap_or("?"),
        value["created_ms"],
        value["signature"].as_str().is_some(),
    );
    if let Some(out) = value["out"].as_str() {
        println!("written: {out}");
    }
}

fn print_anchor_witness(value: &serde_json::Value) {
    println!(
        "anchor witnessed: digest {} · {} snapshot(s) · max seq {} · receipt leaf {} of tree size {} · witness {} · {} receipt(s) stored",
        value["anchor_digest"].as_str().unwrap_or("?"),
        value["snapshots"],
        value["max_seq"],
        value["receipt"]["leaf_index"],
        value["receipt"]["tree_size"],
        value["witness_public_key"].as_str().unwrap_or("?"),
        value["receipts_total"],
    );
    println!("  source: {}", value["source"].as_str().unwrap_or("?"));
}

fn print_prove(value: &serde_json::Value) {
    println!(
        "proof ({}): {} at seq {} · root {}",
        value["proof_type"].as_str().unwrap_or("?"),
        value["path"].as_str().unwrap_or("?"),
        value["seq"],
        value["root"].as_str().unwrap_or("?"),
    );
    if let Some(digest) = value["content_digest"].as_str() {
        println!("  content digest: {digest}");
    }
    for predicate in value["predicates"].as_array().into_iter().flatten() {
        println!("  predicate: {}", predicate.as_str().unwrap_or("?"));
    }
    if let Some(out) = value["out"].as_str() {
        println!("  written: {out}");
    }
}

fn print_prove_verify(value: &serde_json::Value) {
    println!(
        "proof verified: {} at {} ({}) · root {} · size {} B",
        value["proof_type"].as_str().unwrap_or("?"),
        value["path"].as_str().unwrap_or("?"),
        if value["ok"].as_bool().unwrap_or(false) {
            "ok"
        } else {
            "FAILED"
        },
        value["root"].as_str().unwrap_or("?"),
        value["size"],
    );
    for predicate in value["predicates"].as_array().into_iter().flatten() {
        println!("  predicate: {}", predicate.as_str().unwrap_or("?"));
    }
}

fn print_storage_anchor(value: &serde_json::Value) {
    println!(
        "storage anchor: seq {} · digest {} · status {} · calendar {}",
        value["seq"],
        value["root"].as_str().unwrap_or("?"),
        value["proof"]["attestation"]["kind"]
            .as_str()
            .unwrap_or("?"),
        value["proof"]["attestation"]["calendar"]
            .as_str()
            .unwrap_or("?"),
    );
    if let Some(out) = value["out"].as_str() {
        println!("  written: {out}");
    }
    if let Some(ots) = value["ots_out"].as_str() {
        println!("  ots written: {ots}");
    }
}

fn print_storage_anchor_verify(value: &serde_json::Value) {
    let mut line = format!(
        "storage anchor: {} ({}) · digest {}",
        value["status"].as_str().unwrap_or("?"),
        if value["ok"].as_bool().unwrap_or(false) {
            "ok"
        } else {
            "FAILED"
        },
        value["digest"].as_str().unwrap_or("?"),
    );
    if let Some(height) = value["block_height"].as_u64() {
        use std::fmt::Write as _;
        let _ = write!(line, " · block {} · time {}", height, value["block_time"]);
    }
    println!("{line}");
    if let Some(root) = value["merkle_root"].as_str() {
        println!("  merkle root: {root}");
    }
}

fn print_policy_validate(value: &serde_json::Value) {
    let source = value["source"].as_str().unwrap_or("?");
    println!("policy valid (source: {source})");
    let files = value["migration"]["files"].as_array().map_or(0, Vec::len);
    if files > 0 {
        println!("migrated from {files} legacy file(s) (policy.json not written)");
    }
}

fn print_policy_projection(value: &serde_json::Value) {
    println!(
        "policy projection ({year} year(s), dry-run): {final_bytes} final ({hot} hot · {warm} warm · {cold} cold) · ${monthly:.4}/mo final · ${total:.2} total",
        year = value["years"],
        final_bytes = fmt_bytes(value["final_stored_bytes"].as_u64().unwrap_or(0)),
        hot = fmt_bytes(value["final_tier_bytes"]["hot"].as_u64().unwrap_or(0)),
        warm = fmt_bytes(value["final_tier_bytes"]["warm"].as_u64().unwrap_or(0)),
        cold = fmt_bytes(value["final_tier_bytes"]["cold"].as_u64().unwrap_or(0)),
        monthly = value["final_monthly_cost_usd"].as_f64().unwrap_or(0.0),
        total = value["total_horizon_cost_usd"].as_f64().unwrap_or(0.0),
    );
    println!(
        "restore: ${full:.4} full ({bytes}) · ${annual:.4}/yr · worst RTO {rto}",
        full = value["restore"]["full_restore_usd"].as_f64().unwrap_or(0.0),
        bytes = fmt_bytes(value["restore"]["restore_bytes"].as_u64().unwrap_or(0)),
        annual = value["restore"]["annual_restore_usd"]
            .as_f64()
            .unwrap_or(0.0),
        rto = value["restore"]["rto_worst_case"].as_str().unwrap_or("?"),
    );
    println!(
        "retention: {} of {} simulated snapshot(s) kept · {} pruned · oldest kept {}d (interval {}s) · reclaimed {} · live unique {}",
        value["retention"]["snapshots_kept"],
        value["retention"]["simulated_snapshots"],
        value["retention"]["snapshots_pruned"],
        value["retention"]["oldest_kept_age_days"],
        value["retention"]["snapshot_interval_secs"],
        fmt_bytes(value["retention"]["reclaimed_bytes"].as_u64().unwrap_or(0)),
        fmt_bytes(value["retention"]["live_unique_bytes"].as_u64().unwrap_or(0)),
    );
    if value["guardrails"]["ok"].as_bool() == Some(true) {
        println!(
            "guardrails: ok · peak monthly ${:.4}",
            value["guardrails"]["projected_peak_monthly_cost_usd"]
                .as_f64()
                .unwrap_or(0.0)
        );
    } else {
        println!(
            "guardrails: FAILED · peak monthly ${:.4}",
            value["guardrails"]["projected_peak_monthly_cost_usd"]
                .as_f64()
                .unwrap_or(0.0)
        );
        for violation in value["guardrails"]["violations"]
            .as_array()
            .into_iter()
            .flatten()
        {
            println!(
                "  ! {}: {}",
                violation["code"].as_str().unwrap_or("?"),
                violation["message"].as_str().unwrap_or("?")
            );
        }
    }
}

fn print_policy_explain(value: &serde_json::Value) {
    if let Some(sections) = value["explanation"]["sections"].as_array() {
        for section in sections {
            println!(
                "{}: {}",
                section["section"].as_str().unwrap_or("?"),
                section["summary"].as_str().unwrap_or("?")
            );
        }
    }
    print_policy_projection(&value["explanation"]["projection"]);
}

fn print_policy_show(value: &serde_json::Value) {
    let source = value["source"].as_str().unwrap_or("?");
    let policy_file = value["policy_file"].as_bool().unwrap_or(false);
    let name = value["policy"]["name"].as_str().unwrap_or("unnamed");
    println!(
        "policy `{name}` (source: {source}, policy.json: {})",
        if policy_file { "present" } else { "absent" }
    );
    if value["reloaded"].as_bool() == Some(true) {
        println!("policy reloaded");
    }
    for section in value["sections"].as_array().into_iter().flatten() {
        println!(
            "{}: {}",
            section["section"].as_str().unwrap_or("?"),
            section["summary"].as_str().unwrap_or("?")
        );
    }
    for entry in value["source_hooks"].as_array().into_iter().flatten() {
        let hooks = &entry["hooks"];
        let count = |list: &str| hooks[list].as_array().map_or(0, Vec::len);
        println!(
            "hooks for {} (tag {}): {} pre · {} post · {} post-on-failure · timeout {} s · on pre failure {}",
            entry["path"].as_str().unwrap_or("?"),
            entry["tag"].as_str().unwrap_or("?"),
            count("pre"),
            count("post"),
            count("post_on_failure"),
            hooks["timeout_secs"]
                .as_u64()
                .unwrap_or(limnium_cli::hooks::DEFAULT_HOOK_TIMEOUT_SECS),
            hooks["on_pre_failure"].as_str().unwrap_or("abort"),
        );
    }
    if value["projection"].is_object() {
        print_policy_projection(&value["projection"]);
    }
    let maintenance = &value["maintenance"];
    if let Some(last) = maintenance["last_run_ms"].as_u64() {
        println!(
            "maintenance: last run at {last} ms · cycle {}",
            maintenance["cycle"]
        );
        for action in maintenance["last_report"]["actions"]
            .as_array()
            .into_iter()
            .flatten()
        {
            println!(
                "  {}: {} · {}",
                action["action"].as_str().unwrap_or("?"),
                if action["ok"].as_bool().unwrap_or(true) {
                    "ok"
                } else {
                    "FAILED"
                },
                action["summary"].as_str().unwrap_or("")
            );
        }
    } else {
        println!("maintenance: no run yet (CLI: limnium policy run)");
    }
}

fn print_policy_apply(value: &serde_json::Value) {
    let dry_run = value["dry_run"].as_bool().unwrap_or(false);
    println!(
        "policy apply ({}): {} file(s) {} · {} change(s)",
        if dry_run { "dry run" } else { "applied" },
        value["written_files"].as_array().map_or(0, Vec::len),
        if dry_run {
            "would be written"
        } else {
            "written"
        },
        value["changes"].as_array().map_or(0, Vec::len),
    );
    for change in value["changes"].as_array().into_iter().flatten() {
        println!(
            "  {} [{}] {}",
            change["file"].as_str().unwrap_or("?"),
            change["action"].as_str().unwrap_or("?"),
            change["summary"].as_str().unwrap_or("")
        );
    }
    for warning in value["warnings"].as_array().into_iter().flatten() {
        println!("  warning: {}", warning.as_str().unwrap_or("?"));
    }
    if value["guardrails"].is_object() {
        print_policy_projection(&serde_json::json!({
            "years": 1,
            "final_stored_bytes": 0,
            "final_tier_bytes": {},
            "final_monthly_cost_usd": value["projection"]["final_monthly_cost_usd"],
            "total_horizon_cost_usd": value["projection"]["total_horizon_cost_usd"],
            "restore": value["projection"]["restore"],
            "retention": value["projection"]["retention"],
            "guardrails": value["guardrails"],
        }));
    }
}

fn print_policy_run(value: &serde_json::Value) {
    println!(
        "policy run (dry_run={}, cycle {}, ok={}) at {} ms",
        value["dry_run"].as_bool().unwrap_or(false),
        value["cycle"],
        value["ok"].as_bool().unwrap_or(false),
        value["now_ms"],
    );
    for action in value["actions"].as_array().into_iter().flatten() {
        let status = if action["due"].as_bool() != Some(true) {
            action["skipped_reason"]
                .as_str()
                .unwrap_or("skipped")
                .to_string()
        } else if action["ok"].as_bool() == Some(true) {
            "ok".to_string()
        } else {
            "FAILED".to_string()
        };
        println!(
            "  {}: {status} · {}{}",
            action["action"].as_str().unwrap_or("?"),
            action["summary"].as_str().unwrap_or(""),
            action["error"]
                .as_str()
                .map_or_else(String::new, |error| format!(" — {error}")),
        );
    }
}

fn print_anomalies(value: &serde_json::Value) {
    println!(
        "anomaly scan: {} snapshot(s) · {} delta(s) · severity {} · {} incident(s)",
        value["snapshots_analyzed"],
        value["deltas_analyzed"],
        value["max_severity"].as_str().unwrap_or("?"),
        value["incidents"].as_array().map_or(0, Vec::len),
    );
    for incident in value["incidents"].as_array().into_iter().flatten() {
        println!(
            "  {} [{}] source {} · seq {}..{} · recovery point #{} · {} evidence item(s)",
            incident["id"].as_str().unwrap_or("?"),
            incident["severity"].as_str().unwrap_or("?"),
            incident["source"].as_str().unwrap_or("?"),
            incident["first_seq"],
            incident["last_seq"],
            incident["pre_incident_seq"],
            incident["signals"].as_array().map_or(0, Vec::len),
        );
        for signal in incident["signals"].as_array().into_iter().flatten() {
            println!(
                "    - {}: {}",
                signal["kind"].as_str().unwrap_or("?"),
                signal["detail"].as_str().unwrap_or("?")
            );
        }
    }
    if let Some(pin) = value.get("pin").filter(|pin| pin.is_object()) {
        println!(
            "holds: {} added, {} already held · total {:?} · written {}",
            pin["added"].as_array().map_or(0, Vec::len),
            pin["already_held"].as_array().map_or(0, Vec::len),
            pin["holds"],
            pin["written"],
        );
    }
    if let Some(scan) = value.get("safe_restore").filter(|scan| scan.is_object()) {
        println!(
            "safe restore: snapshot #{} to {} · {} file(s) · scan safe={}",
            scan["seq"],
            scan["dest"].as_str().unwrap_or("?"),
            scan["files"],
            scan["safe"],
        );
    }
    println!(
        "recovery: recommended #{} · clean {:?} · quarantined {:?}",
        value["recovery"]["recommended_seq"],
        value["recovery"]["clean_snapshots"],
        value["recovery"]["quarantined_snapshots"],
    );
}

#[allow(clippy::too_many_lines)]
fn cmd_kind(cmd: &Cmd) -> &'static str {
    match cmd {
        Cmd::Init { .. } => "init",
        Cmd::Backup { .. } => "backup",
        Cmd::Key { .. } => "key",
        Cmd::Crypto { action } => match action {
            CryptoAction::Inventory => "crypto-inventory",
            CryptoAction::MigratePlan { .. } => "crypto-migrate-plan",
            CryptoAction::Migrate { .. } => "crypto-migrate",
            CryptoAction::Profile { action } => match action {
                CryptoProfileAction::Show => "crypto-profile-show",
                CryptoProfileAction::Set { .. } => "crypto-profile-set",
            },
        },
        Cmd::Rewrap => "rewrap",
        Cmd::Snapshots => "snapshots",
        Cmd::Versions { .. } => "versions",
        Cmd::Find { .. } => "find",
        Cmd::Index { action } => match action {
            IndexAction::Build => "index-build",
            IndexAction::Status => "index-status",
            IndexAction::Clear => "index-clear",
            IndexAction::Extract { .. } => "index-extract",
            IndexAction::Semantic { action } => match action {
                SemanticAction::Fetch => "index-semantic-fetch",
                SemanticAction::Build { .. } => "index-semantic-build",
                SemanticAction::Status => "index-semantic-status",
                SemanticAction::Clear => "index-semantic-clear",
            },
        },
        Cmd::Classify { action } => match action {
            ClassifyAction::Scan { .. } => "classify-scan",
            ClassifyAction::Status => "classify-status",
            ClassifyAction::Report { .. } => "classify-report",
            ClassifyAction::Redact { .. } => "classify-redact",
        },
        Cmd::Import { .. } => "import",
        Cmd::Status => "status",
        Cmd::Cancel => "cancel",
        Cmd::Restore { .. } => "restore",
        Cmd::Ls { .. } => "ls",
        Cmd::Cat { .. } => "cat",
        Cmd::Diff { .. } => "diff",
        Cmd::Sync { .. } => "sync",
        Cmd::Serve { .. } => "serve",
        Cmd::Mcp { action, .. } => match action {
            Some(McpAction::Token { .. }) => "mcp-token",
            Some(McpAction::Audit { .. }) => "mcp-audit",
            None => "mcp",
        },
        Cmd::Mount { .. } => "mount",
        Cmd::Agent { action, .. } => match action {
            None => "agent",
            Some(AgentAction::Inventory { .. }) => "agent-inventory",
            Some(AgentAction::Guard { .. }) => "agent-guard",
            Some(AgentAction::Diff { .. }) => "agent-diff",
            Some(AgentAction::Rewind { .. }) => "agent-rewind",
            Some(AgentAction::Status { .. }) => "agent-status",
            Some(AgentAction::Audit { .. }) => "agent-audit",
        },
        Cmd::Prune { .. } => "prune",
        Cmd::Gc { .. } => "gc",
        Cmd::Cache { .. } => "cache",
        Cmd::Compact { .. } => "compact",
        Cmd::Placement { .. } => "placement",
        Cmd::Retention { .. } => "retention",
        Cmd::Verify { .. } => "verify",
        Cmd::Providers(_) => "providers",
        Cmd::Provider { .. } => "provider",
        Cmd::Source { action } => match action {
            SourceAction::Verify { .. } => "source-verify",
            SourceAction::Export { .. } => "source-export",
            SourceAction::Cost { .. } => "source-cost",
            _ => "source",
        },
        Cmd::Workload { action } => match action {
            WorkloadAction::Backup { .. } => "workload-backup",
            WorkloadAction::Restore { .. } => "workload-restore",
            WorkloadAction::Export { .. } => "workload-export",
            WorkloadAction::Inventory { .. } => "workload-inventory",
            WorkloadAction::Preview { .. } => "workload-preview",
            WorkloadAction::Verify { .. } => "workload-verify",
            _ => "workload",
        },
        Cmd::Db { .. } => "db",
        Cmd::Costs => "costs",
        Cmd::Consolidate { .. } => "consolidate",
        Cmd::Copy { .. } => "copy",
        Cmd::Space { action } => match action {
            SpaceAction::Scan { .. } => "space-scan",
            SpaceAction::History { .. } => "space-history",
            SpaceAction::Diff { .. } => "space-diff",
            SpaceAction::Snapshot { .. } => "space-snapshot",
            SpaceAction::Overview { .. } => "space-overview",
            SpaceAction::Libraries { .. } => "space-libraries",
            SpaceAction::Junk { .. } => "space-junk",
        },
        Cmd::Reclaim { action } => match action {
            ReclaimAction::Simulate { .. } => "reclaim-simulate",
            ReclaimAction::Cleanup { .. } => "reclaim-cleanup",
            ReclaimAction::Execute { .. } => "reclaim-execute",
            ReclaimAction::Undo { .. } => "reclaim-undo",
        },
        Cmd::Duplicates { action } => match action {
            DuplicatesAction::Scan { .. } => "duplicates-scan",
            DuplicatesAction::Cleanup { .. } => "duplicates-cleanup",
            DuplicatesAction::Monitor { .. } => "duplicates-monitor",
        },
        Cmd::Ai { action } => match action {
            AiAction::Config { .. } => "ai-config",
            AiAction::Test { .. } => "ai-test",
            AiAction::Ask { .. } => "ai-ask",
            AiAction::Chat { .. } => "ai-chat",
            AiAction::Duplicates { .. } => "ai-duplicates",
            AiAction::Organize { action } => match action {
                OrganizeAction::Plan { .. } => "ai-organize-plan",
                OrganizeAction::Apply { .. } => "ai-organize-apply",
                OrganizeAction::Undo { .. } => "ai-organize-undo",
            },
        },
        Cmd::Parity { action } => match action {
            ParityAction::Create { .. } => "parity",
            ParityAction::Regenerate { .. } => "parity-regenerate",
        },
        Cmd::Repair => "repair",
        Cmd::Redundancy { .. } => "redundancy",
        Cmd::Audit { .. } => "audit",
        Cmd::Drill { .. } => "drill",
        Cmd::Diagnostics { .. } => "diagnostics",
        Cmd::Notify { .. } => "notify",
        Cmd::Alerts { action } => match action {
            AlertsAction::List => "alerts-list",
            AlertsAction::Heartbeat { .. } => "alerts-heartbeat",
            AlertsAction::Test { .. } => "alerts-test",
        },
        Cmd::Schedule { .. } => "schedule",
        Cmd::Daemon { .. } => "daemon",
        Cmd::Tier { .. } => "tier",
        Cmd::WarmBack { .. } => "warm-back",
        Cmd::Policy { action } => match action {
            PolicyAction::Show { .. } => "policy-show",
            PolicyAction::Validate => "policy-validate",
            PolicyAction::Explain { .. } => "policy-explain",
            PolicyAction::Plan { .. } => "policy-plan",
            PolicyAction::Apply { .. } => "policy-apply",
            PolicyAction::Reload => "policy-reload",
            PolicyAction::Run { .. } => "policy-run",
            PolicyAction::Migrate { .. } => "policy-migrate",
        },
        Cmd::Anomalies(_) => "anomalies",
        Cmd::Hold { .. } => "hold",
        Cmd::Worm { .. } => "worm",
        Cmd::Cleanroom { .. } => "cleanroom",
        Cmd::Canary { action } => match action {
            CanaryAction::Plant { .. } => "canary-plant",
            CanaryAction::List => "canary-list",
            CanaryAction::Scan { .. } => "canary-scan",
        },
        Cmd::Quarantine { action } => match action {
            QuarantineAction::List => "quarantine-list",
            QuarantineAction::Apply { .. } => "quarantine-apply",
            QuarantineAction::Release { .. } => "quarantine-release",
        },
        Cmd::Immutable { action } => match action {
            ImmutableAction::Status => "immutable-status",
            ImmutableAction::Configure { .. } => "immutable-configure",
            ImmutableAction::Presets => "immutable-presets",
            ImmutableAction::Preset { .. } => "immutable-preset",
            ImmutableAction::VerifyMedia { .. } => "immutable-verify-media",
            ImmutableAction::RotateMedia { .. } => "immutable-rotate-media",
            ImmutableAction::Roundtrip { .. } => "immutable-roundtrip",
            ImmutableAction::Runbook { .. } => "immutable-runbook",
            ImmutableAction::Lock { .. } => "immutable-lock",
        },
        Cmd::Identity { action } => match action {
            IdentityAction::Add { .. } => "identity-add",
            IdentityAction::List => "identity-list",
            IdentityAction::Remove { .. } => "identity-remove",
            IdentityAction::Backup { .. } => "identity-backup",
            IdentityAction::Inventory { .. } => "identity-inventory",
            IdentityAction::Plan { .. } => "identity-plan",
            IdentityAction::Restore { .. } => "identity-restore",
            IdentityAction::VerifyAudit { .. } => "identity-verify-audit",
        },
        Cmd::Config { action } => match action {
            ConfigAction::Add { .. } => "config-add",
            ConfigAction::List => "config-list",
            ConfigAction::Remove { .. } => "config-remove",
            ConfigAction::Backup { .. } => "config-backup",
            ConfigAction::Inventory { .. } => "config-inventory",
            ConfigAction::Graph { .. } => "config-graph",
            ConfigAction::Plan { .. } => "config-plan",
            ConfigAction::Restore { .. } => "config-restore",
            ConfigAction::VerifyAudit => "config-verify-audit",
        },
        Cmd::Anchor { action } => match action {
            AnchorAction::Show => "anchor-show",
            AnchorAction::Sign { .. } => "anchor-sign",
            AnchorAction::Verify { .. } => "anchor-verify",
            AnchorAction::Witness { .. } => "anchor-witness",
        },
        Cmd::Prove { .. } => "prove",
        Cmd::ProveVerify { .. } => "prove-verify",
        Cmd::StorageAnchor { .. } => "storage-anchor",
        Cmd::StorageAnchorVerify { .. } => "storage-anchor-verify",
        Cmd::Por { action } => match action {
            PorAction::Challenge { .. } => "por-challenge",
            PorAction::Respond { .. } => "por-respond",
            PorAction::Verify { .. } => "por-verify",
        },
        Cmd::Erase { .. } => "erase",
        Cmd::VerifyErasure => "verify-erasure",
        Cmd::Export { action } => match action {
            ExportAction::Init { .. } => "export-init",
            ExportAction::Run { .. } => "export-run",
            ExportAction::Verify { .. } => "export-verify",
            ExportAction::List { .. } => "export-list",
            ExportAction::Sparsebundle { .. } => "export",
            ExportAction::Nbd { .. } => "export-nbd",
            ExportAction::NbdScripts { .. } => "export-nbd-scripts",
            ExportAction::Bagit { .. } => "export-bagit",
            ExportAction::BagitVerify { .. } => "export-bagit-verify",
        },
        Cmd::Compliance { action } => match action {
            ComplianceAction::Report { .. } => "compliance-report",
            ComplianceAction::Verify { .. } => "compliance-verify",
            ComplianceAction::Pack { .. } => "compliance-pack",
            ComplianceAction::VerifyPack { .. } => "compliance-verify-pack",
        },
        Cmd::Custody { action } => match action {
            CustodyAction::Report { .. } => "custody-report",
            CustodyAction::Verify { .. } => "custody-verify",
            CustodyAction::Proof { .. } => "custody-proof",
            CustodyAction::Seal { .. } => "custody-seal",
        },
        Cmd::Legacy { action } => match action {
            LegacyAction::Create { .. } => "legacy-create",
            LegacyAction::Verify { .. } => "legacy-verify",
        },
        Cmd::Residency { action } => match action {
            ResidencyAction::Apply { .. } => "residency-apply",
            ResidencyAction::Show => "residency-show",
            ResidencyAction::Check { .. } => "residency-check",
            ResidencyAction::Report { .. } => "residency-report",
            ResidencyAction::Verify => "residency-verify",
        },
        Cmd::Dsr { action } => match action {
            DsrAction::Search { .. } => "dsr-search",
            DsrAction::Export { .. } => "dsr-export",
            DsrAction::Delete { .. } => "dsr-delete",
            DsrAction::Verify => "dsr-verify",
        },
        Cmd::Device { action } => match action {
            DeviceAction::Inspect { .. } => "device-inspect",
            DeviceAction::Import { .. } => "device-import",
            DeviceAction::Verify { .. } => "device-verify",
        },
        Cmd::Disk { action } => match action {
            DiskAction::Backup { .. } => "disk-backup",
            DiskAction::Restore { .. } => "disk-restore",
            DiskAction::Export { .. } => "disk-export",
            DiskAction::Info { .. } => "disk-info",
        },
        Cmd::Photos { action } => match action {
            PhotosAction::Inspect { .. } => "photos-inspect",
            PhotosAction::Backup { .. } => "photos-backup",
            PhotosAction::Export { .. } => "photos-export",
        },
        Cmd::Recovery { .. } => "recovery",
        Cmd::Target { .. } => "target",
        Cmd::Secret { .. } => "secret",
        Cmd::Setup { .. } => "setup",
        Cmd::Completions { .. } => "completions",
        Cmd::Man { .. } => "man",
        Cmd::Admin { .. } => "admin",
        Cmd::Authz { .. } => "authz",
        Cmd::Companion { .. } => "companion",
        Cmd::Plugin { .. } => "plugin",
    }
}

fn completion_shell(shell: CompletionShell) -> clap_complete::Shell {
    match shell {
        CompletionShell::Bash => clap_complete::Shell::Bash,
        CompletionShell::Zsh => clap_complete::Shell::Zsh,
        CompletionShell::Fish => clap_complete::Shell::Fish,
        CompletionShell::PowerShell => clap_complete::Shell::PowerShell,
        CompletionShell::Elvish => clap_complete::Shell::Elvish,
    }
}

fn completions_cmd(shell: CompletionShell) -> ExitCode {
    let target = completion_shell(shell);
    let mut scripts = Vec::new();
    let mut cli = Cli::command();
    clap_complete::generate(target, &mut cli, "limnium", &mut scripts);
    let mut daemon = <limnium_cli::daemon::CliArgs as CommandFactory>::command();
    clap_complete::generate(target, &mut daemon, "limniumd", &mut scripts);
    let mut out = std::io::stdout().lock();
    // A closed pipe (`limnium completions bash | head`) is not an error.
    match out.write_all(&scripts).and_then(|()| out.flush()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) if e.kind() == std::io::ErrorKind::BrokenPipe => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("{}", error_line(&format!("cannot write completions: {e}")));
            ExitCode::FAILURE
        }
    }
}

fn render_man_tree(command: &clap::Command, page_name: &str, out: &Path) -> std::io::Result<usize> {
    let mut buf = Vec::new();
    let page_cmd = command.clone().name(page_name.to_string());
    clap_mangen::Man::new(page_cmd)
        .title(page_name.to_string())
        .render(&mut buf)?;
    std::fs::write(out.join(format!("{page_name}.1")), &buf)?;
    let mut pages = 1;
    for sub in command.get_subcommands() {
        let name = format!("{page_name}-{}", sub.get_name());
        pages += render_man_tree(sub, &name, out)?;
    }
    Ok(pages)
}

fn man_cmd(out: &Path) -> ExitCode {
    if let Err(error) = std::fs::create_dir_all(out) {
        eprintln!(
            "{}",
            error_line(&format!("cannot create {}: {error}", out.display()))
        );
        return ExitCode::FAILURE;
    }
    let cli_pages = match render_man_tree(&Cli::command(), "limnium", out) {
        Ok(n) => n,
        Err(error) => {
            eprintln!(
                "{}",
                error_line(&format!("cannot write man pages: {error}"))
            );
            return ExitCode::FAILURE;
        }
    };
    let daemon_cmd = <limnium_cli::daemon::CliArgs as CommandFactory>::command();
    let daemon_pages = match render_man_tree(&daemon_cmd, "limniumd", out) {
        Ok(n) => n,
        Err(error) => {
            eprintln!(
                "{}",
                error_line(&format!("cannot write man pages: {error}"))
            );
            return ExitCode::FAILURE;
        }
    };
    eprintln!(
        "wrote {} man page(s) to {}",
        cli_pages + daemon_pages,
        out.display()
    );
    ExitCode::SUCCESS
}

#[cfg(test)]
mod tests {
    fn on_large_stack(f: impl FnOnce() + Send + 'static) {
        let handle = std::thread::Builder::new()
            .name("clap-test".to_string())
            .stack_size(16 * 1024 * 1024)
            .spawn(f)
            .expect("spawn test thread");
        if let Err(panic) = handle.join() {
            std::panic::resume_unwind(panic);
        }
    }

    use super::*;
    use std::collections::BTreeSet;

    #[test]
    fn english_catalog_command_descriptions_match_clap() {
        on_large_stack(|| {
            let command = Cli::command();
            let english = i18n::catalog(Locale::En);
            assert_eq!(
                command.get_about().map(ToString::to_string),
                english.get(i18n_keys::CLI_ABOUT).map(str::to_string)
            );
            assert_eq!(
                command.get_after_help().map(ToString::to_string),
                english.get(i18n_keys::CLI_AFTER_HELP).map(str::to_string)
            );
            let names: BTreeSet<String> = command
                .get_subcommands()
                .map(|sub| sub.get_name().to_string())
                .collect();
            let declared: BTreeSet<String> = i18n_keys::CLI_COMMAND_NAMES
                .iter()
                .map(|name| (*name).to_string())
                .collect();
            assert_eq!(names, declared, "top-level CLI command names drifted");
            for sub in command.get_subcommands() {
                let key = i18n_keys::cli_command_about_key(sub.get_name());
                assert_eq!(
                    sub.get_about().map(ToString::to_string).as_deref(),
                    english.get(&key),
                    "English catalog about drift for `{}`",
                    sub.get_name()
                );
            }
        });
    }

    #[test]
    fn localized_command_tree_uses_translations() {
        on_large_stack(|| {
            let command = i18n::localize_command(Cli::command(), Locale::De);
            assert_eq!(
                command.get_about().map(ToString::to_string),
                Some(i18n::tr(Locale::De, i18n_keys::CLI_ABOUT).to_string())
            );
            let backup = command
                .get_subcommands()
                .find(|sub| sub.get_name() == "backup")
                .expect("backup subcommand");
            assert_eq!(
                backup.get_about().map(ToString::to_string),
                Some(i18n::tr(Locale::De, "cli.cmd.backup.about").to_string())
            );
            let english_backup = i18n::tr(Locale::En, "cli.cmd.backup.about");
            assert_ne!(i18n::tr(Locale::De, "cli.cmd.backup.about"), english_backup);
        });
    }

    #[test]
    fn secret_set_and_delete_use_backend_and_never_echo_secret() {
        use limnium_core::credentials::{KeychainBackend as _, MemoryKeychain};

        let backend = MemoryKeychain::new();
        let stored = secret_set_with("keychain:limnium-test/api", "TOP-SECRET-VALUE", &backend)
            .expect("store secret");
        assert_eq!(stored["reference"], "keychain:limnium-test/api");
        assert_eq!(stored["stored"], true);
        assert!(
            !stored.to_string().contains("TOP-SECRET-VALUE"),
            "secret never echoed: {stored}"
        );
        let entry = backend
            .get("limnium-test", "api")
            .expect("backend get")
            .expect("entry present");
        assert_eq!(entry.expose(), "TOP-SECRET-VALUE");

        let deleted =
            secret_delete_with("keychain:limnium-test/api", &backend).expect("delete secret");
        assert_eq!(deleted["deleted"], true);
        let again = secret_delete_with("keychain:limnium-test/api", &backend)
            .expect("delete missing secret");
        assert_eq!(again["deleted"], false);

        let error = secret_set_with("env:MY_TOKEN", "value", &backend)
            .expect_err("env reference is read-only")
            .to_string();
        assert!(error.contains("only keychain"), "{error}");
        let error = secret_delete_with("file:/tmp/key", &backend)
            .expect_err("file reference is read-only")
            .to_string();
        assert!(error.contains("only keychain"), "{error}");
        assert!(
            secret_set_with("keychain:limnium-test", "value", &backend).is_err(),
            "malformed keychain reference is refused"
        );
    }
    #[test]
    fn exclusion_flags_parse_and_validate() {
        let err = parse_exclusion_flags(&["/".to_string()], None, None, None, false)
            .expect_err("root pattern");
        assert!(matches!(err, limnium_core::VaultError::InvalidInput(_)));
        let err = parse_exclusion_flags(&["*.iso".to_string()], None, None, None, true)
            .expect_err("clear + exclude");
        assert!(err.to_string().contains("--clear-exclusions"));
        let cleared = parse_exclusion_flags(&[], None, None, None, true)
            .expect("clear")
            .expect("clear yields rules");
        assert!(cleared.is_empty());
        assert!(parse_exclusion_flags(&[], None, None, None, false)
            .expect("no flags")
            .is_none());
        let rules = parse_exclusion_flags(
            &[" *.iso ".to_string(), "node_modules/".to_string()],
            None,
            Some("4KB"),
            Some("2MB"),
            false,
        )
        .expect("rules")
        .expect("some rules");
        assert_eq!(rules.patterns, vec!["*.iso", "node_modules/"]);
        assert_eq!(rules.min_size, Some(4_000));
        assert_eq!(rules.max_size, Some(2_000_000));

        let dir = std::env::temp_dir().join(format!("limnium-excl-flags-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("dir");
        let file = dir.join("excludes.txt");
        std::fs::write(&file, "# junk\n\n*.tmp\ncache/\n").expect("write");
        let from_file = parse_exclusion_flags(&[], Some(&file), None, None, false)
            .expect("file")
            .expect("rules");
        assert_eq!(from_file.patterns, vec!["*.tmp", "cache/"]);
        let err = parse_exclusion_flags(&[], None, Some("1GB"), Some("1KB"), false)
            .expect_err("inverted");
        assert!(matches!(err, limnium_core::VaultError::InvalidInput(_)));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn cli_parses_exclusion_flags_on_backup_and_schedule() {
        on_large_stack(|| {
            let cli = Cli::try_parse_from([
                "limnium",
                "backup",
                "/data",
                "--exclude",
                "*.iso",
                "--exclude-file",
                "/tmp/ex.txt",
                "--exclude-min-size",
                "4KB",
                "--exclude-max-size",
                "1GB",
            ])
            .expect("parse backup");
            match cli.cmd {
                Cmd::Backup {
                    exclude,
                    exclude_file,
                    exclude_min_size,
                    exclude_max_size,
                    ..
                } => {
                    assert_eq!(exclude, vec!["*.iso"]);
                    assert_eq!(
                        exclude_file.as_deref(),
                        Some(std::path::Path::new("/tmp/ex.txt"))
                    );
                    assert_eq!(exclude_min_size.as_deref(), Some("4KB"));
                    assert_eq!(exclude_max_size.as_deref(), Some("1GB"));
                }
                _ => panic!("expected Backup"),
            }
            let cli = Cli::try_parse_from([
                "limnium",
                "schedule",
                "--exclude",
                "*.tmp",
                "--exclude-source",
                "/data",
                "--clear-exclusions",
            ])
            .expect("parse schedule");
            match cli.cmd {
                Cmd::Schedule {
                    exclude,
                    exclude_source,
                    clear_exclusions,
                    ..
                } => {
                    assert_eq!(exclude, vec!["*.tmp"]);
                    assert_eq!(
                        exclude_source.as_deref(),
                        Some(std::path::Path::new("/data"))
                    );
                    assert!(clear_exclusions);
                }
                _ => panic!("expected Schedule"),
            }
        });
    }

    #[test]
    fn exclusion_flags_reach_daemon_requests() {
        on_large_stack(|| {
            let cli = Cli::try_parse_from([
                "limnium",
                "--daemon",
                "backup",
                "/data",
                "--exclude",
                "*.iso",
                "--exclude-max-size",
                "1GB",
            ])
            .expect("parse");
            match daemon_request(&cli.cmd).expect("backup request") {
                Request::Backup {
                    exclusions: Some(rules),
                } => {
                    assert_eq!(rules.patterns, vec!["*.iso"]);
                    assert_eq!(rules.max_size, Some(1_000_000_000));
                }
                _ => panic!("expected Backup with exclusions"),
            }
            let cli = Cli::try_parse_from([
                "limnium",
                "--daemon",
                "schedule",
                "--exclude",
                "*.tmp",
                "--exclude-source",
                "/data",
            ])
            .expect("parse schedule");
            match daemon_request(&cli.cmd).expect("schedule request") {
                Request::ScheduleSet {
                    exclusions: Some(update),
                    ..
                } => {
                    assert_eq!(update.source.as_deref(), Some("/data"));
                    assert_eq!(update.exclusions.patterns, vec!["*.tmp"]);
                }
                _ => panic!("expected ScheduleSet with exclusions"),
            }
            let cli =
                Cli::try_parse_from(["limnium", "--daemon", "schedule", "--clear-exclusions"])
                    .expect("parse clear");
            match daemon_request(&cli.cmd).expect("clear request") {
                Request::ScheduleSet {
                    exclusions: Some(update),
                    ..
                } => {
                    assert!(update.source.is_none());
                    assert!(update.exclusions.is_empty());
                }
                _ => panic!("expected ScheduleSet clear"),
            }
            let cli = Cli::try_parse_from(["limnium", "--daemon", "backup", "/data"])
                .expect("parse plain");
            match daemon_request(&cli.cmd).expect("plain backup request") {
                Request::Backup { exclusions: None } => {}
                _ => panic!("expected plain Backup"),
            }
        });
    }

    #[test]
    fn backup_profile_accepts_every_engine_profile_and_rejects_unknown() {
        on_large_stack(|| {
            for name in limnium_core::profile::names() {
                let cli = Cli::try_parse_from(["limnium", "backup", "/data", "--profile", name])
                    .unwrap_or_else(|error| panic!("profile `{name}` rejected: {error}"));
                match cli.cmd {
                    Cmd::Backup { profile, .. } => {
                        assert_eq!(profile.as_deref(), Some(name));
                    }
                    _ => panic!("expected Backup"),
                }
            }
            let message =
                match Cli::try_parse_from(["limnium", "backup", "/data", "--profile", "bogus"]) {
                    Ok(_) => panic!("unknown profile must be rejected"),
                    Err(error) => error.to_string(),
                };
            assert!(message.contains("unknown profile `bogus`"), "{message}");
            for name in limnium_core::profile::names() {
                assert!(message.contains(name), "error misses `{name}`: {message}");
            }
        });
    }

    #[test]
    fn backup_help_lists_every_engine_profile() {
        on_large_stack(|| {
            let mut command = Cli::command();
            let backup = command
                .find_subcommand_mut("backup")
                .expect("backup subcommand");
            let help = backup.render_long_help().to_string();
            for name in limnium_core::profile::names() {
                assert!(
                    help.contains(name),
                    "`limnium backup --help` misses `{name}`"
                );
            }
            assert!(help.contains("archive-tier default"), "{help}");
            assert!(help.contains("active-tier default"), "{help}");
        });
    }
}
