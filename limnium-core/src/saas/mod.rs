//! `SaaS` data as backup sources (#219): Google Workspace (Drive, Gmail,
//! Calendar), Microsoft 365 (`OneDrive`, Outlook mail), and Nextcloud
//! (`WebDAV`).
//!
//! A source is a read-only mirror of cloud data materialized under
//! `<vault>/sources/<id>/mirror/` and snapshotted into the vault on
//! every sync. Each provider pulls only deltas after the first sync
//! through a resumable per-source cursor persisted in
//! `<vault>/sources/<id>/state.json`; a cursor advances only after the
//! delta was fetched and materialized. Remote deletions remove the
//! mirror file and append a [`SourceTombstone`] record
//! (`<vault>/sources/<id>/tombstones.json`); older snapshots keep the
//! deleted bytes.
//!
//! Stored formats are open: Gmail and Outlook messages as `.eml`
//! (RFC 822 bytes) plus JSON metadata, Calendar events as `.ics`
//! (RFC 5545) plus JSON metadata, Google native documents exported as
//! Office Open XML (`.docx`/`.xlsx`/`.pptx`), and raw JSON metadata
//! sidecars for every service.
//!
//! Credentials are references only: OAuth token references
//! (`file:PATH` or `keychain:SERVICE/ACCOUNT`), optional
//! client-secret references (`env:`/`file:`/`keychain:`), and Nextcloud
//! share-scoped app passwords as `keychain:SERVICE/ACCOUNT` references.
//! Nothing is contacted until a source is configured and synced, and
//! no telemetry is produced.

mod enterprise;
mod export;

pub(crate) use enterprise::{prune_prefix, store_json_unchanged_aware, store_unchanged_aware};
mod google;
mod http;
mod microsoft;
mod nextcloud;

pub use export::{
    estimate_source_cost, export_source, scheduled_source_ids, source_cost_estimate, verify_source,
    SourceConflict, SourceCostEstimate, SourceExportFormat, SourceExportOptions,
    SourceExportReport, SourceExportedFile, SourceSizeMismatch, SourceVerifyReport,
};

pub use google::{
    render_event_ics, GmailAttachmentMetadata, GmailMessageMetadata, IcsAttendee, IcsEvent,
    IcsEventTime,
};
pub use microsoft::OutlookMetadata;

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use serde::{Deserialize, Serialize};

use crate::credentials::{KeychainBackend, SystemKeychain};
use crate::error::{Result, VaultError};
use crate::oauth::{self, OAuthError};
use crate::vault::{now_ms, SnapshotEntry, SnapshotOptions, Vault};

/// Source configuration file inside the vault directory.
pub const SOURCES_CONFIG_FILE: &str = "sources.json";
/// Directory holding per-source state and mirrors.
pub const SOURCES_DIR: &str = "sources";
/// Per-source state file name (cursor, item map, tombstones).
pub const SOURCE_STATE_FILE: &str = "state.json";
/// Per-source tombstone manifest file name.
pub const SOURCE_TOMBSTONE_FILE: &str = "tombstones.json";
/// Per-source mirror directory name (the snapshot source tree).
pub const SOURCE_MIRROR_DIR: &str = "mirror";
/// Source state layout version.
pub const SOURCE_STATE_VERSION: u32 = 1;
/// Tombstone manifest layout version.
pub const SOURCE_TOMBSTONE_VERSION: u32 = 1;
/// Default attempt count for retryable source requests.
pub const DEFAULT_MAX_ATTEMPTS: u32 = oauth::DEFAULT_MAX_ATTEMPTS;
/// Default base retry delay in milliseconds (exponential backoff).
pub const DEFAULT_RETRY_DELAY_MS: u64 = oauth::DEFAULT_RETRY_DELAY_MS;
/// Default per-request timeout in seconds.
pub const DEFAULT_TIMEOUT_SECS: u64 = oauth::DEFAULT_TIMEOUT_SECS;
/// Default cap for a server `Retry-After` delay in milliseconds.
pub const DEFAULT_MAX_RETRY_AFTER_MS: u64 = 60_000;
/// Default Nextcloud chunk size for ranged `WebDAV` reads (1 MiB).
pub const DEFAULT_CHUNK_BYTES: u64 = 1024 * 1024;
/// Default Google Drive API base.
pub const DEFAULT_DRIVE_BASE: &str = "https://www.googleapis.com/drive/v3";
/// Default Gmail API base.
pub const DEFAULT_GMAIL_BASE: &str = "https://gmail.googleapis.com/gmail/v1";
/// Default Google Calendar API base.
pub const DEFAULT_CALENDAR_BASE: &str = "https://www.googleapis.com/calendar/v3";
/// Default Google OAuth token endpoint.
pub const DEFAULT_GOOGLE_TOKEN_URL: &str = "https://oauth2.googleapis.com/token";
/// Default Microsoft Graph base.
pub const DEFAULT_GRAPH_BASE: &str = "https://graph.microsoft.com/v1.0";
/// Default Microsoft OAuth token endpoint.
pub const DEFAULT_MICROSOFT_TOKEN_URL: &str =
    "https://login.microsoftonline.com/common/oauth2/v2.0/token";
/// Default Google People (`Contacts`) API base.
pub const DEFAULT_PEOPLE_BASE: &str = "https://people.googleapis.com/v1";
/// Default Google Chat API base.
pub const DEFAULT_CHAT_BASE: &str = "https://chat.googleapis.com/v1";
/// Default Google Admin SDK Directory API base.
pub const DEFAULT_ADMIN_BASE: &str = "https://admin.googleapis.com/admin/directory/v1";
/// Default Salesforce OAuth token endpoint.
pub const DEFAULT_SALESFORCE_TOKEN_URL: &str = "https://login.salesforce.com/services/oauth2/token";
/// Default Slack OAuth token-rotation endpoint.
pub const DEFAULT_SLACK_TOKEN_URL: &str = "https://slack.com/api/oauth.v2.access";
/// Default Box OAuth token endpoint.
pub const DEFAULT_BOX_TOKEN_URL: &str = "https://api.box.com/oauth2/token";
/// Default Dropbox OAuth token endpoint.
pub const DEFAULT_DROPBOX_TOKEN_URL: &str = "https://api.dropboxapi.com/oauth2/token";
/// Default Atlassian (`Jira`/`Confluence`) OAuth token endpoint.
pub const DEFAULT_ATLASSIAN_TOKEN_URL: &str = "https://auth.atlassian.com/oauth/token";
/// Read-only OAuth scopes for Google Workspace sources.
pub const GOOGLE_WORKSPACE_SCOPE: &str = "https://www.googleapis.com/auth/drive.readonly \
    https://www.googleapis.com/auth/gmail.readonly \
    https://www.googleapis.com/auth/calendar.readonly \
    https://www.googleapis.com/auth/contacts.readonly \
    https://www.googleapis.com/auth/chat.messages.readonly \
    https://www.googleapis.com/auth/chat.spaces.readonly \
    https://www.googleapis.com/auth/admin.directory.user.readonly \
    https://www.googleapis.com/auth/admin.directory.group.readonly \
    https://www.googleapis.com/auth/admin.directory.orgunit.readonly";
/// Read-only OAuth scopes for Microsoft 365 sources.
pub const MICROSOFT_365_SCOPE: &str = "Files.Read offline_access Mail.Read \
    Mail.ReadWrite offline_access Calendars.Read Contacts.Read \
    Sites.Read.All Team.ReadBasic.All ChannelMessage.Read.All Channel.ReadBasic.All \
    Group.Read.All Directory.Read.All User.Read offline_access";
/// Default snapshot tag prefix (`source:<id>`).
pub const SOURCE_TAG_PREFIX: &str = "source:";

fn default_state_version() -> u32 {
    SOURCE_STATE_VERSION
}

fn default_chunk_bytes() -> u64 {
    DEFAULT_CHUNK_BYTES
}

fn default_max_attempts() -> u32 {
    DEFAULT_MAX_ATTEMPTS
}

fn default_retry_delay_ms() -> u64 {
    DEFAULT_RETRY_DELAY_MS
}

fn default_timeout_secs() -> u64 {
    DEFAULT_TIMEOUT_SECS
}

fn default_max_retry_after_ms() -> u64 {
    DEFAULT_MAX_RETRY_AFTER_MS
}

/// Supported `SaaS` source providers.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum SourceKind {
    /// Google Workspace: Drive, Gmail, Calendar, Contacts, Chat, Admin.
    GoogleWorkspace,
    /// Microsoft 365: `OneDrive`, Outlook mail, Exchange, `SharePoint`,
    /// Teams, Entra metadata.
    #[serde(rename = "microsoft-365")]
    Microsoft365,
    /// Nextcloud over `WebDAV`.
    Nextcloud,
    /// Salesforce (`REST` `query`/`queryAll`, objects and `ContentVersion`).
    Salesforce,
    /// `ServiceNow` `Table` API (`incident`, `problem`, ...).
    ServiceNow,
    /// Slack channels, users, messages, and files.
    Slack,
    /// Box folders, files, and events stream.
    Box,
    /// Dropbox folder listing/delta cursor and files.
    Dropbox,
    /// `Jira` Cloud issues, comments, and attachments.
    Jira,
    /// `Confluence` Cloud spaces, pages, and attachments.
    Confluence,
    /// GitHub repositories, issues, pull requests, releases, files, LFS.
    GitHub,
    /// GitLab projects, issues, merge requests, releases, files, LFS.
    GitLab,
}

impl SourceKind {
    /// Parse a source kind name.
    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        match text.trim().to_ascii_lowercase().as_str() {
            "google-workspace" | "google_workspace" | "googleworkspace" | "google"
            | "workspace" | "gworkspace" => Some(Self::GoogleWorkspace),
            "microsoft-365" | "microsoft_365" | "microsoft365" | "m365" | "microsoft"
            | "office" | "office365" => Some(Self::Microsoft365),
            "nextcloud" => Some(Self::Nextcloud),
            "salesforce" | "sfdc" => Some(Self::Salesforce),
            "servicenow" | "service-now" | "snow" => Some(Self::ServiceNow),
            "slack" => Some(Self::Slack),
            "box" => Some(Self::Box),
            "dropbox" => Some(Self::Dropbox),
            "jira" => Some(Self::Jira),
            "confluence" => Some(Self::Confluence),
            "github" | "gh" => Some(Self::GitHub),
            "gitlab" | "gl" => Some(Self::GitLab),
            _ => None,
        }
    }

    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::GoogleWorkspace => "google-workspace",
            Self::Microsoft365 => "microsoft-365",
            Self::Nextcloud => "nextcloud",
            Self::Salesforce => "salesforce",
            Self::ServiceNow => "servicenow",
            Self::Slack => "slack",
            Self::Box => "box",
            Self::Dropbox => "dropbox",
            Self::Jira => "jira",
            Self::Confluence => "confluence",
            Self::GitHub => "github",
            Self::GitLab => "gitlab",
        }
    }

    /// Default services when a source does not name a subset.
    #[must_use]
    pub fn default_services(self) -> Vec<String> {
        match self {
            Self::GoogleWorkspace => vec![
                "drive".to_string(),
                "gmail".to_string(),
                "calendar".to_string(),
            ],
            Self::Microsoft365 => vec!["onedrive".to_string(), "outlook".to_string()],
            Self::Nextcloud => vec!["webdav".to_string()],
            Self::Salesforce => vec![
                "objects".to_string(),
                "attachments".to_string(),
                "metadata".to_string(),
            ],
            Self::ServiceNow => vec!["tables".to_string(), "attachments".to_string()],
            Self::Slack => vec![
                "channels".to_string(),
                "users".to_string(),
                "files".to_string(),
            ],
            Self::Box | Self::Dropbox => vec!["files".to_string()],
            Self::Jira => vec!["issues".to_string(), "attachments".to_string()],
            Self::Confluence => vec!["pages".to_string(), "attachments".to_string()],
            Self::GitHub => vec![
                "repos".to_string(),
                "issues".to_string(),
                "pulls".to_string(),
                "releases".to_string(),
                "files".to_string(),
                "lfs".to_string(),
            ],
            Self::GitLab => vec![
                "repos".to_string(),
                "issues".to_string(),
                "merge_requests".to_string(),
                "releases".to_string(),
                "files".to_string(),
                "lfs".to_string(),
            ],
        }
    }

    /// True when `service` is a recognized service for this kind.
    #[must_use]
    pub fn supports_service(self, service: &str) -> bool {
        match self {
            Self::GoogleWorkspace => {
                matches!(
                    service,
                    "drive" | "gmail" | "calendar" | "contacts" | "chat" | "admin"
                )
            }
            Self::Microsoft365 => matches!(
                service,
                "onedrive" | "outlook" | "exchange" | "sharepoint" | "teams" | "entra"
            ),
            Self::Nextcloud => service == "webdav",
            Self::Salesforce => matches!(service, "objects" | "attachments" | "metadata"),
            Self::ServiceNow => matches!(service, "tables" | "attachments"),
            Self::Slack => matches!(service, "channels" | "users" | "files"),
            Self::Box | Self::Dropbox => service == "files",
            Self::Jira => matches!(service, "issues" | "attachments"),
            Self::Confluence => matches!(service, "pages" | "attachments"),
            Self::GitHub => matches!(
                service,
                "repos" | "issues" | "pulls" | "releases" | "files" | "lfs"
            ),
            Self::GitLab => matches!(
                service,
                "repos" | "issues" | "merge_requests" | "releases" | "files" | "lfs"
            ),
        }
    }

    /// True when the kind authenticates with an OAuth refresh-token
    /// reference (`token_ref` + `client_id`).
    #[must_use]
    pub fn is_oauth(self) -> bool {
        !matches!(self, Self::Nextcloud | Self::GitHub | Self::GitLab)
    }

    /// True when the kind authenticates with a keychain-only static API
    /// token (`credential_ref`).
    #[must_use]
    pub fn is_keychain_token(self) -> bool {
        matches!(self, Self::GitHub | Self::GitLab)
    }

    /// Default OAuth token endpoint for the OAuth-backed kinds.
    #[must_use]
    pub fn default_token_url(self) -> Option<&'static str> {
        match self {
            Self::GoogleWorkspace => Some(DEFAULT_GOOGLE_TOKEN_URL),
            Self::Microsoft365 => Some(DEFAULT_MICROSOFT_TOKEN_URL),
            Self::Nextcloud | Self::GitHub | Self::GitLab | Self::ServiceNow => None,
            Self::Salesforce => Some(DEFAULT_SALESFORCE_TOKEN_URL),
            Self::Slack => Some(DEFAULT_SLACK_TOKEN_URL),
            Self::Box => Some(DEFAULT_BOX_TOKEN_URL),
            Self::Dropbox => Some(DEFAULT_DROPBOX_TOKEN_URL),
            Self::Jira | Self::Confluence => Some(DEFAULT_ATLASSIAN_TOKEN_URL),
        }
    }

    /// True when the kind requires an explicit API base or site (no
    /// public default endpoint).
    #[must_use]
    pub fn needs_site(self) -> bool {
        matches!(
            self,
            Self::Salesforce | Self::ServiceNow | Self::Jira | Self::Confluence
        )
    }

    /// True when the kind takes a remote root path (`remote_path`).
    #[must_use]
    pub fn uses_remote_path(self) -> bool {
        matches!(self, Self::Nextcloud | Self::Box | Self::Dropbox)
    }
}

impl fmt::Display for SourceKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// One configured `SaaS` source in `<vault>/sources.json`. Contains only
/// credential references and endpoint overrides — never raw tokens or
/// secrets (`deny_unknown_fields` refuses `access_token` etc.).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SourceEndpoint {
    /// Source id (`[A-Za-z0-9._-]`, used as the state directory name).
    pub id: String,
    /// Provider kind.
    pub kind: SourceKind,
    /// Services to sync (empty = kind defaults).
    #[serde(default)]
    pub services: Vec<String>,
    /// OAuth token reference (`file:PATH` JSON token file or
    /// `keychain:SERVICE/ACCOUNT`), required for Google/Microsoft.
    #[serde(default)]
    pub token_ref: String,
    /// OAuth client id used for refresh-token exchange.
    #[serde(default)]
    pub client_id: String,
    /// OAuth client-secret reference (`env:VAR`, `file:PATH`, or
    /// `keychain:SERVICE/ACCOUNT`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_secret_ref: Option<String>,
    /// OAuth token endpoint override.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token_url: Option<String>,
    /// Google Drive API base override.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub drive_base: Option<String>,
    /// Gmail API base override.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gmail_base: Option<String>,
    /// Google Calendar API base override.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub calendar_base: Option<String>,
    /// Google People (`Contacts`) API base override.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub people_base: Option<String>,
    /// Google Chat API base override.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub chat_base: Option<String>,
    /// Google Admin SDK Directory API base override.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub admin_base: Option<String>,
    /// Calendar ids to sync (empty = `primary`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub calendars: Vec<String>,
    /// Microsoft Graph API base override.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub graph_base: Option<String>,
    /// Outlook mail folders to sync (empty = `inbox`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub mail_folders: Vec<String>,
    /// Generic API base override for enterprise connectors (the API
    /// root: e.g. `https://acme.atlassian.net/rest/api/3`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub api_base: Option<String>,
    /// Keychain-only static API token / personal-access-token reference
    /// (`keychain:SERVICE/ACCOUNT`) for GitHub and GitLab.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub credential_ref: String,
    /// Provider site/instance host or URL (`acme.atlassian.net`,
    /// `https://acme.my.salesforce.com`, `ServiceNow` instance).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub site: Option<String>,
    /// Organization/group name (GitHub org, GitLab group).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub organization: Option<String>,
    /// Repository filter (`owner/repo` for GitHub, `group/project` for
    /// GitLab; empty = every accessible repository).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub repositories: Vec<String>,
    /// Project keys (`Jira`) or space keys (`Confluence`) to sync.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub projects: Vec<String>,
    /// Objects/tables to sync (`Salesforce` objects, `ServiceNow` tables).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tables: Vec<String>,
    /// Channel ids/names to sync (Slack; empty = every conversation).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub channels: Vec<String>,
    /// Optional daemon cadence for scheduled source sync (seconds).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sync_every_secs: Option<u64>,
    /// Nextcloud base URL (`https://cloud.example.com`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub endpoint: Option<String>,
    /// Nextcloud user name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    /// Nextcloud share-scoped app password reference; must be a
    /// `keychain:SERVICE/ACCOUNT` reference.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub app_password_ref: Option<String>,
    /// Nextcloud remote folder to mirror (default `/`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remote_path: Option<String>,
    /// Nextcloud chunk size for ranged reads.
    #[serde(default = "default_chunk_bytes")]
    pub chunk_bytes: u64,
    /// Attempts per request for retryable failures (minimum 1).
    #[serde(default = "default_max_attempts")]
    pub max_attempts: u32,
    /// Base retry delay in milliseconds (exponential).
    #[serde(default = "default_retry_delay_ms")]
    pub retry_delay_ms: u64,
    /// Per-request timeout in seconds.
    #[serde(default = "default_timeout_secs")]
    pub timeout_secs: u64,
    /// Cap for a server `Retry-After` delay in milliseconds.
    #[serde(default = "default_max_retry_after_ms")]
    pub max_retry_after_ms: u64,
}

impl SourceEndpoint {
    /// Build an endpoint with defaults for everything except `id`/`kind`.
    #[must_use]
    pub fn new(id: impl Into<String>, kind: SourceKind) -> Self {
        Self {
            id: id.into(),
            kind,
            services: Vec::new(),
            token_ref: String::new(),
            client_id: String::new(),
            client_secret_ref: None,
            token_url: None,
            drive_base: None,
            gmail_base: None,
            calendar_base: None,
            people_base: None,
            chat_base: None,
            admin_base: None,
            calendars: Vec::new(),
            graph_base: None,
            mail_folders: Vec::new(),
            api_base: None,
            credential_ref: String::new(),
            site: None,
            organization: None,
            repositories: Vec::new(),
            projects: Vec::new(),
            tables: Vec::new(),
            channels: Vec::new(),
            sync_every_secs: None,
            endpoint: None,
            username: None,
            app_password_ref: None,
            remote_path: None,
            chunk_bytes: DEFAULT_CHUNK_BYTES,
            max_attempts: DEFAULT_MAX_ATTEMPTS,
            retry_delay_ms: DEFAULT_RETRY_DELAY_MS,
            timeout_secs: DEFAULT_TIMEOUT_SECS,
            max_retry_after_ms: DEFAULT_MAX_RETRY_AFTER_MS,
        }
    }

    /// Normalized, deduplicated, sorted service list.
    pub fn effective_services(&self) -> std::result::Result<Vec<String>, SourceError> {
        let mut services: BTreeSet<String> = BTreeSet::new();
        if self.services.is_empty() {
            services.extend(self.kind.default_services());
        } else {
            for service in &self.services {
                let normalized = service.trim().to_ascii_lowercase();
                if !self.kind.supports_service(&normalized) {
                    return Err(SourceError::Config(format!(
                        "unsupported service `{service}` for {} (supported: {})",
                        self.kind,
                        self.kind.default_services().join(", ")
                    )));
                }
                services.insert(normalized);
            }
        }
        Ok(services.into_iter().collect())
    }

    /// Calendar ids to sync (`primary` when none are configured).
    #[must_use]
    pub fn effective_calendars(&self) -> Vec<String> {
        let mut out: Vec<String> = if self.calendars.is_empty() {
            vec!["primary".to_string()]
        } else {
            self.calendars.clone()
        };
        out.sort();
        out.dedup();
        out
    }

    /// Outlook mail folders to sync (`inbox` when none are configured).
    #[must_use]
    pub fn effective_mail_folders(&self) -> Vec<String> {
        let mut out: Vec<String> = if self.mail_folders.is_empty() {
            vec!["inbox".to_string()]
        } else {
            self.mail_folders.clone()
        };
        out.sort();
        out.dedup();
        out
    }

    #[must_use]
    pub fn drive_base(&self) -> &str {
        self.drive_base
            .as_deref()
            .unwrap_or(DEFAULT_DRIVE_BASE)
            .trim_end_matches('/')
    }

    #[must_use]
    pub fn gmail_base(&self) -> &str {
        self.gmail_base
            .as_deref()
            .unwrap_or(DEFAULT_GMAIL_BASE)
            .trim_end_matches('/')
    }

    #[must_use]
    pub fn calendar_base(&self) -> &str {
        self.calendar_base
            .as_deref()
            .unwrap_or(DEFAULT_CALENDAR_BASE)
            .trim_end_matches('/')
    }

    #[must_use]
    pub fn people_base(&self) -> &str {
        self.people_base
            .as_deref()
            .unwrap_or(DEFAULT_PEOPLE_BASE)
            .trim_end_matches('/')
    }

    #[must_use]
    pub fn chat_base(&self) -> &str {
        self.chat_base
            .as_deref()
            .unwrap_or(DEFAULT_CHAT_BASE)
            .trim_end_matches('/')
    }

    #[must_use]
    pub fn admin_base(&self) -> &str {
        self.admin_base
            .as_deref()
            .unwrap_or(DEFAULT_ADMIN_BASE)
            .trim_end_matches('/')
    }

    /// Effective API root for enterprise connectors: explicit
    /// `api_base`, otherwise the kind's public default or the `site`
    /// host with the provider's API path.
    #[must_use]
    pub fn effective_api_base(&self) -> Option<String> {
        if let Some(base) = self.api_base.as_deref().map(str::trim) {
            if !base.is_empty() {
                return Some(base.trim_end_matches('/').to_string());
            }
        }
        let public = match self.kind {
            SourceKind::Slack => Some("https://slack.com/api"),
            SourceKind::Box => Some("https://api.box.com/2.0"),
            SourceKind::Dropbox => Some("https://api.dropboxapi.com/2"),
            SourceKind::GitHub => Some("https://api.github.com"),
            SourceKind::GitLab => Some("https://gitlab.com/api/v4"),
            _ => None,
        };
        if let Some(base) = public {
            return Some(base.to_string());
        }
        let site = self.site.as_deref()?.trim().trim_end_matches('/');
        if site.is_empty() {
            return None;
        }
        let root = if site.starts_with("http://") || site.starts_with("https://") {
            site.trim_end_matches('/').to_string()
        } else {
            format!("https://{site}")
        };
        Some(match self.kind {
            SourceKind::Salesforce => format!("{root}/services/data/v60.0"),
            SourceKind::Jira => format!("{root}/rest/api/3"),
            SourceKind::Confluence => format!("{root}/wiki/rest/api"),
            _ => root,
        })
    }

    /// Effective OAuth token endpoint (explicit override, kind default,
    /// or `ServiceNow`'s instance-derived token URL).
    #[must_use]
    pub fn effective_token_url(&self) -> Option<String> {
        if let Some(url) = self.token_url.as_deref().map(str::trim) {
            if !url.is_empty() {
                return Some(url.to_string());
            }
        }
        if let Some(url) = self.kind.default_token_url() {
            return Some(url.to_string());
        }
        if self.kind == SourceKind::ServiceNow {
            return self
                .effective_api_base()
                .map(|base| format!("{}/oauth_token.do", base.trim_end_matches('/')));
        }
        None
    }

    #[must_use]
    pub fn graph_base(&self) -> &str {
        self.graph_base
            .as_deref()
            .unwrap_or(DEFAULT_GRAPH_BASE)
            .trim_end_matches('/')
    }

    /// Validate configuration without touching credentials or network.
    #[allow(clippy::too_many_lines)]
    pub fn validate(&self) -> std::result::Result<(), SourceError> {
        validate_source_id(&self.id)?;
        let _ = self.effective_services()?;
        if self.max_attempts == 0 {
            return Err(SourceError::Config(
                "max_attempts must be at least 1".to_string(),
            ));
        }
        if self.timeout_secs == 0 {
            return Err(SourceError::Config(
                "timeout_secs must be at least 1".to_string(),
            ));
        }
        if self.chunk_bytes == 0 {
            return Err(SourceError::Config(
                "chunk_bytes must be at least 1".to_string(),
            ));
        }
        if self.sync_every_secs == Some(0) {
            return Err(SourceError::Config(
                "sync_every_secs must be at least 1".to_string(),
            ));
        }
        match self.kind {
            SourceKind::GoogleWorkspace => self.validate_oauth(
                self.drive_base(),
                self.gmail_base(),
                self.calendar_base(),
                "calendar id",
                &self.effective_calendars(),
            )?,
            SourceKind::Microsoft365 => self.validate_oauth(
                self.graph_base(),
                self.graph_base(),
                self.graph_base(),
                "mail folder",
                &self.effective_mail_folders(),
            )?,
            SourceKind::Nextcloud => self.validate_nextcloud()?,
            kind if kind.is_oauth() => self.validate_enterprise_oauth()?,
            kind if kind.is_keychain_token() => self.validate_enterprise_token()?,
            _ => {}
        }
        for (label, list, allow_slash) in [
            ("repository", &self.repositories, true),
            ("project", &self.projects, false),
            ("object/table", &self.tables, false),
            ("channel", &self.channels, false),
        ] {
            for value in list {
                validate_enterprise_list_entry(label, value, allow_slash)?;
            }
        }
        if let Some(organization) = &self.organization {
            if organization.trim().is_empty()
                || organization.chars().any(char::is_control)
                || organization.contains('\\')
                || organization
                    .split('/')
                    .any(|part| part == ".." || part.is_empty())
            {
                return Err(SourceError::Config(format!(
                    "invalid organization `{organization}`"
                )));
            }
        }
        if let Some(site) = &self.site {
            validate_site(site)?;
        }
        if matches!(self.kind, SourceKind::Box | SourceKind::Dropbox) {
            if let Some(path) = &self.remote_path {
                validate_remote_path(path, self.kind.as_str())?;
            }
        }
        Ok(())
    }

    fn validate_oauth(
        &self,
        first_base: &str,
        second_base: &str,
        third_base: &str,
        list_label: &str,
        list: &[String],
    ) -> std::result::Result<(), SourceError> {
        oauth::validate_source_token_ref(&self.token_ref)
            .map_err(|error| SourceError::Config(format!("token_ref: {error}")))?;
        if self.client_id.trim().is_empty() {
            return Err(SourceError::Config(
                "client_id must not be empty for OAuth sources".to_string(),
            ));
        }
        if let Some(reference) = &self.client_secret_ref {
            crate::credentials::validate_reference(reference)
                .map_err(|error| SourceError::Config(format!("client_secret_ref: {error}")))?;
        }
        let token_url = self
            .token_url
            .as_deref()
            .or_else(|| self.kind.default_token_url())
            .unwrap_or_default();
        oauth::validate_endpoint_url("OAuth token URL", token_url)
            .map_err(|error| SourceError::Config(error.to_string()))?;
        for (label, url) in [
            ("API base", first_base),
            ("secondary API base", second_base),
            ("tertiary API base", third_base),
        ] {
            oauth::validate_endpoint_url(label, url)
                .map_err(|error| SourceError::Config(error.to_string()))?;
        }
        for value in list {
            validate_list_entry(list_label, value)?;
        }
        Ok(())
    }

    fn validate_nextcloud(&self) -> std::result::Result<(), SourceError> {
        let endpoint = self.endpoint.as_deref().unwrap_or("");
        oauth::validate_endpoint_url("Nextcloud endpoint", endpoint)
            .map_err(|error| SourceError::Config(error.to_string()))?;
        let username = self.username.as_deref().unwrap_or("");
        if username.trim().is_empty() || username.chars().any(char::is_control) {
            return Err(SourceError::Config(
                "Nextcloud username must be non-empty and control-character free".to_string(),
            ));
        }
        let reference = self.app_password_ref.as_deref().unwrap_or("");
        let parsed = crate::credentials::CredentialRef::parse(reference).map_err(|error| {
            SourceError::Config(format!(
                "Nextcloud app_password_ref must be a keychain:SERVICE/ACCOUNT reference: {error}"
            ))
        })?;
        if parsed.keychain_parts().is_none() {
            return Err(SourceError::Config(
                "Nextcloud app_password_ref must be a keychain:SERVICE/ACCOUNT reference \
                 (share-scoped app passwords are stored in the OS keychain, never inline)"
                    .to_string(),
            ));
        }
        if let Some(path) = &self.remote_path {
            validate_remote_path(path, "Nextcloud")?;
        }
        Ok(())
    }

    fn validate_enterprise_oauth(&self) -> std::result::Result<(), SourceError> {
        oauth::validate_source_token_ref(&self.token_ref)
            .map_err(|error| SourceError::Config(format!("token_ref: {error}")))?;
        if self.client_id.trim().is_empty() {
            return Err(SourceError::Config(
                "client_id must not be empty for OAuth sources".to_string(),
            ));
        }
        if let Some(reference) = &self.client_secret_ref {
            crate::credentials::validate_reference(reference)
                .map_err(|error| SourceError::Config(format!("client_secret_ref: {error}")))?;
        }
        let token_url = self.effective_token_url().ok_or_else(|| {
            SourceError::Config(format!("{} source requires a token_url or site", self.kind))
        })?;
        oauth::validate_endpoint_url("OAuth token URL", &token_url)
            .map_err(|error| SourceError::Config(error.to_string()))?;
        if !self.kind.is_oauth() {
            return Err(SourceError::Config(format!(
                "{} is not an OAuth source",
                self.kind
            )));
        }
        let base = self.effective_api_base().ok_or_else(|| {
            SourceError::Config(format!("{} source requires an api_base or site", self.kind))
        })?;
        oauth::validate_endpoint_url("API base", &base)
            .map_err(|error| SourceError::Config(error.to_string()))?;
        Ok(())
    }

    fn validate_enterprise_token(&self) -> std::result::Result<(), SourceError> {
        let parsed =
            crate::credentials::CredentialRef::parse(&self.credential_ref).map_err(|error| {
                SourceError::Config(format!(
                    "{} credential_ref must be a keychain:SERVICE/ACCOUNT reference: {error}",
                    self.kind
                ))
            })?;
        if parsed.keychain_parts().is_none() {
            return Err(SourceError::Config(format!(
                "{} credential_ref must be a keychain:SERVICE/ACCOUNT reference \
                 (API tokens are stored in the OS keychain, never inline)",
                self.kind
            )));
        }
        let base = self.effective_api_base().ok_or_else(|| {
            SourceError::Config(format!("{} source requires an api_base or site", self.kind))
        })?;
        oauth::validate_endpoint_url("API base", &base)
            .map_err(|error| SourceError::Config(error.to_string()))?;
        Ok(())
    }
}

fn validate_remote_path(path: &str, provider: &str) -> std::result::Result<(), SourceError> {
    if path.starts_with('/')
        || path.contains('\\')
        || path.contains('\0')
        || path.split('/').any(|segment| segment == "..")
        || path.chars().any(char::is_control)
    {
        return Err(SourceError::Config(format!(
            "invalid {provider} remote_path `{path}` (relative, no '..', backslashes, \
             or control characters)"
        )));
    }
    Ok(())
}

fn validate_site(site: &str) -> std::result::Result<(), SourceError> {
    let trimmed = site.trim();
    if trimmed.is_empty()
        || trimmed.chars().any(char::is_control)
        || trimmed.chars().any(char::is_whitespace)
    {
        return Err(SourceError::Config(format!("invalid site `{site}`")));
    }
    if trimmed.starts_with("http://") || trimmed.starts_with("https://") {
        oauth::validate_endpoint_url("site URL", trimmed)
            .map_err(|error| SourceError::Config(error.to_string()))?;
    } else if !trimmed
        .chars()
        .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '.' | '-' | ':'))
    {
        return Err(SourceError::Config(format!(
            "invalid site `{site}` (hostname or https:// URL)"
        )));
    }
    Ok(())
}

fn validate_enterprise_list_entry(
    label: &str,
    value: &str,
    allow_slash: bool,
) -> std::result::Result<(), SourceError> {
    let forbidden = if allow_slash {
        value.contains('\\')
            || value.contains(':')
            || value.split('/').any(|part| part == ".." || part.is_empty())
    } else {
        value.contains(['/', '\\', ':'])
    };
    if value.trim().is_empty() || value.chars().any(char::is_control) || forbidden || value == ".."
    {
        return Err(SourceError::Config(format!("invalid {label} `{value}`")));
    }
    Ok(())
}

fn validate_list_entry(label: &str, value: &str) -> std::result::Result<(), SourceError> {
    if value.trim().is_empty()
        || value.chars().any(char::is_control)
        || value.contains(['/', '\\', ':'])
        || value == ".."
    {
        return Err(SourceError::Config(format!(
            "invalid {label} `{value}` (non-empty, no '/', '\\\\', ':', or control characters)"
        )));
    }
    Ok(())
}

fn validate_source_id(id: &str) -> std::result::Result<(), SourceError> {
    let valid = !id.is_empty()
        && id.len() <= 64
        && id != "."
        && id != ".."
        && id
            .chars()
            .next()
            .is_some_and(|ch| ch.is_ascii_alphanumeric())
        && id
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '.' | '_' | '-'));
    if !valid {
        return Err(SourceError::Config(format!(
            "invalid source id `{id}` (1-64 chars: ASCII letters/digits/'.'/'_'/'-', \
             starting alphanumeric)"
        )));
    }
    Ok(())
}

/// The vault's configured `SaaS` sources (`<vault>/sources.json`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SourceConfig {
    #[serde(default)]
    pub sources: Vec<SourceEndpoint>,
}

impl SourceConfig {
    /// Load `<vault>/sources.json`; a missing file is an empty config.
    pub fn load(vault_dir: &Path) -> Result<Self> {
        let path = vault_dir.join(SOURCES_CONFIG_FILE);
        if !path.exists() {
            return Ok(Self::default());
        }
        let text = std::fs::read_to_string(&path).map_err(|error| {
            VaultError::Corrupt(format!("cannot read {}: {error}", path.display()))
        })?;
        let config: Self = serde_json::from_str(&text)
            .map_err(|error| VaultError::Corrupt(format!("invalid sources.json: {error}")))?;
        config.validate()?;
        Ok(config)
    }

    /// Persist atomically in deterministic id order.
    pub fn save(&self, vault_dir: &Path) -> Result<()> {
        self.validate()?;
        let mut sorted = self.clone();
        sorted.sources.sort_by(|a, b| a.id.cmp(&b.id));
        let mut text = serde_json::to_string_pretty(&sorted)?;
        text.push('\n');
        crate::vault::atomic_write(&vault_dir.join(SOURCES_CONFIG_FILE), text.as_bytes())
    }

    /// Validate every source and refuse duplicate ids.
    pub fn validate(&self) -> Result<()> {
        let mut seen = BTreeSet::new();
        for source in &self.sources {
            source
                .validate()
                .map_err(|error| VaultError::Corrupt(format!("source `{}`: {error}", source.id)))?;
            if !seen.insert(source.id.clone()) {
                return Err(VaultError::Corrupt(format!(
                    "duplicate source id `{}` in sources.json",
                    source.id
                )));
            }
        }
        Ok(())
    }

    #[must_use]
    pub fn source(&self, id: &str) -> Option<&SourceEndpoint> {
        self.sources.iter().find(|source| source.id == id)
    }

    /// Add or replace a source (validated, deterministic id order).
    pub fn upsert(&mut self, endpoint: SourceEndpoint) -> Result<()> {
        endpoint
            .validate()
            .map_err(|error| VaultError::Corrupt(format!("source `{}`: {error}", endpoint.id)))?;
        self.sources.retain(|source| source.id != endpoint.id);
        self.sources.push(endpoint);
        self.sources.sort_by(|a, b| a.id.cmp(&b.id));
        Ok(())
    }

    /// Remove a source by id; returns whether it existed.
    pub fn remove(&mut self, id: &str) -> bool {
        let before = self.sources.len();
        self.sources.retain(|source| source.id != id);
        self.sources.len() != before
    }
}

/// Load `<vault>/sources.json`.
pub fn load_source_config(vault_dir: &Path) -> Result<SourceConfig> {
    SourceConfig::load(vault_dir)
}

/// Save `<vault>/sources.json`.
pub fn save_source_config(vault_dir: &Path, config: &SourceConfig) -> Result<()> {
    config.save(vault_dir)
}

/// Add or replace one source endpoint in `<vault>/sources.json`.
pub fn add_source_endpoint(vault_dir: &Path, endpoint: SourceEndpoint) -> Result<SourceConfig> {
    let mut config = SourceConfig::load(vault_dir)?;
    config.upsert(endpoint)?;
    config.save(vault_dir)?;
    Ok(config)
}

/// Remove one source endpoint from `<vault>/sources.json`.
pub fn remove_source_endpoint(vault_dir: &Path, id: &str) -> Result<SourceConfig> {
    let mut config = SourceConfig::load(vault_dir)?;
    if !config.remove(id) {
        return Err(VaultError::Corrupt(format!(
            "source `{id}` is not configured in sources.json"
        )));
    }
    config.save(vault_dir)?;
    Ok(config)
}

/// `<vault>/sources/<id>` directory (state, tombstones, mirror).
#[must_use]
pub fn source_dir(vault_dir: &Path, id: &str) -> PathBuf {
    vault_dir.join(SOURCES_DIR).join(id)
}

/// `<vault>/sources/<id>/mirror` snapshot staging root.
#[must_use]
pub fn source_mirror_dir(vault_dir: &Path, id: &str) -> PathBuf {
    source_dir(vault_dir, id).join(SOURCE_MIRROR_DIR)
}

/// One tracked source item: mirror path relative to the mirror root.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SourceItemState {
    pub path: String,
    #[serde(default)]
    pub size: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub etag: Option<String>,
}

/// One recorded remote deletion.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct SourceTombstone {
    /// Service name (`drive`, `gmail`, `calendar`, `onedrive`, `outlook`,
    /// `nextcloud`).
    pub service: String,
    /// Provider item id (or path for Nextcloud). When one calendar event
    /// or Gmail message is represented by several mirror files (`.eml`
    /// plus metadata JSON), one tombstone is recorded per deleted mirror
    /// file.
    pub item_id: String,
    /// Mirror-relative path that disappeared.
    pub path: String,
    /// Unix milliseconds of the sync that observed the deletion.
    pub deleted_at_ms: u64,
}

/// Per-source tombstone manifest (`<vault>/sources/<id>/tombstones.json`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SourceTombstoneManifest {
    #[serde(default = "default_tombstone_version")]
    pub version: u32,
    #[serde(default)]
    pub tombstones: Vec<SourceTombstone>,
}

fn default_tombstone_version() -> u32 {
    SOURCE_TOMBSTONE_VERSION
}

impl Default for SourceTombstoneManifest {
    fn default() -> Self {
        Self {
            version: SOURCE_TOMBSTONE_VERSION,
            tombstones: Vec::new(),
        }
    }
}

/// Persistent per-source sync state: resumable cursors, the item map
/// (provider id → mirror path), and the deletion tombstone log.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SourceState {
    #[serde(default = "default_state_version")]
    pub version: u32,
    #[serde(default)]
    pub source_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind: Option<SourceKind>,
    /// Google Drive `changes.list` page token.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub drive_cursor: Option<String>,
    /// Gmail `historyId` cursor.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gmail_cursor: Option<String>,
    /// Google Calendar `nextSyncToken` per calendar id.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub calendar_cursors: BTreeMap<String, String>,
    /// Microsoft Graph `OneDrive` delta link.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub onedrive_delta_link: Option<String>,
    /// Microsoft Graph Outlook delta link per mail folder.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub outlook_delta_links: BTreeMap<String, String>,
    /// Nextcloud `WebDAV` file fingerprint (`ETag`/size) per remote path.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub nextcloud_files: BTreeMap<String, SourceItemState>,
    /// Generic resumable cursors for enterprise connectors keyed by
    /// `<provider>:<scope>` (delta links, sync tokens, timestamps).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub extra_cursors: BTreeMap<String, String>,
    /// Tracked items keyed by `<service>:<id>`.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub items: BTreeMap<String, SourceItemState>,
    /// Deletion tombstones, sorted by `(service, item_id, path)`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tombstones: Vec<SourceTombstone>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_sync_ms: Option<u64>,
}

impl SourceState {
    /// Load state for `id`; a missing file is a fresh state.
    pub fn load(path: &Path, id: &str, kind: SourceKind) -> std::result::Result<Self, SourceError> {
        if !path.exists() {
            return Ok(Self {
                version: SOURCE_STATE_VERSION,
                source_id: id.to_string(),
                kind: Some(kind),
                ..Self::default()
            });
        }
        let text = std::fs::read_to_string(path).map_err(|error| {
            SourceError::Protocol(format!("cannot read {}: {error}", path.display()))
        })?;
        let mut state: Self = serde_json::from_str(&text).map_err(|error| {
            SourceError::Protocol(format!("invalid {}: {error}", path.display()))
        })?;
        if state.version != SOURCE_STATE_VERSION {
            return Err(SourceError::Protocol(format!(
                "source state version {} (supported: {SOURCE_STATE_VERSION})",
                state.version
            )));
        }
        if !state.source_id.is_empty() && state.source_id != id {
            return Err(SourceError::Protocol(format!(
                "source state belongs to `{}`, not `{id}`",
                state.source_id
            )));
        }
        if let Some(existing) = state.kind {
            if existing != kind {
                return Err(SourceError::Protocol(format!(
                    "source state kind `{existing}` does not match configured `{kind}`"
                )));
            }
        }
        state.source_id = id.to_string();
        state.kind = Some(kind);
        Ok(state)
    }

    /// Persist atomically in deterministic order.
    pub fn save(&mut self, path: &Path) -> std::result::Result<(), SourceError> {
        self.sort_tombstones();
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let mut text = serde_json::to_string_pretty(self)
            .map_err(|error| SourceError::Protocol(format!("serialize source state: {error}")))?;
        text.push('\n');
        crate::vault::atomic_write(path, text.as_bytes())?;
        Ok(())
    }

    /// Sort tombstones deterministically.
    pub fn sort_tombstones(&mut self) {
        self.tombstones.sort_by(|a, b| {
            (&a.service, &a.item_id, &a.path).cmp(&(&b.service, &b.item_id, &b.path))
        });
    }

    /// Record a deletion tombstone; returns true when it is new (an
    /// existing identical tombstone has its timestamp refreshed).
    pub fn record_tombstone(&mut self, tombstone: SourceTombstone) -> bool {
        if let Some(existing) = self.tombstones.iter_mut().find(|existing| {
            existing.service == tombstone.service
                && existing.item_id == tombstone.item_id
                && existing.path == tombstone.path
        }) {
            existing.deleted_at_ms = tombstone.deleted_at_ms;
            return false;
        }
        self.tombstones.push(tombstone);
        true
    }

    /// Cursor summary reported after a sync.
    #[must_use]
    pub fn cursors(&self) -> BTreeMap<String, String> {
        let mut out = BTreeMap::new();
        if let Some(cursor) = &self.drive_cursor {
            out.insert("drive".to_string(), cursor.clone());
        }
        if let Some(cursor) = &self.gmail_cursor {
            out.insert("gmail".to_string(), cursor.clone());
        }
        for (calendar, cursor) in &self.calendar_cursors {
            out.insert(format!("calendar:{calendar}"), cursor.clone());
        }
        if let Some(link) = &self.onedrive_delta_link {
            out.insert("onedrive".to_string(), link.clone());
        }
        for (folder, link) in &self.outlook_delta_links {
            out.insert(format!("outlook:{folder}"), link.clone());
        }
        if !self.nextcloud_files.is_empty() {
            out.insert(
                "nextcloud".to_string(),
                format!("etags:{}", self.nextcloud_files.len()),
            );
        }
        for (key, value) in &self.extra_cursors {
            out.insert(key.clone(), value.clone());
        }
        out
    }

    /// Remove and tombstone every tracked item under `key_prefix` whose
    /// key is not in `seen`.
    pub(crate) fn remove_stale_items(
        &mut self,
        plan: &mut MirrorPlan,
        service: &str,
        key_prefix: &str,
        seen: &BTreeSet<String>,
        now_ms: u64,
    ) -> std::result::Result<(), SourceError> {
        let stale: Vec<String> = self
            .items
            .keys()
            .filter(|key| key.starts_with(key_prefix) && !seen.contains(*key))
            .cloned()
            .collect();
        for key in stale {
            if let Some(item) = self.items.remove(&key) {
                let item_id = if service == "calendar" {
                    // Keys are `calendar:<calendar>:<event>`; the
                    // calendar id is not part of the tombstone item id.
                    key.split_once(':')
                        .and_then(|(_, rest)| rest.split_once(':'))
                        .map_or_else(|| key.clone(), |(_, id)| id.to_string())
                } else {
                    key.split_once(':')
                        .map_or_else(|| key.clone(), |(_, id)| id.to_string())
                };
                plan.delete(&item.path)?;
                self.record_tombstone(SourceTombstone {
                    service: service.to_string(),
                    item_id,
                    path: item.path,
                    deleted_at_ms: now_ms,
                });
            }
        }
        Ok(())
    }

    /// Delete one tracked item's mirror file and record a tombstone.
    /// Unknown items only clean up a leftover mirror file.
    pub(crate) fn remove_item(
        &mut self,
        plan: &mut MirrorPlan,
        key: &str,
        service: &str,
        item_id: &str,
        fallback_path: &str,
        now_ms: u64,
    ) -> std::result::Result<(), SourceError> {
        if let Some(item) = self.items.remove(key) {
            return self.delete_path(plan, service, item_id, &item.path, now_ms);
        }
        plan.delete(fallback_path)?;
        Ok(())
    }

    /// Delete one mirror path (which may belong to a still-tracked item,
    /// e.g. the old path of a renamed file) and record a tombstone.
    pub(crate) fn delete_path(
        &mut self,
        plan: &mut MirrorPlan,
        service: &str,
        item_id: &str,
        path: &str,
        now_ms: u64,
    ) -> std::result::Result<(), SourceError> {
        plan.delete(path)?;
        self.record_tombstone(SourceTombstone {
            service: service.to_string(),
            item_id: item_id.to_string(),
            path: path.to_string(),
            deleted_at_ms: now_ms,
        });
        Ok(())
    }
}

/// Mirror staging plan for one sync: writes changed files and removes
/// deleted ones under `<vault>/sources/<id>/mirror/`. Writes are atomic
/// and skip byte-identical existing files so unchanged files keep their
/// mtime/metadata for snapshot carry-forward.
pub(crate) struct MirrorPlan {
    root: PathBuf,
    files_written: u64,
    files_unchanged: u64,
    files_deleted: u64,
    bytes_written: u64,
}

impl MirrorPlan {
    pub fn new(root: PathBuf) -> std::result::Result<Self, SourceError> {
        std::fs::create_dir_all(&root)?;
        Ok(Self {
            root,
            files_written: 0,
            files_unchanged: 0,
            files_deleted: 0,
            bytes_written: 0,
        })
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    pub fn files_written(&self) -> u64 {
        self.files_written
    }

    pub fn files_unchanged(&self) -> u64 {
        self.files_unchanged
    }

    pub fn files_deleted(&self) -> u64 {
        self.files_deleted
    }

    pub fn bytes_written(&self) -> u64 {
        self.bytes_written
    }

    /// Record one unchanged file (used by `ETag`-based providers).
    pub fn mark_unchanged(&mut self) {
        self.files_unchanged += 1;
    }

    /// Write `bytes` to mirror-relative `rel` if changed. Returns true
    /// when the file was written.
    pub fn write(&mut self, rel: &str, bytes: &[u8]) -> std::result::Result<bool, SourceError> {
        if !valid_relative_path(rel) {
            return Err(SourceError::Protocol(format!(
                "refusing unsafe mirror path `{rel}`"
            )));
        }
        let path = self.root.join(rel);
        if let Ok(existing) = std::fs::read(&path) {
            if existing == bytes {
                self.files_unchanged += 1;
                return Ok(false);
            }
        }
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        crate::vault::atomic_write(&path, bytes)?;
        self.files_written += 1;
        self.bytes_written = self
            .bytes_written
            .saturating_add(u64::try_from(bytes.len()).unwrap_or(u64::MAX));
        Ok(true)
    }

    /// Write pretty JSON with a trailing newline.
    pub fn write_json<T: Serialize + ?Sized>(
        &mut self,
        rel: &str,
        value: &T,
    ) -> std::result::Result<bool, SourceError> {
        let mut text = serde_json::to_string_pretty(value)
            .map_err(|error| SourceError::Protocol(format!("serialize {rel}: {error}")))?;
        text.push('\n');
        self.write(rel, text.as_bytes())
    }

    /// Delete mirror-relative `rel` if present, pruning empty parents.
    pub fn delete(&mut self, rel: &str) -> std::result::Result<bool, SourceError> {
        if !valid_relative_path(rel) {
            return Err(SourceError::Protocol(format!(
                "refusing unsafe mirror path `{rel}`"
            )));
        }
        let path = self.root.join(rel);
        match std::fs::remove_file(&path) {
            Ok(()) => {
                self.files_deleted += 1;
                let mut parent = path.parent();
                while let Some(dir) = parent {
                    if dir == self.root || !dir.starts_with(&self.root) {
                        break;
                    }
                    if std::fs::remove_dir(dir).is_err() {
                        break;
                    }
                    parent = dir.parent();
                }
                Ok(true)
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
            Err(error) => Err(SourceError::Transport(error)),
        }
    }
}

/// True for a safe mirror-relative path: non-empty segments, no
/// leading/trailing slash, no `.`/`..`, backslash, colon, NUL, or
/// control characters.
#[must_use]
pub(crate) fn valid_relative_path(path: &str) -> bool {
    if path.is_empty() || path.starts_with('/') || path.ends_with('/') || path.contains(['\\', ':'])
    {
        return false;
    }
    path.split('/').all(|segment| {
        !segment.is_empty()
            && segment != "."
            && segment != ".."
            && !segment.chars().any(char::is_control)
    })
}

/// Sanitize one remote name into a safe mirror path component.
#[must_use]
pub(crate) fn sanitize_component(raw: &str) -> String {
    let mut out = String::new();
    for ch in raw.trim().chars() {
        if ch.is_control()
            || matches!(
                ch,
                '/' | '\\' | ':' | '\0' | '<' | '>' | '"' | '|' | '?' | '*'
            )
        {
            out.push('_');
        } else {
            out.push(ch);
        }
    }
    let mut trimmed = out.trim().to_string();
    while trimmed.ends_with('.') || trimmed.ends_with(' ') {
        trimmed.pop();
    }
    if trimmed.is_empty() || trimmed == "." || trimmed == ".." {
        "_".to_string()
    } else {
        trimmed
    }
}

/// Sanitize a remote relative path (`a/b/c`) into a safe mirror-relative
/// path. Returns `None` when any segment is `..` or the path is empty.
#[must_use]
pub(crate) fn sanitize_relative_path(raw: &str) -> Option<String> {
    let mut segments = Vec::new();
    for segment in raw.split(['/', '\\']) {
        let segment = segment.trim();
        if segment.is_empty() || segment == "." {
            continue;
        }
        if segment == ".." {
            return None;
        }
        segments.push(sanitize_component(segment));
    }
    if segments.is_empty() {
        None
    } else {
        Some(segments.join("/"))
    }
}

/// Store `bytes` at mirror-relative `path` for a tracked item, deleting
/// (and tombstoning) any previous path at a different location.
#[allow(clippy::too_many_arguments)]
pub(crate) fn store_item_bytes(
    state: &mut SourceState,
    plan: &mut MirrorPlan,
    service: &str,
    key: &str,
    item_id: &str,
    path: &str,
    bytes: &[u8],
    etag: Option<String>,
    now_ms: u64,
) -> std::result::Result<(), SourceError> {
    if let Some(existing) = state.items.get(key).cloned() {
        if existing.path != path {
            state.delete_path(plan, service, item_id, &existing.path, now_ms)?;
        }
    }
    plan.write(path, bytes)?;
    state.items.insert(
        key.to_string(),
        SourceItemState {
            path: path.to_string(),
            size: u64::try_from(bytes.len()).unwrap_or(u64::MAX),
            etag,
        },
    );
    Ok(())
}

/// Options for [`sync_source`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SourceSyncOptions {
    /// Snapshot tag override (default `source:<id>`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tag: Option<String>,
}

impl SourceSyncOptions {
    /// Default options (`source:<id>` tag).
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }
}

/// Result of one source sync.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SourceSyncReport {
    pub source: String,
    pub kind: SourceKind,
    pub services: Vec<String>,
    pub tag: String,
    pub snapshot: SnapshotEntry,
    pub files_written: u64,
    pub files_unchanged: u64,
    pub files_deleted: u64,
    pub bytes_written: u64,
    /// Tombstones newly recorded by this sync (sorted).
    pub tombstones: Vec<SourceTombstone>,
    pub tombstones_recorded: u64,
    pub cursors: BTreeMap<String, String>,
    pub rate_limit_retries: u64,
    pub last_sync_ms: u64,
    /// Total tombstones kept in the source state.
    pub total_tombstones: u64,
}

/// Status snapshot for `limnium source status`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SourceStatus {
    pub source: SourceEndpoint,
    pub mirror_dir: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub state: Option<SourceState>,
}

/// Source errors (never carry tokens, secrets, or auth headers).
#[derive(Debug)]
pub enum SourceError {
    /// Invalid configuration.
    Config(String),
    /// Missing/unreadable credentials or keychain entries.
    Credentials(String),
    /// Remote item not found.
    NotFound(String),
    /// Non-success HTTP status.
    Status { code: u16, message: String },
    /// Server asked us to slow down (HTTP 429) and retries ran out.
    RateLimited { code: u16, message: String },
    /// Quota/rate-limit 403 persisted after bounded backoff.
    Quota(String),
    /// Transport / connection failure.
    Transport(io::Error),
    /// Malformed response or state.
    Protocol(String),
    /// OAuth token flow/refresh failure.
    OAuth(OAuthError),
}

impl fmt::Display for SourceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Config(message) => write!(f, "source config: {message}"),
            Self::Credentials(message) => write!(f, "source credentials: {message}"),
            Self::NotFound(message) => write!(f, "source item not found: {message}"),
            Self::Status { code, message } => write!(f, "source HTTP {code}: {message}"),
            Self::RateLimited { code, message } => {
                write!(f, "source rate limited (HTTP {code}): {message}")
            }
            Self::Quota(message) => write!(f, "source quota exceeded: {message}"),
            Self::Transport(error) => write!(f, "source transport: {error}"),
            Self::Protocol(message) => write!(f, "source protocol: {message}"),
            Self::OAuth(error) => write!(f, "{error}"),
        }
    }
}

impl std::error::Error for SourceError {}

impl From<io::Error> for SourceError {
    fn from(error: io::Error) -> Self {
        Self::Transport(error)
    }
}

impl From<OAuthError> for SourceError {
    fn from(error: OAuthError) -> Self {
        match error {
            OAuthError::Config(message) => Self::Config(message),
            OAuthError::Credentials(message)
            | OAuthError::TokenFile(message)
            | OAuthError::Expired(message) => Self::Credentials(message),
            OAuthError::Transport(io) => Self::Transport(io),
            OAuthError::Status { code, message } => Self::Status { code, message },
            OAuthError::Protocol(message) => Self::Protocol(message),
            other => Self::OAuth(other),
        }
    }
}

impl From<crate::credentials::CredentialError> for SourceError {
    fn from(error: crate::credentials::CredentialError) -> Self {
        Self::Credentials(error.to_string())
    }
}

impl From<VaultError> for SourceError {
    fn from(error: VaultError) -> Self {
        match error {
            VaultError::Io(io) => Self::Transport(io),
            other => Self::Protocol(other.to_string()),
        }
    }
}

impl From<SourceError> for VaultError {
    fn from(error: SourceError) -> Self {
        Self::Corrupt(format!("source: {error}"))
    }
}

impl SourceError {
    /// True when this error is a not-found response.
    #[must_use]
    pub fn is_not_found(&self) -> bool {
        matches!(self, Self::NotFound(_) | Self::Status { code: 404, .. })
    }
}

/// Sync one configured source into the vault.
pub fn sync_source(
    vault: &mut Vault,
    id: &str,
    options: &SourceSyncOptions,
) -> Result<SourceSyncReport> {
    let backend: Arc<dyn KeychainBackend> = Arc::new(SystemKeychain);
    sync_source_with(vault, id, options, backend)
}

/// [`sync_source`] with an injected keychain backend (tests inject
/// [`crate::credentials::MemoryKeychain`] so they never touch a real OS
/// keychain).
pub fn sync_source_with(
    vault: &mut Vault,
    id: &str,
    options: &SourceSyncOptions,
    backend: Arc<dyn KeychainBackend>,
) -> Result<SourceSyncReport> {
    sync_source_at(vault, id, options, backend, now_ms())
}

#[allow(clippy::too_many_lines)]
fn sync_source_at(
    vault: &mut Vault,
    id: &str,
    options: &SourceSyncOptions,
    backend: Arc<dyn KeychainBackend>,
    sync_ms: u64,
) -> Result<SourceSyncReport> {
    let config = SourceConfig::load(vault.dir())?;
    let endpoint = config.source(id).cloned().ok_or_else(|| {
        VaultError::Corrupt(format!(
            "source `{id}` is not configured in sources.json (run `limnium source add` first)"
        ))
    })?;
    endpoint
        .validate()
        .map_err(|error| VaultError::Corrupt(format!("source `{id}`: {error}")))?;
    let services = endpoint
        .effective_services()
        .map_err(|error| VaultError::Corrupt(format!("source `{id}`: {error}")))?;

    let dir = source_dir(vault.dir(), id);
    std::fs::create_dir_all(&dir)?;
    let state_path = dir.join(SOURCE_STATE_FILE);
    let mut state = SourceState::load(&state_path, id, endpoint.kind)
        .map_err(|error| VaultError::Corrupt(format!("source `{id}`: {error}")))?;
    let mut plan = MirrorPlan::new(dir.join(SOURCE_MIRROR_DIR))
        .map_err(|error| VaultError::Corrupt(format!("source `{id}`: {error}")))?;
    let before_tombstones: BTreeSet<SourceTombstone> = state.tombstones.iter().cloned().collect();

    let retries = match endpoint.kind {
        SourceKind::GoogleWorkspace => google::sync(
            &endpoint, &services, backend, &mut state, &mut plan, sync_ms,
        ),
        SourceKind::Microsoft365 => microsoft::sync(
            &endpoint, &services, backend, &mut state, &mut plan, sync_ms,
        ),
        SourceKind::Nextcloud => {
            nextcloud::sync(&endpoint, &backend, &mut state, &mut plan, sync_ms)
        }
        kind => enterprise::sync(
            &endpoint, kind, &services, backend, &mut state, &mut plan, sync_ms,
        ),
    }
    .map_err(|error| VaultError::Corrupt(format!("source `{id}`: {error}")))?;

    state.last_sync_ms = Some(sync_ms);
    state.sort_tombstones();
    let new_tombstones: Vec<SourceTombstone> = state
        .tombstones
        .iter()
        .filter(|tombstone| !before_tombstones.contains(tombstone))
        .cloned()
        .collect();

    let tag = options
        .tag
        .clone()
        .unwrap_or_else(|| format!("{SOURCE_TAG_PREFIX}{id}"));
    // Snapshot the updated mirror first; the cursor/state is committed
    // only after the snapshot succeeds so a failed run replays the same
    // delta next time.
    let mirror_root = plan.root().to_path_buf();
    let snapshot = vault.snapshot(&mirror_root, &tag, &SnapshotOptions::default())?;
    state
        .save(&state_path)
        .map_err(|error| VaultError::Corrupt(format!("source `{id}`: {error}")))?;
    let manifest = SourceTombstoneManifest {
        version: SOURCE_TOMBSTONE_VERSION,
        tombstones: state.tombstones.clone(),
    };
    let mut tombstone_json = serde_json::to_string_pretty(&manifest)?;
    tombstone_json.push('\n');
    crate::vault::atomic_write(&dir.join(SOURCE_TOMBSTONE_FILE), tombstone_json.as_bytes())?;

    Ok(SourceSyncReport {
        source: id.to_string(),
        kind: endpoint.kind,
        services,
        tag,
        snapshot,
        files_written: plan.files_written(),
        files_unchanged: plan.files_unchanged(),
        files_deleted: plan.files_deleted(),
        bytes_written: plan.bytes_written(),
        tombstones_recorded: u64::try_from(new_tombstones.len()).unwrap_or(u64::MAX),
        tombstones: new_tombstones,
        cursors: state.cursors(),
        rate_limit_retries: retries,
        last_sync_ms: sync_ms,
        total_tombstones: u64::try_from(state.tombstones.len()).unwrap_or(u64::MAX),
    })
}

/// Sync every configured source (deterministic id order).
pub fn sync_all_sources(
    vault: &mut Vault,
    options: &SourceSyncOptions,
) -> Result<Vec<SourceSyncReport>> {
    let backend: Arc<dyn KeychainBackend> = Arc::new(SystemKeychain);
    sync_all_sources_with(vault, options, &backend)
}

/// [`sync_all_sources`] with an injected keychain backend.
pub fn sync_all_sources_with(
    vault: &mut Vault,
    options: &SourceSyncOptions,
    backend: &Arc<dyn KeychainBackend>,
) -> Result<Vec<SourceSyncReport>> {
    let config = SourceConfig::load(vault.dir())?;
    let ids: Vec<String> = config
        .sources
        .iter()
        .map(|source| source.id.clone())
        .collect();
    let mut reports = Vec::with_capacity(ids.len());
    for id in ids {
        reports.push(sync_source_with(vault, &id, options, Arc::clone(backend))?);
    }
    Ok(reports)
}

/// Status for one source (or all configured sources).
pub fn source_status(vault_dir: &Path, id: Option<&str>) -> Result<Vec<SourceStatus>> {
    let config = SourceConfig::load(vault_dir)?;
    let sources: Vec<&SourceEndpoint> = match id {
        Some(id) => vec![config.source(id).ok_or_else(|| {
            VaultError::Corrupt(format!("source `{id}` is not configured in sources.json"))
        })?],
        None => config.sources.iter().collect(),
    };
    let mut out = Vec::with_capacity(sources.len());
    for source in sources {
        let dir = source_dir(vault_dir, &source.id);
        let state_path = dir.join(SOURCE_STATE_FILE);
        let state = if state_path.exists() {
            Some(
                SourceState::load(&state_path, &source.id, source.kind).map_err(|error| {
                    VaultError::Corrupt(format!("source `{}`: {error}", source.id))
                })?,
            )
        } else {
            None
        };
        out.push(SourceStatus {
            source: source.clone(),
            mirror_dir: dir.join(SOURCE_MIRROR_DIR).to_string_lossy().to_string(),
            state,
        });
    }
    Ok(out)
}

/// Decode URL-safe base64 (with or without padding) used by Gmail
/// `format=raw` payloads.
#[must_use]
pub(crate) fn base64url_decode(input: &str) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(input.len() * 3 / 4);
    let mut buffer: u32 = 0;
    let mut bits = 0u32;
    for byte in input.bytes() {
        let value = match byte {
            b'A'..=b'Z' => u32::from(byte - b'A'),
            b'a'..=b'z' => u32::from(byte - b'a') + 26,
            b'0'..=b'9' => u32::from(byte - b'0') + 52,
            b'-' | b'+' => 62,
            b'_' | b'/' => 63,
            b'=' | b'\r' | b'\n' | b' ' | b'\t' => continue,
            _ => return None,
        };
        buffer = (buffer << 6) | value;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(((buffer >> bits) & 0xFF) as u8);
        }
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn source_id_and_config_validation_refuse_raw_secrets() {
        let mut endpoint = SourceEndpoint::new("work", SourceKind::GoogleWorkspace);
        endpoint.token_ref = "ya29.raw-access-token".to_string();
        endpoint.client_id = "client".to_string();
        let error = endpoint.validate().unwrap_err().to_string();
        assert!(error.contains("file:PATH"), "{error}");
        assert!(!error.contains("raw-access-token"), "{error}");

        endpoint.token_ref = "keychain:limnium-source/google".to_string();
        endpoint.validate().expect("keychain token ref");
        endpoint.client_secret_ref = Some("raw-secret".to_string());
        assert!(endpoint.validate().is_err(), "raw client secret refused");

        let raw: std::result::Result<SourceEndpoint, _> =
            serde_json::from_str(r#"{"id":"g","kind":"google-workspace","access_token":"secret"}"#);
        assert!(raw.is_err(), "raw access_token field refused by serde");

        for bad in ["", "..", ".hidden", "a/b", "bad id", &"x".repeat(65)] {
            let bad_endpoint = SourceEndpoint::new(bad, SourceKind::Nextcloud);
            assert!(bad_endpoint.validate().is_err(), "id `{bad}` refused");
        }
    }

    #[test]
    fn nextcloud_requires_keychain_app_password_and_safe_paths() {
        let mut endpoint = SourceEndpoint::new("nc", SourceKind::Nextcloud);
        endpoint.endpoint = Some("https://cloud.example.com".to_string());
        endpoint.username = Some("alice".to_string());
        endpoint.app_password_ref = Some("env:NEXTCLOUD_PASSWORD".to_string());
        let error = endpoint.validate().unwrap_err().to_string();
        assert!(error.contains("keychain:SERVICE/ACCOUNT"), "{error}");
        endpoint.app_password_ref = Some("keychain:limnium-source/nextcloud".to_string());
        endpoint.remote_path = Some("../escape".to_string());
        assert!(endpoint.validate().is_err(), "traversal refused");
        endpoint.remote_path = Some("Photos/2024".to_string());
        endpoint.validate().expect("valid nextcloud source");
        assert_eq!(
            endpoint.effective_services().expect("services"),
            vec!["webdav"]
        );
    }

    #[test]
    fn config_roundtrip_sorts_and_rejects_duplicates() {
        let dir = std::env::temp_dir().join(format!(
            "limnium-saas-config-{}-{}",
            std::process::id(),
            now_ms()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("dir");
        let mut config = SourceConfig::default();
        let mut google = SourceEndpoint::new("zeta", SourceKind::GoogleWorkspace);
        google.token_ref = "file:/tmp/token.json".to_string();
        google.client_id = "client".to_string();
        let mut nextcloud = SourceEndpoint::new("alpha", SourceKind::Nextcloud);
        nextcloud.endpoint = Some("https://cloud.example.com".to_string());
        nextcloud.username = Some("alice".to_string());
        nextcloud.app_password_ref = Some("keychain:limnium-source/nc".to_string());
        config.upsert(google.clone()).expect("upsert google");
        config.upsert(nextcloud.clone()).expect("upsert nextcloud");
        config.save(&dir).expect("save");
        let loaded = SourceConfig::load(&dir).expect("load");
        assert_eq!(loaded.sources[0].id, "alpha");
        assert_eq!(loaded.sources[1].id, "zeta");
        assert_eq!(loaded.source("zeta"), Some(&google));
        assert_eq!(loaded.source("alpha"), Some(&nextcloud));

        let mut duplicate = loaded.clone();
        duplicate.sources.push(google);
        assert!(duplicate.save(&dir).is_err(), "duplicate id refused");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn mirror_paths_are_sanitized_and_guarded() {
        assert_eq!(sanitize_component("a/b:c\\d "), "a_b_c_d");
        assert_eq!(sanitize_component(".."), "_");
        assert_eq!(sanitize_component(""), "_");
        assert_eq!(
            sanitize_relative_path("/drive/root:/Docs/My File.docx").as_deref(),
            Some("drive/root_/Docs/My File.docx")
        );
        assert_eq!(sanitize_relative_path("Docs/../escape").as_deref(), None);
        assert_eq!(
            sanitize_relative_path("Docs/My File.docx").as_deref(),
            Some("Docs/My File.docx")
        );
        assert!(valid_relative_path("gmail/msg-1.eml"));
        for bad in ["", "/abs", "a/../b", "a/./b", "a\\b", "a:b", "a//b", "a/"] {
            assert!(!valid_relative_path(bad), "`{bad}` refused");
        }
    }

    #[test]
    fn base64url_decoding_handles_padding_and_urls() {
        assert_eq!(
            base64url_decode("aGVsbG8").as_deref(),
            Some(b"hello".as_slice())
        );
        assert_eq!(
            base64url_decode("aGVsbG8=").as_deref(),
            Some(b"hello".as_slice())
        );
        assert_eq!(
            base64url_decode("-_8").as_deref(),
            Some([0xFB, 0xFF].as_slice())
        );
        assert!(base64url_decode("not valid!").is_none());
    }
}
