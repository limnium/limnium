//! Attached read-only foreign backup repositories (#205).
//!
//! `limnium import restic|borg --repo <path> --password-ref env:VAR --attach`
//! records the repository location and the *reference* to its password in
//! `<vault>/attachments.json`; the secret value itself is never written.
//! `limnium import time-machine --repo <path> --attach` records the Time
//! Machine backup directory or sparsebundle image path (Time Machine
//! backups carry no repository password of their own; encrypted images
//! must be unlocked/mounted by the OS first). Later `limnium ls`, `find`,
//! `cat`, and `restore` resolve attached repositories through this store.

use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::error::{Result, VaultError};

/// File name of the attachment registry inside the vault directory.
pub const ATTACHMENTS_FILE: &str = "attachments.json";

/// Attachment kind for restic repositories (#205 phase 1).
pub const ATTACHMENT_KIND_RESTIC: &str = "restic";
/// Attachment kind for Borg 1.x repositories (#205 phase 2).
pub const ATTACHMENT_KIND_BORG: &str = "borg";
/// Attachment kind for Time Machine backup stores (#205 phase 3).
pub const ATTACHMENT_KIND_TIME_MACHINE: &str = "time-machine";

/// One attached read-only foreign repository.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Attachment {
    /// Repository format: `restic`, `borg`, or `time-machine`.
    pub kind: String,
    /// Unique attachment name used by `import detach`.
    pub name: String,
    /// Repository path (or URL for formats that support remote access).
    pub repo: String,
    /// Credential reference holding the repository password
    /// (`env:VAR`, `file:PATH`, `keychain:SERVICE/ACCOUNT`); never the
    /// secret value. Empty for unencrypted Borg repositories and Time
    /// Machine attachments.
    #[serde(
        rename = "password_ref",
        default,
        skip_serializing_if = "String::is_empty"
    )]
    pub password_ref: String,
    /// Optional explicit Borg key-file path for `keyfile` /
    /// `keyfile-blake2` repositories (default: discover via
    /// `BORG_KEYS_DIR` / key-file scan).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_file: Option<String>,
    /// When the attachment was recorded (unix ms), when known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub added_ms: Option<u64>,
}

/// Persistent list of attached read-only repositories.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttachmentStore {
    #[serde(default)]
    pub attachments: Vec<Attachment>,
}

impl AttachmentStore {
    /// Load `<vault>/attachments.json` (missing file = empty store).
    ///
    /// # Errors
    ///
    /// Returns [`VaultError::Corrupt`] when the file exists but does not
    /// parse as an attachment list.
    pub fn load(vault_dir: &Path) -> Result<Self> {
        let path = vault_dir.join(ATTACHMENTS_FILE);
        let text = match std::fs::read_to_string(&path) {
            Ok(text) => text,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                return Ok(Self::default())
            }
            Err(error) => {
                return Err(VaultError::Corrupt(format!(
                    "attachments: cannot read {}: {error}",
                    path.display()
                )))
            }
        };
        serde_json::from_str(&text).map_err(|error| {
            VaultError::Corrupt(format!(
                "attachments: cannot parse {}: {error}",
                path.display()
            ))
        })
    }

    /// Persist the store atomically (write temp file, then rename).
    ///
    /// # Errors
    ///
    /// Returns an error when the vault directory is not writable.
    pub fn save(&self, vault_dir: &Path) -> Result<()> {
        let path = vault_dir.join(ATTACHMENTS_FILE);
        let body = serde_json::to_vec_pretty(self)
            .map_err(|error| VaultError::Corrupt(format!("attachments: encode: {error}")))?;
        let tmp = vault_dir.join(format!(
            ".{ATTACHMENTS_FILE}.tmp-{}-{}",
            std::process::id(),
            crate::now_ms()
        ));
        std::fs::write(&tmp, &body).map_err(|error| {
            VaultError::Corrupt(format!(
                "attachments: cannot write {}: {error}",
                tmp.display()
            ))
        })?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let _ = std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600));
        }
        std::fs::rename(&tmp, &path).map_err(|error| {
            let _ = std::fs::remove_file(&tmp);
            VaultError::Corrupt(format!(
                "attachments: cannot replace {}: {error}",
                path.display()
            ))
        })
    }

    /// Add or replace an attachment (same name or same kind + repo path).
    ///
    /// # Errors
    ///
    /// Returns [`VaultError::InvalidInput`] for empty names or references.
    pub fn attach(&mut self, attachment: Attachment) -> Result<()> {
        if attachment.name.trim().is_empty()
            || attachment.name.chars().any(char::is_control)
            || attachment.name.contains('/') && attachment.kind != "url"
        {
            return Err(VaultError::InvalidInput(format!(
                "attachment name `{}` must be non-empty without control characters",
                attachment.name
            )));
        }
        if attachment.repo.trim().is_empty() {
            return Err(VaultError::InvalidInput(
                "attachment repo must not be empty".to_string(),
            ));
        }
        if attachment.password_ref.trim().is_empty()
            && attachment.kind != ATTACHMENT_KIND_BORG
            && attachment.kind != ATTACHMENT_KIND_TIME_MACHINE
        {
            return Err(VaultError::InvalidInput(
                "attachment password reference must not be empty".to_string(),
            ));
        }
        self.attachments.retain(|existing| {
            existing.name != attachment.name
                && !(existing.kind == attachment.kind
                    && same_repo(&existing.repo, &attachment.repo))
        });
        self.attachments.push(attachment);
        self.attachments
            .sort_by(|left, right| left.name.cmp(&right.name));
        Ok(())
    }

    /// Remove an attachment by name or repo path.
    ///
    /// # Errors
    ///
    /// Returns [`VaultError::InvalidInput`] when no attachment matches.
    pub fn detach(&mut self, target: &str) -> Result<Attachment> {
        let index = self
            .attachments
            .iter()
            .position(|attachment| attachment.name == target || same_repo(&attachment.repo, target))
            .ok_or_else(|| {
                VaultError::InvalidInput(format!(
                    "no attached repository matches `{target}` (see `limnium import list`)"
                ))
            })?;
        Ok(self.attachments.remove(index))
    }

    /// Attachments of one kind in deterministic name order.
    #[must_use]
    pub fn of_kind(&self, kind: &str) -> Vec<&Attachment> {
        self.attachments
            .iter()
            .filter(|attachment| attachment.kind == kind)
            .collect()
    }
}

fn same_repo(left: &str, right: &str) -> bool {
    let left_canonical = std::fs::canonicalize(left).ok();
    let right_canonical = std::fs::canonicalize(right).ok();
    match (left_canonical, right_canonical) {
        (Some(a), Some(b)) => a == b,
        _ => left == right,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_vault(name: &str) -> std::path::PathBuf {
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "limnium-attachments-{}-{name}-{n}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("temp vault");
        dir
    }

    #[test]
    fn missing_registry_is_empty_and_roundtrips() {
        let vault = temp_vault("roundtrip");
        let mut store = AttachmentStore::load(&vault).expect("load missing");
        assert_eq!(store.attachments.len(), 0);
        store
            .attach(Attachment {
                kind: ATTACHMENT_KIND_RESTIC.to_string(),
                name: "old-restic".to_string(),
                repo: "/backups/restic".to_string(),
                password_ref: "env:RESTIC_PASSWORD".to_string(),
                key_file: None,
                added_ms: Some(42),
            })
            .expect("attach");
        store.save(&vault).expect("save");
        let loaded = AttachmentStore::load(&vault).expect("load");
        assert_eq!(loaded, store);
        assert_eq!(loaded.of_kind(ATTACHMENT_KIND_RESTIC).len(), 1);
        let _ = std::fs::remove_dir_all(&vault);
    }

    #[test]
    fn attach_replaces_same_name_or_repo_and_detach_removes() {
        let vault = temp_vault("replace");
        let mut store = AttachmentStore::default();
        let base = Attachment {
            kind: ATTACHMENT_KIND_RESTIC.to_string(),
            name: "old".to_string(),
            repo: "/backups/restic".to_string(),
            password_ref: "env:PASS".to_string(),
            key_file: None,
            added_ms: None,
        };
        store.attach(base.clone()).expect("attach base");
        let mut updated = base.clone();
        updated.password_ref = "file:/run/secrets/restic".to_string();
        store.attach(updated.clone()).expect("replace repo");
        assert_eq!(store.attachments.len(), 1);
        assert_eq!(
            store.attachments[0].password_ref,
            "file:/run/secrets/restic"
        );

        let mut renamed = updated;
        renamed.name = "second".to_string();
        renamed.repo = "/backups/other".to_string();
        store.attach(renamed).expect("attach second");
        assert_eq!(store.attachments.len(), 2);
        assert_eq!(
            store
                .attachments
                .iter()
                .map(|a| a.name.as_str())
                .collect::<Vec<_>>(),
            vec!["old", "second"]
        );

        let removed = store.detach("second").expect("detach by name");
        assert_eq!(removed.name, "second");
        let removed = store.detach("/backups/restic").expect("detach by repo");
        assert_eq!(removed.name, "old");
        assert!(store.detach("missing").is_err());
        assert!(store
            .attach(Attachment {
                kind: ATTACHMENT_KIND_RESTIC.to_string(),
                name: " ".to_string(),
                repo: "/x".to_string(),
                password_ref: "env:X".to_string(),
                key_file: None,
                added_ms: None,
            })
            .is_err());
        let _ = std::fs::remove_dir_all(&vault);
    }

    #[test]
    fn borg_attachment_allows_blank_password_and_key_file() {
        let mut store = AttachmentStore::default();
        store
            .attach(Attachment {
                kind: ATTACHMENT_KIND_BORG.to_string(),
                name: "old-borg".to_string(),
                repo: "/backups/borg".to_string(),
                password_ref: String::new(),
                key_file: Some("/backups/borg.key".to_string()),
                added_ms: None,
            })
            .expect("attach blank-password borg repo");
        assert_eq!(store.of_kind(ATTACHMENT_KIND_BORG).len(), 1);
        let encoded = serde_json::to_string(&store).expect("encode");
        assert!(!encoded.contains("password_ref"), "{encoded}");
        assert!(encoded.contains("borg.key"), "{encoded}");
        let decoded: AttachmentStore = serde_json::from_str(&encoded).expect("decode");
        assert_eq!(decoded, store);
    }

    #[test]
    fn time_machine_attachment_allows_blank_password() {
        let mut store = AttachmentStore::default();
        store
            .attach(Attachment {
                kind: ATTACHMENT_KIND_TIME_MACHINE.to_string(),
                name: "tm-backupdb".to_string(),
                repo: "/Volumes/TimeMachine/Backups.backupdb".to_string(),
                password_ref: String::new(),
                key_file: None,
                added_ms: None,
            })
            .expect("attach time machine repo without a password");
        assert_eq!(store.of_kind(ATTACHMENT_KIND_TIME_MACHINE).len(), 1);
        let encoded = serde_json::to_string(&store).expect("encode");
        assert!(!encoded.contains("password_ref"), "{encoded}");
        let decoded: AttachmentStore = serde_json::from_str(&encoded).expect("decode");
        assert_eq!(decoded, store);
    }

    #[test]
    fn corrupt_registry_is_reported() {
        let vault = temp_vault("corrupt");
        std::fs::write(vault.join(ATTACHMENTS_FILE), b"not json").expect("write");
        let error = AttachmentStore::load(&vault).expect_err("corrupt");
        assert!(
            error.to_string().contains("attachments: cannot parse"),
            "{error}"
        );
        let _ = std::fs::remove_dir_all(&vault);
    }
}
