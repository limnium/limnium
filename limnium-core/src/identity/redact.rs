//! Secret redaction for identity exports and secret-config inventories
//! (#298).
//!
//! Providers return credential-bearing fields (`passwordProfile`,
//! `credentials`, `userPassword`, `ms-Mcs-AdmPwd`, client secrets,
//! tokens, …). Every exported object passes through these helpers before
//! it is written to the vault mirror or an export bundle: sensitive keys
//! and LDAP attributes are replaced with the literal `"[REDACTED]"`, and
//! a post-write scanner checks that resolved secret values (bind
//! passwords, client secrets, bearer tokens) never appear anywhere in the
//! exported tree.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use serde_json::{Map, Value};

/// Replacement text for every redacted value.
pub const REDACTED: &str = "[REDACTED]";

/// Sensitive JSON key fragments (lowercase, separators stripped).
const SENSITIVE_JSON_FRAGMENTS: &[&str] = &[
    "password",
    "passwd",
    "secret",
    "token",
    "privatekey",
    "credential",
    "apikey",
    "authorization",
    "cookie",
    "connectionstring",
    "sharedkey",
    "sharedaccesskey",
    "keymaterial",
    "sas",
    "encryptedpassword",
];

/// Exact sensitive JSON keys that do not contain a fragment.
const SENSITIVE_JSON_KEYS: &[&str] = &["thumbprint", "publickeypinning"];

/// Sensitive LDAP attribute names (lowercase).
const SENSITIVE_LDAP_ATTRIBUTES: &[&str] = &[
    "userpassword",
    "unicodepwd",
    "dbcspwd",
    "lmpwdhistory",
    "ntpwdhistory",
    "supplementalcredentials",
    "ms-mcs-admpwd",
    "ms-mcs-admpwdexpirationtime",
    "mslaps-password",
    "mslaps-encryptedpassword",
    "mslaps-encryptedpasswordhistory",
    "krbprincipalkey",
    "authpassword",
    "unixuserpassword",
    "cleartextpassword",
];

fn normalize_key(key: &str) -> String {
    key.chars()
        .filter(char::is_ascii_alphanumeric)
        .flat_map(char::to_lowercase)
        .collect()
}

/// True when a JSON key names a secret or credential-bearing value.
#[must_use]
pub fn is_sensitive_key(key: &str) -> bool {
    let normalized = normalize_key(key);
    if normalized.is_empty() {
        return false;
    }
    if SENSITIVE_JSON_KEYS.iter().any(|exact| normalized == *exact) {
        return true;
    }
    SENSITIVE_JSON_FRAGMENTS
        .iter()
        .any(|fragment| normalized.contains(fragment))
}

/// True when an LDAP attribute name holds a secret.
#[must_use]
pub fn is_sensitive_attribute(name: &str) -> bool {
    let normalized = name.trim().to_ascii_lowercase();
    SENSITIVE_LDAP_ATTRIBUTES
        .iter()
        .any(|sensitive| normalized == *sensitive)
        || normalized.contains("password")
        || normalized.starts_with("mslaps-")
        || normalized.contains("secret")
}

/// Recursively canonicalize a JSON value: object keys sorted (`BTree`
/// order) and arrays preserved, so serialization is deterministic.
#[must_use]
pub fn canonicalize_value(value: &Value) -> Value {
    match value {
        Value::Object(map) => {
            let mut sorted: BTreeMap<String, Value> = BTreeMap::new();
            for (key, item) in map {
                sorted.insert(key.clone(), canonicalize_value(item));
            }
            let mut out = Map::new();
            for (key, item) in sorted {
                out.insert(key, item);
            }
            Value::Object(out)
        }
        Value::Array(items) => Value::Array(items.iter().map(canonicalize_value).collect()),
        other => other.clone(),
    }
}

/// Recursively redact sensitive keys in a JSON value, returning the
/// number of redacted values.
pub fn redact_json(value: &mut Value) -> usize {
    match value {
        Value::Object(map) => {
            let mut redacted = 0usize;
            let keys: Vec<String> = map.keys().cloned().collect();
            for key in keys {
                if is_sensitive_key(&key) {
                    if let Some(slot) = map.get_mut(&key) {
                        *slot = Value::String(REDACTED.to_string());
                        redacted += 1;
                    }
                } else if let Some(child) = map.get_mut(&key) {
                    redacted += redact_json(child);
                }
            }
            redacted
        }
        Value::Array(items) => items.iter_mut().map(redact_json).sum(),
        _ => 0,
    }
}

/// Redact a JSON value and canonicalize it (sorted object keys).
#[must_use]
pub fn redact_and_canonicalize(mut value: Value) -> (Value, usize) {
    let redacted = redact_json(&mut value);
    (canonicalize_value(&value), redacted)
}

/// Redact LDAP attributes and encode values (`base64:` for binary).
pub fn redact_attributes(
    attributes: &BTreeMap<String, Vec<Vec<u8>>>,
) -> (BTreeMap<String, Vec<String>>, usize) {
    let mut out = BTreeMap::new();
    let mut redacted = 0usize;
    for (name, values) in attributes {
        let key = name.to_ascii_lowercase();
        if is_sensitive_attribute(&key) {
            out.insert(key, vec![REDACTED.to_string()]);
            redacted += 1;
            continue;
        }
        let encoded: Vec<String> = values
            .iter()
            .map(|bytes| crate::identity::ldap::encode_attribute_value(bytes))
            .collect();
        out.insert(key, encoded);
    }
    (out, redacted)
}

/// Recursively list regular files under `root` (sorted).
///
/// # Errors
///
/// Propagates directory read errors.
pub fn list_files(root: &Path) -> std::io::Result<Vec<PathBuf>> {
    let mut files = Vec::new();
    if !root.exists() {
        return Ok(files);
    }
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let mut entries: Vec<PathBuf> = fs::read_dir(&dir)?
            .map(|entry| entry.map(|entry| entry.path()))
            .collect::<std::io::Result<_>>()?;
        entries.sort();
        for path in entries {
            let meta = fs::symlink_metadata(&path)?;
            if meta.is_dir() {
                stack.push(path);
            } else if meta.is_file() {
                files.push(path);
            }
        }
    }
    files.sort();
    Ok(files)
}

/// Scan every file under `root` for resolved secret values. Returns the
/// relative paths of files that contain a secret (secrets shorter than
/// four bytes are ignored to avoid trivial substring matches).
///
/// # Errors
///
/// Propagates filesystem errors.
pub fn scan_for_secret_leaks(root: &Path, secrets: &[String]) -> std::io::Result<Vec<String>> {
    let needles: Vec<&[u8]> = secrets
        .iter()
        .map(String::as_str)
        .filter(|secret| secret.len() >= 4)
        .map(str::as_bytes)
        .collect();
    if needles.is_empty() {
        return Ok(Vec::new());
    }
    let mut leaks = Vec::new();
    for path in list_files(root)? {
        let bytes = fs::read(&path)?;
        if needles
            .iter()
            .any(|needle| bytes.windows(needle.len()).any(|window| window == *needle))
        {
            let rel = path
                .strip_prefix(root)
                .unwrap_or(&path)
                .to_string_lossy()
                .replace('\\', "/");
            leaks.push(rel);
        }
    }
    Ok(leaks)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn redacts_nested_secret_keys_and_canonicalizes() {
        let value = json!({
            "id": "u1",
            "displayName": "Alice",
            "passwordProfile": {"password": "hunter2", "forceChangePasswordNextSignIn": true},
            "credentials": [{"clientSecret": "top-secret"}],
            "access_token": "tok",
            "nested": {"apiKey": "k", "safe": "ok"}
        });
        let (redacted, count) = redact_and_canonicalize(value);
        assert_eq!(count, 4, "{redacted}");
        let text = serde_json::to_string(&redacted).expect("json");
        assert!(!text.contains("hunter2"));
        assert!(!text.contains("top-secret"));
        assert!(!text.contains("\"tok\""));
        assert!(text.contains("\"displayName\":\"Alice\""));
        assert!(text.contains("[REDACTED]"));
        // Canonical key order: nested keys sorted.
        assert!(text.find("\"displayName\"").expect("a") < text.find("\"id\"").expect("b"));
    }

    #[test]
    fn redacts_ldap_passwords_and_keeps_metadata() {
        let mut attrs = BTreeMap::new();
        attrs.insert("objectclass".to_string(), vec![b"user".to_vec()]);
        attrs.insert("samaccountname".to_string(), vec![b"alice".to_vec()]);
        attrs.insert("unicodepwd".to_string(), vec![b"c2VjcmV0".to_vec()]);
        attrs.insert("ms-mcs-admpwd".to_string(), vec![b"laps-secret".to_vec()]);
        let (redacted, count) = redact_attributes(&attrs);
        assert_eq!(count, 2);
        assert_eq!(redacted["samaccountname"], vec!["alice".to_string()]);
        assert_eq!(redacted["unicodepwd"], vec![REDACTED.to_string()]);
        assert_eq!(redacted["ms-mcs-admpwd"], vec![REDACTED.to_string()]);
    }

    #[test]
    fn scan_finds_leaked_secret_bytes() {
        let dir = std::env::temp_dir().join(format!(
            "limnium-redact-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos())
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("nested")).expect("dir");
        fs::write(dir.join("clean.txt"), b"nothing secret here").expect("clean");
        fs::write(dir.join("nested/leak.txt"), b"oops s3cr3t-token leaked").expect("leak");
        let leaks = scan_for_secret_leaks(&dir, &["s3cr3t-token".to_string()]).expect("scan");
        assert_eq!(leaks, vec!["nested/leak.txt"]);
        let _ = fs::remove_dir_all(&dir);
    }
}
