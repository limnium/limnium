//! Smart junk scan GUI helpers (#158): form state, request building,
//! and report formatting — pure helpers without GPUI types, unit-tested
//! without a window.

use std::path::Path;

use limnium_core::junk::{
    JunkCategory, JunkEntry, JunkReport, DEFAULT_LARGE_FILE_BYTES, DEFAULT_MIN_AGE_DAYS,
};

use crate::geometry::fmt_bytes;
use crate::model::JunkScanRequest;

/// Raw text inputs and toggles of the Review → junk scan panel.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JunkForm {
    /// Folder or volume root to scan.
    pub path: String,
    /// Include hidden files and directories (needed to see `.cache` and friends).
    pub include_hidden: bool,
    /// Per-category toggles in [`JunkCategory::ALL`] order.
    pub categories: [bool; 6],
    /// Snapshot the source into the vault before building the cleanup plan.
    pub backup: bool,
    pub min_age_days: String,
    pub large_file_bytes: String,
    pub max_entries: String,
    pub max_depth: String,
}

impl Default for JunkForm {
    fn default() -> Self {
        Self {
            path: String::new(),
            include_hidden: true,
            categories: [true; 6],
            backup: false,
            min_age_days: DEFAULT_MIN_AGE_DAYS.to_string(),
            large_file_bytes: DEFAULT_LARGE_FILE_BYTES.to_string(),
            max_entries: String::new(),
            max_depth: String::new(),
        }
    }
}

/// One editable text field of the junk form.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JunkField {
    Path,
    MinAgeDays,
    LargeFileBytes,
    MaxEntries,
    MaxDepth,
}

impl JunkField {
    /// Every field in display order (matches the focus-handle array).
    pub const ALL: [Self; 5] = [
        Self::Path,
        Self::MinAgeDays,
        Self::LargeFileBytes,
        Self::MaxEntries,
        Self::MaxDepth,
    ];

    #[must_use]
    pub const fn index(self) -> usize {
        match self {
            Self::Path => 0,
            Self::MinAgeDays => 1,
            Self::LargeFileBytes => 2,
            Self::MaxEntries => 3,
            Self::MaxDepth => 4,
        }
    }

    #[must_use]
    pub fn value(self, form: &JunkForm) -> &str {
        match self {
            Self::Path => &form.path,
            Self::MinAgeDays => &form.min_age_days,
            Self::LargeFileBytes => &form.large_file_bytes,
            Self::MaxEntries => &form.max_entries,
            Self::MaxDepth => &form.max_depth,
        }
    }

    pub fn value_mut(self, form: &mut JunkForm) -> &mut String {
        match self {
            Self::Path => &mut form.path,
            Self::MinAgeDays => &mut form.min_age_days,
            Self::LargeFileBytes => &mut form.large_file_bytes,
            Self::MaxEntries => &mut form.max_entries,
            Self::MaxDepth => &mut form.max_depth,
        }
    }

    #[must_use]
    pub const fn id(self) -> &'static str {
        match self {
            Self::Path => "junk-path",
            Self::MinAgeDays => "junk-min-age",
            Self::LargeFileBytes => "junk-large-bytes",
            Self::MaxEntries => "junk-max-entries",
            Self::MaxDepth => "junk-max-depth",
        }
    }

    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Path => "Folder or volume",
            Self::MinAgeDays => "Min age (days)",
            Self::LargeFileBytes => "Large file (bytes)",
            Self::MaxEntries => "Max entries",
            Self::MaxDepth => "Max depth",
        }
    }

    #[must_use]
    pub const fn placeholder(self) -> &'static str {
        match self {
            Self::Path => "Folder or volume path",
            Self::MinAgeDays => "30",
            Self::LargeFileBytes => "104857600",
            Self::MaxEntries | Self::MaxDepth => "optional",
        }
    }
}

impl JunkForm {
    /// Parse the form into a `Request::SpaceJunk` payload (one path,
    /// plan enabled). Expands `~` and validates the numeric fields.
    pub fn build_request(&self, home: Option<&Path>) -> Result<JunkScanRequest, String> {
        let raw = self.path.trim();
        if raw.is_empty() {
            return Err("enter a folder or volume path to scan".to_string());
        }
        let path = crate::model::expand_home(raw, home);
        let min_age_days = self
            .min_age_days
            .trim()
            .parse::<u64>()
            .map_err(|_| "min age (days) must be a whole number".to_string())?;
        let large_file_bytes = self
            .large_file_bytes
            .trim()
            .parse::<u64>()
            .map_err(|_| "large file threshold must be a whole number of bytes".to_string())?;
        let max_entries = parse_optional_usize(&self.max_entries, "max entries")?;
        let max_depth = parse_optional_usize(&self.max_depth, "max depth")?;
        let categories: Vec<JunkCategory> = JunkCategory::ALL
            .iter()
            .zip(self.categories.iter())
            .filter(|(_, enabled)| **enabled)
            .map(|(category, _)| *category)
            .collect();
        if categories.is_empty() {
            return Err("select at least one junk category".to_string());
        }
        Ok(JunkScanRequest {
            path,
            min_age_days,
            large_file_bytes,
            max_entries,
            max_depth,
            categories,
            include_hidden: self.include_hidden,
            backup: self.backup,
            tag: None,
        })
    }
}

fn parse_optional_usize(raw: &str, what: &str) -> Result<Option<usize>, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    let value = trimmed
        .parse::<usize>()
        .map_err(|_| format!("{what} must be a positive whole number"))?;
    if value == 0 {
        return Err(format!("{what} must be at least 1"));
    }
    Ok(Some(value))
}

/// Display name of a junk category.
#[must_use]
pub const fn category_label(category: JunkCategory) -> &'static str {
    match category {
        JunkCategory::Cache => "Cache",
        JunkCategory::Temp => "Temporary",
        JunkCategory::Logs => "Logs",
        JunkCategory::Installer => "Installers",
        JunkCategory::OldLarge => "Old & large",
        JunkCategory::Empty => "Empty",
    }
}

/// One-line scan headline.
#[must_use]
pub fn headline(report: &JunkReport) -> String {
    format!(
        "{} junk item(s) · {} reclaimable · {} root(s)",
        report.total_entries,
        fmt_bytes(report.total_reclaimable_bytes),
        report.roots.len()
    )
}

/// Per-category aggregate lines (`Cache · 12 item(s) · 2 MB`).
#[must_use]
pub fn category_lines(report: &JunkReport) -> Vec<String> {
    report
        .categories
        .iter()
        .map(|row| {
            format!(
                "{} · {} item(s) · {}",
                category_label(row.category),
                row.count,
                fmt_bytes(row.bytes)
            )
        })
        .collect()
}

/// One candidate entry line.
#[must_use]
pub fn entry_line(entry: &JunkEntry) -> String {
    let kind = if entry.is_dir { " (directory)" } else { "" };
    format!(
        "{} · {}{} · {} — {}",
        category_label(entry.category),
        entry.path,
        kind,
        fmt_bytes(entry.size_bytes),
        entry.reason
    )
}

/// Report caveats (truncated scan, depth limit, skipped symlinks,
/// unreadable paths, privilege hint) shown above the entries.
#[must_use]
pub fn warning_lines(report: &JunkReport) -> Vec<String> {
    let mut out = Vec::new();
    if report.truncated {
        out.push(
            "Scan stopped early at the max-entries bound — results are incomplete.".to_string(),
        );
    }
    if report.depth_limited {
        out.push("Scan stopped descending at the max-depth bound.".to_string());
    }
    if report.skipped_symlinks > 0 {
        out.push(format!(
            "{} symlink(s) skipped (symlinks are never followed).",
            report.skipped_symlinks
        ));
    }
    if !report.issues.is_empty() {
        for issue in report.issues.iter().take(5) {
            out.push(format!("{}: {}", issue.path, issue.error));
        }
    }
    if let Some(hint) = &report.privilege_hint {
        out.push(format!("Permission note: {hint}"));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn form_builds_request_and_validates_numbers() {
        let form = JunkForm {
            path: "~/tmp".to_string(),
            min_age_days: "7".to_string(),
            large_file_bytes: "4096".to_string(),
            max_entries: "100".to_string(),
            max_depth: String::new(),
            include_hidden: false,
            backup: true,
            categories: [true, false, true, false, true, false],
        };
        let home = Path::new("/home/tester");
        let request = form.build_request(Some(home)).expect("valid request");
        assert_eq!(request.path, home.join("tmp").display().to_string());
        assert_eq!(request.min_age_days, 7);
        assert_eq!(request.large_file_bytes, 4096);
        assert_eq!(request.max_entries, Some(100));
        assert_eq!(request.max_depth, None);
        assert!(!request.include_hidden);
        assert!(request.backup);
        assert_eq!(
            request.categories,
            vec![
                JunkCategory::Cache,
                JunkCategory::Logs,
                JunkCategory::OldLarge
            ]
        );

        let mut empty = form.clone();
        empty.path = "   ".to_string();
        assert!(empty.build_request(Some(home)).is_err());
        let mut zero = form.clone();
        zero.max_entries = "0".to_string();
        assert!(zero
            .build_request(Some(home))
            .unwrap_err()
            .contains("at least 1"));
        let mut bad = form.clone();
        bad.min_age_days = "abc".to_string();
        assert!(bad.build_request(Some(home)).is_err());
        let mut none_selected = form;
        none_selected.categories = [false; 6];
        assert!(none_selected.build_request(Some(home)).is_err());
    }

    #[test]
    fn field_accessors_roundtrip() {
        let mut form = JunkForm::default();
        for field in JunkField::ALL {
            let current = field.value(&form).to_string();
            *field.value_mut(&mut form) = format!("{current}-x");
            assert_eq!(field.value(&form), format!("{current}-x"));
        }
        assert_eq!(JunkField::Path.index(), 0);
        assert_eq!(JunkField::MaxDepth.index(), 4);
        assert_ne!(JunkField::Path.label(), "");
        assert_ne!(JunkField::MaxEntries.placeholder(), "");
    }

    #[test]
    fn category_labels_are_distinct() {
        let labels: std::collections::BTreeSet<&str> = JunkCategory::ALL
            .iter()
            .map(|c| category_label(*c))
            .collect();
        assert_eq!(labels.len(), JunkCategory::ALL.len());
    }
}
