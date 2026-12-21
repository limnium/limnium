//! Backup-exclusion editor helpers for Settings (#157).
//!
//! Pure form state and parsing shared by the Settings → Exclusions card
//! and its unit tests. The daemon owns the persisted rules; this module
//! mirrors the CLI flags (`--exclude`, `--exclude-file`,
//! `--exclude-min-size`, `--exclude-max-size`) for the GUI.

use limnium_core::exclusions::ExclusionRules;

/// One editable input in the Settings → Exclusions card.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExclusionField {
    Patterns,
    MinSize,
    MaxSize,
}

impl ExclusionField {
    /// Index into the screen's focus-handle array.
    #[must_use]
    pub fn index(self) -> usize {
        match self {
            Self::Patterns => 0,
            Self::MinSize => 1,
            Self::MaxSize => 2,
        }
    }

    /// Field caption shown above the input.
    #[must_use]
    pub fn label(self) -> &'static str {
        match self {
            Self::Patterns => "Patterns",
            Self::MinSize => "Min size",
            Self::MaxSize => "Max size",
        }
    }

    /// Placeholder text when the input is empty.
    #[must_use]
    pub fn placeholder(self) -> &'static str {
        match self {
            Self::Patterns => "*.iso, node_modules/, *.tmp",
            Self::MinSize => "e.g. 4KB",
            Self::MaxSize => "e.g. 1GB",
        }
    }
}

/// Mutable state of the exclusions editor for one scope: the global
/// rules (`target: None`) or one configured source's rules
/// (`target: Some(path)` as shown by the Settings screen).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ExclusionsForm {
    /// Which rule set is edited: `None` = global, `Some(path)` = that
    /// source's rules.
    pub target: Option<String>,
    /// Patterns separated by commas or newlines.
    pub patterns_text: String,
    /// Minimum regular-file size, e.g. `4KB` (blank = no lower bound).
    pub min_size_text: String,
    /// Maximum regular-file size, e.g. `1GB` (blank = no upper bound).
    pub max_size_text: String,
}

impl ExclusionsForm {
    /// Build the editor state from persisted rules.
    #[must_use]
    pub fn from_rules(target: Option<String>, rules: &ExclusionRules) -> Self {
        Self {
            target,
            patterns_text: rules.patterns.join(", "),
            min_size_text: rules
                .min_size
                .map_or_else(String::new, |bytes| bytes.to_string()),
            max_size_text: rules
                .max_size
                .map_or_else(String::new, |bytes| bytes.to_string()),
        }
    }

    /// Load the editor state for `target` from the Settings view-model.
    /// An unknown source target falls back to the global rules.
    #[must_use]
    pub fn from_schedule(target: Option<String>, schedule: &crate::model::ScheduleInfo) -> Self {
        if let Some(path) = &target {
            if let Some(source) = schedule.sources.iter().find(|source| &source.path == path) {
                return Self::from_rules(target, &source.exclusions);
            }
        }
        Self::from_rules(target, &schedule.exclusions)
    }

    /// Read one editable field.
    #[must_use]
    pub fn field(&self, field: ExclusionField) -> &str {
        match field {
            ExclusionField::Patterns => &self.patterns_text,
            ExclusionField::MinSize => &self.min_size_text,
            ExclusionField::MaxSize => &self.max_size_text,
        }
    }

    /// Mutable access to one editable field.
    pub fn field_mut(&mut self, field: ExclusionField) -> &mut String {
        match field {
            ExclusionField::Patterns => &mut self.patterns_text,
            ExclusionField::MinSize => &mut self.min_size_text,
            ExclusionField::MaxSize => &mut self.max_size_text,
        }
    }

    /// True when every input is blank.
    #[must_use]
    pub fn is_blank(&self) -> bool {
        self.patterns_text.trim().is_empty()
            && self.min_size_text.trim().is_empty()
            && self.max_size_text.trim().is_empty()
    }

    /// Parse the form into validated exclusion rules; the error text is
    /// user-facing (shown inline under the editor).
    ///
    /// # Errors
    ///
    /// Returns a message when a size field is malformed or the resulting
    /// rules fail core validation (empty or root-matching pattern,
    /// inverted size range).
    pub fn rules(&self) -> Result<ExclusionRules, String> {
        let rules = ExclusionRules {
            patterns: parse_patterns(&self.patterns_text),
            min_size: parse_optional_size(&self.min_size_text, "minimum size")?,
            max_size: parse_optional_size(&self.max_size_text, "maximum size")?,
        };
        // A single stray separators-only value would collapse to no
        // rules; an explicit blank form is the Clear button's job.
        if rules.is_empty() && !self.is_blank() {
            return Err("no exclusion patterns or size bounds entered".to_string());
        }
        rules.validate().map_err(|error| error.to_string())?;
        Ok(rules)
    }
}

/// Split the patterns field on commas and newlines, trimming each entry
/// and dropping blank ones (order preserved).
#[must_use]
pub fn parse_patterns(text: &str) -> Vec<String> {
    text.split([',', '\n'])
        .map(str::trim)
        .filter(|part| !part.is_empty())
        .map(str::to_string)
        .collect()
}

/// Parse a size field (`4KB`, `1GiB`, `1024`); blank means unset.
///
/// # Errors
///
/// Returns a user-facing message for a malformed size, prefixed with
/// `label`.
pub fn parse_optional_size(text: &str, label: &str) -> Result<Option<u64>, String> {
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    limnium_core::parse_size(trimmed)
        .map(Some)
        .map_err(|error| format!("{label}: {error}"))
}

/// Short human summary of a rule set (`3 pattern(s), size bounds`,
/// `none` when empty).
#[must_use]
pub fn summary(rules: &ExclusionRules) -> String {
    let mut parts = Vec::new();
    if !rules.patterns.is_empty() {
        parts.push(format!("{} pattern(s)", rules.patterns.len()));
    }
    if rules.min_size.is_some() || rules.max_size.is_some() {
        parts.push("size bounds".to_string());
    }
    if parts.is_empty() {
        "none".to_string()
    } else {
        parts.join(", ")
    }
}

/// One-line overview of active exclusions for the Settings summary:
/// the global rule summary plus how many sources carry their own rules.
#[must_use]
pub fn active_summary(global: &ExclusionRules, per_source: &[(String, ExclusionRules)]) -> String {
    let active_sources = per_source
        .iter()
        .filter(|(_, rules)| !rules.is_empty())
        .count();
    if active_sources == 0 {
        format!("Exclusions: {} (global)", summary(global))
    } else {
        format!(
            "Exclusions: global {} · {active_sources} source(s) with rules",
            summary(global)
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_patterns_splits_commas_and_newlines_and_trims() {
        let parsed = parse_patterns("*.iso, node_modules/ \n  *.tmp\n\n, build  ");
        assert_eq!(parsed, vec!["*.iso", "node_modules/", "*.tmp", "build"]);
        assert_eq!(parse_patterns(" , \n "), Vec::<String>::new());
        assert_eq!(parse_patterns(""), Vec::<String>::new());
        // A root-matching slash-only pattern is preserved so validation
        // can reject it rather than silently dropping it.
        assert_eq!(parse_patterns("/"), vec!["/"]);
    }

    #[test]
    fn form_roundtrips_rules_and_parses_sizes() {
        let rules = ExclusionRules {
            patterns: vec!["*.iso".into(), "node_modules".into()],
            min_size: Some(1024),
            max_size: Some(1_000_000),
        };
        let form = ExclusionsForm::from_rules(Some("/data".into()), &rules);
        assert_eq!(form.patterns_text, "*.iso, node_modules");
        assert_eq!(form.min_size_text, "1024");
        assert_eq!(form.max_size_text, "1000000");
        assert_eq!(form.rules().expect("valid"), rules);
    }

    #[test]
    fn form_parses_human_sizes_and_blank_fields() {
        let form = ExclusionsForm {
            target: None,
            patterns_text: "*.tmp".into(),
            min_size_text: "4KB".into(),
            max_size_text: "2 MiB".into(),
        };
        let rules = form.rules().expect("valid");
        assert_eq!(rules.patterns, vec!["*.tmp"]);
        assert_eq!(rules.min_size, Some(4_000));
        assert_eq!(rules.max_size, Some(2 * 1024 * 1024));

        let empty = ExclusionsForm::default();
        assert!(empty.is_blank());
        assert!(empty.rules().expect("blank clears").is_empty());
    }

    #[test]
    fn form_rejects_invalid_rules_and_sizes() {
        let inverted = ExclusionsForm {
            target: None,
            patterns_text: String::new(),
            min_size_text: "1GB".into(),
            max_size_text: "1KB".into(),
        };
        assert!(inverted.rules().expect_err("inverted").contains("min_size"));

        let bad_size = ExclusionsForm {
            target: None,
            patterns_text: String::new(),
            min_size_text: "many".into(),
            max_size_text: String::new(),
        };
        assert!(bad_size
            .rules()
            .expect_err("bad size")
            .contains("minimum size"));

        let whole_source = ExclusionsForm {
            target: None,
            patterns_text: "/".into(),
            min_size_text: String::new(),
            max_size_text: String::new(),
        };
        assert!(whole_source.rules().is_err());

        let commas_only = ExclusionsForm {
            target: None,
            patterns_text: " , , ".into(),
            min_size_text: String::new(),
            max_size_text: String::new(),
        };
        assert!(commas_only.rules().is_err());
    }

    #[test]
    fn field_accessors_edit_the_right_input() {
        let mut form = ExclusionsForm::default();
        form.field_mut(ExclusionField::Patterns).push_str("*.iso");
        form.field_mut(ExclusionField::MinSize).push_str("10");
        form.field_mut(ExclusionField::MaxSize).push_str("20");
        assert_eq!(form.field(ExclusionField::Patterns), "*.iso");
        assert_eq!(form.field(ExclusionField::MinSize), "10");
        assert_eq!(form.field(ExclusionField::MaxSize), "20");
        assert!(!form.is_blank());
    }

    #[test]
    fn summaries_report_active_rules() {
        let empty = ExclusionRules::default();
        assert_eq!(summary(&empty), "none");
        assert_eq!(
            summary(&ExclusionRules {
                patterns: vec!["a".into(), "b".into()],
                min_size: Some(1),
                max_size: None,
            }),
            "2 pattern(s), size bounds"
        );
        assert_eq!(
            active_summary(&empty, &[("/a".into(), empty.clone())]),
            "Exclusions: none (global)"
        );
        assert_eq!(
            active_summary(
                &ExclusionRules::from_patterns(["*.iso"]),
                &[
                    ("/a".into(), ExclusionRules::from_patterns(["*.tmp"])),
                    ("/b".into(), ExclusionRules::default()),
                ],
            ),
            "Exclusions: global 1 pattern(s) · 1 source(s) with rules"
        );
    }

    #[test]
    fn form_loads_global_or_per_source_rules() {
        let schedule = crate::model::ScheduleInfo {
            rpo_secs: 300,
            sources: vec![crate::model::SourceConfig {
                path: "/data".into(),
                tag: "data".into(),
                exclusions: ExclusionRules::from_patterns(["*.tmp"]),
            }],
            exclusions: ExclusionRules::from_patterns(["*.iso"]),
            ..crate::model::ScheduleInfo::default()
        };
        let global = ExclusionsForm::from_schedule(None, &schedule);
        assert_eq!(global.patterns_text, "*.iso");
        let source = ExclusionsForm::from_schedule(Some("/data".into()), &schedule);
        assert_eq!(source.patterns_text, "*.tmp");
        // A stale target falls back to the global rules.
        let missing = ExclusionsForm::from_schedule(Some("/gone".into()), &schedule);
        assert_eq!(missing.patterns_text, "*.iso");
    }
}
