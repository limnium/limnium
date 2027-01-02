//! Localization infrastructure shared by the CLI, the daemon client,
//! and the GPUI app.
//!
//! The catalog is JSON (`locales/<tag>.json`) embedded at compile time;
//! lookups fall back to English deterministically when a translation is
//! missing or empty, and interpolation replaces `{name}` placeholders.

use std::cell::Cell;
use std::collections::BTreeMap;
#[cfg(test)]
use std::collections::BTreeSet;
use std::sync::OnceLock;

/// The supported interface locales (the RNP-for-Mail locale set).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Locale {
    En,
    De,
    Es,
    Fr,
    It,
    Ja,
    Ko,
    Pt,
    Ru,
    ZhHans,
    ZhHant,
}

impl Locale {
    /// Every supported locale, in stable display order.
    pub const ALL: [Locale; 11] = [
        Locale::En,
        Locale::De,
        Locale::Es,
        Locale::Fr,
        Locale::It,
        Locale::Ja,
        Locale::Ko,
        Locale::Pt,
        Locale::Ru,
        Locale::ZhHans,
        Locale::ZhHant,
    ];

    /// Canonical BCP 47-style tag used as catalog file name and in
    /// `--locale` / `$LIMNIUM_LOCALE`.
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Locale::En => "en",
            Locale::De => "de",
            Locale::Es => "es",
            Locale::Fr => "fr",
            Locale::It => "it",
            Locale::Ja => "ja",
            Locale::Ko => "ko",
            Locale::Pt => "pt",
            Locale::Ru => "ru",
            Locale::ZhHans => "zh-Hans",
            Locale::ZhHant => "zh-Hant",
        }
    }

    /// English name of the locale (for diagnostics and docs).
    #[must_use]
    pub const fn english_name(self) -> &'static str {
        match self {
            Locale::En => "English",
            Locale::De => "German",
            Locale::Es => "Spanish",
            Locale::Fr => "French",
            Locale::It => "Italian",
            Locale::Ja => "Japanese",
            Locale::Ko => "Korean",
            Locale::Pt => "Portuguese",
            Locale::Ru => "Russian",
            Locale::ZhHans => "Simplified Chinese",
            Locale::ZhHant => "Traditional Chinese",
        }
    }

    /// Endonym shown in the language selector.
    #[must_use]
    pub const fn native_name(self) -> &'static str {
        match self {
            Locale::En => "English",
            Locale::De => "Deutsch",
            Locale::Es => "Español",
            Locale::Fr => "Français",
            Locale::It => "Italiano",
            Locale::Ja => "日本語",
            Locale::Ko => "한국어",
            Locale::Pt => "Português",
            Locale::Ru => "Русский",
            Locale::ZhHans => "简体中文",
            Locale::ZhHant => "繁體中文",
        }
    }

    /// Stable index used to address the embedded catalog array.
    #[must_use]
    pub const fn index(self) -> usize {
        match self {
            Locale::En => 0,
            Locale::De => 1,
            Locale::Es => 2,
            Locale::Fr => 3,
            Locale::It => 4,
            Locale::Ja => 5,
            Locale::Ko => 6,
            Locale::Pt => 7,
            Locale::Ru => 8,
            Locale::ZhHans => 9,
            Locale::ZhHant => 10,
        }
    }

    /// Parse a BCP 47-style tag or POSIX locale name.
    ///
    /// Accepts case-insensitive tags such as `de`, `de-DE`, `de_DE.UTF-8`,
    /// `pt-BR`, `zh-CN`, `zh-TW`, `zh-Hans`, `zh-Hant`, `zh_HK`, and
    /// unknown tags yield `None`. Plain `zh` defaults to simplified
    /// Chinese; an explicit script subtag wins over a region.
    #[must_use]
    pub fn parse(tag: &str) -> Option<Self> {
        let trimmed = tag.trim();
        if trimmed.is_empty() {
            return None;
        }
        // Strip POSIX codeset/modifier suffixes: `de_DE.UTF-8@euro`.
        let base = trimmed.split(['.', '@']).next().unwrap_or("");
        let normalized = base.replace('_', "-").to_ascii_lowercase();
        let mut subtags = normalized.split('-').filter(|part| !part.is_empty());
        let language = subtags.next()?;
        let rest: Vec<&str> = subtags.collect();
        match language {
            "en" => Some(Self::En),
            "de" => Some(Self::De),
            "es" => Some(Self::Es),
            "fr" => Some(Self::Fr),
            "it" => Some(Self::It),
            "ja" => Some(Self::Ja),
            "ko" => Some(Self::Ko),
            "pt" => Some(Self::Pt),
            "ru" => Some(Self::Ru),
            "zh" => {
                if rest.contains(&"hant") {
                    Some(Self::ZhHant)
                } else if rest.contains(&"hans") {
                    Some(Self::ZhHans)
                } else if rest.iter().any(|part| matches!(*part, "tw" | "hk" | "mo")) {
                    Some(Self::ZhHant)
                } else {
                    Some(Self::ZhHans)
                }
            }
            _ => None,
        }
    }

    /// Parse the first recognizable locale from a comma/colon/semicolon
    /// separated preference list (e.g. POSIX `LANGUAGE`).
    #[must_use]
    pub fn parse_preferred(list: &str) -> Option<Self> {
        list.split([',', ':', ';']).find_map(Self::parse)
    }
}

// ---------- embedded catalogs ------------------------------------------

fn raw_catalog(locale: Locale) -> &'static str {
    match locale {
        Locale::En => include_str!("../../locales/en.json"),
        Locale::De => include_str!("../../locales/de.json"),
        Locale::Es => include_str!("../../locales/es.json"),
        Locale::Fr => include_str!("../../locales/fr.json"),
        Locale::It => include_str!("../../locales/it.json"),
        Locale::Ja => include_str!("../../locales/ja.json"),
        Locale::Ko => include_str!("../../locales/ko.json"),
        Locale::Pt => include_str!("../../locales/pt.json"),
        Locale::Ru => include_str!("../../locales/ru.json"),
        Locale::ZhHans => include_str!("../../locales/zh-Hans.json"),
        Locale::ZhHant => include_str!("../../locales/zh-Hant.json"),
    }
}

#[derive(Debug, Clone)]
pub struct Catalog {
    locale: Locale,
    entries: BTreeMap<String, String>,
}

#[derive(serde::Deserialize)]
struct RawCatalog {
    locale: String,
    strings: BTreeMap<String, String>,
}

impl Catalog {
    fn parse(locale: Locale, raw: &str) -> Self {
        let parsed: RawCatalog = serde_json::from_str(raw)
            .unwrap_or_else(|error| panic!("invalid locale catalog {}: {error}", locale.code()));
        assert_eq!(
            parsed.locale,
            locale.code(),
            "catalog metadata locale mismatch for {}",
            locale.code()
        );
        Self {
            locale,
            entries: parsed.strings,
        }
    }

    #[must_use]
    pub const fn locale(&self) -> Locale {
        self.locale
    }

    #[must_use]
    pub fn get(&self, key: &str) -> Option<&str> {
        self.entries.get(key).map(String::as_str)
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn keys(&self) -> impl Iterator<Item = &str> {
        self.entries.keys().map(String::as_str)
    }
}

fn catalogs() -> &'static [Catalog] {
    static CATALOGS: OnceLock<Vec<Catalog>> = OnceLock::new();
    CATALOGS.get_or_init(|| {
        Locale::ALL
            .iter()
            .map(|&locale| Catalog::parse(locale, raw_catalog(locale)))
            .collect()
    })
}

/// The embedded catalog for `locale`.
#[must_use]
pub fn catalog(locale: Locale) -> &'static Catalog {
    &catalogs()[locale.index()]
}

/// The raw embedded JSON for `locale` (used by tests and tooling).
#[must_use]
pub fn raw_catalog_json(locale: Locale) -> &'static str {
    raw_catalog(locale)
}

fn static_entry(locale: Locale, key: &str) -> Option<&'static str> {
    catalog(locale).get(key)
}

/// How a lookup was resolved.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LookupSource {
    /// Found in the requested locale.
    Locale,
    /// Requested key is missing or empty; the English string was used.
    EnglishFallback,
    /// Missing from both the requested locale and English.
    Missing,
}

fn select_entry<'a>(localized: Option<&'a str>, english: Option<&'a str>) -> Option<&'a str> {
    localized
        .filter(|value| !value.is_empty())
        .or_else(|| english.filter(|value| !value.is_empty()))
}

/// Look up `key` for `locale`, falling back to English when the
/// translation is missing or an empty string.
#[must_use]
pub fn lookup(locale: Locale, key: &str) -> Option<&'static str> {
    let localized = if locale == Locale::En {
        None
    } else {
        static_entry(locale, key)
    };
    select_entry(localized, static_entry(Locale::En, key))
}

/// Like [`lookup`], but reports which source satisfied the lookup.
#[must_use]
pub fn lookup_with_source(locale: Locale, key: &str) -> (Option<&'static str>, LookupSource) {
    if locale != Locale::En {
        if let Some(value) = static_entry(locale, key) {
            if !value.is_empty() {
                return (Some(value), LookupSource::Locale);
            }
        }
    }
    match static_entry(Locale::En, key) {
        Some(value) if !value.is_empty() => (Some(value), LookupSource::EnglishFallback),
        _ => (None, LookupSource::Missing),
    }
}

/// Translate a compile-time key. Missing entries yield the key itself so
/// the gap is visible and deterministic.
#[must_use]
pub fn tr(locale: Locale, key: &'static str) -> &'static str {
    lookup(locale, key).unwrap_or(key)
}

/// Translate a key and interpolate `{name}` placeholders.
#[must_use]
pub fn format(locale: Locale, key: &'static str, args: &[(&str, &str)]) -> String {
    interpolate(tr(locale, key), args)
}

/// Replace `{name}` placeholders in `template` with the matching `args`.
///
/// * A placeholder is `{` + ASCII alphanumeric/underscore name + `}`.
/// * Unknown placeholders are left intact, verbatim.
/// * `{{` and `}}` escape literal braces.
/// * Repeated placeholders are all replaced.
#[must_use]
pub fn interpolate(template: &str, args: &[(&str, &str)]) -> String {
    let chars: Vec<char> = template.chars().collect();
    let mut output = String::with_capacity(template.len());
    let mut index = 0;
    while index < chars.len() {
        match chars[index] {
            '{' => {
                if index + 1 < chars.len() && chars[index + 1] == '{' {
                    output.push('{');
                    index += 2;
                    continue;
                }
                if let Some(offset) = chars[index + 1..].iter().position(|c| *c == '}') {
                    let end = index + 1 + offset;
                    let name: String = chars[index + 1..end].iter().collect();
                    let valid_name = !name.is_empty()
                        && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_');
                    if valid_name {
                        if let Some((_, value)) = args.iter().find(|(key, _)| *key == name) {
                            output.push_str(value);
                        } else {
                            output.push('{');
                            output.push_str(&name);
                            output.push('}');
                        }
                        index = end + 1;
                        continue;
                    }
                }
                output.push('{');
                index += 1;
            }
            '}' => {
                if index + 1 < chars.len() && chars[index + 1] == '}' {
                    output.push('}');
                    index += 2;
                } else {
                    output.push('}');
                    index += 1;
                }
            }
            character => {
                output.push(character);
                index += 1;
            }
        }
    }
    output
}

// ---------- locale selection -------------------------------------------

/// Resolve the UI locale from preference sources in precedence order:
/// explicit CLI flag, explicit environment override, saved preference,
/// then system locale candidates; English is the final fallback.
/// Unparseable candidates are skipped.
#[must_use]
pub fn resolve_locale(
    cli_flag: Option<&str>,
    env_override: Option<&str>,
    preference: Option<&str>,
    system_candidates: &[Option<&str>],
) -> Locale {
    cli_flag
        .and_then(Locale::parse_preferred)
        .or_else(|| env_override.and_then(Locale::parse_preferred))
        .or_else(|| preference.and_then(Locale::parse_preferred))
        .or_else(|| {
            system_candidates
                .iter()
                .flatten()
                .find_map(|value| Locale::parse_preferred(value))
        })
        .unwrap_or(Locale::En)
}

/// Resolve the app/CLI locale from the process environment and a saved
/// preference: `$LIMNIUM_LOCALE` overrides the preference, which
/// overrides the system locale environment (`LC_ALL`, `LC_MESSAGES`,
/// `LANG`, `LANGUAGE`). An explicit `--locale` flag wins over all.
#[must_use]
pub fn resolve_app_locale(cli_flag: Option<&str>, preference: Option<&str>) -> Locale {
    let env_override = std::env::var("LIMNIUM_LOCALE").ok();
    let system = [
        std::env::var("LC_ALL").ok(),
        std::env::var("LC_MESSAGES").ok(),
        std::env::var("LANG").ok(),
        std::env::var("LANGUAGE").ok(),
    ];
    resolve_locale(
        cli_flag,
        env_override.as_deref(),
        preference,
        &[
            system[0].as_deref(),
            system[1].as_deref(),
            system[2].as_deref(),
            system[3].as_deref(),
        ],
    )
}

/// Extract a `--locale <tag>` or `--locale=<tag>` value from raw
/// arguments (used before clap parses `--help` so help can be localized).
#[must_use]
pub fn locale_flag_value(args: &[String]) -> Option<String> {
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        if arg == "--locale" {
            return iter.next().cloned();
        }
        if let Some(value) = arg.strip_prefix("--locale=") {
            return Some(value.to_string());
        }
    }
    None
}

thread_local! {
    static ACTIVE_LOCALE: Cell<Locale> = const { Cell::new(Locale::En) };
}

/// Set the process/thread-wide active locale for CLI helpers that do
/// not receive a locale parameter.
pub fn set_active_locale(locale: Locale) {
    ACTIVE_LOCALE.with(|cell| cell.set(locale));
}

/// The active locale set by [`set_active_locale`] (English by default).
#[must_use]
pub fn active_locale() -> Locale {
    ACTIVE_LOCALE.with(Cell::get)
}

/// Translate a key using the active locale.
#[must_use]
pub fn tr_active(key: &'static str) -> &'static str {
    tr(active_locale(), key)
}

/// Translate and interpolate a key using the active locale.
#[must_use]
pub fn format_active(key: &'static str, args: &[(&str, &str)]) -> String {
    format(active_locale(), key, args)
}

// ---------- clap command localization -----------------------------------

/// Localize a clap command tree (`about` / `after_help` / subcommand
/// descriptions) from catalog keys `cli.about`, `cli.after_help`, and
/// `cli.cmd.<name>.about`. Commands without a catalog key keep their
/// existing English description.
#[must_use]
pub fn localize_command(mut command: clap::Command, locale: Locale) -> clap::Command {
    if let Some(about) = lookup(locale, keys::CLI_ABOUT) {
        command = command.about(about);
    }
    if let Some(after_help) = lookup(locale, keys::CLI_AFTER_HELP) {
        command = command.after_help(after_help);
    }
    localize_subcommands(command, locale, "cli.cmd.")
}

fn localize_subcommands(command: clap::Command, locale: Locale, prefix: &str) -> clap::Command {
    let names: Vec<String> = command
        .get_subcommands()
        .map(|sub| sub.get_name().to_string())
        .collect();
    let mut command = command;
    for name in names {
        let key = format!("{prefix}{name}.about");
        let Some(about) = lookup(locale, &key) else {
            continue;
        };
        let child_prefix = format!("{prefix}{name}.");
        command = command.mut_subcommand(&name, |sub| {
            let sub = sub.about(about);
            // Clear long_about so `--help` shows the localized description
            // rather than the untranslated long paragraph.
            let sub = if locale == Locale::En {
                sub
            } else {
                sub.long_about(None::<&'static str>)
            };
            localize_subcommands(sub, locale, &child_prefix)
        });
    }
    command
}

// ---------- coverage reporting -----------------------------------------

/// Per-locale catalog coverage relative to the English source catalog.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocaleCoverage {
    pub locale: Locale,
    /// Number of keys in the English catalog.
    pub total: usize,
    /// Keys present (non-empty) in this locale.
    pub present: usize,
    /// Non-English keys whose value differs from English (`total` for EN).
    pub translated: usize,
    /// Non-English keys whose value is identical to English.
    pub identical: usize,
    /// English keys missing or empty in this locale.
    pub missing: usize,
    /// Keys in this locale that do not exist in English.
    pub extra: usize,
}

impl LocaleCoverage {
    /// Percentage of English keys with a locale-specific (non-identical)
    /// translation, rounded down deterministically.
    #[must_use]
    pub fn percent_translated(&self) -> usize {
        if self.total == 0 {
            return 100;
        }
        self.translated * 100 / self.total
    }

    /// Percentage of English keys present (translated or identical).
    #[must_use]
    pub fn percent_present(&self) -> usize {
        if self.total == 0 {
            return 100;
        }
        self.present * 100 / self.total
    }
}

/// Compute the coverage of `locale` against the English catalog.
#[must_use]
pub fn coverage(locale: Locale) -> LocaleCoverage {
    let english = catalog(Locale::En);
    let target = catalog(locale);
    let total = english.len();
    if locale == Locale::En {
        return LocaleCoverage {
            locale,
            total,
            present: total,
            translated: total,
            identical: 0,
            missing: 0,
            extra: 0,
        };
    }
    let mut present = 0;
    let mut translated = 0;
    let mut identical = 0;
    let mut missing = 0;
    for (key, english_value) in &english.entries {
        match target.get(key) {
            Some(value) if !value.is_empty() => {
                present += 1;
                if value == english_value {
                    identical += 1;
                } else {
                    translated += 1;
                }
            }
            _ => missing += 1,
        }
    }
    let extra = target
        .keys()
        .filter(|key| !english.entries.contains_key(*key))
        .count();
    LocaleCoverage {
        locale,
        total,
        present,
        translated,
        identical,
        missing,
        extra,
    }
}

/// The `{name}` placeholder names in `template`, sorted.
#[cfg(test)]
fn placeholder_names(template: &str) -> BTreeSet<String> {
    let chars: Vec<char> = template.chars().collect();
    let mut names = BTreeSet::new();
    let mut index = 0;
    while index < chars.len() {
        if chars[index] == '{' {
            if index + 1 < chars.len() && chars[index + 1] == '{' {
                index += 2;
                continue;
            }
            if let Some(offset) = chars[index + 1..].iter().position(|c| *c == '}') {
                let end = index + 1 + offset;
                let name: String = chars[index + 1..end].iter().collect();
                if !name.is_empty() && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
                    names.insert(name);
                    index = end + 1;
                    continue;
                }
            }
        }
        index += 1;
    }
    names
}

// ---------- string keys -------------------------------------------------

macro_rules! i18n_keys {
    ($($name:ident => $key:literal),* $(,)?) => {
        $(pub const $name: &str = $key;)*
        pub const ALL_KEYS: &[&str] = &[$($key),*];
    };
}

/// Stable catalog keys. Every key maps to an English source string that
/// exists in the app or CLI; `ALL_KEYS` is kept in sync with the
/// catalogs by the unit tests in this module.
pub mod keys {
    i18n_keys! {
        // App shell
        APP_TAGLINE => "app.tagline",
        APP_WORKSPACE => "app.workspace",
        APP_LOCAL_VAULT => "app.local_vault",
        APP_LAKE_PHRASE => "app.lake_phrase",
        APP_LIVE => "app.live",
        APP_SAMPLE_DATA => "app.sample_data",
        APP_STATUS_LIVE => "app.status_live",
        APP_STATUS_OFFLINE => "app.status_offline",
        APP_KEYBOARD_HINT_MAC => "app.keyboard_hint_mac",
        APP_KEYBOARD_HINT_OTHER => "app.keyboard_hint_other",
        // Navigation titles and screen subtitles
        NAV_OVERVIEW => "nav.overview",
        NAV_TIMELINE => "nav.timeline",
        NAV_EXPLORER => "nav.explorer",
        NAV_RESTORE => "nav.restore",
        NAV_REVIEW => "nav.review",
        NAV_COSTS => "nav.costs",
        NAV_POLICY => "nav.policy",
        NAV_SETTINGS => "nav.settings",
        SUBTITLE_OVERVIEW => "screen.overview.subtitle",
        SUBTITLE_TIMELINE => "screen.timeline.subtitle",
        SUBTITLE_EXPLORER => "screen.explorer.subtitle",
        SUBTITLE_RESTORE => "screen.restore.subtitle",
        SUBTITLE_REVIEW => "screen.review.subtitle",
        SUBTITLE_COSTS => "screen.costs.subtitle",
        SUBTITLE_POLICY => "screen.policy.subtitle",
        SUBTITLE_SETTINGS => "screen.settings.subtitle",
        // Status sentences
        STATUS_OFFLINE => "status.offline",
        STATUS_OFFLINE_SENTENCE => "status.offline_sentence",
        STATUS_PAUSED => "status.paused",
        STATUS_PAUSED_SENTENCE => "status.paused_sentence",
        STATUS_BACKING_UP => "status.backing_up",
        STATUS_PROTECTED => "status.protected",
        STATUS_DELAYED => "status.delayed",
        STATUS_AT_RISK => "status.at_risk",
        STATUS_PROTECTED_SENTENCE => "status.protected_sentence",
        STATUS_DELAYED_SENTENCE => "status.delayed_sentence",
        STATUS_AT_RISK_SENTENCE => "status.at_risk_sentence",
        STATUS_BACKING_UP_FILES => "status.backing_up_files",
        STATUS_BACKING_UP_NOW => "status.backing_up_now",
        // Overview
        OVERVIEW_VAULT_PROTECTION => "overview.vault_protection",
        OVERVIEW_LOGICAL_STORED => "overview.logical_stored",
        OVERVIEW_SNAPSHOTS_SUMMARY_ONE => "overview.snapshots_summary_one",
        OVERVIEW_SNAPSHOTS_SUMMARY_OTHER => "overview.snapshots_summary_other",
        OVERVIEW_SPACE_SAVED => "overview.space_saved",
        OVERVIEW_RPO_SCHEDULE => "overview.rpo_schedule",
        OVERVIEW_VAULT_HEALTH => "overview.vault_health",
        OVERVIEW_SNAPSHOTS => "overview.snapshots",
        OVERVIEW_RPO_BACKING_UP => "overview.rpo_backing_up",
        OVERVIEW_RPO_MANUAL => "overview.rpo_manual",
        OVERVIEW_RPO_EVERY => "overview.rpo_every",
        OVERVIEW_VERIFIED_PERCENT => "overview.verified_percent",
        OVERVIEW_LAST_AUDIT => "overview.last_audit",
        OVERVIEW_REDUNDANCY_OK => "overview.redundancy_ok",
        OVERVIEW_REDUNDANCY_INCOMPLETE => "overview.redundancy_incomplete",
        OVERVIEW_STORAGE_SUMMARY => "overview.storage_summary",
        OVERVIEW_SNAPSHOT_IN_FLIGHT => "overview.snapshot_in_flight",
        // Key actions and prompts
        ACTION_BACK_UP_NOW => "action.back_up_now",
        ACTION_STOP => "action.stop",
        ACTION_CANCEL => "action.cancel",
        ACTION_RESTORE => "action.restore",
        ACTION_RESTORE_NOW => "action.restore_now",
        ACTION_RESTORE_THIS_SNAPSHOT => "action.restore_this_snapshot",
        ACTION_BROWSE => "action.browse",
        ACTION_RUN_DRILL_NOW => "action.run_drill_now",
        ACTION_EXPORT_REPORT => "action.export_report",
        ACTION_ADD => "action.add",
        ACTION_REMOVE => "action.remove",
        ACTION_CHOOSE_FOLDER => "action.choose_folder",
        ACTION_CHOOSE_FOLDER_PROMPT => "action.choose_folder_prompt",
        ACTION_CHOOSE_DESTINATION_PROMPT => "action.choose_destination_prompt",
        ACTION_CHOOSE_VAULT_PROMPT => "action.choose_vault_prompt",
        ACTION_CHOOSE_IDENTITY_PROMPT => "action.choose_identity_prompt",
        ACTION_NEXT => "action.next",
        ACTION_BACK => "action.back",
        ACTION_FINISH => "action.finish",
        ACTION_SKIP => "action.skip",
        ACTION_REFRESH_LOGS => "action.refresh_logs",
        ACTION_EXPORT_DIAGNOSTICS => "action.export_diagnostics",
        ACTION_COPY_REDACTED_LOGS => "action.copy_redacted_logs",
        ACTION_SETUP_WIZARD => "action.setup_wizard",
        ACTION_ADD_WEBHOOK => "action.add_webhook",
        ACTION_SEND_TEST_ALERT => "action.send_test_alert",
        ACTION_APPLY_POLICY => "action.apply_policy",
        ACTION_CONFIRM_APPLY => "action.confirm_apply",
        ACTION_RELOAD => "action.reload",
        ACTION_INITIALIZE_VAULT => "action.initialize_vault",
        ACTION_OPEN_EXISTING_VAULT => "action.open_existing_vault",
        ACTION_CREATE_IDENTITY => "action.create_identity",
        ACTION_USE_IDENTITY => "action.use_identity",
        ACTION_GENERATE_SIGNING_KEY => "action.generate_signing_key",
        // Onboarding
        ONBOARDING_SETUP_TITLE => "onboarding.setup_title",
        ONBOARDING_STEP_INDICATOR => "onboarding.step_indicator",
        ONBOARDING_STEP_VAULT_TITLE => "onboarding.step.vault.title",
        ONBOARDING_STEP_VAULT_SUBTITLE => "onboarding.step.vault.subtitle",
        ONBOARDING_STEP_SOURCES_TITLE => "onboarding.step.sources.title",
        ONBOARDING_STEP_SOURCES_SUBTITLE => "onboarding.step.sources.subtitle",
        ONBOARDING_STEP_SCHEDULE_TITLE => "onboarding.step.schedule.title",
        ONBOARDING_STEP_SCHEDULE_SUBTITLE => "onboarding.step.schedule.subtitle",
        ONBOARDING_STEP_ENCRYPTION_TITLE => "onboarding.step.encryption.title",
        ONBOARDING_STEP_ENCRYPTION_SUBTITLE => "onboarding.step.encryption.subtitle",
        ONBOARDING_STEP_PROVIDER_TITLE => "onboarding.step.provider.title",
        ONBOARDING_STEP_PROVIDER_SUBTITLE => "onboarding.step.provider.subtitle",
        ONBOARDING_STEP_FINISH_TITLE => "onboarding.step.finish.title",
        ONBOARDING_STEP_FINISH_SUBTITLE => "onboarding.step.finish.subtitle",
        ONBOARDING_READINESS_NO_VAULT => "onboarding.readiness.no_vault",
        ONBOARDING_READINESS_NOT_INITIALIZED => "onboarding.readiness.not_initialized",
        ONBOARDING_READINESS_READY_ONLINE => "onboarding.readiness.ready_online",
        ONBOARDING_READINESS_READY_OFFLINE => "onboarding.readiness.ready_offline",
        ONBOARDING_VAULT_LOCATION => "onboarding.vault_location",
        ONBOARDING_VAULT_INITIALIZED => "onboarding.vault_initialized",
        ONBOARDING_NOT_INITIALIZED => "onboarding.not_initialized",
        ONBOARDING_MISSING => "onboarding.missing",
        ONBOARDING_NO_SOURCES => "onboarding.no_sources",
        // Settings
        SETTINGS_VAULT => "settings.vault",
        SETTINGS_DAEMON => "settings.daemon",
        SETTINGS_SCHEDULE => "settings.schedule",
        SETTINGS_SOURCES => "settings.sources",
        SETTINGS_RETENTION => "settings.retention",
        SETTINGS_PROVIDERS => "settings.providers",
        SETTINGS_ALERTS => "settings.alerts",
        SETTINGS_KEYS => "settings.keys",
        SETTINGS_DIAGNOSTICS => "settings.diagnostics",
        SETTINGS_LANGUAGE => "settings.language",
        SETTINGS_LANGUAGE_HINT => "settings.language_hint",
        SETTINGS_LANGUAGE_CURRENT => "settings.language_current",
        SETTINGS_VAULT_PATH => "settings.vault_path",
        SETTINGS_UNKNOWN => "settings.unknown",
        SETTINGS_LOCATOR => "settings.locator",
        SETTINGS_POWER_POLICY => "settings.power_policy",
        SETTINGS_CUSTOM_RPO => "settings.custom_rpo",
        SETTINGS_NO_SOURCES => "settings.no_sources",
        SETTINGS_NO_PROVIDERS => "settings.no_providers",
        SETTINGS_PROJECTED_MONTH => "settings.projected_month",
        SETTINGS_COLD_RESTORE_CLI => "settings.cold_restore_cli",
        SETTINGS_NO_WEBHOOKS => "settings.no_webhooks",
        SETTINGS_OFFLINE_BANNER => "settings.offline_banner",
        SETTINGS_RETENTION_NONE => "settings.retention_none",
        SETTINGS_TAG => "settings.tag",
        SETTINGS_NO_DIAGNOSTICS => "settings.no_diagnostics",
        SETTINGS_SOURCE_PLACEHOLDER => "settings.source_placeholder",
        SETTINGS_WEBHOOK_PLACEHOLDER => "settings.webhook_placeholder",
        // Messages
        MESSAGE_CONNECT_BACKUP => "message.connect_backup",
        MESSAGE_CONNECT_SCHEDULE => "message.connect_schedule",
        MESSAGE_CONNECT_SOURCES => "message.connect_sources",
        MESSAGE_CONNECT_ALERTS => "message.connect_alerts",
        MESSAGE_CONNECT_DRILL => "message.connect_drill",
        MESSAGE_POLICY_OFFLINE => "message.policy_offline",
        MESSAGE_ENTER_WEBHOOK_URL => "message.enter_webhook_url",
        MESSAGE_RESTORE_UNAVAILABLE_OFFLINE => "message.restore_unavailable_offline",
        MESSAGE_CANCEL_UNAVAILABLE => "message.cancel_unavailable",
        MESSAGE_SAVE_PANEL_FAILED => "message.save_panel_failed",
        MESSAGE_DRILL_FAILED => "message.drill_failed",
        MESSAGE_DRILL_PANEL_TITLE => "message.drill_panel_title",
        MESSAGE_DRILL_PANEL_DESCRIPTION => "message.drill_panel_description",
        MESSAGE_SEARCH_PANEL_TITLE => "message.search_panel_title",
        MESSAGE_DRILL_EXPORT_EMPTY => "message.drill_export_empty",
        // CLI
        CLI_ABOUT => "cli.about",
        CLI_AFTER_HELP => "cli.after_help",
        CLI_ERROR_LINE => "cli.error_line",
        CLI_DAEMON_ERROR => "cli.daemon_error",
        CLI_DAEMON_NOT_REACHABLE => "cli.daemon_not_reachable",
        CLI_ERROR_SOURCE_TAG_HISTORY => "cli.error.source_tag_history",
        CLI_ERROR_RESTORE_NEEDS_SEQ => "cli.error.restore_needs_seq",
        CLI_ERROR_MANIFEST_NEEDS_FROM => "cli.error.manifest_needs_from",
        CLI_ERROR_CANCEL_NEEDS_DAEMON => "cli.error.cancel_needs_daemon",
        CLI_ERROR_SCRATCH_DAEMON => "cli.error.scratch_daemon",
        CLI_ERROR_MERGE_SEQ_DAEMON => "cli.error.merge_seq_daemon",
        CLI_ERROR_SPACE_OVERVIEW_DAEMON => "cli.error.space_overview_daemon",
        CLI_ERROR_DUPLICATES_CLEANUP_DAEMON => "cli.error.duplicates_cleanup_daemon",
        CLI_ERROR_RECLAIM_DAEMON => "cli.error.reclaim_daemon",
        CLI_ERROR_WORM_DAEMON => "cli.error.worm_daemon",
        CLI_ERROR_NO_DAEMON_ENDPOINT => "cli.error.no_daemon_endpoint",
        CLI_ERROR_CLI_THREAD => "cli.error.cli_thread",
        // Browser restore portal (#214)
        WEB_TITLE => "web.title",
        WEB_ACCESS_TOKEN => "web.access_token",
        WEB_OPEN_VAULT => "web.open_vault",
        WEB_READ_ONLY => "web.read_only",
        WEB_VERSIONS => "web.versions",
        WEB_DOWNLOAD => "web.download",
        WEB_NO_PREVIEW => "web.no_preview",
        WEB_SEARCH_HINT => "web.search_hint",
    }

    /// Top-level CLI command names (clap kebab-case), mirrored by the
    /// `cli.cmd.<name>.about` catalog entries.
    pub const CLI_COMMAND_NAMES: &[&str] = &[
        "init",
        "backup",
        "key",
        "crypto",
        "rewrap",
        "snapshots",
        "versions",
        "find",
        "index",
        "classify",
        "status",
        "cancel",
        "restore",
        "ls",
        "cat",
        "diff",
        "sync",
        "serve",
        "mcp",
        "mount",
        "agent",
        "prune",
        "gc",
        "cache",
        "compact",
        "placement",
        "retention",
        "tier",
        "warm-back",
        "export",
        "import",
        "verify",
        "providers",
        "provider",
        "source",
        "workload",
        "db",
        "costs",
        "consolidate",
        "migrate",
        "copy",
        "space",
        "reclaim",
        "duplicates",
        "ai",
        "parity",
        "repair",
        "redundancy",
        "audit",
        "drill",
        "diagnostics",
        "notify",
        "daemon",
        "schedule",
        "policy",
        "anomalies",
        "hold",
        "worm",
        "cleanroom",
        "canary",
        "quarantine",
        "immutable",
        "identity",
        "config",
        "anchor",
        "prove",
        "prove-verify",
        "storage-anchor",
        "storage-anchor-verify",
        "por",
        "erase",
        "verify-erasure",
        "compliance",
        "custody",
        "legacy",
        "ingest",
        "portable",
        "residency",
        "dsr",
        "device",
        "disk",
        "photos",
        "recovery",
        "target",
        "secret",
        "setup",
        "completions",
        "man",
        "alerts",
        "admin",
        "authz",
        "companion",
        "plugin",
    ];

    /// Catalog key for a top-level command description.
    #[must_use]
    pub fn cli_command_about_key(name: &str) -> String {
        format!("cli.cmd.{name}.about")
    }

    /// Every catalog key implied by [`CLI_COMMAND_NAMES`].
    pub fn cli_command_about_keys() -> impl Iterator<Item = String> {
        CLI_COMMAND_NAMES
            .iter()
            .map(|name| cli_command_about_key(name))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn locale_parses_common_tags_and_posix_names() {
        assert_eq!(Locale::parse("en"), Some(Locale::En));
        assert_eq!(Locale::parse("EN-us"), Some(Locale::En));
        assert_eq!(Locale::parse("de_DE.UTF-8"), Some(Locale::De));
        assert_eq!(Locale::parse("fr-CA"), Some(Locale::Fr));
        assert_eq!(Locale::parse("pt_BR"), Some(Locale::Pt));
        assert_eq!(Locale::parse("ja-JP"), Some(Locale::Ja));
        assert_eq!(Locale::parse("ko"), Some(Locale::Ko));
        assert_eq!(Locale::parse("ru_RU.UTF-8@euro"), Some(Locale::Ru));
        assert_eq!(Locale::parse("es-419"), Some(Locale::Es));
        assert_eq!(Locale::parse("it-IT"), Some(Locale::It));
        assert_eq!(Locale::parse("zh"), Some(Locale::ZhHans));
        assert_eq!(Locale::parse("zh-CN"), Some(Locale::ZhHans));
        assert_eq!(Locale::parse("zh_SG"), Some(Locale::ZhHans));
        assert_eq!(Locale::parse("zh-Hans"), Some(Locale::ZhHans));
        assert_eq!(Locale::parse("zh-Hans-CN"), Some(Locale::ZhHans));
        assert_eq!(Locale::parse("zh-TW"), Some(Locale::ZhHant));
        assert_eq!(Locale::parse("zh-HK"), Some(Locale::ZhHant));
        assert_eq!(Locale::parse("zh-Hant"), Some(Locale::ZhHant));
        assert_eq!(Locale::parse("zh-Hant-TW"), Some(Locale::ZhHant));
        assert_eq!(Locale::parse("  "), None);
        assert_eq!(Locale::parse("C"), None);
        assert_eq!(Locale::parse("xx-YY"), None);
    }

    #[test]
    fn locale_codes_and_names_are_unique() {
        let codes: BTreeSet<&str> = Locale::ALL.iter().map(|l| l.code()).collect();
        assert_eq!(codes.len(), Locale::ALL.len());
        let natives: BTreeSet<&str> = Locale::ALL.iter().map(|l| l.native_name()).collect();
        assert_eq!(natives.len(), Locale::ALL.len());
        let english: BTreeSet<&str> = Locale::ALL.iter().map(|l| l.english_name()).collect();
        assert_eq!(english.len(), Locale::ALL.len());
        for locale in Locale::ALL {
            assert_eq!(Locale::parse(locale.code()), Some(locale));
        }
    }

    #[test]
    fn preferred_lists_skip_unknown_entries() {
        assert_eq!(
            Locale::parse_preferred("C:de_DE.UTF-8:en"),
            Some(Locale::De)
        );
        assert_eq!(Locale::parse_preferred("xx, zh-TW"), Some(Locale::ZhHant));
        assert_eq!(Locale::parse_preferred("C"), None);
    }

    #[test]
    fn locale_selection_precedence_is_cli_env_pref_system() {
        let system = [Some("fr_FR.UTF-8"), Some("es_ES")];
        assert_eq!(
            resolve_locale(Some("de"), Some("ja"), Some("ko"), &system),
            Locale::De
        );
        assert_eq!(
            resolve_locale(Some("not-a-locale"), Some("ja"), Some("ko"), &system),
            Locale::Ja
        );
        assert_eq!(
            resolve_locale(None, None, Some("zh-TW"), &system),
            Locale::ZhHant
        );
        assert_eq!(
            resolve_locale(None, Some(""), Some(""), &system),
            Locale::Fr
        );
        assert_eq!(resolve_locale(None, None, None, &[]), Locale::En);
    }

    #[test]
    fn locale_flag_value_finds_both_spellings() {
        let args =
            |items: &[&str]| -> Vec<String> { items.iter().map(|s| (*s).to_owned()).collect() };
        assert_eq!(
            locale_flag_value(&args(&["--locale", "de", "status"])),
            Some("de".to_string())
        );
        assert_eq!(
            locale_flag_value(&args(&["status", "--locale=zh-Hant"])),
            Some("zh-Hant".to_string())
        );
        assert_eq!(locale_flag_value(&args(&["status"])), None);
        assert_eq!(locale_flag_value(&args(&["--locale"])), None);
    }

    #[test]
    fn interpolation_replaces_and_preserves_placeholders() {
        assert_eq!(
            interpolate("Hello {name}, {n} files", &[("name", "Ann"), ("n", "3")]),
            "Hello Ann, 3 files"
        );
        assert_eq!(interpolate("{a} and {a}", &[("a", "x")]), "x and x");
        assert_eq!(
            interpolate("missing {other} stays", &[("a", "x")]),
            "missing {other} stays"
        );
        assert_eq!(
            interpolate("{{braces}} and {value}", &[("value", "ok")]),
            "{braces} and ok"
        );
        assert_eq!(
            interpolate("no placeholders", &[("unused", "x")]),
            "no placeholders"
        );
        assert_eq!(interpolate("{name}", &[("name", "日本語")]), "日本語");
        assert_eq!(interpolate("{not valid name}", &[]), "{not valid name}");
        assert_eq!(interpolate("open { brace", &[]), "open { brace");
    }

    #[test]
    fn lookup_falls_back_to_english_for_missing_or_empty_entries() {
        let english = catalog(Locale::En);
        let key = keys::NAV_OVERVIEW;
        assert_eq!(lookup(Locale::En, key), english.get(key));
        // Every catalog is complete after sync tests, so exercise the
        // fallback selection directly.
        assert_eq!(select_entry(None, Some("Overview")), Some("Overview"));
        assert_eq!(select_entry(Some(""), Some("Overview")), Some("Overview"));
        assert_eq!(
            select_entry(Some("Überblick"), Some("Overview")),
            Some("Überblick")
        );
        assert_eq!(select_entry(None, None), None);
        let sparse: BTreeMap<String, String> = [("only.en".to_string(), "English".to_string())]
            .into_iter()
            .collect();
        assert_eq!(sparse.get("missing"), None);
        assert_eq!(
            tr(Locale::De, "definitely.missing.key"),
            "definitely.missing.key"
        );
        assert_eq!(
            lookup_with_source(Locale::De, "definitely.missing.key"),
            (None, LookupSource::Missing)
        );
        let (value, source) = lookup_with_source(Locale::De, key);
        assert_eq!(value, Some(tr(Locale::De, key)));
        assert_eq!(source, LookupSource::Locale);
    }

    #[test]
    fn format_falls_back_and_interpolates() {
        let template = format(
            Locale::En,
            keys::STATUS_PROTECTED_SENTENCE,
            &[("minutes", "4"), ("next", "1")],
        );
        assert_eq!(template, "Protected · last snapshot 4 m ago · next in 1 m");
        assert_eq!(
            format(Locale::De, "missing.key", &[("x", "1")]),
            "missing.key"
        );
        let localized = i18n_probe_locale();
        assert_ne!(
            format(localized, keys::NAV_OVERVIEW, &[]),
            keys::NAV_OVERVIEW
        );
    }

    fn i18n_probe_locale() -> Locale {
        // Any non-English catalog proves the localized path is wired.
        Locale::De
    }

    #[test]
    fn catalogs_are_valid_and_match_english_key_sets() {
        let english = catalog(Locale::En);
        assert!(!english.is_empty(), "english catalog non-empty");
        let en_keys: BTreeSet<&str> = english.keys().collect();
        assert_eq!(en_keys.len(), english.len());
        for locale in Locale::ALL {
            let cat = catalog(locale);
            assert_eq!(cat.locale(), locale);
            let keyset: BTreeSet<&str> = cat.keys().collect();
            assert_eq!(
                keyset.len(),
                cat.len(),
                "duplicate keys in {}",
                locale.code()
            );
            assert_eq!(
                keyset,
                en_keys,
                "catalog {} key set differs from English",
                locale.code()
            );
            for (key, value) in &cat.entries {
                assert!(
                    !value.is_empty(),
                    "empty translation {key} in {}",
                    locale.code()
                );
            }
            assert!(cat.entries.len() >= 100);
        }
    }

    #[test]
    fn catalog_keys_match_declared_key_constants() {
        let mut declared: BTreeSet<String> = keys::ALL_KEYS
            .iter()
            .map(|key| (*key).to_string())
            .collect();
        assert_eq!(
            declared.len(),
            keys::ALL_KEYS.len(),
            "duplicate key constant"
        );
        declared.extend(keys::cli_command_about_keys());
        let english: BTreeSet<String> = catalog(Locale::En).keys().map(str::to_string).collect();
        assert_eq!(declared, english, "catalog keys drift from keys::ALL_KEYS");
    }

    #[test]
    fn placeholders_match_english_in_every_translation() {
        let english = catalog(Locale::En);
        for locale in Locale::ALL {
            if locale == Locale::En {
                continue;
            }
            for (key, en_value) in &english.entries {
                let translated = catalog(locale)
                    .get(key)
                    .unwrap_or_else(|| panic!("{key} missing in {}", locale.code()));
                assert_eq!(
                    placeholder_names(translated),
                    placeholder_names(en_value),
                    "placeholder mismatch for {key} in {}",
                    locale.code()
                );
            }
        }
    }

    #[test]
    fn coverage_reports_translation_status() {
        let en = coverage(Locale::En);
        assert_eq!(en.total, catalog(Locale::En).len());
        assert_eq!(en.translated, en.total);
        assert_eq!(en.percent_translated(), 100);
        for locale in Locale::ALL {
            if locale == Locale::En {
                continue;
            }
            let report = coverage(locale);
            assert_eq!(report.total, en.total, "{}", locale.code());
            assert_eq!(
                report.translated + report.identical + report.missing,
                report.total,
                "{}",
                locale.code()
            );
            assert_eq!(report.extra, 0, "{}", locale.code());
            assert!(
                report.percent_translated() >= 90,
                "{} translated only {}%",
                locale.code(),
                report.percent_translated()
            );
        }
    }

    #[test]
    fn active_locale_helpers_follow_set_active_locale() {
        let previous = active_locale();
        set_active_locale(Locale::Fr);
        assert_eq!(active_locale(), Locale::Fr);
        assert_eq!(
            tr_active(keys::ACTION_CANCEL),
            tr(Locale::Fr, keys::ACTION_CANCEL)
        );
        set_active_locale(previous);
        assert_eq!(active_locale(), previous);
    }
}
