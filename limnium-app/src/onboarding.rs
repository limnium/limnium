//! First-run onboarding state logic (#91) — pure Rust, no GPUI types,
//! so every transition and detection rule is unit-tested without a
//! window.
//!
//! The wizard guides a new user through: vault init/open, sources, RPO
//! schedule, encryption identity setup, an optional providers
//! placeholder, and finish → Overview. Completion (or an explicit
//! skip) is remembered in [`crate::prefs::AppPrefs`].

use std::path::Path;

use limnium_cli::i18n::{self, keys as i18n_keys, Locale};

use crate::prefs::AppPrefs;

/// The wizard steps, in order.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OnboardingStep {
    Vault,
    Sources,
    Schedule,
    Encryption,
    Provider,
    Finish,
}

impl OnboardingStep {
    /// Every step in display order.
    pub const ALL: [OnboardingStep; 6] = [
        OnboardingStep::Vault,
        OnboardingStep::Sources,
        OnboardingStep::Schedule,
        OnboardingStep::Encryption,
        OnboardingStep::Provider,
        OnboardingStep::Finish,
    ];

    /// Zero-based position of the step.
    #[must_use]
    pub fn index(self) -> usize {
        Self::ALL
            .iter()
            .position(|step| *step == self)
            .unwrap_or_default()
    }

    /// One-based step number ("Step 2 of 6").
    #[must_use]
    pub fn number(self) -> usize {
        self.index() + 1
    }

    /// Total step count.
    #[must_use]
    pub fn total() -> usize {
        Self::ALL.len()
    }

    /// Catalog key for the step title.
    #[must_use]
    pub const fn title_key(self) -> &'static str {
        match self {
            OnboardingStep::Vault => i18n_keys::ONBOARDING_STEP_VAULT_TITLE,
            OnboardingStep::Sources => i18n_keys::ONBOARDING_STEP_SOURCES_TITLE,
            OnboardingStep::Schedule => i18n_keys::ONBOARDING_STEP_SCHEDULE_TITLE,
            OnboardingStep::Encryption => i18n_keys::ONBOARDING_STEP_ENCRYPTION_TITLE,
            OnboardingStep::Provider => i18n_keys::ONBOARDING_STEP_PROVIDER_TITLE,
            OnboardingStep::Finish => i18n_keys::ONBOARDING_STEP_FINISH_TITLE,
        }
    }

    /// Catalog key for the step subtitle.
    #[must_use]
    pub const fn subtitle_key(self) -> &'static str {
        match self {
            OnboardingStep::Vault => i18n_keys::ONBOARDING_STEP_VAULT_SUBTITLE,
            OnboardingStep::Sources => i18n_keys::ONBOARDING_STEP_SOURCES_SUBTITLE,
            OnboardingStep::Schedule => i18n_keys::ONBOARDING_STEP_SCHEDULE_SUBTITLE,
            OnboardingStep::Encryption => i18n_keys::ONBOARDING_STEP_ENCRYPTION_SUBTITLE,
            OnboardingStep::Provider => i18n_keys::ONBOARDING_STEP_PROVIDER_SUBTITLE,
            OnboardingStep::Finish => i18n_keys::ONBOARDING_STEP_FINISH_SUBTITLE,
        }
    }

    /// Short title for the step indicator (English).
    #[must_use]
    pub fn title(self) -> &'static str {
        i18n::tr(Locale::En, self.title_key())
    }

    /// Localized short title for the step indicator.
    #[must_use]
    pub fn title_localized(self, locale: Locale) -> &'static str {
        i18n::tr(locale, self.title_key())
    }

    /// One-line description shown under the step title (English).
    #[must_use]
    pub fn subtitle(self) -> &'static str {
        i18n::tr(Locale::En, self.subtitle_key())
    }

    /// Localized one-line description shown under the step title.
    #[must_use]
    pub fn subtitle_localized(self, locale: Locale) -> &'static str {
        i18n::tr(locale, self.subtitle_key())
    }

    /// The next step, or `None` on the last step.
    #[must_use]
    pub fn next(self) -> Option<OnboardingStep> {
        Self::ALL.get(self.index() + 1).copied()
    }

    /// The previous step, or `None` on the first step.
    #[must_use]
    pub fn prev(self) -> Option<OnboardingStep> {
        self.index()
            .checked_sub(1)
            .and_then(|index| Self::ALL.get(index).copied())
    }

    /// True on the final step (the Finish button shows).
    #[must_use]
    pub fn is_last(self) -> bool {
        self.next().is_none()
    }
}

/// What the filesystem says about the vault at the moment onboarding
/// starts (or when the wizard path changes).
#[allow(clippy::struct_excessive_bools)]
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct VaultProbe {
    /// The vault directory exists.
    pub exists: bool,
    /// The vault is initialized (product catalog present).
    pub initialized: bool,
    /// Encryption keys are configured.
    pub encrypted: bool,
    /// A `limniumd` answered on the vault's IPC endpoint.
    pub daemon_online: bool,
}

impl VaultProbe {
    /// One-line honest readiness sentence for the wizard (English).
    #[must_use]
    pub fn readiness_sentence(&self) -> String {
        self.readiness_sentence_localized(Locale::En)
    }

    /// Localized one-line honest readiness sentence for the wizard.
    #[must_use]
    pub fn readiness_sentence_localized(&self, locale: Locale) -> String {
        if !self.exists {
            return i18n::tr(locale, i18n_keys::ONBOARDING_READINESS_NO_VAULT).to_string();
        }
        if !self.initialized {
            return i18n::tr(locale, i18n_keys::ONBOARDING_READINESS_NOT_INITIALIZED).to_string();
        }
        if self.daemon_online {
            i18n::tr(locale, i18n_keys::ONBOARDING_READINESS_READY_ONLINE).to_string()
        } else {
            i18n::tr(locale, i18n_keys::ONBOARDING_READINESS_READY_OFFLINE).to_string()
        }
    }
}

/// Probe `vault_dir` on disk (`catalog.json` presence + key state) and
/// record whether the daemon answers.
#[must_use]
pub fn probe_vault(vault_dir: &Path, daemon_online: bool) -> VaultProbe {
    let exists = vault_dir.is_dir();
    let initialized = vault_dir.join("catalog.json").is_file();
    let encrypted = initialized && limnium_cli::setup::encryption_enabled(vault_dir);
    VaultProbe {
        exists,
        initialized,
        encrypted,
        daemon_online,
    }
}

/// Decide whether the onboarding wizard should open at launch: first
/// launch (`onboarding_completed` not yet set) or a missing /
/// uninitialized vault, unless the user explicitly skipped the wizard
/// on first run (then it stays closed until reopened from Settings).
#[must_use]
pub fn should_show_onboarding(prefs: &AppPrefs, probe: &VaultProbe) -> bool {
    if prefs.onboarding_completed && probe.initialized {
        return false;
    }
    if prefs.onboarding_dismissed && !prefs.onboarding_completed {
        return false;
    }
    true
}

/// Mark the wizard finished: completion and dismissal are remembered.
pub fn finish_onboarding(prefs: &mut AppPrefs) {
    prefs.onboarding_completed = true;
    prefs.onboarding_dismissed = true;
}

/// Mark the wizard skipped ("Skip / exit gracefully"): remembered so it
/// does not reopen on every launch, and never claims completion.
pub fn skip_onboarding(prefs: &mut AppPrefs) {
    prefs.onboarding_dismissed = true;
}

/// Reopen the wizard from Settings: clears the dismissal but not the
/// completion flag until the user finishes again.
pub fn reopen_onboarding(prefs: &mut AppPrefs) {
    prefs.onboarding_dismissed = false;
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn temp_dir(name: &str) -> PathBuf {
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "limnium-app-onboarding-{}-{name}-{n}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("temp dir");
        dir
    }

    #[test]
    fn steps_form_a_clamped_chain() {
        assert_eq!(OnboardingStep::ALL.len(), 6);
        assert_eq!(OnboardingStep::Vault.prev(), None);
        assert_eq!(OnboardingStep::Finish.next(), None);
        assert!(!OnboardingStep::Vault.is_last());
        assert!(OnboardingStep::Finish.is_last());
        for (index, step) in OnboardingStep::ALL.iter().enumerate() {
            assert_eq!(step.index(), index);
            assert_eq!(step.number(), index + 1);
            assert_eq!(OnboardingStep::total(), OnboardingStep::ALL.len());
            assert!(!step.title().is_empty(), "expected empty");
            assert!(!step.subtitle().is_empty(), "expected empty");
            if let Some(next) = step.next() {
                assert_eq!(next.prev(), Some(*step), "prev must invert next");
                assert_eq!(next.index(), index + 1);
            }
        }
        assert_eq!(OnboardingStep::Vault.next(), Some(OnboardingStep::Sources));
        assert_eq!(
            OnboardingStep::Sources.next(),
            Some(OnboardingStep::Schedule)
        );
        assert_eq!(
            OnboardingStep::Schedule.next(),
            Some(OnboardingStep::Encryption)
        );
        assert_eq!(
            OnboardingStep::Encryption.next(),
            Some(OnboardingStep::Provider)
        );
        assert_eq!(
            OnboardingStep::Provider.next(),
            Some(OnboardingStep::Finish)
        );
    }

    #[test]
    fn first_launch_and_uninitialized_vault_detection() {
        let mut prefs = AppPrefs::default();
        let ready = VaultProbe {
            exists: true,
            initialized: true,
            encrypted: false,
            daemon_online: true,
        };
        let missing = VaultProbe::default();
        let uninitialized = VaultProbe {
            exists: true,
            initialized: false,
            encrypted: false,
            daemon_online: false,
        };
        let offline_ready = VaultProbe {
            daemon_online: false,
            ..ready.clone()
        };

        // First launch (prefs empty) always shows the wizard.
        assert!(should_show_onboarding(&prefs, &ready));
        assert!(should_show_onboarding(&prefs, &missing));
        assert!(should_show_onboarding(&prefs, &uninitialized));
        assert!(should_show_onboarding(&prefs, &offline_ready));

        // Completed onboarding hides it while the vault exists.
        finish_onboarding(&mut prefs);
        assert!(prefs.onboarding_completed && prefs.onboarding_dismissed);
        assert!(!should_show_onboarding(&prefs, &ready));
        assert!(!should_show_onboarding(&prefs, &offline_ready));
        // ...but a missing/uninitialized vault re-opens it.
        assert!(should_show_onboarding(&prefs, &missing));
        assert!(should_show_onboarding(&prefs, &uninitialized));

        // An explicit skip remembers the dismissal for good.
        let mut skipped = AppPrefs::default();
        skip_onboarding(&mut skipped);
        assert!(!skipped.onboarding_completed, "skip is not completion");
        assert!(skipped.onboarding_dismissed);
        assert!(!should_show_onboarding(&skipped, &missing));
        assert!(!should_show_onboarding(&skipped, &uninitialized));
        assert!(!should_show_onboarding(&skipped, &ready));

        // Reopening from Settings brings it back.
        reopen_onboarding(&mut skipped);
        assert!(should_show_onboarding(&skipped, &ready));
    }

    #[test]
    fn probe_reports_missing_uninitialized_and_ready_vaults() {
        let root = temp_dir("probe");
        let missing = root.join("does-not-exist");
        let probe = probe_vault(&missing, false);
        assert!(!probe.exists);
        assert!(!probe.initialized);
        assert!(!probe.encrypted);
        assert!(probe.readiness_sentence().contains("No vault directory"));

        let empty = root.join("empty");
        std::fs::create_dir_all(&empty).expect("mkdir");
        let probe = probe_vault(&empty, false);
        assert!(probe.exists);
        assert!(!probe.initialized);
        assert!(probe.readiness_sentence().contains("not an initialized"));

        std::fs::write(empty.join("catalog.json"), "{}").expect("catalog");
        let probe = probe_vault(&empty, true);
        assert!(probe.initialized);
        assert!(!probe.encrypted);
        assert!(probe.readiness_sentence().contains("limniumd connected"));
        let probe = probe_vault(&empty, false);
        assert!(probe.readiness_sentence().contains("not running"));
        let _ = std::fs::remove_dir_all(&root);
    }
}

#[cfg(test)]
mod i18n_tests {
    use super::*;

    #[test]
    fn onboarding_steps_are_localized_in_every_locale() {
        for locale in Locale::ALL {
            for step in OnboardingStep::ALL {
                assert!(
                    !step.title_localized(locale).is_empty(),
                    "{step:?} {locale:?}"
                );
                assert!(
                    !step.subtitle_localized(locale).is_empty(),
                    "{step:?} {locale:?}"
                );
            }
        }
        assert_eq!(
            OnboardingStep::Encryption.title_localized(Locale::En),
            "Encryption"
        );
        assert_eq!(
            OnboardingStep::Encryption.title_localized(Locale::Fr),
            "Chiffrement"
        );
        assert_eq!(
            OnboardingStep::Sources.title_localized(Locale::ZhHans),
            "来源"
        );
    }

    #[test]
    fn readiness_sentence_localizes_with_english_fallback() {
        let probe = VaultProbe::default();
        assert!(probe
            .readiness_sentence_localized(Locale::En)
            .contains("No vault directory"));
        assert!(probe
            .readiness_sentence_localized(Locale::De)
            .contains("Vault-Verzeichnis"));
        let ready = VaultProbe {
            exists: true,
            initialized: true,
            encrypted: false,
            daemon_online: true,
        };
        assert_eq!(
            ready.readiness_sentence_localized(Locale::Ja),
            "ボールト準備完了 · limniumd 接続済み"
        );
    }
}
