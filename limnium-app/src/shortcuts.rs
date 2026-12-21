//! Pure keyboard-shortcut mapping for the app shell — no GPUI types,
//! so it is unit-testable without a window.
//!
//! `⌘1…⌘8` (`platform` modifier on macOS) — with `Ctrl+1…8` as a
//! fallback on every platform — select the eight screens. `⌘F` / `Ctrl+F`
//! focuses the Timeline search box (#113). `Esc` dismisses the topmost
//! layer (restore sheet, toast, then the search form). `Tab` /
//! `Shift+Tab` move through the focus stops in paint order.

use crate::model::Screen;

/// What an app-level key press resolves to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Shortcut {
    /// Jump to a screen (`⌘1` = Overview … `⌘8` = Settings).
    Screen(Screen),
    /// Focus the Timeline search box (`⌘F` / `Ctrl+F`, #113).
    FocusSearch,
    /// Open the command palette (`⌘K` / `Ctrl+K`, #163).
    CommandPalette,
    /// Close the topmost dismissible layer (Escape).
    Dismiss,
    /// Move focus to the next tab stop (Tab).
    FocusNext,
    /// Move focus to the previous tab stop (Shift+Tab).
    FocusPrev,
}

/// Modifier state of a keystroke, mirroring the fields of
/// `gpui::Modifiers` without depending on GPUI.
#[allow(clippy::struct_excessive_bools)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct KeyChord {
    pub platform: bool,
    pub control: bool,
    pub alt: bool,
    pub shift: bool,
    pub function: bool,
}

impl KeyChord {
    pub const NONE: Self = Self {
        platform: false,
        control: false,
        alt: false,
        shift: false,
        function: false,
    };

    /// True when any modifier is held.
    #[must_use]
    pub const fn modified(self) -> bool {
        self.platform || self.control || self.alt || self.shift || self.function
    }
}

/// Map a keystroke (`key` + modifiers) onto an app shell shortcut.
///
/// `key` is the printed key name GPUI reports (`"1"`…`"8"`, `"escape"`,
/// `"tab"`), independent of `key_char`, so the mapping behaves the same
/// on non-US layouts.
#[must_use]
pub fn shortcut_for(key: &str, chord: KeyChord) -> Option<Shortcut> {
    if key == "escape" && !chord.modified() {
        return Some(Shortcut::Dismiss);
    }
    if key == "tab" && !chord.platform && !chord.control && !chord.alt && !chord.function {
        return Some(if chord.shift {
            Shortcut::FocusPrev
        } else {
            Shortcut::FocusNext
        });
    }
    // Search focus: ⌘F / Ctrl+F (#113).
    if (chord.platform || chord.control)
        && !chord.alt
        && !chord.shift
        && !chord.function
        && key.eq_ignore_ascii_case("f")
    {
        return Some(Shortcut::FocusSearch);
    }
    // Command palette: ⌘K / Ctrl+K (#163).
    if (chord.platform || chord.control)
        && !chord.alt
        && !chord.shift
        && !chord.function
        && key.eq_ignore_ascii_case("k")
    {
        return Some(Shortcut::CommandPalette);
    }
    // Screen navigation: ⌘1…8, plus Ctrl+1…8 as a fallback.
    if (chord.platform || chord.control) && !chord.alt && !chord.shift && !chord.function {
        if let Some(screen) = digit_screen(key) {
            return Some(Shortcut::Screen(screen));
        }
    }
    None
}

fn digit_screen(key: &str) -> Option<Screen> {
    let bytes = key.as_bytes();
    if bytes.len() != 1 || !bytes[0].is_ascii_digit() {
        return None;
    }
    let digit = usize::from(bytes[0] - b'0');
    if (1..=Screen::ALL.len()).contains(&digit) {
        Screen::ALL.get(digit - 1).copied()
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cmd() -> KeyChord {
        KeyChord {
            platform: true,
            ..KeyChord::NONE
        }
    }

    fn ctrl() -> KeyChord {
        KeyChord {
            control: true,
            ..KeyChord::NONE
        }
    }

    #[test]
    fn cmd_digits_map_to_all_eight_screens_in_order() {
        let count = u8::try_from(Screen::ALL.len()).expect("screen count");
        for (digit, screen) in (1..=count).zip(Screen::ALL) {
            assert_eq!(
                shortcut_for(&digit.to_string(), cmd()),
                Some(Shortcut::Screen(screen)),
                "⌘{digit} must select {}",
                screen.label()
            );
        }
        assert_eq!(
            shortcut_for("1", cmd()),
            Some(Shortcut::Screen(Screen::Overview))
        );
        assert_eq!(
            shortcut_for("4", cmd()),
            Some(Shortcut::Screen(Screen::Restore))
        );
        assert_eq!(
            shortcut_for("7", cmd()),
            Some(Shortcut::Screen(Screen::Policy))
        );
        assert_eq!(
            shortcut_for("8", cmd()),
            Some(Shortcut::Screen(Screen::Settings))
        );
    }

    #[test]
    fn ctrl_digits_are_the_fallback_navigation_chord() {
        let count = u8::try_from(Screen::ALL.len()).expect("screen count");
        for (digit, screen) in (1..=count).zip(Screen::ALL) {
            assert_eq!(
                shortcut_for(&digit.to_string(), ctrl()),
                Some(Shortcut::Screen(screen))
            );
        }
    }

    #[test]
    fn plain_digits_are_never_intercepted() {
        assert_eq!(shortcut_for("1", KeyChord::NONE), None);
        assert_eq!(shortcut_for("7", KeyChord::NONE), None);
        assert_eq!(shortcut_for("0", cmd()), None);
        assert_eq!(shortcut_for("9", cmd()), None);
        assert_eq!(shortcut_for("9", ctrl()), None);
        assert_eq!(shortcut_for("q", cmd()), None);
    }

    #[test]
    fn navigation_requires_an_unencumbered_chord() {
        let with_alt = KeyChord { alt: true, ..cmd() };
        let with_shift = KeyChord {
            shift: true,
            ..cmd()
        };
        let with_function = KeyChord {
            function: true,
            ..cmd()
        };
        let with_both = KeyChord {
            control: true,
            ..cmd()
        };
        assert_eq!(shortcut_for("1", with_alt), None);
        assert_eq!(shortcut_for("1", with_shift), None);
        assert_eq!(shortcut_for("1", with_function), None);
        // Both cmd and ctrl held still selects the screen.
        assert_eq!(
            shortcut_for("3", with_both),
            Some(Shortcut::Screen(Screen::Explorer))
        );
    }

    #[test]
    fn find_chord_focuses_search_on_platform_or_control() {
        assert_eq!(shortcut_for("f", cmd()), Some(Shortcut::FocusSearch));
        assert_eq!(shortcut_for("f", ctrl()), Some(Shortcut::FocusSearch));
        assert_eq!(shortcut_for("F", cmd()), Some(Shortcut::FocusSearch));
        for chord in [
            KeyChord::NONE,
            KeyChord {
                shift: true,
                ..cmd()
            },
            KeyChord { alt: true, ..cmd() },
            KeyChord {
                function: true,
                ..cmd()
            },
            KeyChord {
                shift: true,
                ..KeyChord::NONE
            },
        ] {
            assert_eq!(shortcut_for("f", chord), None, "{chord:?}");
        }
    }

    #[test]
    fn escape_dismisses_only_without_modifiers() {
        assert_eq!(
            shortcut_for("escape", KeyChord::NONE),
            Some(Shortcut::Dismiss)
        );
        assert_eq!(shortcut_for("escape", cmd()), None);
        assert_eq!(
            shortcut_for(
                "escape",
                KeyChord {
                    shift: true,
                    ..KeyChord::NONE
                }
            ),
            None
        );
    }

    #[test]
    fn tab_moves_focus_forward_and_backward() {
        assert_eq!(
            shortcut_for("tab", KeyChord::NONE),
            Some(Shortcut::FocusNext)
        );
        assert_eq!(
            shortcut_for(
                "tab",
                KeyChord {
                    shift: true,
                    ..KeyChord::NONE
                }
            ),
            Some(Shortcut::FocusPrev)
        );
        assert_eq!(shortcut_for("tab", cmd()), None);
        assert_eq!(shortcut_for("tab", ctrl()), None);
        assert_eq!(
            shortcut_for(
                "tab",
                KeyChord {
                    alt: true,
                    ..KeyChord::NONE
                }
            ),
            None
        );
    }

    #[test]
    fn chord_modified_reports_any_modifier() {
        assert!(!KeyChord::NONE.modified());
        assert!(cmd().modified());
        assert!(ctrl().modified());
        assert!(KeyChord {
            shift: true,
            ..KeyChord::NONE
        }
        .modified());
    }
    #[test]
    fn cmd_k_opens_the_command_palette() {
        assert_eq!(shortcut_for("k", cmd()), Some(Shortcut::CommandPalette));
        assert_eq!(shortcut_for("K", ctrl()), Some(Shortcut::CommandPalette));
        assert_eq!(shortcut_for("k", KeyChord::NONE), None);
        assert_eq!(
            shortcut_for(
                "k",
                KeyChord {
                    platform: true,
                    shift: true,
                    ..KeyChord::NONE
                }
            ),
            None
        );
    }
}
