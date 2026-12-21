//! ⌘K command palette (#163): command list, filtering, and selection
//! math — pure helpers with no GPUI types so they are unit-tested
//! without a window.

use crate::model::Screen;

/// What running one palette command does.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PaletteAction {
    /// Navigate to a screen.
    Screen(Screen),
    /// Run a manual backup (`Request::Backup`).
    Backup,
    /// Pause (`true`) or resume (`false`) scheduled snapshots.
    SetPaused(bool),
    /// Open the Settings → Updates card and trigger a check.
    CheckUpdates,
}

/// One palette entry: visible label + action.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PaletteCommand {
    pub label: String,
    pub action: PaletteAction,
}

/// Build the command list for the current pause state.
#[must_use]
pub fn commands(paused: bool) -> Vec<PaletteCommand> {
    let mut out: Vec<PaletteCommand> = Screen::ALL
        .iter()
        .map(|screen| PaletteCommand {
            label: format!("Go to {}", screen.label()),
            action: PaletteAction::Screen(*screen),
        })
        .collect();
    out.push(PaletteCommand {
        label: "Back Up Now".to_string(),
        action: PaletteAction::Backup,
    });
    out.push(PaletteCommand {
        label: if paused {
            "Resume scheduled snapshots".to_string()
        } else {
            "Pause scheduled snapshots".to_string()
        },
        action: PaletteAction::SetPaused(!paused),
    });
    out.push(PaletteCommand {
        label: "Check for Updates…".to_string(),
        action: PaletteAction::CheckUpdates,
    });
    out
}

/// Indices of the commands matching `query` (all whitespace-separated
/// tokens, case-insensitive substring match, in command order). An
/// empty query matches every command.
#[must_use]
pub fn filter(commands: &[PaletteCommand], query: &str) -> Vec<usize> {
    let tokens: Vec<String> = query
        .split_whitespace()
        .map(str::to_ascii_lowercase)
        .collect();
    commands
        .iter()
        .enumerate()
        .filter(|(_, command)| {
            let label = command.label.to_ascii_lowercase();
            tokens.iter().all(|token| label.contains(token.as_str()))
        })
        .map(|(index, _)| index)
        .collect()
}

/// Move the selection by `delta` with wrap-around; stays `0` when the
/// list is empty.
#[must_use]
pub fn move_selection(current: usize, len: usize, delta: isize) -> usize {
    if len == 0 {
        return 0;
    }
    let len = isize::try_from(len).unwrap_or(isize::MAX);
    let current = isize::try_from(current.min(len as usize)).unwrap_or(0);
    let next = (current + delta).rem_euclid(len);
    usize::try_from(next).unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn commands_cover_all_screens_plus_actions() {
        let idle = commands(false);
        assert_eq!(idle.len(), Screen::ALL.len() + 3);
        for (command, screen) in idle.iter().zip(Screen::ALL) {
            assert_eq!(command.label, format!("Go to {}", screen.label()));
            assert_eq!(command.action, PaletteAction::Screen(screen));
        }
        let labels: Vec<&str> = idle.iter().map(|c| c.label.as_str()).collect();
        assert!(labels.contains(&"Back Up Now"));
        assert!(labels.contains(&"Pause scheduled snapshots"));
        assert!(labels.contains(&"Check for Updates…"));
        let paused = commands(true);
        assert!(paused
            .iter()
            .any(|c| c.action == PaletteAction::SetPaused(false)
                && c.label == "Resume scheduled snapshots"));
    }

    #[test]
    fn filter_matches_tokens_case_insensitively_and_keeps_order() {
        let all = commands(false);
        assert_eq!(filter(&all, "").len(), all.len());
        let restore = filter(&all, "restore");
        assert_eq!(restore.len(), 1);
        assert_eq!(
            all[restore[0]].action,
            PaletteAction::Screen(Screen::Restore)
        );
        let backups = filter(&all, "BACK up");
        assert_eq!(backups.len(), 1, "multi-token match, case-insensitive");
        assert_eq!(all[backups[0]].action, PaletteAction::Backup);
        assert_eq!(filter(&all, "zzz-no-match"), Vec::<usize>::new());
    }

    #[test]
    fn selection_moves_and_wraps() {
        assert_eq!(move_selection(0, 0, 1), 0);
        assert_eq!(move_selection(0, 5, 1), 1);
        assert_eq!(move_selection(0, 5, -1), 4, "wraps up from the top");
        assert_eq!(move_selection(4, 5, 1), 0, "wraps down from the end");
        assert_eq!(move_selection(99, 5, 0), 0, "out-of-range clamps first");
    }
}
