//! `limnium://` deep links (#163): parse and queue URLs delivered by
//! the OS (`Application::on_open_urls`), polled by the app shell.
//!
//! Supported forms (scheme and keys case-insensitive; query/fragment
//! ignored): `limnium://open/<screen>`, `limnium://<screen>`,
//! `limnium://backup`, `limnium://pause`, `limnium://resume`, where
//! `<screen>` is one of the [`Screen::from_key`] keys (`overview`,
//! `timeline`, `explore`/`explorer`, `restore`, `review`, `costs`,
//! `policy`, `settings`). Anything else maps to [`DeepLink::Unknown`].

use std::sync::Mutex;

use crate::model::Screen;

/// One parsed deep link.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DeepLink {
    /// Open a screen.
    Screen(Screen),
    /// Trigger a manual backup (`Request::Backup`).
    Backup,
    /// Pause scheduled snapshots.
    Pause,
    /// Resume scheduled snapshots.
    Resume,
    /// Unrecognized URL (reported to the user; never acted on).
    Unknown(String),
}

const MAX_PENDING: usize = 64;
static PENDING: Mutex<Vec<String>> = Mutex::new(Vec::new());

/// Queue one OS-delivered URL for the app poll loop (bounded).
pub fn queue(url: &str) {
    let Ok(mut pending) = PENDING.lock() else {
        return;
    };
    if pending.len() < MAX_PENDING {
        pending.push(url.to_string());
    }
}

/// Drain the queued deep links (oldest first).
#[must_use]
pub fn take_pending() -> Vec<String> {
    PENDING.lock().map_or_else(
        |poisoned| poisoned.into_inner().clone(),
        |mut pending| std::mem::take(&mut *pending),
    )
}

/// Parse one `limnium://` URL into a [`DeepLink`].
#[must_use]
pub fn parse(url: &str) -> DeepLink {
    let trimmed = url.trim();
    let Some(rest) = strip_scheme(trimmed) else {
        return DeepLink::Unknown(url.to_string());
    };
    let path = rest
        .split(['?', '#'])
        .next()
        .unwrap_or("")
        .trim_matches('/');
    let mut parts = path.split('/');
    let first = parts.next().unwrap_or("").trim().to_ascii_lowercase();
    match first.as_str() {
        "backup" => DeepLink::Backup,
        "pause" => DeepLink::Pause,
        "resume" => DeepLink::Resume,
        "open" => parts.next().map_or_else(
            || DeepLink::Unknown(url.to_string()),
            |screen| parse_screen(screen, url),
        ),
        other => parse_screen(other, url),
    }
}

fn strip_scheme(url: &str) -> Option<&str> {
    let prefix = url.get(.."limnium://".len())?;
    if prefix.eq_ignore_ascii_case("limnium://") {
        url.get("limnium://".len()..)
    } else {
        None
    }
}

fn parse_screen(key: &str, original: &str) -> DeepLink {
    let key = key.trim().to_ascii_lowercase();
    let key = key.split('/').next().unwrap_or("");
    Screen::from_key(key).map_or_else(|| DeepLink::Unknown(original.to_string()), DeepLink::Screen)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn screens_parse_with_and_without_open_prefix() {
        for (url, screen) in [
            ("limnium://open/restore", Screen::Restore),
            ("limnium://open/overview", Screen::Overview),
            ("limnium://timeline", Screen::Timeline),
            ("limnium://explore", Screen::Explorer),
            ("limnium://explorer", Screen::Explorer),
            ("limnium://review", Screen::Review),
            ("limnium://costs", Screen::Costs),
            ("limnium://policy", Screen::Policy),
            ("limnium://settings", Screen::Settings),
            ("LIMNIUM://OPEN/RESTORE", Screen::Restore),
            ("limnium://open/settings?x=1#frag", Screen::Settings),
            ("limnium://open/restore/", Screen::Restore),
        ] {
            assert_eq!(parse(url), DeepLink::Screen(screen), "{url}");
        }
    }

    #[test]
    fn actions_parse_and_unknown_urls_are_reported() {
        assert_eq!(parse("limnium://backup"), DeepLink::Backup);
        assert_eq!(parse("limnium://pause"), DeepLink::Pause);
        assert_eq!(parse("limnium://resume"), DeepLink::Resume);
        assert_eq!(parse("limnium://BACKUP"), DeepLink::Backup);
        assert_eq!(
            parse("https://example.com/backup"),
            DeepLink::Unknown("https://example.com/backup".to_string())
        );
        assert_eq!(
            parse("limnium://open/not-a-screen"),
            DeepLink::Unknown("limnium://open/not-a-screen".to_string())
        );
        assert_eq!(
            parse("limnium://open"),
            DeepLink::Unknown("limnium://open".to_string())
        );
    }

    #[test]
    fn queue_drains_in_order_and_is_bounded() {
        let _ = take_pending();
        queue("limnium://backup");
        queue("limnium://pause");
        assert_eq!(
            take_pending(),
            vec![
                "limnium://backup".to_string(),
                "limnium://pause".to_string()
            ]
        );
        assert!(take_pending().is_empty(), "queue is drained exactly once");
        for i in 0..(MAX_PENDING + 10) {
            queue(&format!("limnium://open/settings?i={i}"));
        }
        assert_eq!(take_pending().len(), MAX_PENDING, "queue is bounded");
    }
}
