//! Transfer bandwidth rate limits and pause windows (#97).
//!
//! A pure-std token bucket shared by concurrent streams, plus
//! time-of-day pause windows and day-scoped per-window rate overrides.
//! Used by `limnium serve` (HTTP response writes / request body reads),
//! `limnium agent` (pushes), and the provider router (routed provider
//! transfers).
//!
//! ## Semantics
//!
//! - `upload_bps` / `download_bps` are bytes per second; `None` (or
//!   absent in JSON) means unlimited for that direction.
//! - `burst_bytes` is the token-bucket capacity (default: one second of
//!   the configured rate, i.e. `rate` bytes). Tokens start full.
//! - Reservations may drive the bucket negative: each caller is handed
//!   its own wait duration, so concurrent streams share one budget
//!   fairly instead of stampeding after a sleep.
//! - `pause_windows` are `HH:MM-HH:MM` ranges in **UTC** (minute
//!   granularity, start inclusive, end exclusive, wrapping past
//!   midnight when `start > end`).
//!   - An optional `days` list scopes a window to UTC weekdays
//!     (`mon`..`sun`); absent/empty means every day. A wrapping window
//!     belongs to its listed start day: the post-midnight portion is
//!     still the previous day's window.
//!   - A window with neither `upload_bps` nor `download_bps` set is a
//!     **pause** window: transfers wait for the window to close before
//!     continuing; a multi-chunk transfer pauses between chunks.
//!   - A window with `upload_bps` and/or `download_bps` set is a
//!     **rate override** window: while it is active the configured
//!     direction uses the window rate instead of the global rate (an
//!     unset direction keeps the global cap). Pause windows always win
//!     over rate overrides; among overlapping override windows the first
//!     one in declaration order that sets a direction wins for that
//!     direction.
//! - `throttle_with` takes an injectable clock and sleep callback so
//!   tests can measure throttle behavior deterministically without
//!   real sleeps.

use std::fmt::Write as _;
use std::sync::Mutex;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use crate::error::{Result, VaultError};

/// How many bytes one throttled I/O step moves (also the pause-window
/// check granularity for streaming callers).
pub const IO_CHUNK_BYTES: usize = 16 * 1024;
/// Upper bound on one token-bucket chunk when no explicit burst is set.
const MAX_BUCKET_CHUNK_BYTES: u64 = 64 * 1024;
const MS_PER_MINUTE: u64 = 60_000;
const MS_PER_DAY: u64 = 86_400_000;
const MINUTES_PER_DAY: u16 = 1440;
/// Days from the Unix epoch (1970-01-01, a Thursday) to Monday.
const EPOCH_MONDAY_OFFSET: u64 = 3;

/// Direction of a transfer relative to the local process.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TransferDirection {
    /// Bytes leaving the process (uploads, served response bodies).
    Upload,
    /// Bytes entering the process (downloads, fetched provider objects).
    Download,
}

/// A UTC day of week for day-scoped limit windows (`mon`..`sun`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum LimitDay {
    Mon,
    Tue,
    Wed,
    Thu,
    Fri,
    Sat,
    Sun,
}

impl LimitDay {
    /// Short lowercase day name (`mon`..`sun`), matching the policy day
    /// names.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Mon => "mon",
            Self::Tue => "tue",
            Self::Wed => "wed",
            Self::Thu => "thu",
            Self::Fri => "fri",
            Self::Sat => "sat",
            Self::Sun => "sun",
        }
    }

    /// Parse a short day name (`mon`..`sun`, case-insensitive).
    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        match text.trim().to_ascii_lowercase().as_str() {
            "mon" => Some(Self::Mon),
            "tue" => Some(Self::Tue),
            "wed" => Some(Self::Wed),
            "thu" => Some(Self::Thu),
            "fri" => Some(Self::Fri),
            "sat" => Some(Self::Sat),
            "sun" => Some(Self::Sun),
            _ => None,
        }
    }

    /// Monday-based index (`mon` = 0 .. `sun` = 6).
    #[must_use]
    pub const fn monday_index(self) -> u8 {
        match self {
            Self::Mon => 0,
            Self::Tue => 1,
            Self::Wed => 2,
            Self::Thu => 3,
            Self::Fri => 4,
            Self::Sat => 5,
            Self::Sun => 6,
        }
    }

    /// Day from a Monday-based index, wrapping around the week.
    #[must_use]
    pub const fn from_monday_index(index: u8) -> Self {
        match index % 7 {
            0 => Self::Mon,
            1 => Self::Tue,
            2 => Self::Wed,
            3 => Self::Thu,
            4 => Self::Fri,
            5 => Self::Sat,
            _ => Self::Sun,
        }
    }
}

/// A UTC limit window at minute granularity.
///
/// `start_minute` is inclusive and `end_minute` is exclusive; both are
/// minutes since 00:00 UTC (`end_minute` may be `1440` to mean the end
/// of the day). When `start_minute > end_minute` the window wraps past
/// midnight (e.g. `22:00-06:00`).
///
/// * `days` scopes the window to UTC weekdays; empty means every day
///   (the historical daily behavior). For a wrapping window the
///   pre-midnight portion belongs to the listed start day and the
///   post-midnight portion belongs to the following day.
/// * `upload_bps` / `download_bps` are optional per-window rate
///   overrides in bytes per second. A window with neither rate set is a
///   pause window; a window with either rate set is a rate override
///   window.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PauseWindow {
    pub start_minute: u16,
    pub end_minute: u16,
    /// UTC days the window applies on; empty = every day.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub days: Vec<LimitDay>,
    /// Upload rate override in bytes per second while the window is active.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub upload_bps: Option<u64>,
    /// Download rate override in bytes per second while the window is active.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub download_bps: Option<u64>,
}

impl PauseWindow {
    /// Parse `HH:MM-HH:MM` (UTC). `24:00` is accepted as an end of day.
    /// The parsed window is a daily pause window (no `days`, no rate
    /// overrides).
    ///
    /// # Errors
    ///
    /// Returns [`VaultError::Corrupt`] for malformed or empty windows.
    pub fn parse(text: &str) -> Result<Self> {
        let trimmed = text.trim();
        let Some((start_text, end_text)) = trimmed.split_once('-') else {
            return Err(VaultError::Corrupt(format!(
                "invalid pause window (want HH:MM-HH:MM): {text}"
            )));
        };
        let start_minute = parse_clock(start_text.trim(), false)?;
        let end_minute = parse_clock(end_text.trim(), true)?;
        let window = Self {
            start_minute,
            end_minute,
            days: Vec::new(),
            upload_bps: None,
            download_bps: None,
        };
        window.validate()?;
        Ok(window)
    }

    /// Validate ranges, reject empty windows, and reject zero rate
    /// overrides.
    ///
    /// # Errors
    ///
    /// Returns [`VaultError::Corrupt`] when out of range, empty, or a
    /// rate override is zero.
    pub fn validate(&self) -> Result<()> {
        if self.start_minute >= MINUTES_PER_DAY {
            return Err(VaultError::Corrupt(format!(
                "pause window start out of range: {}",
                self.start_minute
            )));
        }
        if self.end_minute > MINUTES_PER_DAY {
            return Err(VaultError::Corrupt(format!(
                "pause window end out of range: {}",
                self.end_minute
            )));
        }
        if self.start_minute == self.end_minute {
            return Err(VaultError::Corrupt(
                "pause window start equals end (empty window)".to_string(),
            ));
        }
        if self.upload_bps == Some(0) {
            return Err(VaultError::Corrupt(
                "pause window upload_bps must be greater than zero".to_string(),
            ));
        }
        if self.download_bps == Some(0) {
            return Err(VaultError::Corrupt(
                "pause window download_bps must be greater than zero".to_string(),
            ));
        }
        Ok(())
    }

    /// True when this window carries no rate overrides (a pause window).
    #[must_use]
    pub const fn is_pause(&self) -> bool {
        self.upload_bps.is_none() && self.download_bps.is_none()
    }

    /// True when the window applies on `weekday` (empty `days` = daily).
    #[must_use]
    pub fn matches_day(&self, weekday: LimitDay) -> bool {
        self.days.is_empty() || self.days.contains(&weekday)
    }

    /// True when `minute_of_day` (0..1440) falls inside this window
    /// (day-independent).
    #[must_use]
    pub const fn contains_minute(&self, minute_of_day: u16) -> bool {
        if self.start_minute < self.end_minute {
            minute_of_day >= self.start_minute && minute_of_day < self.end_minute
        } else {
            minute_of_day >= self.start_minute || minute_of_day < self.end_minute
        }
    }

    /// True when this window is active at the given UTC weekday and
    /// minute of day. Wrapping windows belong to their start day: the
    /// pre-midnight portion applies on a listed day and the
    /// post-midnight portion applies on the day after a listed day.
    #[must_use]
    pub fn contains_at(&self, weekday: LimitDay, minute_of_day: u16) -> bool {
        if self.start_minute < self.end_minute {
            return self.contains_minute(minute_of_day) && self.matches_day(weekday);
        }
        if minute_of_day >= self.start_minute {
            self.matches_day(weekday)
        } else if minute_of_day < self.end_minute {
            self.matches_day(LimitDay::from_monday_index(
                weekday.monday_index().wrapping_add(6),
            ))
        } else {
            false
        }
    }

    /// True when this window is active at `now_ms` (unix milliseconds,
    /// UTC).
    #[must_use]
    pub fn contains_now(&self, now_ms: u64) -> bool {
        let (weekday, minute_of_day) = utc_weekday_minute(now_ms);
        self.contains_at(weekday, minute_of_day)
    }

    /// Whole minutes remaining until this window closes, given a
    /// contained minute (at least 1).
    #[must_use]
    pub const fn minutes_until_end(&self, minute_of_day: u16) -> u16 {
        if self.start_minute < self.end_minute {
            self.end_minute.saturating_sub(minute_of_day)
        } else if minute_of_day >= self.start_minute {
            (MINUTES_PER_DAY - minute_of_day).saturating_add(self.end_minute)
        } else {
            self.end_minute.saturating_sub(minute_of_day)
        }
    }

    /// Render the time range as `HH:MM-HH:MM`.
    #[must_use]
    pub fn render(&self) -> String {
        let start = self.start_minute;
        let end = self.end_minute;
        if end == MINUTES_PER_DAY {
            format!("{:02}:{:02}-24:00", start / 60, start % 60)
        } else {
            format!(
                "{:02}:{:02}-{:02}:{:02}",
                start / 60,
                start % 60,
                end / 60,
                end % 60
            )
        }
    }

    /// Render the full deterministic label: days, range, and either
    /// `pause` or the per-window rate overrides.
    #[must_use]
    pub fn render_label(&self) -> String {
        let mut label = String::new();
        if self.days.is_empty() {
            label.push_str("daily ");
        } else {
            let days: Vec<&str> = self.days.iter().map(|day| day.as_str()).collect();
            label.push_str(&days.join(","));
            label.push(' ');
        }
        label.push_str(&self.render());
        if self.is_pause() {
            label.push_str(" pause");
        } else {
            if let Some(rate) = self.upload_bps {
                let _ = write!(label, " upload {rate} B/s");
            }
            if let Some(rate) = self.download_bps {
                let _ = write!(label, " download {rate} B/s");
            }
        }
        label
    }
}

fn utc_weekday_minute(now_ms: u64) -> (LimitDay, u16) {
    let days = now_ms / MS_PER_DAY;
    let weekday_index = (days.saturating_add(EPOCH_MONDAY_OFFSET)) % 7;
    let weekday = LimitDay::from_monday_index(u8::try_from(weekday_index).unwrap_or(0));
    let minute_of_day =
        u16::try_from((now_ms / MS_PER_MINUTE) % u64::from(MINUTES_PER_DAY)).unwrap_or(0);
    (weekday, minute_of_day)
}

fn parse_clock(text: &str, allow_end_of_day: bool) -> Result<u16> {
    let Some((hour_text, minute_text)) = text.split_once(':') else {
        return Err(VaultError::Corrupt(format!(
            "invalid pause window time (want HH:MM): {text}"
        )));
    };
    let hour = hour_text
        .parse::<u16>()
        .map_err(|_| VaultError::Corrupt(format!("invalid pause window hour: {text}")))?;
    let minute = minute_text
        .parse::<u16>()
        .map_err(|_| VaultError::Corrupt(format!("invalid pause window minute: {text}")))?;
    if minute >= 60 {
        return Err(VaultError::Corrupt(format!(
            "invalid pause window minute: {text}"
        )));
    }
    if hour == 24 && minute == 0 && allow_end_of_day {
        return Ok(MINUTES_PER_DAY);
    }
    if hour >= 24 {
        return Err(VaultError::Corrupt(format!(
            "invalid pause window hour: {text}"
        )));
    }
    Ok(hour * 60 + minute)
}

/// Parse a CLI `--pause-window HH:MM-HH:MM` argument.
///
/// # Errors
///
/// See [`PauseWindow::parse`].
pub fn parse_pause_window(text: &str) -> Result<PauseWindow> {
    PauseWindow::parse(text)
}

/// Configurable bandwidth limits and pause windows for transfers.
///
/// All fields are optional and serde-defaulted so older config files
/// (and minimal IPC/CLI requests) stay valid.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RateLimitConfig {
    /// Upload limit in bytes per second (`None` = unlimited).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub upload_bps: Option<u64>,
    /// Download limit in bytes per second (`None` = unlimited).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub download_bps: Option<u64>,
    /// Token-bucket capacity in bytes (`None` = one second of the
    /// configured rate, or 64 KiB when only pause windows are set).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub burst_bytes: Option<u64>,
    /// Daily UTC pause windows; empty = never paused.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub pause_windows: Vec<PauseWindow>,
}

impl RateLimitConfig {
    /// True when no limit and no pause window is configured.
    #[must_use]
    pub fn is_unlimited(&self) -> bool {
        self.upload_bps.is_none() && self.download_bps.is_none() && self.pause_windows.is_empty()
    }

    /// Reject nonsensical values (zero rates, zero burst, empty
    /// windows, out-of-range minutes).
    ///
    /// # Errors
    ///
    /// Returns [`VaultError::Corrupt`] on invalid values.
    pub fn validate(&self) -> Result<()> {
        if self.upload_bps == Some(0) {
            return Err(VaultError::Corrupt(
                "upload_bps must be greater than zero".to_string(),
            ));
        }
        if self.download_bps == Some(0) {
            return Err(VaultError::Corrupt(
                "download_bps must be greater than zero".to_string(),
            ));
        }
        if self.burst_bytes == Some(0) {
            return Err(VaultError::Corrupt(
                "burst_bytes must be greater than zero".to_string(),
            ));
        }
        for window in &self.pause_windows {
            window.validate()?;
        }
        Ok(())
    }

    /// Burst capacity for a direction with `rate_bps`.
    #[must_use]
    pub fn burst_for(&self, rate_bps: u64) -> u64 {
        self.burst_bytes.unwrap_or(rate_bps.max(1)).max(1)
    }

    /// Render a compact human summary (for CLI/README output).
    #[must_use]
    pub fn render(&self) -> String {
        let mut out = String::new();
        let mut parts: Vec<String> = Vec::new();
        if let Some(bps) = self.upload_bps {
            parts.push(format!("upload {bps} B/s"));
        }
        if let Some(bps) = self.download_bps {
            parts.push(format!("download {bps} B/s"));
        }
        if let Some(burst) = self.burst_bytes {
            parts.push(format!("burst {burst} B"));
        }
        if !parts.is_empty() {
            out.push_str(&parts.join(" · "));
        }
        if !self.pause_windows.is_empty() {
            let windows: Vec<String> = self
                .pause_windows
                .iter()
                .map(PauseWindow::render_label)
                .collect();
            if !out.is_empty() {
                out.push_str(" · ");
            }
            let _ = write!(out, "windows {}", windows.join(", "));
        }
        if out.is_empty() {
            out.push_str("unlimited");
        }
        out
    }
}

#[derive(Debug)]
struct BucketState {
    /// Token balance in bytes; may go negative for reservations.
    tokens: i128,
    /// Fractional-token numerator carried between refills.
    carry: u128,
    last_ms: u64,
    /// Rate in bytes per second currently in effect.
    rate_bps: u64,
    /// Current bucket capacity in bytes.
    burst_bytes: u64,
}

/// A token bucket with reservation semantics.
#[derive(Debug)]
pub struct TokenBucket {
    state: Mutex<BucketState>,
}

impl TokenBucket {
    /// Create a bucket starting full (`burst_bytes` tokens) at rate
    /// `rate_bps` bytes/second. `rate_bps` and `burst_bytes` must be
    /// non-zero (validated by [`RateLimitConfig::validate`]).
    #[must_use]
    pub fn new(rate_bps: u64, burst_bytes: u64) -> Self {
        let rate_bps = rate_bps.max(1);
        let burst_bytes = burst_bytes.max(1);
        Self {
            state: Mutex::new(BucketState {
                tokens: i128::from(burst_bytes),
                carry: 0,
                last_ms: 0,
                rate_bps,
                burst_bytes,
            }),
        }
    }

    /// Bucket capacity in bytes.
    #[must_use]
    pub fn burst_bytes(&self) -> u64 {
        let state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        state.burst_bytes
    }

    /// Maximum chunk one throttle step should request from this bucket
    /// (bounded so pause windows are re-checked at least once a second).
    #[must_use]
    pub fn chunk_bytes(&self) -> u64 {
        self.burst_bytes().clamp(1, MAX_BUCKET_CHUNK_BYTES)
    }

    fn refill(state: &mut BucketState, now_ms: u64, rate_bps: u64, burst_bytes: u64) {
        if now_ms <= state.last_ms {
            return;
        }
        let elapsed = u128::from(now_ms - state.last_ms);
        let numer = elapsed * u128::from(rate_bps) + state.carry;
        let add = numer / 1000;
        state.carry = numer % 1000;
        let cap = i128::from(burst_bytes);
        let added = i128::try_from(add).unwrap_or(i128::MAX);
        state.tokens = state.tokens.saturating_add(added).min(cap);
        state.last_ms = now_ms;
    }

    /// Reserve `bytes` at `now_ms` at the bucket's current rate/burst,
    /// returning how long the caller must wait before the reservation is
    /// paid for (zero = immediate).
    ///
    /// The balance may go negative: later reservations queue behind
    /// earlier ones, giving concurrent streams distinct, fair waits.
    #[must_use]
    pub fn reserve(&self, now_ms: u64, bytes: u64) -> Duration {
        let (rate_bps, burst_bytes) = {
            let state = self
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            (state.rate_bps, state.burst_bytes)
        };
        self.reserve_with_rate(now_ms, bytes, rate_bps, burst_bytes)
    }

    /// Reserve `bytes` at `now_ms` under an effective `rate_bps` and
    /// `burst_bytes`.
    ///
    /// When the effective rate/capacity differs from the bucket's current
    /// ones, elapsed time is first refilled at the previously active
    /// rate, then the bucket switches and tokens are clamped to the new
    /// burst capacity. This lets per-window rate overrides reuse the same
    /// shared token budget across concurrent streams.
    #[must_use]
    pub fn reserve_with_rate(
        &self,
        now_ms: u64,
        bytes: u64,
        rate_bps: u64,
        burst_bytes: u64,
    ) -> Duration {
        let rate_bps = rate_bps.max(1);
        let burst_bytes = burst_bytes.max(1);
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let old_rate = state.rate_bps;
        let old_burst = state.burst_bytes;
        Self::refill(&mut state, now_ms, old_rate, old_burst);
        if rate_bps != old_rate || burst_bytes != old_burst {
            state.rate_bps = rate_bps;
            state.burst_bytes = burst_bytes;
            let cap = i128::from(burst_bytes);
            if state.tokens > cap {
                state.tokens = cap;
            }
        }
        let want = i128::from(bytes);
        state.tokens = state.tokens.saturating_sub(want);
        if state.tokens >= 0 {
            return Duration::ZERO;
        }
        let debt = state.tokens.unsigned_abs();
        // ceil(debt * 1000 / rate_bps) milliseconds.
        let numer = debt.saturating_mul(1000);
        let rate = u128::from(rate_bps);
        let wait_ms = numer.div_ceil(rate).max(1);
        Duration::from_millis(u64::try_from(wait_ms).unwrap_or(u64::MAX))
    }
}

/// Shared upload/download limiter with pause windows and day-scoped
/// per-window rate overrides.
///
/// Cheap to put behind an [`std::sync::Arc`]; all clones share the same
/// token buckets. Cloning the struct itself is not intended — share the
/// `Arc`.
pub struct RateLimiter {
    upload: Option<TokenBucket>,
    download: Option<TokenBucket>,
    upload_bps: Option<u64>,
    download_bps: Option<u64>,
    burst_bytes: Option<u64>,
    windows: Vec<PauseWindow>,
}

impl std::fmt::Debug for RateLimiter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RateLimiter")
            .field("upload", &self.upload)
            .field("download", &self.download)
            .field("upload_bps", &self.upload_bps)
            .field("download_bps", &self.download_bps)
            .field("burst_bytes", &self.burst_bytes)
            .field("windows", &self.windows)
            .finish()
    }
}

impl RateLimiter {
    /// Build from a validated config.
    ///
    /// # Errors
    ///
    /// Returns [`VaultError::Corrupt`] when `config` is invalid.
    pub fn from_config(config: &RateLimitConfig) -> Result<Self> {
        config.validate()?;
        // A direction gets a bucket when it has a global rate or any
        // per-window rate override (the global rate may be unlimited
        // outside the window).
        let upload_override = config
            .pause_windows
            .iter()
            .find_map(|window| window.upload_bps);
        let download_override = config
            .pause_windows
            .iter()
            .find_map(|window| window.download_bps);
        let upload = config
            .upload_bps
            .or(upload_override)
            .map(|rate| TokenBucket::new(rate, config.burst_for(rate)));
        let download = config
            .download_bps
            .or(download_override)
            .map(|rate| TokenBucket::new(rate, config.burst_for(rate)));
        Ok(Self {
            upload,
            download,
            upload_bps: config.upload_bps,
            download_bps: config.download_bps,
            burst_bytes: config.burst_bytes,
            windows: config.pause_windows.clone(),
        })
    }

    /// A limiter that never waits.
    #[must_use]
    pub fn unlimited() -> Self {
        Self {
            upload: None,
            download: None,
            upload_bps: None,
            download_bps: None,
            burst_bytes: None,
            windows: Vec::new(),
        }
    }

    /// True when this limiter can ever cause a wait.
    #[must_use]
    pub fn is_active(&self) -> bool {
        self.upload.is_some() || self.download.is_some() || !self.windows.is_empty()
    }

    /// Streaming I/O chunk size for callers that write/read incrementally.
    #[must_use]
    pub const fn io_chunk_bytes(&self) -> usize {
        IO_CHUNK_BYTES
    }

    fn bucket(&self, direction: TransferDirection) -> Option<&TokenBucket> {
        match direction {
            TransferDirection::Upload => self.upload.as_ref(),
            TransferDirection::Download => self.download.as_ref(),
        }
    }

    /// Burst capacity for a direction at `rate_bps` (matches
    /// [`RateLimitConfig::burst_for`]).
    fn burst_for(&self, rate_bps: u64) -> u64 {
        self.burst_bytes.unwrap_or(rate_bps.max(1)).max(1)
    }

    /// Effective rate for `direction` at `now_ms`. An active rate-override
    /// window (first in declaration order that sets this direction) wins
    /// over the global cap; `None` means unlimited.
    fn effective_rate(&self, direction: TransferDirection, now_ms: u64) -> Option<u64> {
        let mut override_rate = None;
        for window in &self.windows {
            if window.is_pause() || !window.contains_now(now_ms) {
                continue;
            }
            let rate = match direction {
                TransferDirection::Upload => window.upload_bps,
                TransferDirection::Download => window.download_bps,
            };
            if let Some(rate) = rate {
                override_rate = Some(rate);
                break;
            }
        }
        override_rate.or(match direction {
            TransferDirection::Upload => self.upload_bps,
            TransferDirection::Download => self.download_bps,
        })
    }

    /// How long until the active pause window closes, given `now_ms`
    /// (unix milliseconds, UTC). `None` when no pause window is active.
    /// Windows with rate overrides never pause.
    #[must_use]
    pub fn pause_delay(&self, now_ms: u64) -> Option<Duration> {
        let window = self
            .windows
            .iter()
            .find(|window| window.is_pause() && window.contains_now(now_ms))?;
        let (_, minute_of_day) = utc_weekday_minute(now_ms);
        let minutes_left = window.minutes_until_end(minute_of_day);
        let into_minute_ms = now_ms % MS_PER_MINUTE;
        let total_ms = u64::from(minutes_left)
            .saturating_mul(MS_PER_MINUTE)
            .saturating_sub(into_minute_ms)
            .max(1);
        Some(Duration::from_millis(total_ms))
    }

    /// Throttle `bytes` transferred in `direction`, sleeping as needed
    /// using the system clock.
    pub fn throttle(&self, direction: TransferDirection, bytes: u64) {
        if !self.is_active() || bytes == 0 {
            return;
        }
        let clock = system_now_ms;
        let mut sleep = |wait: Duration| {
            if !wait.is_zero() {
                std::thread::sleep(wait);
            }
        };
        self.throttle_with(direction, bytes, &clock, &mut sleep);
    }

    /// Throttle `bytes` with injectable clock and sleep callbacks (the
    /// deterministic test seam). `bytes` are consumed in chunks; pause
    /// windows are checked between chunks and slept through, and
    /// per-window rate overrides choose the effective rate per chunk.
    pub fn throttle_with(
        &self,
        direction: TransferDirection,
        bytes: u64,
        clock: &dyn Fn() -> u64,
        sleep: &mut dyn FnMut(Duration),
    ) {
        if !self.is_active() || bytes == 0 {
            return;
        }
        let mut remaining = bytes;
        while remaining > 0 {
            let now = clock();
            if let Some(delay) = self.pause_delay(now) {
                sleep(delay);
                continue;
            }
            let Some(rate_bps) = self.effective_rate(direction, now) else {
                // No rate cap for this direction right now: done.
                return;
            };
            let Some(bucket) = self.bucket(direction) else {
                return;
            };
            let burst = self.burst_for(rate_bps);
            let chunk = burst.clamp(1, MAX_BUCKET_CHUNK_BYTES);
            let step = remaining.min(chunk);
            let wait = bucket.reserve_with_rate(now, step, rate_bps, burst);
            if !wait.is_zero() {
                sleep(wait);
            }
            remaining -= step;
        }
    }
}

fn system_now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;

    #[test]
    fn pause_window_parse_and_wrap() {
        let day = PauseWindow::parse("09:00-17:30").unwrap();
        assert_eq!(day.start_minute, 9 * 60);
        assert_eq!(day.end_minute, 17 * 60 + 30);
        assert!(!day.contains_minute(8 * 60 + 59));
        assert!(day.contains_minute(9 * 60));
        assert!(day.contains_minute(17 * 60 + 29));
        assert!(!day.contains_minute(17 * 60 + 30));
        assert_eq!(day.render(), "09:00-17:30");

        let night = PauseWindow::parse("22:00-06:00").unwrap();
        assert!(night.contains_minute(22 * 60));
        assert!(night.contains_minute(23 * 60 + 59));
        assert!(night.contains_minute(0));
        assert!(night.contains_minute(5 * 60 + 59));
        assert!(!night.contains_minute(6 * 60));
        assert!(!night.contains_minute(12 * 60));
        assert_eq!(night.minutes_until_end(23 * 60 + 30), 390);
        assert_eq!(night.minutes_until_end(5 * 60), 60);

        assert!(PauseWindow::parse("22:00-22:00").is_err());
        assert!(PauseWindow::parse("25:00-06:00").is_err());
        assert!(PauseWindow::parse("10:60-11:00").is_err());
        assert!(PauseWindow::parse("not-a-window").is_err());
        let end_of_day = PauseWindow::parse("23:00-24:00").unwrap();
        assert_eq!(end_of_day.end_minute, 1440);
        assert_eq!(end_of_day.minutes_until_end(23 * 60 + 30), 30);
    }

    #[test]
    fn config_validation_and_rendering() {
        let ok = RateLimitConfig {
            upload_bps: Some(1000),
            download_bps: Some(2000),
            burst_bytes: Some(500),
            pause_windows: vec![PauseWindow::parse("22:00-06:00").unwrap()],
        };
        ok.validate().unwrap();
        assert!(!ok.is_unlimited());
        assert_eq!(ok.burst_for(1000), 500);
        assert_eq!(ok.burst_for(1), 500);
        let default_burst = RateLimitConfig {
            upload_bps: Some(1234),
            ..RateLimitConfig::default()
        };
        assert_eq!(default_burst.burst_for(1234), 1234);
        assert!(default_burst.render().contains("upload 1234 B/s"));
        assert_eq!(RateLimitConfig::default().render(), "unlimited");

        let zero = RateLimitConfig {
            upload_bps: Some(0),
            ..RateLimitConfig::default()
        };
        assert!(zero.validate().is_err());
        let zero_burst = RateLimitConfig {
            download_bps: Some(10),
            burst_bytes: Some(0),
            ..RateLimitConfig::default()
        };
        assert!(zero_burst.validate().is_err());
    }

    #[test]
    fn token_bucket_reservations_queue_fairly() {
        let bucket = TokenBucket::new(1000, 1000);
        // Bucket starts full: first 1000 bytes are immediate.
        assert_eq!(bucket.reserve(0, 1000), Duration::ZERO);
        // Concurrent reservations queue behind one another.
        assert_eq!(bucket.reserve(0, 1000), Duration::from_millis(1000));
        assert_eq!(bucket.reserve(0, 1000), Duration::from_millis(2000));
        assert_eq!(bucket.reserve(0, 500), Duration::from_millis(2500));

        // Refill caps at the burst after idling.
        let idle = TokenBucket::new(1000, 1000);
        assert_eq!(idle.reserve(60_000, 1000), Duration::ZERO);
        assert_eq!(idle.reserve(60_000, 1000), Duration::from_millis(1000));
    }

    #[test]
    fn throttle_measures_without_real_sleeps() {
        let now = Cell::new(0u64);
        let config = RateLimitConfig {
            download_bps: Some(1000),
            burst_bytes: Some(1000),
            ..RateLimitConfig::default()
        };
        let limiter = RateLimiter::from_config(&config).unwrap();
        let mut sleeps: Vec<Duration> = Vec::new();
        limiter.throttle_with(TransferDirection::Download, 2500, &|| now.get(), &mut |d| {
            sleeps.push(d);
            now.set(now.get() + u64::try_from(d.as_millis()).unwrap());
        });
        // 2500 bytes at 1000 B/s with a 1000-byte burst: 1.5 s of waits.
        assert_eq!(now.get(), 1500, "waits: {sleeps:?}");
        assert!(!sleeps.is_empty(), "expected empty");

        // Upload direction has no bucket in this config: no wait.
        let before = now.get();
        limiter.throttle_with(
            TransferDirection::Upload,
            100_000,
            &|| now.get(),
            &mut |d| now.set(now.get() + u64::try_from(d.as_millis()).unwrap()),
        );
        assert_eq!(now.get(), before, "upload unlimited in this config");
    }

    #[test]
    fn pause_window_blocks_until_end_with_simulated_clock() {
        // 22:30 UTC in unix milliseconds.
        let start_ms = (22 * 60 + 30) * MS_PER_MINUTE;
        let now = Cell::new(start_ms);
        let config = RateLimitConfig {
            download_bps: Some(1000),
            burst_bytes: Some(1000),
            pause_windows: vec![PauseWindow::parse("22:00-23:00").unwrap()],
            ..RateLimitConfig::default()
        };
        let limiter = RateLimiter::from_config(&config).unwrap();
        assert_eq!(
            limiter.pause_delay(start_ms),
            Some(Duration::from_millis(30 * MS_PER_MINUTE))
        );
        let mut slept = Duration::ZERO;
        limiter.throttle_with(TransferDirection::Download, 500, &|| now.get(), &mut |d| {
            slept += d;
            now.set(now.get() + u64::try_from(d.as_millis()).unwrap());
        });
        assert_eq!(slept, Duration::from_millis(30 * MS_PER_MINUTE));
        assert_eq!(now.get(), 23 * 60 * MS_PER_MINUTE);
        // Exactly at window end the bucket is immediate (500 <= burst).
        assert_eq!(limiter.pause_delay(now.get()), None);
    }

    #[test]
    fn concurrent_streams_share_one_bucket() {
        let now = Cell::new(0u64);
        let config = RateLimitConfig {
            upload_bps: Some(1000),
            burst_bytes: Some(1000),
            ..RateLimitConfig::default()
        };
        let limiter = RateLimiter::from_config(&config).unwrap();
        // Two streams each throttle 1000 bytes "simultaneously": the
        // first is immediate, the second pays for the shared budget.
        let mut waits = Vec::new();
        for _ in 0..2 {
            limiter.throttle_with(TransferDirection::Upload, 1000, &|| now.get(), &mut |d| {
                waits.push(d);
                now.set(now.get() + u64::try_from(d.as_millis()).unwrap());
            });
        }
        assert_eq!(waits.len(), 1);
        assert_eq!(waits[0], Duration::from_millis(1000));
        assert_eq!(now.get(), 1000);
    }

    #[test]
    fn unlimited_limiter_never_waits() {
        let limiter = RateLimiter::unlimited();
        assert!(!limiter.is_active());
        let mut calls = 0;
        limiter.throttle_with(TransferDirection::Upload, u64::MAX, &|| 0, &mut |_| {
            calls += 1;
        });
        assert_eq!(calls, 0);
    }

    /// Unix ms for `weekday` at `hour:minute` UTC in the week starting
    /// Monday 1970-01-05 (epoch day 0, Thursday, + 4 days = Monday).
    fn utc_ms(weekday: LimitDay, hour: u64, minute: u64) -> u64 {
        let first_monday_ms = 4 * MS_PER_DAY;
        first_monday_ms
            + u64::from(weekday.monday_index()) * MS_PER_DAY
            + (hour * 60 + minute) * MS_PER_MINUTE
    }

    #[test]
    fn limit_window_days_scope_and_wrap_weekday_attribution() {
        let mut window = PauseWindow::parse("09:00-17:00").unwrap();
        window.days = vec![LimitDay::Mon];
        assert!(window.contains_now(utc_ms(LimitDay::Mon, 10, 0)));
        assert!(!window.contains_now(utc_ms(LimitDay::Tue, 10, 0)));
        assert!(window.contains_at(LimitDay::Mon, 9 * 60));
        assert!(!window.contains_at(LimitDay::Mon, 17 * 60));

        // A wrap window listed for Friday covers Friday night and the
        // early hours of Saturday (the next day), not Friday morning.
        let mut night = PauseWindow::parse("22:00-06:00").unwrap();
        night.days = vec![LimitDay::Fri];
        assert!(night.contains_now(utc_ms(LimitDay::Fri, 23, 0)));
        assert!(night.contains_now(utc_ms(LimitDay::Sat, 2, 0)));
        assert!(!night.contains_now(utc_ms(LimitDay::Sat, 23, 0)));
        assert!(!night.contains_now(utc_ms(LimitDay::Fri, 2, 0)));
        assert!(!night.contains_now(utc_ms(LimitDay::Thu, 23, 0)));
        assert!(!night.contains_now(utc_ms(LimitDay::Sun, 2, 0)));
        // Sunday wraps into Monday.
        night.days = vec![LimitDay::Sun];
        assert!(night.contains_now(utc_ms(LimitDay::Mon, 1, 0)));
        assert!(!night.contains_now(utc_ms(LimitDay::Sun, 1, 0)));
        // Daily (no days) still applies every day.
        night.days = Vec::new();
        assert!(night.contains_now(utc_ms(LimitDay::Wed, 23, 0)));
        assert!(night.contains_now(utc_ms(LimitDay::Thu, 1, 0)));
        assert!(!night.contains_now(utc_ms(LimitDay::Wed, 12, 0)));
    }

    #[test]
    fn legacy_pause_window_json_still_deserializes_and_serializes_unchanged() {
        let legacy: RateLimitConfig = serde_json::from_str(
            r#"{"upload_bps":1000,"download_bps":2000,"pause_windows":[{"start_minute":1320,"end_minute":360}]}"#,
        )
        .expect("legacy config");
        assert_eq!(legacy.pause_windows.len(), 1);
        let window = &legacy.pause_windows[0];
        assert_eq!(window.start_minute, 1320);
        assert_eq!(window.end_minute, 360);
        assert_eq!(window.days.len(), 0);
        assert!(window.upload_bps.is_none());
        assert!(window.download_bps.is_none());
        assert!(window.is_pause());
        let encoded = serde_json::to_value(&legacy).expect("json");
        assert_eq!(
            encoded["pause_windows"][0],
            serde_json::json!({"start_minute": 1320, "end_minute": 360}),
            "legacy window JSON shape is unchanged"
        );

        // Day-scoped override windows round-trip.
        let scoped = RateLimitConfig {
            pause_windows: vec![PauseWindow {
                start_minute: 9 * 60,
                end_minute: 17 * 60,
                days: vec![LimitDay::Mon, LimitDay::Tue],
                upload_bps: Some(5_000),
                download_bps: Some(2_000),
            }],
            ..RateLimitConfig::default()
        };
        scoped.validate().expect("valid scoped window");
        let json = serde_json::to_string(&scoped).expect("json");
        let back: RateLimitConfig = serde_json::from_str(&json).expect("round trip");
        assert_eq!(back, scoped);
        assert!(json.contains("\"days\":[\"mon\",\"tue\"]"), "{json}");
        let rendered = scoped.render();
        assert!(rendered.contains("upload 5000 B/s"), "{rendered}");
        assert!(rendered.contains("download 2000 B/s"), "{rendered}");
        assert!(rendered.contains("mon,tue 09:00-17:00"), "{rendered}");
        assert!(!scoped.is_unlimited());

        // Zero window rate overrides are rejected.
        let mut bad = scoped;
        bad.pause_windows[0].upload_bps = Some(0);
        assert!(bad.validate().is_err());
        bad.pause_windows[0].upload_bps = None;
        bad.pause_windows[0].download_bps = Some(0);
        assert!(bad.validate().is_err());
    }

    #[test]
    fn day_scoped_windows_apply_pause_and_override_rates_with_simulated_clock() {
        // Day-scoped pause: Monday 10:00 is inside Mon 09:00-17:00; the
        // same clock time on Tuesday is not paused.
        let pause = RateLimitConfig {
            download_bps: Some(1000),
            burst_bytes: Some(1000),
            pause_windows: vec![PauseWindow {
                start_minute: 9 * 60,
                end_minute: 17 * 60,
                days: vec![LimitDay::Mon],
                upload_bps: None,
                download_bps: None,
            }],
            ..RateLimitConfig::default()
        };
        let limiter = RateLimiter::from_config(&pause).unwrap();
        let monday = utc_ms(LimitDay::Mon, 10, 0);
        assert_eq!(
            limiter.pause_delay(monday),
            Some(Duration::from_millis(7 * 60 * MS_PER_MINUTE))
        );
        assert_eq!(limiter.pause_delay(utc_ms(LimitDay::Tue, 10, 0)), None);
        // A throttle started Monday 10:00 sleeps to the 17:00 close and
        // then transfers immediately from the full bucket.
        let now = Cell::new(monday);
        let mut slept = Duration::ZERO;
        limiter.throttle_with(TransferDirection::Download, 500, &|| now.get(), &mut |d| {
            slept += d;
            now.set(now.get() + u64::try_from(d.as_millis()).unwrap());
        });
        assert_eq!(slept, Duration::from_millis(7 * 60 * MS_PER_MINUTE));
        assert_eq!(now.get(), utc_ms(LimitDay::Mon, 17, 0));

        // Per-window rate override: global upload 1000 B/s, but the
        // Monday window caps uploads at 100 B/s (default burst = one
        // second of the effective rate = 100 bytes). 250 bytes therefore
        // take 1500 ms: 100 burst bytes + 150 at 100 B/s.
        let override_config = RateLimitConfig {
            upload_bps: Some(1000),
            pause_windows: vec![PauseWindow {
                start_minute: 9 * 60,
                end_minute: 17 * 60,
                days: vec![LimitDay::Mon],
                upload_bps: Some(100),
                download_bps: None,
            }],
            ..RateLimitConfig::default()
        };
        let limiter = RateLimiter::from_config(&override_config).unwrap();
        let window_start = utc_ms(LimitDay::Mon, 10, 0);
        let now = Cell::new(window_start);
        let mut sleeps: Vec<Duration> = Vec::new();
        limiter.throttle_with(TransferDirection::Upload, 250, &|| now.get(), &mut |d| {
            sleeps.push(d);
            now.set(now.get() + u64::try_from(d.as_millis()).unwrap());
        });
        assert_eq!(now.get() - window_start, 1500, "{sleeps:?}");
        // Download has no override in the window and no global cap: it
        // stays unlimited / immediate.
        let before = now.get();
        limiter.throttle_with(
            TransferDirection::Download,
            10_000,
            &|| now.get(),
            &mut |d| now.set(now.get() + u64::try_from(d.as_millis()).unwrap()),
        );
        assert_eq!(now.get(), before, "download stays unlimited");

        // Outside the window a fresh limiter applies the global 1000 B/s
        // rate: 1500 bytes = 1000 burst + 500 B at 1000 B/s = 500 ms.
        let fresh = RateLimiter::from_config(&override_config).unwrap();
        let tuesday = utc_ms(LimitDay::Tue, 10, 0);
        let now = Cell::new(tuesday);
        let mut slept = Duration::ZERO;
        fresh.throttle_with(TransferDirection::Upload, 1500, &|| now.get(), &mut |d| {
            slept += d;
            now.set(now.get() + u64::try_from(d.as_millis()).unwrap());
        });
        assert_eq!(slept, Duration::from_millis(500));
    }

    #[test]
    fn unlimited_global_with_window_rate_override_throttles_only_in_window() {
        let config = RateLimitConfig {
            pause_windows: vec![PauseWindow {
                start_minute: 9 * 60,
                end_minute: 17 * 60,
                days: Vec::new(),
                upload_bps: Some(100),
                download_bps: None,
            }],
            ..RateLimitConfig::default()
        };
        let limiter = RateLimiter::from_config(&config).unwrap();
        assert!(limiter.is_active());

        // Inside the window (10:00 UTC): 150 bytes with a 100-byte
        // default burst take 500 ms.
        let in_window = utc_ms(LimitDay::Wed, 10, 0);
        let now = Cell::new(in_window);
        limiter.throttle_with(TransferDirection::Upload, 150, &|| now.get(), &mut |d| {
            now.set(now.get() + u64::try_from(d.as_millis()).unwrap());
        });
        assert_eq!(now.get() - in_window, 500);

        // Outside the window: unlimited, no wait.
        let outside = utc_ms(LimitDay::Wed, 18, 0);
        let now = Cell::new(outside);
        let mut calls = 0;
        limiter.throttle_with(
            TransferDirection::Upload,
            10_000,
            &|| now.get(),
            &mut |_| {
                calls += 1;
            },
        );
        assert_eq!(calls, 0);
        assert_eq!(now.get(), outside);
    }

    #[test]
    fn pause_windows_take_precedence_over_overlapping_rate_overrides() {
        let config = RateLimitConfig {
            upload_bps: Some(1000),
            pause_windows: vec![
                PauseWindow {
                    start_minute: 9 * 60,
                    end_minute: 17 * 60,
                    days: Vec::new(),
                    upload_bps: Some(500),
                    download_bps: None,
                },
                PauseWindow {
                    start_minute: 12 * 60,
                    end_minute: 13 * 60,
                    days: Vec::new(),
                    upload_bps: None,
                    download_bps: None,
                },
            ],
            ..RateLimitConfig::default()
        };
        let limiter = RateLimiter::from_config(&config).unwrap();
        let noon = 12 * 60 * MS_PER_MINUTE;
        assert_eq!(
            limiter.pause_delay(noon),
            Some(Duration::from_millis(60 * MS_PER_MINUTE))
        );
        // First declared active override window wins for upload, and by
        // 14:00 the pause window has closed.
        assert_eq!(limiter.pause_delay(14 * 60 * MS_PER_MINUTE), None);
        let now = Cell::new(14 * 60 * MS_PER_MINUTE);
        let mut slept = Duration::ZERO;
        limiter.throttle_with(TransferDirection::Upload, 600, &|| now.get(), &mut |d| {
            slept += d;
            now.set(now.get() + u64::try_from(d.as_millis()).unwrap());
        });
        // 500 B/s effective, default burst 500: 600 bytes = 500 + 100 at
        // 500 B/s = 200 ms.
        assert_eq!(slept, Duration::from_millis(200));
    }
}
