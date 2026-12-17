//! Transfer bandwidth rate limits and pause windows (#97).
//!
//! A pure-std token bucket shared by concurrent streams, plus
//! time-of-day pause windows. Used by `limnium serve` (HTTP response
//! writes / request body reads), `limnium agent` (pushes), and the
//! provider router (routed provider transfers).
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
//!   midnight when `start > end`). While a window is active,
//!   transfers wait for the window to close before continuing; a
//!   multi-chunk transfer pauses between chunks.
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
const MINUTES_PER_DAY: u16 = 1440;

/// Direction of a transfer relative to the local process.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TransferDirection {
    /// Bytes leaving the process (uploads, served response bodies).
    Upload,
    /// Bytes entering the process (downloads, fetched provider objects).
    Download,
}

/// A daily pause window in UTC, minute granularity.
///
/// `start_minute` is inclusive and `end_minute` is exclusive; both are
/// minutes since 00:00 UTC (`end_minute` may be `1440` to mean the end
/// of the day). When `start_minute > end_minute` the window wraps past
/// midnight (e.g. `22:00-06:00`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PauseWindow {
    pub start_minute: u16,
    pub end_minute: u16,
}

impl PauseWindow {
    /// Parse `HH:MM-HH:MM` (UTC). `24:00` is accepted as an end of day.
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
        };
        window.validate()?;
        Ok(window)
    }

    /// Validate ranges and reject empty windows.
    ///
    /// # Errors
    ///
    /// Returns [`VaultError::Corrupt`] when out of range or empty.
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
        Ok(())
    }

    /// True when `minute_of_day` (0..1440) falls inside this window.
    #[must_use]
    pub const fn contains_minute(&self, minute_of_day: u16) -> bool {
        if self.start_minute < self.end_minute {
            minute_of_day >= self.start_minute && minute_of_day < self.end_minute
        } else {
            minute_of_day >= self.start_minute || minute_of_day < self.end_minute
        }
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

    /// Render as `HH:MM-HH:MM`.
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
            let windows: Vec<String> = self.pause_windows.iter().map(PauseWindow::render).collect();
            if !out.is_empty() {
                out.push_str(" · ");
            }
            let _ = write!(out, "paused {}", windows.join(", "));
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
}

/// A token bucket with reservation semantics.
#[derive(Debug)]
pub struct TokenBucket {
    rate_bps: u64,
    burst_bytes: u64,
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
            rate_bps,
            burst_bytes,
            state: Mutex::new(BucketState {
                tokens: i128::from(burst_bytes),
                carry: 0,
                last_ms: 0,
            }),
        }
    }

    /// Bucket capacity in bytes.
    #[must_use]
    pub const fn burst_bytes(&self) -> u64 {
        self.burst_bytes
    }

    /// Maximum chunk one throttle step should request from this bucket
    /// (bounded so pause windows are re-checked at least once a second).
    #[must_use]
    pub fn chunk_bytes(&self) -> u64 {
        self.burst_bytes.clamp(1, MAX_BUCKET_CHUNK_BYTES)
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

    /// Reserve `bytes` at `now_ms`, returning how long the caller must
    /// wait before the reservation is paid for (zero = immediate).
    ///
    /// The balance may go negative: later reservations queue behind
    /// earlier ones, giving concurrent streams distinct, fair waits.
    #[must_use]
    pub fn reserve(&self, now_ms: u64, bytes: u64) -> Duration {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        Self::refill(&mut state, now_ms, self.rate_bps, self.burst_bytes);
        let want = i128::from(bytes);
        state.tokens = state.tokens.saturating_sub(want);
        if state.tokens >= 0 {
            return Duration::ZERO;
        }
        let debt = state.tokens.unsigned_abs();
        // ceil(debt * 1000 / rate_bps) milliseconds.
        let numer = debt.saturating_mul(1000);
        let rate = u128::from(self.rate_bps);
        let wait_ms = numer.div_ceil(rate).max(1);
        Duration::from_millis(u64::try_from(wait_ms).unwrap_or(u64::MAX))
    }
}

/// Shared upload/download limiter with pause windows.
///
/// Cheap to put behind an [`std::sync::Arc`]; all clones share the same
/// token buckets. Cloning the struct itself is not intended — share the
/// `Arc`.
pub struct RateLimiter {
    upload: Option<TokenBucket>,
    download: Option<TokenBucket>,
    pause_windows: Vec<PauseWindow>,
}

impl std::fmt::Debug for RateLimiter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RateLimiter")
            .field("upload", &self.upload)
            .field("download", &self.download)
            .field("pause_windows", &self.pause_windows)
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
        let upload = config
            .upload_bps
            .map(|rate| TokenBucket::new(rate, config.burst_for(rate)));
        let download = config
            .download_bps
            .map(|rate| TokenBucket::new(rate, config.burst_for(rate)));
        Ok(Self {
            upload,
            download,
            pause_windows: config.pause_windows.clone(),
        })
    }

    /// A limiter that never waits.
    #[must_use]
    pub fn unlimited() -> Self {
        Self {
            upload: None,
            download: None,
            pause_windows: Vec::new(),
        }
    }

    /// True when this limiter can ever cause a wait.
    #[must_use]
    pub fn is_active(&self) -> bool {
        self.upload.is_some() || self.download.is_some() || !self.pause_windows.is_empty()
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

    /// How long until the active pause window closes, given `now_ms`
    /// (unix milliseconds, UTC). `None` when no window is active.
    #[must_use]
    pub fn pause_delay(&self, now_ms: u64) -> Option<Duration> {
        if self.pause_windows.is_empty() {
            return None;
        }
        let minute_of_day =
            u16::try_from((now_ms / MS_PER_MINUTE) % u64::from(MINUTES_PER_DAY)).unwrap_or(0);
        let window = self
            .pause_windows
            .iter()
            .find(|w| w.contains_minute(minute_of_day))?;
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
    /// windows are checked between chunks and slept through.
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
            let Some(bucket) = self.bucket(direction) else {
                // No rate limit for this direction, not paused: done.
                return;
            };
            let step = remaining.min(bucket.chunk_bytes());
            let wait = bucket.reserve(now, step);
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
}
