//! On-device optical character recognition for the opt-in search
//! content index (#212).
//!
//! OCR runs through the platform's built-in text recognition, fully on
//! device, with no network access, no subprocess and no C dependency in
//! the Cargo dependency graph:
//!
//! * **macOS** — Apple Vision (`VNRecognizeTextRequest`) through the
//!   `LimniumOcr.dylib` Swift shim from
//!   `packaging/macos/ocr/LimniumOCR.swift`, compiled next to cargo
//!   binaries by `build.rs` and loaded with `dlopen` (the same audited
//!   pattern as the Secure Enclave shim). See `macos`.
//! * **Windows** — `Windows.Media.Ocr` (`OcrEngine`) via the `windows`
//!   crate (`OcrEngine::RecognizeAsync`); built-in OS OCR, no extra
//!   runtime dependency.
//! * **Linux / other platforms** — unsupported in phase 1: there is no
//!   acceptable pure-Rust OCR engine. [`supported`] returns `false`,
//!   [`unavailable_reason`] explains why, and PDF text extraction
//!   continues to work.
//!
//! [`recognize`] accepts encoded image bytes (PNG, JPEG, TIFF, HEIF,
//! GIF, BMP, WebP — whatever the platform decoder supports) and
//! returns the recognized lines joined by `\n`. The result is bounded
//! to [`MAX_OCR_TEXT_BYTES`] and is deterministic for the same input
//! and platform engine.

use crate::error::{Result, VaultError};

#[cfg(target_os = "macos")]
mod macos;
#[cfg(windows)]
mod windows;

/// Maximum bytes of recognized text returned by one OCR call.
pub const MAX_OCR_TEXT_BYTES: usize = 4 * 1024 * 1024;

/// Reason returned on platforms without an OCR engine in phase 1.
pub const UNSUPPORTED_REASON: &str = "OCR is unsupported on this platform in phase 1 \
    (available on macOS via Vision and on Windows via Windows.Media.Ocr; \
    Linux has no acceptable pure-Rust OCR engine)";

/// Platform OCR engine identifier recorded with extracted text.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OcrEngine {
    MacOsVision,
    WindowsMediaOcr,
}

impl OcrEngine {
    /// Stable engine name stored in extracted-text records.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::MacOsVision => "macos-vision",
            Self::WindowsMediaOcr => "windows-ocr",
        }
    }
}

/// The available platform OCR engine, if any.
#[must_use]
pub fn engine() -> Option<OcrEngine> {
    #[cfg(target_os = "macos")]
    {
        macos::available().then_some(OcrEngine::MacOsVision)
    }
    #[cfg(windows)]
    {
        windows::available().then_some(OcrEngine::WindowsMediaOcr)
    }
    #[cfg(not(any(target_os = "macos", windows)))]
    {
        None
    }
}

/// True when on-device OCR is usable on this host.
#[must_use]
pub fn supported() -> bool {
    engine().is_some()
}

/// Why OCR is unavailable, or `None` when [`supported`] is true.
#[must_use]
pub fn unavailable_reason() -> Option<String> {
    if supported() {
        return None;
    }
    #[cfg(target_os = "macos")]
    {
        Some(macos::unavailable_reason())
    }
    #[cfg(windows)]
    {
        Some(windows::unavailable_reason())
    }
    #[cfg(not(any(target_os = "macos", windows)))]
    {
        Some(UNSUPPORTED_REASON.to_string())
    }
}

/// Recognize text in encoded image `image` bytes on device.
///
/// # Errors
///
/// [`VaultError::InvalidInput`] when OCR is unavailable on this host or
/// the platform engine rejects the image.
pub fn recognize(image: &[u8]) -> Result<String> {
    if image.is_empty() {
        return Err(VaultError::InvalidInput(
            "OCR input image is empty".to_string(),
        ));
    }
    #[cfg(target_os = "macos")]
    {
        if !macos::available() {
            return Err(VaultError::InvalidInput(format!(
                "OCR unavailable: {}",
                macos::unavailable_reason()
            )));
        }
        macos::recognize(image, MAX_OCR_TEXT_BYTES)
            .map_err(|message| VaultError::InvalidInput(format!("OCR failed: {message}")))
    }
    #[cfg(windows)]
    {
        if !windows::available() {
            return Err(VaultError::InvalidInput(format!(
                "OCR unavailable: {}",
                windows::unavailable_reason()
            )));
        }
        windows::recognize(image, MAX_OCR_TEXT_BYTES)
            .map_err(|message| VaultError::InvalidInput(format!("OCR failed: {message}")))
    }
    #[cfg(not(any(target_os = "macos", windows)))]
    {
        let _ = image;
        Err(VaultError::InvalidInput(format!(
            "OCR unavailable: {UNSUPPORTED_REASON}"
        )))
    }
}
