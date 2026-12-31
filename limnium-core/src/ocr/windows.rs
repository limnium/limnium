//! Windows OCR backend (#212): `Windows.Media.Ocr` through the
//! `windows` crate bindings. Uses the OS built-in OCR engine (no extra
//! runtime dependency, no network, no subprocess) and decodes the image
//! bytes with `Windows.Graphics.Imaging.BitmapDecoder` over an in-memory
//! stream.
//!
//! Async `WinRT` operations are waited on synchronously with the
//! generated `IAsyncOperation::get` helper; the CLI/daemon call path is
//! synchronous and bounded by the per-file payload size.

use windows::core::Result as WinResult;
use windows::Graphics::Imaging::BitmapDecoder;
use windows::Media::Ocr::OcrEngine;
use windows::Storage::Streams::{DataWriter, InMemoryRandomAccessStream};

fn create_engine() -> WinResult<OcrEngine> {
    OcrEngine::TryCreateFromUserProfileLanguages()
}

/// True when the host provides an OCR language pack usable by
/// `Windows.Media.Ocr`.
pub(super) fn available() -> bool {
    create_engine().is_ok()
}

/// Human-readable reason OCR is unavailable on this host.
pub(super) fn unavailable_reason() -> String {
    match create_engine() {
        Ok(_) => "Windows.Media.Ocr is unavailable".to_string(),
        Err(error) => format!("Windows.Media.Ocr is unavailable: {error}"),
    }
}

/// Recognize text in encoded image bytes, bounded to `max_text_bytes`.
pub(super) fn recognize(image: &[u8], max_text_bytes: usize) -> Result<String, String> {
    let text =
        recognize_inner(image).map_err(|error| format!("Windows.Media.Ocr failed: {error}"))?;
    if text.len() > max_text_bytes {
        return Err(format!(
            "recognized text is {} bytes (limit {max_text_bytes})",
            text.len()
        ));
    }
    Ok(text)
}

fn recognize_inner(image: &[u8]) -> WinResult<String> {
    let engine = OcrEngine::TryCreateFromUserProfileLanguages()?;
    let stream = InMemoryRandomAccessStream::new()?;
    let writer = DataWriter::CreateDataWriter(&stream)?;
    writer.WriteBytes(image)?;
    writer.StoreAsync()?.get()?;
    writer.FlushAsync()?.get()?;
    let _detached = writer.DetachStream();
    stream.Seek(0)?;
    let decoder = BitmapDecoder::CreateAsync(&stream)?.get()?;
    let bitmap = decoder.GetSoftwareBitmapAsync()?.get()?;
    let result = engine.RecognizeAsync(&bitmap)?.get()?;
    let lines = result.Lines()?;
    let mut out: Vec<String> = Vec::new();
    for line in lines.First()? {
        out.push(line.Text()?.to_string_lossy());
    }
    Ok(out.join("\n"))
}
