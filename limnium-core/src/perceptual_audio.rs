//! Pure-Rust audio perceptual fingerprints for duplicate detection (#111).
//!
//! Decoding goes through `symphonia` (WAV/PCM, MP3, FLAC, Ogg Vorbis,
//! Ogg Opus, Matroska/WebM, MP4/M4A AAC/ALAC, AIFF/AIFC, CAF, and ADPCM;
//! MPL-2.0, pure Rust) with `symphonia-opus` for Opus and
//! `rustfft` (MIT/Apache-2.0, pure Rust) for the spectral analysis.
//! Decoded mono PCM is capped in bytes, sample rate, and duration
//! before a fixed-size fingerprint is derived:
//!
//! * 64 bits of pitch contour — each of 16 time segments contributes a
//!   quantized semitone delta relative to the first pitched segment
//!   (transposition-invariant, volume-invariant);
//! * 64 bits of loudness envelope and interval direction — two bits of
//!   normalized RMS per segment plus two bits of pitch direction per
//!   segment.
//!
//! The same audio at a different pitch (transposition) or volume
//! produces the same or a close fingerprint; unrelated melodies do not.

use std::io::Cursor;
use std::sync::OnceLock;

use rustfft::num_complex::Complex32;
use rustfft::FftPlanner;
use symphonia::core::codecs::audio::AudioDecoderOptions;
use symphonia::core::codecs::registry::CodecRegistry;
use symphonia::core::common::Tier;
use symphonia::core::errors::Error as SymphoniaError;
use symphonia::core::formats::probe::Hint;
use symphonia::core::formats::{FormatOptions, TrackType};
use symphonia::core::io::{MediaSourceStream, MediaSourceStreamOptions};
use symphonia::core::meta::MetadataOptions;
use symphonia::default as symphonia_default;
use symphonia_opus::OpusDecoder;

use crate::duplicates::{PerceptualHash, PerceptualKind};

/// Maximum file size decoded for an audio fingerprint (bounded memory).
pub(crate) const AUDIO_MAX_FILE_BYTES: u64 = 64 * 1024 * 1024;
/// Maximum seconds of audio analyzed.
pub(crate) const AUDIO_MAX_ANALYSIS_SECONDS: u32 = 30;
/// Hard cap on decoded mono samples kept before analysis.
const AUDIO_MAX_DECODED_SAMPLES: usize = 2_000_000;
/// Hard cap on the interleaved samples in a single decoded packet.
const AUDIO_MAX_PACKET_SAMPLES: usize = 4_000_000;
/// Playback sample-rate ceiling accepted from a decoder.
const AUDIO_MAX_SAMPLE_RATE: u32 = 384_000;
/// Channel ceiling accepted from a decoder.
const AUDIO_MAX_CHANNELS: usize = 32;
/// Sample rate used for the spectral analysis (mono, linear resample).
const AUDIO_TARGET_RATE: u32 = 8_000;
/// Number of time segments in the fingerprint.
const AUDIO_SEGMENTS: usize = 16;
/// FFT window size at [`AUDIO_TARGET_RATE`] (7.8 Hz bin spacing).
const AUDIO_FFT_SIZE: usize = 1024;
/// Hop between spectral frames within a segment.
const AUDIO_HOP_SIZE: usize = 512;
/// Minimum resampled samples required for a meaningful fingerprint.
const AUDIO_MIN_SAMPLES: usize = 512;
/// Lowest and highest analyzed frequencies in Hz.
const AUDIO_MIN_HZ: f64 = 60.0;
const AUDIO_MAX_HZ: f64 = 3_900.0;

/// Audio/Matroska extensions admitted by the perceptual scanner gate.
pub(crate) fn is_audio_extension(ext_lower: &str) -> bool {
    matches!(
        ext_lower,
        "wav"
            | "wave"
            | "mp3"
            | "flac"
            | "ogg"
            | "oga"
            | "opus"
            | "m4a"
            | "aac"
            | "aif"
            | "aiff"
            | "aifc"
            | "caf"
            | "mka"
            | "mkv"
            | "webm"
    )
}

fn is_adts_aac(data: &[u8]) -> bool {
    data.len() >= 7 && data[0] == 0xFF && (data[1] & 0xF6) == 0xF0
}

fn is_mpeg_audio_sync(data: &[u8]) -> bool {
    data.len() >= 2 && data[0] == 0xFF && (data[1] & 0xE0) == 0xE0 && (data[1] & 0x06) != 0
}

/// `ftyp` major brands that name ISO BMFF video or HEIF/AVIF image
/// containers rather than M4A audio. Image sniffing runs first; this
/// keeps video containers from being misrouted to the audio decoder.
fn ftyp_is_non_audio_brand(data: &[u8]) -> bool {
    if data.len() < 12 || &data[4..8] != b"ftyp" {
        return false;
    }
    let brand = &data[8..12];
    [
        b"isom", b"iso2", b"iso3", b"iso4", b"iso5", b"iso6", b"mp41", b"mp42", b"av01", b"qt  ",
        b"m4v ", b"dash", b"msdh", b"msix", b"avif", b"avis", b"heic", b"heix", b"hevc", b"hevx",
        b"mif1", b"mif2", b"msf1",
    ]
    .iter()
    .any(|expected| brand == expected.as_slice())
}

/// Sniff an audio container/codec from magic bytes and return the
/// canonical extension hint for the decoder. EBML/Matroska/WebM returns
/// `"mkv"`; the caller checks the container tracks to route audio or
/// AV1 video input. Returns `None` when the payload does not start with
/// a known audio signature.
pub(crate) fn sniff_audio_extension(data: &[u8]) -> Option<&'static str> {
    if data.len() >= 12 && &data[..4] == b"RIFF" && &data[8..12] == b"WAVE" {
        Some("wav")
    } else if data.starts_with(b"fLaC") {
        Some("flac")
    } else if data.starts_with(b"OggS") {
        Some("ogg")
    } else if data.len() >= 12
        && &data[..4] == b"FORM"
        && (&data[8..12] == b"AIFF" || &data[8..12] == b"AIFC")
    {
        Some("aiff")
    } else if data.starts_with(b"caff") {
        Some("caf")
    } else if data.starts_with(&crate::matroska::EBML_MAGIC) {
        Some("mkv")
    } else if data.starts_with(b"ID3") {
        Some("mp3")
    } else if data.len() >= 12 && &data[4..8] == b"ftyp" && !ftyp_is_non_audio_brand(data) {
        Some("m4a")
    } else if is_adts_aac(data) {
        Some("aac")
    } else if is_mpeg_audio_sync(data) {
        Some("mp3")
    } else {
        None
    }
}

fn normalize_hint(extension: &str) -> &'static str {
    match extension
        .trim_start_matches('.')
        .to_ascii_lowercase()
        .as_str()
    {
        "wave" | "wav" => "wav",
        "mp3" => "mp3",
        "flac" => "flac",
        "ogg" | "oga" => "ogg",
        "opus" => "opus",
        "mka" | "mkv" | "webm" => "mkv",
        "m4a" => "m4a",
        "aac" => "aac",
        "aif" | "aiff" | "aifc" => "aiff",
        "caf" => "caf",
        _ => "",
    }
}

fn codec_registry() -> &'static CodecRegistry {
    static REGISTRY: OnceLock<CodecRegistry> = OnceLock::new();
    REGISTRY.get_or_init(|| {
        let mut registry = CodecRegistry::new();
        symphonia_default::register_enabled_codecs(&mut registry);
        registry.register_audio_decoder_at_tier::<OpusDecoder>(Tier::Fallback);
        registry
    })
}

struct DecodedAudio {
    samples: Vec<f32>,
    sample_rate: u32,
}

fn max_source_samples(sample_rate: u32) -> usize {
    let by_duration = (sample_rate as usize).saturating_mul(AUDIO_MAX_ANALYSIS_SECONDS as usize);
    by_duration.min(AUDIO_MAX_DECODED_SAMPLES)
}

#[allow(clippy::too_many_lines)]
fn decode_audio(data: &[u8], hint_ext: &str) -> Result<DecodedAudio, String> {
    let label = if hint_ext.is_empty() {
        "audio".to_string()
    } else {
        hint_ext.to_ascii_uppercase()
    };
    let mss = MediaSourceStream::new(
        Box::new(Cursor::new(data)),
        MediaSourceStreamOptions::default(),
    );
    let mut hint = Hint::new();
    if !hint_ext.is_empty() {
        hint.with_extension(hint_ext);
    }
    let mut format = symphonia_default::get_probe()
        .probe(
            &hint,
            mss,
            FormatOptions::default(),
            MetadataOptions::default(),
        )
        .map_err(|error| format!("invalid {label} audio: {error}"))?;
    let track = format
        .default_track(TrackType::Audio)
        .ok_or_else(|| format!("{label} audio has no audio track"))?;
    let track_id = track.id;
    let codec_params = track
        .codec_params
        .as_ref()
        .and_then(|params| params.audio())
        .cloned()
        .ok_or_else(|| format!("{label} audio track is missing codec parameters"))?;
    let mut decoder = codec_registry()
        .make_audio_decoder(&codec_params, &AudioDecoderOptions::default())
        .map_err(|error| format!("unsupported {label} audio codec: {error}"))?;

    let mut mono: Vec<f32> = Vec::new();
    let mut sample_rate = 0u32;
    let mut last_error: Option<String> = None;
    loop {
        let packet = match format.next_packet() {
            Ok(Some(packet)) => packet,
            Ok(None) | Err(SymphoniaError::ResetRequired) => break,
            Err(SymphoniaError::IoError(error))
                if error.kind() == std::io::ErrorKind::UnexpectedEof =>
            {
                break;
            }
            Err(error) => return Err(format!("{label} audio decode failed: {error}")),
        };
        if packet.track_id != track_id {
            continue;
        }
        match decoder.decode(&packet) {
            Ok(buffer) => {
                let spec = buffer.spec();
                let rate = spec.rate();
                let channels = spec.channels().count();
                if rate == 0 || channels == 0 {
                    return Err(format!("{label} audio has invalid stream parameters"));
                }
                if rate > AUDIO_MAX_SAMPLE_RATE {
                    return Err(format!(
                        "{label} audio sample rate {rate} exceeds cap {AUDIO_MAX_SAMPLE_RATE}"
                    ));
                }
                if channels > AUDIO_MAX_CHANNELS {
                    return Err(format!(
                        "{label} audio channel count {channels} exceeds cap {AUDIO_MAX_CHANNELS}"
                    ));
                }
                if sample_rate == 0 {
                    sample_rate = rate;
                } else if sample_rate != rate {
                    return Err(format!("{label} audio sample rate changed mid-stream"));
                }
                let sample_count = buffer.samples_interleaved();
                if sample_count > AUDIO_MAX_PACKET_SAMPLES {
                    return Err(format!(
                        "{label} audio packet has {sample_count} samples (cap {AUDIO_MAX_PACKET_SAMPLES})"
                    ));
                }
                let mut interleaved = vec![0f32; sample_count];
                buffer.copy_to_slice_interleaved(&mut interleaved);
                for frame in interleaved.chunks_exact(channels) {
                    let sum: f32 = frame.iter().copied().sum();
                    mono.push(sum / channels as f32);
                }
                let cap = max_source_samples(sample_rate);
                if mono.len() >= cap {
                    mono.truncate(cap);
                    break;
                }
            }
            Err(SymphoniaError::DecodeError(message)) => {
                last_error = Some(message.to_string());
            }
            Err(SymphoniaError::IoError(error)) => {
                last_error = Some(error.to_string());
            }
            Err(error) => return Err(format!("{label} audio decode failed: {error}")),
        }
    }
    if mono.is_empty() || sample_rate == 0 {
        let detail = last_error.unwrap_or_else(|| "no decodable audio frames".to_string());
        return Err(format!("{label} audio decode failed: {detail}"));
    }
    Ok(DecodedAudio {
        samples: mono,
        sample_rate,
    })
}

fn resample_linear(input: &[f32], from_rate: u32, to_rate: u32, max_out: usize) -> Vec<f32> {
    if from_rate == to_rate {
        let len = input.len().min(max_out);
        return input[..len].to_vec();
    }
    let out_len = ((input.len() as u64).saturating_mul(u64::from(to_rate)) / u64::from(from_rate))
        .min(max_out as u64) as usize;
    let mut output = Vec::with_capacity(out_len);
    let step = f64::from(from_rate) / f64::from(to_rate);
    for index in 0..out_len {
        let position = index as f64 * step;
        let floor = position.floor() as usize;
        let fraction = position - floor as f64;
        let left_sample = input.get(floor).copied().unwrap_or(0.0);
        let right_sample = input.get(floor + 1).copied().unwrap_or(left_sample);
        let left = f64::from(left_sample);
        let right = f64::from(right_sample);
        output.push((left * (1.0 - fraction) + right * fraction) as f32);
    }
    output
}

fn hann_window(len: usize) -> Vec<f32> {
    if len <= 1 {
        return vec![1.0; len];
    }
    let denominator = (len - 1) as f32;
    (0..len)
        .map(|index| {
            let x = std::f32::consts::TAU * index as f32 / denominator;
            0.5 - 0.5 * x.cos()
        })
        .collect()
}

fn accumulate_power(
    frame: &[f32],
    window: &[f32],
    fft: &dyn rustfft::Fft<f32>,
    buffer: &mut [Complex32],
    power: &mut [f64],
) {
    buffer.fill(Complex32::new(0.0, 0.0));
    if frame.len() == window.len() {
        for ((slot, &sample), &weight) in buffer.iter_mut().zip(frame).zip(window) {
            slot.re = sample * weight;
        }
    } else {
        let short_window = hann_window(frame.len());
        for ((slot, &sample), &weight) in buffer.iter_mut().zip(frame).zip(&short_window) {
            slot.re = sample * weight;
        }
    }
    fft.process(buffer);
    for (bin, slot) in buffer.iter().take(power.len()).enumerate() {
        let re = f64::from(slot.re);
        let im = f64::from(slot.im);
        power[bin] += re * re + im * im;
    }
}

fn gray_code_4(value: u8) -> u8 {
    let value = value & 0x0f;
    (value ^ (value >> 1)) & 0x0f
}

#[allow(clippy::too_many_lines)]
fn spectral_fingerprint(samples: &[f32], sample_rate: u32) -> Result<(u64, u64), String> {
    if sample_rate == 0 {
        return Err("audio has zero sample rate".to_string());
    }
    let max_samples = (sample_rate as usize).saturating_mul(AUDIO_MAX_ANALYSIS_SECONDS as usize);
    let usable = samples.len().min(max_samples);
    if usable < AUDIO_MIN_SAMPLES {
        return Err(format!(
            "audio too short for fingerprint: {usable} samples (minimum {AUDIO_MIN_SAMPLES})"
        ));
    }
    let samples = &samples[..usable];

    let mut planner = FftPlanner::<f32>::new();
    let fft = planner.plan_fft_forward(AUDIO_FFT_SIZE);
    let window = hann_window(AUDIO_FFT_SIZE);
    let mut buffer = vec![Complex32::new(0.0, 0.0); AUDIO_FFT_SIZE];
    let half = AUDIO_FFT_SIZE / 2;
    let mut power = vec![0f64; half + 1];
    let min_bin = ((AUDIO_MIN_HZ * AUDIO_FFT_SIZE as f64) / f64::from(sample_rate)).ceil() as usize;
    let max_bin = (((AUDIO_MAX_HZ * AUDIO_FFT_SIZE as f64) / f64::from(sample_rate)).floor()
        as usize)
        .min(half);

    let mut pitch = [0f64; AUDIO_SEGMENTS];
    let mut has_pitch = [false; AUDIO_SEGMENTS];
    let mut rms = [0f64; AUDIO_SEGMENTS];

    for segment in 0..AUDIO_SEGMENTS {
        let start = segment * usable / AUDIO_SEGMENTS;
        let end = ((segment + 1) * usable / AUDIO_SEGMENTS)
            .max(start + 1)
            .min(usable);
        let segment_len = end - start;
        let mut sum_sq = 0f64;
        for &sample in &samples[start..end] {
            let value = f64::from(sample);
            sum_sq += value * value;
        }
        rms[segment] = (sum_sq / segment_len as f64).sqrt();

        power.fill(0.0);
        let mut frames = 0usize;
        if segment_len < AUDIO_FFT_SIZE {
            accumulate_power(
                &samples[start..end],
                &window,
                fft.as_ref(),
                &mut buffer,
                &mut power,
            );
            frames += 1;
        } else {
            let mut position = start;
            while position + AUDIO_FFT_SIZE <= end {
                accumulate_power(
                    &samples[position..position + AUDIO_FFT_SIZE],
                    &window,
                    fft.as_ref(),
                    &mut buffer,
                    &mut power,
                );
                frames += 1;
                position += AUDIO_HOP_SIZE;
            }
        }
        if frames == 0 {
            continue;
        }
        for value in &mut power {
            *value /= frames as f64;
        }
        if min_bin > max_bin {
            continue;
        }
        let mut peak_bin = min_bin;
        let mut peak_power = 0f64;
        for (bin, &value) in power.iter().enumerate().take(max_bin + 1).skip(min_bin) {
            if value > peak_power {
                peak_power = value;
                peak_bin = bin;
            }
        }
        if peak_power <= 0.0 {
            continue;
        }
        let mut offset = 0f64;
        if peak_bin > min_bin && peak_bin < max_bin {
            let left = power[peak_bin - 1].max(f64::MIN_POSITIVE).ln();
            let center = power[peak_bin].max(f64::MIN_POSITIVE).ln();
            let right = power[peak_bin + 1].max(f64::MIN_POSITIVE).ln();
            let denominator = left - 2.0 * center + right;
            if denominator.abs() > 1e-12 {
                offset = (0.5 * (left - right) / denominator).clamp(-0.5, 0.5);
                if !offset.is_finite() {
                    offset = 0.0;
                }
            }
        }
        let frequency = (peak_bin as f64 + offset) * f64::from(sample_rate) / AUDIO_FFT_SIZE as f64;
        if frequency > 0.0 {
            pitch[segment] = 69.0 + 12.0 * (frequency / 440.0).log2();
            has_pitch[segment] = true;
        }
    }

    let max_rms = rms.iter().copied().fold(0.0f64, f64::max);
    if max_rms <= 0.0 || !max_rms.is_finite() {
        return Err("audio is silent".to_string());
    }
    let Some(&base_pitch) = pitch
        .iter()
        .zip(has_pitch.iter())
        .find_map(|(value, &present)| if present { Some(value) } else { None })
    else {
        return Err("audio has no spectral peak to fingerprint".to_string());
    };

    let mut ahash = 0u64;
    let mut dhash = 0u64;
    let mut previous_pitch: Option<f64> = None;
    for segment in 0..AUDIO_SEGMENTS {
        let pitch_code = if has_pitch[segment] {
            let delta = pitch[segment] - base_pitch;
            let bucket = (delta / 2.0).round().clamp(-8.0, 7.0) as i32 + 8;
            gray_code_4(bucket as u8)
        } else {
            gray_code_4(8)
        };
        ahash |= u64::from(pitch_code) << (segment * 4);

        let ratio = (rms[segment] / max_rms).clamp(0.0, 1.0);
        let level = ((ratio.sqrt() * 4.0).floor() as u8).min(3);
        let level_gray = level ^ (level >> 1);
        dhash |= u64::from(level_gray) << (segment * 2);

        let direction: u64 = if let (true, Some(previous)) = (has_pitch[segment], previous_pitch) {
            let diff = pitch[segment] - previous;
            if diff > 0.75 {
                0b01
            } else if diff < -0.75 {
                0b10
            } else {
                0b00
            }
        } else {
            0b00
        };
        dhash |= direction << (32 + segment * 2);
        if has_pitch[segment] {
            previous_pitch = Some(pitch[segment]);
        }
    }
    Ok((ahash, dhash))
}

/// Fingerprint audio bytes. `extension` is a hint for the decoder (the
/// magic sniffed format takes precedence in the caller).
pub(crate) fn audio_fingerprint(data: &[u8], extension: &str) -> Result<PerceptualHash, String> {
    if data.len() as u64 > AUDIO_MAX_FILE_BYTES {
        return Err(format!(
            "audio is {} bytes (decode cap {AUDIO_MAX_FILE_BYTES})",
            data.len()
        ));
    }
    let hint = normalize_hint(extension);
    let decoded = decode_audio(data, hint)?;
    let max_out = (AUDIO_TARGET_RATE as usize).saturating_mul(AUDIO_MAX_ANALYSIS_SECONDS as usize);
    let mono = resample_linear(
        &decoded.samples,
        decoded.sample_rate,
        AUDIO_TARGET_RATE,
        max_out,
    );
    let (ahash, dhash) = spectral_fingerprint(&mono, AUDIO_TARGET_RATE)?;
    Ok(PerceptualHash {
        ahash,
        dhash,
        width: 0,
        height: 0,
        kind: PerceptualKind::Audio,
        mean_luma: None,
    })
}
