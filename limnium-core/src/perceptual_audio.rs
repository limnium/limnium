//! Pure-Rust audio perceptual fingerprints for duplicate detection (#111).
//!
//! Decoding goes through `symphonia` (WAV/PCM, MP3, FLAC, Ogg Vorbis,
//! Ogg Opus, Matroska/WebM, MP4/M4A AAC/ALAC, AIFF/AIFC PCM, CAF, and
//! ADPCM; MPL-2.0, pure Rust) with `symphonia-opus` for Opus and
//! `rustfft` (MIT/Apache-2.0, pure Rust) for the spectral analysis.
//! AIFF-C `ima4` (`QuickTime` IMA ADPCM) and `MAC3`/`MAC6` (MACE 3:1 /
//! 6:1 ADPCM) are preprocessed here in pure Rust into mono PCM before the
//! shared resample/FFT pipeline (`ima4`: 34-byte packets per channel of
//! 64 samples, big-endian; MACE: 2-byte `MAC3` / 1-byte `MAC6` blocks per
//! channel of 6 samples, big-endian).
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

/// Bytes in one `QuickTime` IMA ADPCM (`ima4`) packet for one channel.
const AIFF_IMA4_PACKET_BYTES: usize = 34;
/// Samples decoded from one `QuickTime` IMA ADPCM packet.
const AIFF_IMA4_PACKET_FRAMES: usize = 64;

/// IMA ADPCM step-index adjustment per nibble (`QuickTime` / WAV IMA).
const IMA_INDEX_TABLE: [i32; 16] = [-1, -1, -1, -1, 2, 4, 6, 8, -1, -1, -1, -1, 2, 4, 6, 8];
/// IMA ADPCM step sizes indexed by step index (0..=88).
const IMA_STEP_TABLE: [i32; 89] = [
    7, 8, 9, 10, 11, 12, 13, 14, 16, 17, 19, 21, 23, 25, 28, 31, 34, 37, 41, 45, 50, 55, 60, 66,
    73, 80, 88, 97, 107, 118, 130, 143, 157, 173, 190, 209, 230, 253, 279, 307, 337, 371, 408, 449,
    494, 544, 598, 658, 724, 796, 876, 963, 1060, 1166, 1282, 1411, 1552, 1707, 1878, 2066, 2272,
    2499, 2749, 3024, 3327, 3660, 4026, 4428, 4871, 5358, 5894, 6484, 7132, 7845, 8630, 9493,
    10442, 11487, 12635, 13899, 15289, 16818, 18500, 20350, 22385, 24623, 27086, 29794, 32767,
];

struct AiffCommon {
    channels: usize,
    num_sample_frames: u32,
    sample_rate: u32,
    compression: [u8; 4],
}

/// Decode an 80-bit IEEE 754 extended-precision sample rate (AIFF `COMM`).
fn parse_extended80(bytes: &[u8]) -> Option<f64> {
    if bytes.len() < 10 {
        return None;
    }
    let sign = if bytes[0] & 0x80 != 0 { -1.0 } else { 1.0 };
    let exponent = (u32::from(bytes[0] & 0x7f) << 8) | u32::from(bytes[1]);
    let mut mantissa = 0u64;
    for &byte in &bytes[2..10] {
        mantissa = (mantissa << 8) | u64::from(byte);
    }
    if exponent == 0 && mantissa == 0 {
        return Some(0.0);
    }
    if exponent == 0x7fff {
        return None;
    }
    let value = (mantissa as f64) * 2f64.powi(exponent as i32 - 16_383 - 63);
    Some(sign * value)
}

fn parse_aiff_common(payload: &[u8]) -> Result<AiffCommon, String> {
    if payload.len() < 22 {
        return Err("invalid AIFF/AIFC audio: truncated COMM chunk".to_string());
    }
    let channels = usize::from(u16::from_be_bytes([payload[0], payload[1]]));
    if channels == 0 || channels > AUDIO_MAX_CHANNELS {
        return Err(format!(
            "invalid AIFF/AIFC audio: unsupported channel count {channels}"
        ));
    }
    let num_sample_frames = u32::from_be_bytes([payload[2], payload[3], payload[4], payload[5]]);
    let rate = parse_extended80(&payload[8..18])
        .ok_or_else(|| "invalid AIFF/AIFC audio: invalid sample rate".to_string())?;
    if !rate.is_finite() || rate <= 0.0 {
        return Err("invalid AIFF/AIFC audio: invalid sample rate".to_string());
    }
    let rounded = rate.round();
    if rounded > f64::from(AUDIO_MAX_SAMPLE_RATE) {
        return Err(format!(
            "AIFF/AIFC audio sample rate {rounded} exceeds cap {AUDIO_MAX_SAMPLE_RATE}"
        ));
    }
    let sample_rate = rounded as u32;
    Ok(AiffCommon {
        channels,
        num_sample_frames,
        sample_rate,
        compression: [payload[18], payload[19], payload[20], payload[21]],
    })
}

fn decode_aiff_ima4_packet(packet: &[u8], out: &mut [f32; AIFF_IMA4_PACKET_FRAMES]) -> bool {
    if packet.len() < AIFF_IMA4_PACKET_BYTES {
        return false;
    }
    let header = u16::from_be_bytes([packet[0], packet[1]]);
    let mut predictor = i32::from((header & 0xFF80) as i16);
    let mut step_index = usize::from(header & 0x7F).min(88);
    let mut position = 0usize;
    for &byte in &packet[2..AIFF_IMA4_PACKET_BYTES] {
        for nibble in [byte & 0x0f, byte >> 4] {
            let step = IMA_STEP_TABLE[step_index];
            let sign = (nibble & 0x08) != 0;
            let delta = i32::from(nibble & 0x07);
            let diff = ((2 * delta + 1) * step) >> 3;
            let next = if sign {
                predictor - diff
            } else {
                predictor + diff
            };
            predictor = next.clamp(i32::from(i16::MIN), i32::from(i16::MAX));
            let index = step_index as i32 + IMA_INDEX_TABLE[usize::from(nibble)];
            step_index = index.clamp(0, 88) as usize;
            out[position] = predictor as f32 / 32768.0;
            position += 1;
        }
    }
    true
}

/// Parsed AIFF-C chunks shared by the compressed-format preprocessors.
struct AiffcChunks<'a> {
    common: AiffCommon,
    sound: Option<&'a [u8]>,
}

fn parse_aiffc_chunks(data: &[u8]) -> Result<Option<AiffcChunks<'_>>, String> {
    if data.len() < 12 || &data[..4] != b"FORM" || &data[8..12] != b"AIFC" {
        return Ok(None);
    }
    let form_len = u32::from_be_bytes([data[4], data[5], data[6], data[7]]) as usize;
    let end = 8usize
        .checked_add(form_len)
        .ok_or_else(|| "invalid AIFF/AIFC audio: FORM size overflow".to_string())?;
    if end > data.len() {
        return Err("invalid AIFF/AIFC audio: truncated FORM chunk".to_string());
    }
    let mut pos = 12usize;
    let mut common: Option<AiffCommon> = None;
    let mut sound: Option<&[u8]> = None;
    while pos + 8 <= end {
        let kind = &data[pos..pos + 4];
        let size = u32::from_be_bytes([data[pos + 4], data[pos + 5], data[pos + 6], data[pos + 7]])
            as usize;
        pos += 8;
        if size > end - pos {
            return Err("invalid AIFF/AIFC audio: truncated chunk".to_string());
        }
        let payload = &data[pos..pos + size];
        if kind == b"COMM" {
            if common.is_some() {
                return Err("invalid AIFF/AIFC audio: multiple COMM chunks".to_string());
            }
            common = Some(parse_aiff_common(payload)?);
        } else if kind == b"SSND" && sound.is_none() {
            sound = Some(payload);
        }
        pos += size;
        if size % 2 == 1 && pos < end {
            pos += 1;
        }
    }
    let Some(common) = common else {
        return Err("invalid AIFF/AIFC audio: missing COMM chunk".to_string());
    };
    Ok(Some(AiffcChunks { common, sound }))
}

/// Return the audio bytes after the SSND offset field. `blockSize` is
/// alignment metadata only (MACE/IMA packets are contiguous), so decoding
/// order is unaffected.
fn aiffc_sound_data(sound: &[u8]) -> Result<&[u8], String> {
    if sound.len() < 8 {
        return Err("invalid AIFF/AIFC audio: truncated SSND chunk".to_string());
    }
    let offset = u32::from_be_bytes([sound[0], sound[1], sound[2], sound[3]]) as usize;
    let _block_size = u32::from_be_bytes([sound[4], sound[5], sound[6], sound[7]]);
    let data_start = 8usize
        .checked_add(offset)
        .ok_or_else(|| "invalid AIFF/AIFC audio: SSND offset overflow".to_string())?;
    sound
        .get(data_start..)
        .ok_or_else(|| "invalid AIFF/AIFC audio: SSND offset outside chunk".to_string())
}

/// Preprocess AIFF-C `ima4` (`QuickTime` IMA ADPCM) and MACE 3:1/6:1
/// (`MAC3`/`MAC6`) audio into mono PCM.
///
/// `symphonia-format-riff`'s AIFF demuxer has no compressed packet info
/// and rejects these compression types, so AIFF-C form files with the
/// `ima4`, `MAC3`, or `MAC6` compression type are decoded here. Other
/// AIFF/AIFC payloads (PCM, `sowt`, `twos`, `fl32`, `fl64`, `ulaw`,
/// `alaw`, ...) return `Ok(None)` and continue through the symphonia path;
/// other unsupported compression types likewise fall through to
/// symphonia's clean error.
fn decode_aiff_compressed(data: &[u8]) -> Result<Option<DecodedAudio>, String> {
    let Some(chunks) = parse_aiffc_chunks(data)? else {
        return Ok(None);
    };
    let compression = &chunks.common.compression[..];
    let is_ima4 = compression.eq_ignore_ascii_case(b"ima4");
    let is_mace3 = compression.eq_ignore_ascii_case(b"mac3");
    let is_mace6 = compression.eq_ignore_ascii_case(b"mac6");
    if !is_ima4 && !is_mace3 && !is_mace6 {
        return Ok(None);
    }
    let sound = chunks
        .sound
        .ok_or_else(|| "invalid AIFF/AIFC audio: missing SSND chunk".to_string())?;
    let audio = aiffc_sound_data(sound)?;
    if is_ima4 {
        decode_aiff_ima4_payload(&chunks.common, audio).map(Some)
    } else {
        decode_aiff_mace_payload(&chunks.common, audio, is_mace3).map(Some)
    }
}

/// Decode AIFF-C `ima4` (`QuickTime` IMA ADPCM) packet audio into mono PCM.
#[allow(clippy::too_many_lines)]
fn decode_aiff_ima4_payload(common: &AiffCommon, audio: &[u8]) -> Result<DecodedAudio, String> {
    let packet_bytes = AIFF_IMA4_PACKET_BYTES
        .checked_mul(common.channels)
        .ok_or_else(|| "invalid AIFF/AIFC audio: IMA4 packet size overflow".to_string())?;
    let available_packets = audio.len() / packet_bytes;
    let declared_packets = common.num_sample_frames as usize;
    // FFmpeg and CoreAudio write the 64-sample packet count into
    // `numSampleFrames` for AIFF-C `ima4`; also accept an encoder that writes
    // the decoded sample-frame count (which resolves to the same packet count
    // only when it matches the available data exactly).
    let packets = if declared_packets == 0 {
        available_packets
    } else if declared_packets <= available_packets {
        declared_packets
    } else {
        let by_sample_frames = declared_packets.div_ceil(AIFF_IMA4_PACKET_FRAMES);
        if by_sample_frames == available_packets {
            by_sample_frames
        } else {
            return Err(format!(
                "invalid AIFF/AIFC audio: IMA4 data truncated: {available_packets} packets available, {declared_packets} declared"
            ));
        }
    };
    if packets == 0 {
        return Err("invalid AIFF/AIFC audio: IMA4 stream has no packets".to_string());
    }
    let cap = max_source_samples(common.sample_rate);
    let mut mono: Vec<f32> =
        Vec::with_capacity(packets.saturating_mul(AIFF_IMA4_PACKET_FRAMES).min(cap));
    let mut channel_buf = [0f32; AIFF_IMA4_PACKET_FRAMES];
    let mut frame_sum = [0f32; AIFF_IMA4_PACKET_FRAMES];
    let inv_channels = 1.0 / common.channels as f32;
    let mut cursor = 0usize;
    'packets: for _ in 0..packets {
        if mono.len() >= cap {
            break;
        }
        frame_sum.fill(0.0);
        for channel in 0..common.channels {
            let start = cursor + channel * AIFF_IMA4_PACKET_BYTES;
            let packet = audio
                .get(start..start + AIFF_IMA4_PACKET_BYTES)
                .ok_or_else(|| "invalid AIFF/AIFC audio: truncated IMA4 packet".to_string())?;
            if !decode_aiff_ima4_packet(packet, &mut channel_buf) {
                return Err("invalid AIFF/AIFC audio: truncated IMA4 packet".to_string());
            }
            for (sum, &sample) in frame_sum.iter_mut().zip(&channel_buf) {
                *sum += sample;
            }
        }
        cursor += packet_bytes;
        for &sample in &frame_sum {
            if mono.len() >= cap {
                break 'packets;
            }
            mono.push(sample * inv_channels);
        }
    }
    if mono.is_empty() {
        return Err("invalid AIFF/AIFC audio: IMA4 stream has no samples".to_string());
    }
    Ok(DecodedAudio {
        samples: mono,
        sample_rate: common.sample_rate,
    })
}

// ---------------------------------------------------------------------------
// AIFF-C MACE 3:1 / 6:1 ADPCM (MAC3 / MAC6)
// ---------------------------------------------------------------------------

const MACE_BLOCK_FRAMES: usize = 6;

// MACE decode codebooks: signed quantization-level tables indexed by the
// adaptive `index` state, plus the index adjustment table (`MACE_TAB1` /
// `MACE_TAB3`). These are the standard Apple MACE 3:1 and 6:1 codebooks.

const MACE_TAB1: [i16; 8] = [-13, 8, 76, 222, 222, 76, 8, -13];
const MACE_TAB3: [i16; 4] = [-18, 140, 140, -18];
const MACE_TAB2: [i16; 512] = [
    37, 116, 206, 330, 39, 121, 216, 346, 41, 127, 225, 361, 42, 132, 235, 377, 44, 137, 245, 392,
    46, 144, 256, 410, 48, 150, 267, 428, 51, 157, 280, 449, 53, 165, 293, 470, 55, 172, 306, 490,
    58, 179, 319, 511, 60, 187, 333, 534, 63, 195, 348, 557, 66, 205, 364, 583, 69, 214, 380, 609,
    72, 223, 396, 635, 75, 233, 414, 663, 79, 244, 433, 694, 82, 254, 453, 725, 86, 265, 472, 756,
    90, 278, 495, 792, 94, 290, 516, 826, 98, 303, 538, 862, 102, 316, 562, 901, 107, 331, 588,
    942, 112, 345, 614, 983, 117, 361, 641, 1027, 122, 377, 670, 1074, 127, 394, 701, 1123, 133,
    411, 732, 1172, 139, 430, 764, 1224, 145, 449, 799, 1280, 152, 469, 835, 1337, 159, 490, 872,
    1397, 166, 512, 911, 1459, 173, 535, 951, 1523, 181, 558, 993, 1590, 189, 584, 1038, 1663, 197,
    610, 1085, 1738, 206, 637, 1133, 1815, 215, 665, 1183, 1895, 225, 695, 1237, 1980, 235, 726,
    1291, 2068, 246, 759, 1349, 2161, 257, 792, 1409, 2257, 268, 828, 1472, 2357, 280, 865, 1538,
    2463, 293, 903, 1606, 2572, 306, 944, 1678, 2688, 319, 986, 1753, 2807, 334, 1030, 1832, 2933,
    349, 1076, 1914, 3065, 364, 1124, 1999, 3202, 380, 1174, 2088, 3344, 398, 1227, 2182, 3494,
    415, 1281, 2278, 3649, 434, 1339, 2380, 3811, 453, 1398, 2486, 3982, 473, 1461, 2598, 4160,
    495, 1526, 2714, 4346, 517, 1594, 2835, 4540, 540, 1665, 2961, 4741, 564, 1740, 3093, 4953,
    589, 1818, 3232, 5175, 615, 1898, 3375, 5405, 643, 1984, 3527, 5647, 671, 2072, 3683, 5898,
    701, 2164, 3848, 6161, 733, 2261, 4020, 6438, 766, 2362, 4199, 6724, 800, 2467, 4386, 7024,
    836, 2578, 4583, 7339, 873, 2692, 4786, 7664, 912, 2813, 5001, 8008, 952, 2938, 5223, 8364,
    995, 3070, 5457, 8739, 1039, 3207, 5701, 9129, 1086, 3350, 5956, 9537, 1134, 3499, 6220, 9960,
    1185, 3655, 6497, 10404, 1238, 3818, 6788, 10869, 1293, 3989, 7091, 11355, 1351, 4166, 7407,
    11861, 1411, 4352, 7738, 12390, 1474, 4547, 8084, 12946, 1540, 4750, 8444, 13522, 1609, 4962,
    8821, 14126, 1680, 5183, 9215, 14756, 1756, 5415, 9626, 15415, 1834, 5657, 10057, 16104, 1916,
    5909, 10505, 16822, 2001, 6173, 10975, 17574, 2091, 6448, 11463, 18356, 2184, 6736, 11974,
    19175, 2282, 7037, 12510, 20032, 2383, 7351, 13068, 20926, 2490, 7679, 13652, 21861, 2601,
    8021, 14260, 22834, 2717, 8380, 14897, 23854, 2838, 8753, 15561, 24918, 2965, 9144, 16256,
    26031, 3097, 9553, 16982, 27193, 3236, 9979, 17740, 28407, 3380, 10424, 18532, 29675, 3531,
    10890, 19359, 31000, 3688, 11375, 20222, 32382, 3853, 11883, 21125, 32767, 4025, 12414, 22069,
    32767, 4205, 12967, 23053, 32767, 4392, 13546, 24082, 32767, 4589, 14151, 25157, 32767, 4793,
    14783, 26280, 32767, 5007, 15442, 27452, 32767, 5231, 16132, 28678, 32767, 5464, 16851, 29957,
    32767, 5708, 17603, 31294, 32767, 5963, 18389, 32691, 32767, 6229, 19210, 32767, 32767, 6507,
    20067, 32767, 32767, 6797, 20963, 32767, 32767, 7101, 21899, 32767, 32767, 7418, 22876, 32767,
    32767, 7749, 23897, 32767, 32767, 8095, 24964, 32767, 32767, 8456, 26078, 32767, 32767, 8833,
    27242, 32767, 32767, 9228, 28457, 32767, 32767, 9639, 29727, 32767, 32767,
];
const MACE_TAB4: [i16; 256] = [
    64, 216, 67, 226, 70, 236, 74, 246, 77, 257, 80, 268, 84, 280, 88, 294, 92, 307, 96, 321, 100,
    334, 104, 350, 109, 365, 114, 382, 119, 399, 124, 416, 130, 434, 136, 454, 142, 475, 148, 495,
    155, 519, 162, 541, 169, 564, 176, 590, 185, 617, 193, 644, 201, 673, 210, 703, 220, 735, 230,
    767, 240, 801, 251, 838, 262, 876, 274, 914, 286, 955, 299, 997, 312, 1041, 326, 1089, 341,
    1138, 356, 1188, 372, 1241, 388, 1297, 406, 1354, 424, 1415, 443, 1478, 462, 1544, 483, 1613,
    505, 1684, 527, 1760, 551, 1838, 576, 1921, 601, 2007, 628, 2097, 656, 2190, 686, 2288, 716,
    2389, 748, 2496, 781, 2607, 816, 2724, 853, 2846, 891, 2973, 930, 3104, 972, 3243, 1016, 3389,
    1061, 3539, 1108, 3698, 1158, 3862, 1209, 4035, 1264, 4216, 1320, 4403, 1379, 4599, 1441, 4806,
    1505, 5019, 1572, 5244, 1642, 5477, 1715, 5722, 1792, 5978, 1872, 6245, 1955, 6522, 2043, 6813,
    2134, 7118, 2229, 7436, 2329, 7767, 2432, 8114, 2541, 8477, 2655, 8854, 2773, 9250, 2897, 9663,
    3026, 10094, 3162, 10546, 3303, 11016, 3450, 11508, 3604, 12020, 3765, 12556, 3933, 13118,
    4108, 13703, 4292, 14315, 4483, 14953, 4683, 15621, 4892, 16318, 5111, 17046, 5339, 17807,
    5577, 18602, 5826, 19433, 6086, 20300, 6358, 21205, 6642, 22152, 6938, 23141, 7248, 24173,
    7571, 25252, 7909, 26380, 8262, 27557, 8631, 28786, 9016, 30072, 9419, 31413, 9839, 32767,
    10278, 32767, 10737, 32767, 11216, 32767, 11717, 32767, 12240, 32767, 12786, 32767, 13356,
    32767, 13953, 32767, 14576, 32767, 15226, 32767, 15906, 32767, 16615, 32767,
];

#[derive(Clone, Copy, Debug, Default)]
struct MaceState {
    index: i16,
    factor: i16,
    prev2: i16,
    previous: i16,
    level: i16,
}

/// MACE's decoder clips below `-32768` to `-32767` (not `-32768`), matching
/// the Apple decoder's output range.
fn mace_broken_clip_int16(value: i32) -> i16 {
    if value > 32767 {
        32767
    } else if value < -32768 {
        -32767
    } else {
        value as i16
    }
}

/// Replicate the high byte of the low 16 bits into both bytes of an
/// `i16` (MACE emits 8-bit samples expanded with least-significant-bit
/// replication).
fn mace_qt_8s_2_16s(value: i32) -> i16 {
    let high = ((value >> 8) & 0xff) as u8;
    i16::from_le_bytes([high, high])
}

/// One MACE codebook lookup plus adaptive index update.
fn mace_read_table(state: &mut MaceState, val: u8, tab_idx: usize) -> i16 {
    let (tab1, tab2, stride): (&[i16], &[i16], usize) = match tab_idx {
        1 => (&MACE_TAB3[..], &MACE_TAB4[..], 2),
        _ => (&MACE_TAB1[..], &MACE_TAB2[..], 4),
    };
    let row = usize::from((state.index as u16 & 0x7f0) >> 4);
    let value = usize::from(val);
    let current = if value < stride {
        tab2[row * stride + value]
    } else {
        (-1i32 - i32::from(tab2[row * stride + 2 * stride - value - 1])) as i16
    };
    let updated = i32::from(state.index) + i32::from(tab1[value]) - (i32::from(state.index) >> 5);
    let wrapped = updated as i16;
    state.index = if wrapped < 0 { 0 } else { wrapped };
    current
}

fn mace_chomp3(state: &mut MaceState, val: u8, tab_idx: usize) -> i16 {
    let current = mace_read_table(state, val, tab_idx);
    let current = mace_broken_clip_int16(i32::from(current) + i32::from(state.level));
    state.level = (i32::from(current) - (i32::from(current) >> 3)) as i16;
    mace_qt_8s_2_16s(i32::from(current))
}

fn mace_chomp6(state: &mut MaceState, val: u8, tab_idx: usize) -> [i16; 2] {
    let current = mace_read_table(state, val, tab_idx);
    if (i32::from(state.previous) ^ i32::from(current)) >= 0 {
        state.factor = (i32::from(state.factor) + 506).min(32767) as i16;
    } else if i32::from(state.factor) - 314 < -32768 {
        state.factor = -32767;
    } else {
        state.factor = (i32::from(state.factor) - 314) as i16;
    }
    let current = mace_broken_clip_int16(i32::from(current) + i32::from(state.level));
    state.level = ((i32::from(current) * i32::from(state.factor)) >> 15) as i16;
    let older = (i32::from(state.previous) >> 1)
        + ((3 * i32::from(state.prev2)) >> 3)
        + (i32::from(current) >> 3);
    let newer = (i32::from(state.previous) >> 1)
        + (i32::from(state.prev2) >> 3)
        + ((3 * i32::from(current)) >> 3);
    let output = [mace_qt_8s_2_16s(older), mace_qt_8s_2_16s(newer)];
    state.prev2 = state.previous;
    state.previous = current;
    output
}

/// Decode AIFF-C MACE 3:1 (`MAC3`, 2-byte blocks per channel) or 6:1
/// (`MAC6`, 1-byte blocks per channel) packet audio into mono PCM.
/// Each block decodes to six 16-bit samples per channel; channels are
/// interleaved per block and averaged to mono.
#[allow(clippy::too_many_lines)]
fn decode_aiff_mace_payload(
    common: &AiffCommon,
    audio: &[u8],
    mace3: bool,
) -> Result<DecodedAudio, String> {
    let packet_bytes = if mace3 { 2usize } else { 1usize };
    let frame_bytes = packet_bytes
        .checked_mul(common.channels)
        .ok_or_else(|| "invalid AIFF/AIFC audio: MACE packet size overflow".to_string())?;
    let available_packets = audio.len() / frame_bytes;
    let declared = common.num_sample_frames as usize;
    // Apple/QuickTime write the MACE packet (block) count into
    // `numSampleFrames`; also accept an encoder that writes the decoded
    // sample-frame count when that resolves to the available packet count.
    let packets = if declared == 0 {
        available_packets
    } else if declared <= available_packets {
        declared
    } else {
        let by_sample_frames = declared.div_ceil(MACE_BLOCK_FRAMES);
        if by_sample_frames == available_packets {
            available_packets
        } else {
            return Err(format!(
                "invalid AIFF/AIFC audio: MACE data truncated: {available_packets} packets available, {declared} declared"
            ));
        }
    };
    if packets == 0 {
        return Err("invalid AIFF/AIFC audio: MACE stream has no packets".to_string());
    }
    let cap = max_source_samples(common.sample_rate);
    let mut mono: Vec<f32> = Vec::with_capacity(packets.saturating_mul(MACE_BLOCK_FRAMES).min(cap));
    let mut states = vec![MaceState::default(); common.channels];
    let mut frame_sum = [0i32; MACE_BLOCK_FRAMES];
    let inv_channels = 1.0 / common.channels as f32;
    let mut cursor = 0usize;
    'packets: for _ in 0..packets {
        if mono.len() >= cap {
            break;
        }
        frame_sum.fill(0);
        for (channel, state) in states.iter_mut().enumerate() {
            let start = cursor + channel * packet_bytes;
            let packet = audio
                .get(start..start + packet_bytes)
                .ok_or_else(|| "invalid AIFF/AIFC audio: truncated MACE packet".to_string())?;
            if mace3 {
                for byte_index in 0..2 {
                    let byte = packet[byte_index];
                    let values = [byte & 7, (byte >> 3) & 3, byte >> 5];
                    for (value_index, &value) in values.iter().enumerate() {
                        let sample = mace_chomp3(state, value, value_index);
                        frame_sum[byte_index * 3 + value_index] += i32::from(sample);
                    }
                }
            } else {
                let byte = packet[0];
                let values = [byte >> 5, (byte >> 3) & 3, byte & 7];
                for (value_index, &value) in values.iter().enumerate() {
                    let [first, second] = mace_chomp6(state, value, value_index);
                    frame_sum[value_index * 2] += i32::from(first);
                    frame_sum[value_index * 2 + 1] += i32::from(second);
                }
            }
        }
        cursor += frame_bytes;
        for &sum in &frame_sum {
            if mono.len() >= cap {
                break 'packets;
            }
            mono.push(sum as f32 * inv_channels / 32768.0);
        }
    }
    if mono.is_empty() {
        return Err("invalid AIFF/AIFC audio: MACE stream has no samples".to_string());
    }
    Ok(DecodedAudio {
        samples: mono,
        sample_rate: common.sample_rate,
    })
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
/// video input. Returns `None` when the payload does not start with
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

#[derive(Debug)]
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
    let decoded = match decode_aiff_compressed(data)? {
        Some(decoded) => decoded,
        None => decode_audio(data, hint)?,
    };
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

#[cfg(test)]
mod tests {
    use super::*;

    fn extended80(value: u32) -> [u8; 10] {
        let value = f64::from(value);
        let mut bytes = [0u8; 10];
        if value == 0.0 {
            return bytes;
        }
        let exponent = value.log2().floor() as i32;
        let mantissa = value / 2f64.powi(exponent);
        let significand = (mantissa * 2f64.powi(63)) as u64;
        let biased = (exponent + 16_383) as u16;
        bytes[0] = (biased >> 8) as u8;
        bytes[1] = (biased & 0xff) as u8;
        bytes[2..].copy_from_slice(&significand.to_be_bytes());
        bytes
    }

    #[allow(clippy::trivially_copy_pass_by_ref)]
    fn aiff_chunk(kind: &[u8; 4], payload: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(8 + payload.len() + 1);
        out.extend_from_slice(kind);
        out.extend_from_slice(&(payload.len() as u32).to_be_bytes());
        out.extend_from_slice(payload);
        if payload.len() % 2 == 1 {
            out.push(0);
        }
        out
    }

    #[allow(clippy::trivially_copy_pass_by_ref)]
    fn build_aifc(
        rate: u32,
        channels: u16,
        num_frames: u32,
        compression: &[u8; 4],
        audio: &[u8],
    ) -> Vec<u8> {
        let mut comm = Vec::with_capacity(24);
        comm.extend_from_slice(&channels.to_be_bytes());
        comm.extend_from_slice(&num_frames.to_be_bytes());
        comm.extend_from_slice(&16u16.to_be_bytes());
        comm.extend_from_slice(&extended80(rate));
        comm.extend_from_slice(compression);
        comm.extend_from_slice(&[0, 0]);
        let mut ssnd_payload = Vec::with_capacity(8 + audio.len());
        ssnd_payload.extend_from_slice(&0u32.to_be_bytes());
        ssnd_payload.extend_from_slice(&0u32.to_be_bytes());
        ssnd_payload.extend_from_slice(audio);
        let body = [
            b"AIFC".as_slice(),
            aiff_chunk(b"FVER", &0xa280_5140u32.to_be_bytes()).as_slice(),
            aiff_chunk(b"COMM", &comm).as_slice(),
            aiff_chunk(b"SSND", &ssnd_payload).as_slice(),
        ]
        .concat();
        let mut out = Vec::with_capacity(8 + body.len());
        out.extend_from_slice(b"FORM");
        out.extend_from_slice(&(body.len() as u32).to_be_bytes());
        out.extend_from_slice(&body);
        out
    }

    fn assert_samples(actual: &[f32], start: usize, expected: &[i16]) {
        for (offset, &sample) in expected.iter().enumerate() {
            let expected = f32::from(sample) / 32768.0;
            let got = actual[start + offset];
            assert!(
                (got - expected).abs() < 1e-6,
                "sample {} = {got}, expected {expected}",
                start + offset
            );
        }
    }

    #[test]
    fn decode_aiff_mace3_fixture_matches_reference_samples() {
        let fixture = include_bytes!("../tests/fixtures/perceptual/audio/melody-mace3.aifc");
        let decoded = decode_aiff_compressed(fixture)
            .expect("MACE3 decode")
            .expect("compressed AIFF-C");
        assert_eq!(decoded.sample_rate, 8000);
        assert_eq!(decoded.samples.len(), 14_082);
        assert_samples(
            &decoded.samples,
            0,
            &[
                0, 0, 257, 514, 771, 1028, 1285, 1799, 2056, 2056, 2056, 2056, 1799, 1285, 1028, 0,
            ],
        );
        assert_samples(
            &decoded.samples,
            100,
            &[20046, 18504, 16962, 13621, 11308, 7967, 4112, -1],
        );
        assert_samples(
            &decoded.samples,
            1000,
            &[
                -18762, -19790, -20304, -19276, -16192, -14907, -11823, -7454,
            ],
        );
        assert_samples(
            &decoded.samples,
            14_074,
            &[-1543, -1029, -772, -258, -1, 0, -1, 0],
        );
        let hash = audio_fingerprint(fixture, "aifc").expect("MACE3 fingerprint");
        assert_eq!(hash.kind, PerceptualKind::Audio);
    }

    #[test]
    fn decode_aiff_mace6_fixture_matches_reference_samples() {
        let fixture = include_bytes!("../tests/fixtures/perceptual/audio/melody-mace6.aifc");
        let decoded = decode_aiff_compressed(fixture)
            .expect("MACE6 decode")
            .expect("compressed AIFF-C");
        assert_eq!(decoded.sample_rate, 8000);
        assert_eq!(decoded.samples.len(), 14_082);
        assert_samples(
            &decoded.samples,
            0,
            &[
                0, 0, 0, 257, 257, 514, 771, 1028, 1285, 1542, 1799, 2313, 2313, 1285, 514, -1,
            ],
        );
        assert_samples(
            &decoded.samples,
            100,
            &[18247, 17990, 16705, 14649, 12079, 8738, 4369, -772],
        );
        assert_samples(
            &decoded.samples,
            1000,
            &[
                -18248, -20304, -20818, -20047, -18248, -15164, -11309, -6426,
            ],
        );
        assert_samples(
            &decoded.samples,
            14_074,
            &[-1286, -1543, -1286, -772, -1, 257, 257, -1],
        );
        let hash = audio_fingerprint(fixture, "aifc").expect("MACE6 fingerprint");
        assert_eq!(hash.kind, PerceptualKind::Audio);
    }

    fn fixture_audio(fixture: &[u8]) -> Vec<u8> {
        let chunks = parse_aiffc_chunks(fixture).expect("parse").expect("AIFC");
        aiffc_sound_data(chunks.sound.expect("SSND"))
            .expect("sound data")
            .to_vec()
    }

    #[test]
    fn decode_aiff_mace_stereo_and_frame_conventions() {
        let fixture = include_bytes!("../tests/fixtures/perceptual/audio/melody-mace3.aifc");
        let audio = fixture_audio(fixture);
        let mono = decode_aiff_compressed(fixture)
            .expect("mono decode")
            .expect("compressed");
        let packets = audio.len() / 2;
        let mut stereo_audio = Vec::with_capacity(audio.len() * 2);
        for packet in audio.as_chunks::<2>().0 {
            stereo_audio.extend_from_slice(packet);
            stereo_audio.extend_from_slice(packet);
        }
        let stereo = build_aifc(8000, 2, packets as u32, b"MAC3", &stereo_audio);
        let stereo_decoded = decode_aiff_compressed(&stereo)
            .expect("stereo decode")
            .expect("compressed");
        assert_eq!(stereo_decoded.samples.len(), mono.samples.len());
        for (index, (left, right)) in mono.samples.iter().zip(&stereo_decoded.samples).enumerate() {
            assert!(
                (left - right).abs() < 1e-6,
                "stereo sample {index}: {left} vs {right}"
            );
        }

        // Some encoders write the decoded sample-frame count instead of the
        // packet count into COMM `numSampleFrames`.
        let by_frames = build_aifc(
            8000,
            1,
            (packets * MACE_BLOCK_FRAMES) as u32,
            b"mac3",
            &audio,
        );
        let frame_decoded = decode_aiff_compressed(&by_frames)
            .expect("frame-count decode")
            .expect("compressed");
        assert_eq!(frame_decoded.samples.len(), mono.samples.len());
        assert_samples(&frame_decoded.samples, 0, &[0, 0, 257, 514, 771, 1028]);

        // A declared frame count beyond the available data is a clean error.
        let truncated = build_aifc(8000, 1, 99_999, b"MAC3", &audio);
        let error = decode_aiff_compressed(&truncated).expect_err("truncated MACE");
        assert!(
            error.contains("AIFF") && error.contains("MACE") && error.contains("truncated"),
            "{error}"
        );
    }
}
