//! Engine compression profile exposure and tier defaults (#273).
//!
//! The active tier keeps its `balanced` default; archive-tier (cold)
//! snapshots take the engine's ratio-tier `archive` profile
//! (`max-ratio` with bounded 4 MiB LMSK frames) unless an explicit
//! `--profile` overrides it. The ratio-tier image is verified through
//! the slab drop codecs — `balanced` emits ZSTD/LZ4, while `archive`
//! emits ratio-tier codecs (xz / text/XML transforms / metadata-xform).

use std::fs;
use std::path::PathBuf;

use limnifs_core::codec::{
    CODEC_LZ4, CODEC_METADATA_XFORM, CODEC_SHUFFLE_XZ, CODEC_TEXT_XFORM, CODEC_XML_XFORM, CODEC_XZ,
    CODEC_ZSTD,
};
use limnifs_core::slab_hints::STORAGE_CLASS_COLD;
use limnium_core::{SnapshotOptions, Vault};

fn workdir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("limnium-profiles-{}-{name}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("workdir");
    dir
}

/// A deterministic, highly compressible mixed text corpus big enough to
/// exercise the chunked tournament (several 128 KiB archive chunks).
fn seed_source(src: &std::path::Path) -> Vec<u8> {
    fs::create_dir_all(src).expect("src");
    let line = b"line 0123456789: the quick brown limnium fox jumps over the lazy lake\n";
    let mut text = Vec::with_capacity(2 * 1024 * 1024);
    while text.len() < 2 * 1024 * 1024 {
        text.extend_from_slice(line);
    }
    fs::write(src.join("book.txt"), &text).expect("write book.txt");
    let mut source = b"<?xml version=\"1.0\"?><root>".to_vec();
    let item = b"<item id=\"0123\"><name>limnium</name><lake>compression</lake></item>";
    while source.len() < 512 * 1024 {
        source.extend_from_slice(item);
    }
    source.extend_from_slice(b"</root>");
    fs::write(src.join("data.xml"), &source).expect("write data.xml");
    text
}

fn snapshot_codecs(
    src: &std::path::Path,
    vault_dir: &std::path::Path,
    opts: &SnapshotOptions,
) -> Vec<u8> {
    let mut vault = Vault::open(vault_dir).expect("open");
    vault.snapshot(src, "profile-test", opts).expect("snapshot");

    let mut codecs = Vec::new();
    for (_, path) in vault.slab_paths().expect("slab paths") {
        let bytes = fs::read(&path).expect("read slab");
        let view = limnifs_core::parse_slab(&bytes).expect("parse slab");
        for record in view.drop_records() {
            codecs.push(record.representation.codec);
        }
    }
    codecs.sort_unstable();
    codecs.dedup();
    codecs
}

fn ratio_tier_codec(codec: u8) -> bool {
    matches!(
        codec,
        CODEC_XZ | CODEC_TEXT_XFORM | CODEC_XML_XFORM | CODEC_SHUFFLE_XZ | CODEC_METADATA_XFORM
    )
}

#[test]
fn archive_tier_snapshot_produces_ratio_tier_image() {
    let work = workdir("archive");
    let vault_dir = work.join("vault");
    let src = work.join("src");
    seed_source(&src);
    let opts = SnapshotOptions {
        slab_storage_class: Some(STORAGE_CLASS_COLD),
        ..SnapshotOptions::default()
    };
    let codecs = snapshot_codecs(&src, &vault_dir, &opts);
    assert!(
        codecs.iter().any(|&codec| ratio_tier_codec(codec)),
        "archive-tier snapshot must use a ratio-tier codec, got {codecs:02x?}"
    );

    // Every slab is placed in the cold/archive storage class.
    let vault = Vault::open(&vault_dir).expect("reopen");
    for slab in vault.slab_ids() {
        assert_eq!(
            vault.slab_storage_class(&slab),
            Some(STORAGE_CLASS_COLD),
            "archive-tier snapshot slab must be cold"
        );
    }

    // The snapshot restores byte-exact.
    let restored = work.join("restored");
    let mut vault = vault;
    vault
        .restore(1, None, &restored, false)
        .expect("restore archive snapshot");
    assert_eq!(
        fs::read(restored.join("book.txt")).expect("restored book"),
        fs::read(src.join("book.txt")).expect("source book")
    );
}

#[test]
fn active_tier_default_stays_on_balanced() {
    let work = workdir("active");
    let vault_dir = work.join("vault");
    let src = work.join("src");
    seed_source(&src);
    let codecs = snapshot_codecs(&src, &vault_dir, &SnapshotOptions::default());
    assert!(
        codecs.iter().all(|&codec| !ratio_tier_codec(codec)),
        "active-tier default must stay on balanced (no ratio-tier codec), got {codecs:02x?}"
    );
    assert!(
        codecs
            .iter()
            .any(|&codec| codec == CODEC_ZSTD || codec == CODEC_LZ4),
        "balanced emits ZSTD/LZ4 codecs, got {codecs:02x?}"
    );
}

#[test]
fn explicit_profile_overrides_archive_tier_default() {
    let work = workdir("override");
    let vault_dir = work.join("vault");
    let src = work.join("src");
    seed_source(&src);
    let opts = SnapshotOptions {
        slab_storage_class: Some(STORAGE_CLASS_COLD),
        profile: Some("max-speed".to_string()),
        ..SnapshotOptions::default()
    };
    let codecs = snapshot_codecs(&src, &vault_dir, &opts);
    assert!(
        codecs.iter().all(|&codec| !ratio_tier_codec(codec)),
        "explicit --profile max-speed must win over the archive default, got {codecs:02x?}"
    );
}

#[test]
fn unknown_profile_is_rejected_with_the_supported_list() {
    let work = workdir("unknown");
    let vault_dir = work.join("vault");
    let src = work.join("src");
    fs::create_dir_all(&src).expect("src");
    fs::write(src.join("a.txt"), b"hello").expect("write");
    let mut vault = Vault::open(&vault_dir).expect("open");
    let opts = SnapshotOptions {
        profile: Some("not-a-profile".to_string()),
        ..SnapshotOptions::default()
    };
    let error = vault
        .snapshot(&src, "bad", &opts)
        .expect_err("unknown profile must fail");
    let message = error.to_string();
    assert!(
        message.contains("unknown profile `not-a-profile`"),
        "{message}"
    );
    for name in limnium_core::profile::names() {
        assert!(message.contains(name), "{message} misses `{name}`");
    }
}
