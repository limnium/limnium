//! Sparse-container export (#4): a sparsebundle-shaped bundle of
//! content-addressed slab bands.
//!
//! Layout written by [`export`] into `<NAME>.sparsebundle`:
//!
//! ```text
//! Info.plist     XML property list: band size, total bytes, vault id,
//!                bundle type — Apple sparsebundle keys plus our own
//!                `limnium-*` markers
//! bands/0, bands/1, ...   band files (lowercase-hex index), each
//!                packing whole slabs in canonical slab-id order until
//!                the band target is reached
//! bands.json     deterministic band -> slab mapping
//! token          format marker (`limnium-slab-bands-v1`)
//! ```
//!
//! Honest compatibility note: the bundle is *sparsebundle-shaped* (the
//! `bands/` directory, `Info.plist`, and `token` that sparse-bundle
//! tooling recognizes) but the band bytes are raw Limnium slabs, not
//! an APFS or HFS+ filesystem image. `hdiutil` will not mount it; a
//! future FUSE/hdiutil bridge is what turns slabs into files. The
//! export exists so a Mac-native band directory (rsync-friendly,
//! corruption isolated per band) can carry the vault's bytes.
//!
//! Determinism: bands are packed from slabs in caller-supplied
//! (canonical slab-id) order; no timestamps are written, so identical
//! inputs produce byte-identical bundles.

use std::fs::File;
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use serde::Serialize;

use crate::error::{Result, VaultError};
use crate::vault::hex;

/// Format marker written to `token`, `Info.plist`, and `bands.json`.
pub const SPARSEBUNDLE_FORMAT: &str = "limnium-slab-bands-v1";

/// One slab to pack into the bundle.
#[derive(Clone, Debug)]
pub struct ExportSlab {
    /// Writer locator basename (e.g. `slab-0-abcd1234.bin`).
    pub name: String,
    /// On-disk slab file.
    pub path: PathBuf,
}

/// What the export wrote.
#[derive(Clone, Debug, Serialize)]
pub struct SparsebundleReport {
    pub out: String,
    pub bands: u64,
    pub slabs: u64,
    pub total_bytes: u64,
    pub band_target_bytes: u64,
}

#[derive(Serialize)]
struct BandRecord {
    band: String,
    bytes: u64,
    slabs: Vec<String>,
}

#[derive(Serialize)]
struct BandIndex {
    version: u32,
    format: &'static str,
    band_target_bytes: u64,
    bands: Vec<BandRecord>,
}

/// Pack `slabs` into a sparsebundle-shaped bundle at `out`.
///
/// Refuses to write into a non-empty existing directory (export never
/// clobbers anything it did not create).
pub fn export(
    out: &Path,
    band_target_bytes: u64,
    vault_id: &[u8; 32],
    slabs: &[ExportSlab],
) -> Result<SparsebundleReport> {
    if band_target_bytes == 0 {
        return Err(VaultError::Corrupt(
            "sparsebundle export: band_target_bytes must be > 0".to_string(),
        ));
    }
    if out.exists() {
        if !out.is_dir() {
            return Err(VaultError::Corrupt(format!(
                "export target {} exists and is not a directory",
                out.display()
            )));
        }
        if std::fs::read_dir(out)?.next().is_some() {
            return Err(VaultError::Corrupt(format!(
                "export target {} exists and is not empty",
                out.display()
            )));
        }
    } else {
        std::fs::create_dir_all(out)?;
    }
    let bands_dir = out.join("bands");
    std::fs::create_dir_all(&bands_dir)?;

    let packed = pack_bands(&bands_dir, band_target_bytes, slabs)?;
    write_metadata(out, band_target_bytes, vault_id, &packed.bands)?;
    Ok(SparsebundleReport {
        out: out.to_string_lossy().to_string(),
        bands: packed.bands.len() as u64,
        slabs: slabs.len() as u64,
        total_bytes: packed.total_bytes,
        band_target_bytes,
    })
}

struct PackedBands {
    bands: Vec<BandRecord>,
    total_bytes: u64,
}

fn pack_bands(
    bands_dir: &Path,
    band_target_bytes: u64,
    slabs: &[ExportSlab],
) -> Result<PackedBands> {
    let mut bands: Vec<BandRecord> = Vec::new();
    let mut total_bytes = 0u64;
    let mut band_index = 0u64;
    let mut band_name = format!("{band_index:x}");
    let mut band_file: Option<File> = None;
    let mut band_bytes = 0u64;
    let mut band_slabs: Vec<String> = Vec::new();

    for slab in slabs {
        let size = std::fs::metadata(&slab.path)?.len();
        let needs_new_band = match band_file {
            None => true,
            Some(_) => band_bytes > 0 && band_bytes + size > band_target_bytes,
        };
        if needs_new_band {
            if let Some(mut file) = band_file.take() {
                file.flush()?;
                bands.push(BandRecord {
                    band: band_name.clone(),
                    bytes: band_bytes,
                    slabs: std::mem::take(&mut band_slabs),
                });
                band_index += 1;
            }
            band_name = format!("{band_index:x}");
            band_file = Some(File::create(bands_dir.join(&band_name))?);
            band_bytes = 0;
        }
        let mut source = File::open(&slab.path)?;
        let file = band_file.as_mut().ok_or_else(|| {
            VaultError::Corrupt("sparsebundle export: band file missing".to_string())
        })?;
        io::copy(&mut source, file)?;
        band_bytes += size;
        total_bytes += size;
        band_slabs.push(slab.name.clone());
    }
    if let Some(mut file) = band_file.take() {
        file.flush()?;
        if band_bytes > 0 || !band_slabs.is_empty() {
            bands.push(BandRecord {
                band: band_name,
                bytes: band_bytes,
                slabs: band_slabs,
            });
        }
    }
    Ok(PackedBands { bands, total_bytes })
}

fn write_metadata(
    out: &Path,
    band_target_bytes: u64,
    vault_id: &[u8; 32],
    bands: &[BandRecord],
) -> Result<()> {
    let vault_id_hex = hex(vault_id);
    let total: u64 = bands.iter().map(|b| b.bytes).sum();
    let plist = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
         <!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \
         \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n\
         <plist version=\"1.0\">\n\
         <dict>\n\
         \t<key>CFBundleInfoDictionaryVersion</key>\n\
         \t<string>6.0</string>\n\
         \t<key>band-size</key>\n\
         \t<integer>{band_target_bytes}</integer>\n\
         \t<key>bundle-backingstore-version</key>\n\
         \t<integer>1</integer>\n\
         \t<key>diskimage-bundle-type</key>\n\
         \t<string>com.apple.diskimage.sparsebundle</string>\n\
         \t<key>size</key>\n\
         \t<integer>{total}</integer>\n\
         \t<key>limnium-band-format</key>\n\
         \t<string>{SPARSEBUNDLE_FORMAT}</string>\n\
         \t<key>limnium-vault-id</key>\n\
         \t<string>{vault_id_hex}</string>\n\
         </dict>\n\
         </plist>\n"
    );
    std::fs::write(out.join("Info.plist"), plist)?;
    std::fs::write(out.join("token"), format!("{SPARSEBUNDLE_FORMAT}\n"))?;
    let index = BandIndex {
        version: 1,
        format: SPARSEBUNDLE_FORMAT,
        band_target_bytes,
        bands: bands
            .iter()
            .map(|b| BandRecord {
                band: b.band.clone(),
                bytes: b.bytes,
                slabs: b.slabs.clone(),
            })
            .collect(),
    };
    std::fs::write(
        out.join("bands.json"),
        serde_json::to_string_pretty(&index)?.as_bytes(),
    )?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    fn workdir(name: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("limnium-sparse-test-{}-{name}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("workdir");
        dir
    }

    fn slab_file(dir: &Path, name: &str, bytes: &[u8]) -> ExportSlab {
        let path = dir.join(name);
        fs::write(&path, bytes).expect("write slab");
        ExportSlab {
            name: name.to_string(),
            path,
        }
    }

    #[test]
    fn export_packs_whole_slabs_into_bands() {
        let work = workdir("pack");
        let slabs_dir = work.join("slabs");
        fs::create_dir_all(&slabs_dir).expect("slabs dir");
        let a = vec![0xAAu8; 100];
        let b = vec![0xBBu8; 120];
        let c = vec![0xCCu8; 90];
        let slabs = vec![
            slab_file(&slabs_dir, "slab-0-aaaaaaaa.bin", &a),
            slab_file(&slabs_dir, "slab-1-bbbbbbbb.bin", &b),
            slab_file(&slabs_dir, "slab-2-cccccccc.bin", &c),
        ];
        let out = work.join("lake.sparsebundle");
        let mut id = [0u8; 32];
        id[0] = 0x12;
        let report = export(&out, 200, &id, &slabs).expect("export");
        assert_eq!(report.bands, 3, "100 / (120) / (90) each in its own band");
        assert_eq!(report.slabs, 3);
        assert_eq!(report.total_bytes, 310);

        assert!(out.join("Info.plist").is_file(), "Info.plist written");
        assert!(out.join("token").is_file(), "token written");
        assert!(out.join("bands.json").is_file(), "bands.json written");
        let plist = fs::read_to_string(out.join("Info.plist")).expect("plist");
        assert!(plist.contains("<key>band-size</key>"));
        assert!(plist.contains("<integer>200</integer>"));
        assert!(plist.contains("<integer>310</integer>"));
        assert!(plist.contains(SPARSEBUNDLE_FORMAT));
        assert!(plist.contains("1200"), "vault id hex present: {plist}");

        let band0 = fs::read(out.join("bands/0")).expect("band 0");
        let band1 = fs::read(out.join("bands/1")).expect("band 1");
        let band2 = fs::read(out.join("bands/2")).expect("band 2");
        assert_eq!(band0, a);
        assert_eq!(band1, b);
        assert_eq!(band2, c);

        let index: serde_json::Value =
            serde_json::from_slice(&fs::read(out.join("bands.json")).expect("bands json"))
                .expect("parse bands json");
        assert_eq!(index["version"], 1);
        assert_eq!(index["band_target_bytes"], 200);
        let band_rows = index["bands"].as_array().expect("bands array");
        assert_eq!(band_rows.len(), 3);
        assert_eq!(band_rows[0]["band"], "0");
        assert_eq!(band_rows[0]["slabs"][0], "slab-0-aaaaaaaa.bin");
        assert_eq!(band_rows[2]["bytes"], 90);
        let _ = fs::remove_dir_all(&work);
    }

    #[test]
    fn export_packs_multiple_slabs_per_band_and_handles_oversize() {
        let work = workdir("pack2");
        let slabs_dir = work.join("slabs");
        fs::create_dir_all(&slabs_dir).expect("slabs dir");
        // 40 + 40 = 80 fits band target 100; +40 would overflow → band 1;
        // 250 is larger than the target → its own band.
        let slabs = vec![
            slab_file(&slabs_dir, "slab-0-00000000.bin", &[1u8; 40]),
            slab_file(&slabs_dir, "slab-1-11111111.bin", &[2u8; 40]),
            slab_file(&slabs_dir, "slab-2-22222222.bin", &[3u8; 40]),
            slab_file(&slabs_dir, "slab-3-33333333.bin", &[4u8; 250]),
        ];
        let out = work.join("multi.sparsebundle");
        let report = export(&out, 100, &[0u8; 32], &slabs).expect("export");
        assert_eq!(report.bands, 3);
        let index: serde_json::Value =
            serde_json::from_slice(&fs::read(out.join("bands.json")).expect("bands json"))
                .expect("parse");
        let bands = index["bands"].as_array().expect("bands");
        assert_eq!(bands[0]["bytes"], 80);
        assert_eq!(bands[0]["slabs"].as_array().map(Vec::len), Some(2));
        assert_eq!(bands[1]["bytes"], 40);
        assert_eq!(bands[2]["bytes"], 250);
        assert_eq!(fs::read(out.join("bands/0")).expect("band 0").len(), 80);
        assert_eq!(fs::read(out.join("bands/2")).expect("band 2").len(), 250);
        let _ = fs::remove_dir_all(&work);
    }

    #[test]
    fn export_is_deterministic_and_rejects_non_empty_target() {
        let work = workdir("determinism");
        let slabs_dir = work.join("slabs");
        fs::create_dir_all(&slabs_dir).expect("slabs dir");
        let slabs = vec![
            slab_file(&slabs_dir, "slab-0-aaaaaaaa.bin", &[7u8; 50]),
            slab_file(&slabs_dir, "slab-1-bbbbbbbb.bin", &[9u8; 70]),
        ];
        let first = work.join("first.sparsebundle");
        let second = work.join("second.sparsebundle");
        export(&first, 60, &[3u8; 32], &slabs).expect("first");
        export(&second, 60, &[3u8; 32], &slabs).expect("second");
        for name in ["Info.plist", "token", "bands.json", "bands/0", "bands/1"] {
            assert_eq!(
                fs::read(first.join(name)).expect("first file"),
                fs::read(second.join(name)).expect("second file"),
                "{name} must be byte-identical across exports"
            );
        }
        let err = export(&first, 60, &[3u8; 32], &slabs).expect_err("non-empty target");
        assert!(err.to_string().contains("not empty"), "{err}");
        let _ = fs::remove_dir_all(&work);
    }

    #[test]
    fn empty_vault_exports_zero_bands() {
        let work = workdir("empty");
        let out = work.join("empty.sparsebundle");
        let report = export(&out, 1024, &[0u8; 32], &[]).expect("empty export");
        assert_eq!(report.bands, 0);
        assert_eq!(report.slabs, 0);
        assert_eq!(report.total_bytes, 0);
        assert!(out.join("bands").is_dir(), "bands dir exists");
        assert_eq!(
            fs::read_dir(out.join("bands")).expect("bands dir").count(),
            0,
            "no band files for an empty vault"
        );
        assert!(export(&out, 0, &[0u8; 32], &[]).is_err());
        let _ = fs::remove_dir_all(&work);
    }
}
