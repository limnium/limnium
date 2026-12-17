//! Build-time version capture for the diagnostics bundle (#107).
//!
//! Cargo only exposes the current package's version to rustc; the
//! engine version lives in the workspace `Cargo.lock`. Capture it once
//! here (with a harmless fallback when no lockfile is present) so
//! `limnium diagnostics` reports the real `limnifs-core` version.

use std::path::PathBuf;

fn main() {
    println!("cargo:rerun-if-changed=../Cargo.lock");
    println!("cargo:rerun-if-changed=Cargo.lock");
    let version = lock_version("limnifs-core").unwrap_or_else(|| "unknown".to_string());
    println!("cargo:rustc-env=LIMNIFS_CORE_VERSION={version}");
}

fn lock_version(package: &str) -> Option<String> {
    let manifest_dir = PathBuf::from(std::env::var_os("CARGO_MANIFEST_DIR")?);
    let candidates = [
        manifest_dir.join("../Cargo.lock"),
        manifest_dir.join("Cargo.lock"),
    ];
    for path in candidates {
        let Ok(text) = std::fs::read_to_string(&path) else {
            continue;
        };
        let text = text.replace("\r\n", "\n");
        let marker = format!("name = \"{package}\"\nversion = \"");
        if let Some(index) = text.find(&marker) {
            let rest = &text[index + marker.len()..];
            if let Some(end) = rest.find('"') {
                return Some(rest[..end].to_string());
            }
        }
    }
    None
}
