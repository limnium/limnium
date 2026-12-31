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
    build_macos_enclave_shim();
}

/// Compile the Secure Enclave Swift shim (#204) into `$OUT_DIR` so
/// cargo-built binaries and tests can load it with `dlopen`. The shim
/// uses `CryptoKit`'s `SecureEnclave.P256.KeyAgreement` (no link-time
/// dependency from Cargo). When `swiftc` is unavailable (or the build
/// fails) the warning is recorded and the macOS backend reports a clear
/// "shim unavailable" error instead of failing the build.
fn build_macos_enclave_shim() {
    println!("cargo:rerun-if-changed=../packaging/macos/enclave/LimniumEnclave.swift");
    println!("cargo:rerun-if-changed=packaging/macos/enclave/LimniumEnclave.swift");
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("macos") {
        return;
    }
    let Ok(manifest_dir) = std::env::var("CARGO_MANIFEST_DIR") else {
        return;
    };
    let Ok(out_dir) = std::env::var("OUT_DIR") else {
        return;
    };
    let source =
        PathBuf::from(&manifest_dir).join("../packaging/macos/enclave/LimniumEnclave.swift");
    if !source.is_file() {
        println!(
            "cargo:warning=Secure Enclave shim source missing: {}",
            source.display()
        );
        return;
    }
    let Some(swiftc) = find_swiftc() else {
        println!(
            "cargo:warning=swiftc not found; macOS Secure Enclave custody will report unavailable"
        );
        return;
    };
    let output = PathBuf::from(out_dir).join("LimniumEnclave.dylib");
    let status = std::process::Command::new(&swiftc)
        .args([
            "-emit-library",
            "-O",
            "-module-name",
            "LimniumEnclave",
            "-o",
        ])
        .arg(&output)
        .arg(&source)
        .args(["-framework", "CryptoKit", "-framework", "Security"])
        .args(["-framework", "Foundation"])
        .output();
    match status {
        Ok(result) if result.status.success() => {}
        Ok(result) => println!(
            "cargo:warning=failed to compile Secure Enclave shim ({}): {}",
            result.status,
            String::from_utf8_lossy(&result.stderr)
                .lines()
                .next()
                .unwrap_or("")
        ),
        Err(error) => println!("cargo:warning=could not run swiftc: {error}"),
    }
}

fn find_swiftc() -> Option<PathBuf> {
    if let Some(swiftc) = std::env::var_os("SWIFTC") {
        let path = PathBuf::from(swiftc);
        if path.is_file() {
            return Some(path);
        }
    }
    let system = PathBuf::from("/usr/bin/swiftc");
    if system.is_file() {
        return Some(system);
    }
    if let Ok(output) = std::process::Command::new("xcrun")
        .args(["--find", "swiftc"])
        .output()
    {
        if output.status.success() {
            let path = PathBuf::from(String::from_utf8_lossy(&output.stdout).trim().to_string());
            if path.is_file() {
                return Some(path);
            }
        }
    }
    None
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
