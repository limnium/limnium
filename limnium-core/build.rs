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
    build_macos_ocr_shim();
}

/// Compile a Swift shim source into `$OUT_DIR/<dylib_name>` so
/// cargo-built binaries and tests can load it with `dlopen`. When
/// `swiftc` is unavailable (or the build fails) a warning is recorded
/// and the Rust backend reports a clear "shim unavailable" error
/// instead of failing the build.
fn build_macos_swift_shim(source_rel: &str, dylib_name: &str, frameworks: &[&str]) {
    println!("cargo:rerun-if-changed=../{source_rel}");
    println!("cargo:rerun-if-changed={source_rel}");
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("macos") {
        return;
    }
    let Ok(manifest_dir) = std::env::var("CARGO_MANIFEST_DIR") else {
        return;
    };
    let Ok(out_dir) = std::env::var("OUT_DIR") else {
        return;
    };
    let source = PathBuf::from(&manifest_dir).join("..").join(source_rel);
    if !source.is_file() {
        println!(
            "cargo:warning=macOS Swift shim source missing: {}",
            source.display()
        );
        return;
    }
    let Some(swiftc) = find_swiftc() else {
        println!("cargo:warning=swiftc not found; macOS shim {dylib_name} will report unavailable");
        return;
    };
    let output = PathBuf::from(out_dir).join(dylib_name);
    let module_name = dylib_name.trim_end_matches(".dylib");
    let mut command = std::process::Command::new(&swiftc);
    command
        .args(["-emit-library", "-O", "-module-name", module_name, "-o"])
        .arg(&output)
        .arg(&source);
    for framework in frameworks {
        command.args(["-framework", framework]);
    }
    match command.output() {
        Ok(result) if result.status.success() => {}
        Ok(result) => println!(
            "cargo:warning=failed to compile macOS shim {dylib_name} ({}): {}",
            result.status,
            String::from_utf8_lossy(&result.stderr)
                .lines()
                .next()
                .unwrap_or("")
        ),
        Err(error) => println!("cargo:warning=could not run swiftc: {error}"),
    }
}

/// Compile the Secure Enclave Swift shim (#204) into `$OUT_DIR` so
/// cargo-built binaries and tests can load it with `dlopen`. The shim
/// uses `CryptoKit`'s `SecureEnclave.P256.KeyAgreement` (no link-time
/// dependency from Cargo).
fn build_macos_enclave_shim() {
    build_macos_swift_shim(
        "packaging/macos/enclave/LimniumEnclave.swift",
        "LimniumEnclave.dylib",
        &["CryptoKit", "Security", "Foundation"],
    );
}

/// Compile the Vision OCR Swift shim (#212) into `$OUT_DIR` so
/// cargo-built binaries and tests can recognize text in images with
/// `dlopen` (no link-time dependency on Vision/Foundation from Cargo).
fn build_macos_ocr_shim() {
    build_macos_swift_shim(
        "packaging/macos/ocr/LimniumOCR.swift",
        "LimniumOcr.dylib",
        &["Vision", "Foundation"],
    );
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
