//! `Limnium --self-test` — headless smoke checks over the packaged app
//! bundle. Used by the release workflow's smoke job and by local
//! packaging verification; it exits before any window is created.
//!
//! The macOS build audits the `Limnium.app` bundle (Info.plist,
//! resources, Sparkle, notification, menu-bar, Quick Look, Trash,
//! keychain shims, the privilege shim, the File Provider domain shim,
//! and the embedded File Provider and Spotlight import extensions). Other
//! platforms check the `limnium` and `limniumd` helpers next to the
//! executable.

use std::path::{Path, PathBuf};
use std::process::Command;

#[cfg(target_os = "macos")]
use crate::file_provider_domain::SHIM_FILE as FILE_PROVIDER_DOMAIN_SHIM_FILE;
#[cfg(target_os = "macos")]
use crate::notify::NOTIFY_SHIM_FILE;
#[cfg(target_os = "macos")]
use crate::privilege::PRIVILEGE_SHIM_FILE;
#[cfg(target_os = "macos")]
use crate::quicklook::QUICKLOOK_SHIM_FILE;
#[cfg(target_os = "macos")]
use crate::statusbar::STATUS_SHIM_FILE;
#[cfg(target_os = "macos")]
use crate::updater::{APPCAST_URL, SPARKLE_SHIM_FILE};
#[cfg(target_os = "macos")]
use limnium_core::credentials::KEYCHAIN_SHIM_FILE;
#[cfg(target_os = "macos")]
use limnium_core::trash::TRASH_SHIM_FILE;

#[cfg(target_os = "macos")]
const BUNDLE_ID: &str = "com.limnium.Limnium";
#[cfg(target_os = "macos")]
const EXECUTABLE_NAME: &str = "Limnium";
#[cfg(target_os = "macos")]
const FILE_PROVIDER_BUNDLE_ID: &str = "com.limnium.Limnium.FileProvider";
#[cfg(target_os = "macos")]
const SPOTLIGHT_BUNDLE_ID: &str = "com.limnium.Limnium.Spotlight";
#[cfg(target_os = "macos")]
const SPOTLIGHT_UTI: &str = "org.limnium.snapshot-manifest";
const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Run the self-test, printing one line per check. Returns a process exit
/// code (`0` pass, `1` failure).
pub fn run() -> i32 {
    println!("Limnium {VERSION} self-test");
    let mut failures: Vec<String> = Vec::new();

    let exe = match std::env::current_exe() {
        Ok(path) => path,
        Err(error) => {
            println!("FAIL: cannot resolve current executable: {error}");
            return 1;
        }
    };
    let exe_dir = exe
        .parent()
        .map_or_else(|| PathBuf::from("."), Path::to_path_buf);

    println!("executable: {}", exe.display());
    #[cfg(target_os = "macos")]
    let helper_dir = {
        let contents_dir = exe_dir
            .parent()
            .map_or_else(|| PathBuf::from("."), Path::to_path_buf);
        let in_bundle = exe_dir.file_name().is_some_and(|name| name == "MacOS")
            && contents_dir
                .file_name()
                .is_some_and(|name| name == "Contents");
        if in_bundle {
            check_bundle(&contents_dir, &mut failures);
            // Helpers live in Contents/Helpers: Contents/MacOS is case-insensitive
            // on APFS, so a `limnium` helper there would collide with `Limnium`.
            contents_dir.join("Helpers")
        } else {
            println!(
                "note: not running from a Limnium.app bundle; skipping Info.plist/Resources/File Provider and Spotlight extension checks"
            );
            exe_dir
        }
    };
    #[cfg(not(target_os = "macos"))]
    let helper_dir = {
        println!("note: non-macOS build; checking helpers next to the executable");
        exe_dir
    };

    check_helper(&helper_dir, "limnium", &mut failures);
    check_helper(&helper_dir, "limniumd", &mut failures);

    if failures.is_empty() {
        println!("self-test: PASS");
        0
    } else {
        for failure in &failures {
            println!("FAIL: {failure}");
        }
        println!("self-test: FAIL ({} check(s))", failures.len());
        1
    }
}

#[cfg(target_os = "macos")]
fn check_bundle(contents: &Path, failures: &mut Vec<String>) {
    let plist = contents.join("Info.plist");
    match plist_info(&plist) {
        Ok(info) => check_plist(&info, failures),
        Err(error) => failures.push(format!("Info.plist: {error}")),
    }

    let icon = contents.join("Resources/AppIcon.icns");
    if icon.is_file() && std::fs::metadata(&icon).is_ok_and(|meta| meta.len() > 0) {
        println!("ok: Resources/AppIcon.icns");
    } else {
        failures.push("missing or empty Resources/AppIcon.icns".to_string());
    }

    let privacy = contents.join("Resources/PrivacyInfo.xcprivacy");
    if privacy.is_file() {
        println!("ok: Resources/PrivacyInfo.xcprivacy");
    } else {
        failures.push("missing Resources/PrivacyInfo.xcprivacy".to_string());
    }

    check_sparkle(contents, failures);
    check_notify_shim(contents, failures);
    check_status_shim(contents, failures);
    check_quicklook_shim(contents, failures);
    check_trash_shim(contents, failures);
    check_keychain_shim(contents, failures);
    check_privilege_shim(contents, failures);
    check_file_provider_domain_shim(contents, failures);
    check_file_provider(contents, failures);
    check_spotlight(contents, failures);
}

/// The packaged app always embeds the native notification shim; a bundle
/// without it would silently lose native alerts.
#[cfg(target_os = "macos")]
fn check_notify_shim(contents: &Path, failures: &mut Vec<String>) {
    let shim = contents.join("Frameworks").join(NOTIFY_SHIM_FILE);
    if shim.is_file() && std::fs::metadata(&shim).is_ok_and(|meta| meta.len() > 0) {
        println!("ok: Frameworks/{NOTIFY_SHIM_FILE}");
    } else {
        failures.push(format!(
            "missing or empty Contents/Frameworks/{NOTIFY_SHIM_FILE}"
        ));
    }
}

/// The packaged app always embeds the menu-bar extra shim; a bundle
/// without it would silently lose the macOS status item.
#[cfg(target_os = "macos")]
fn check_status_shim(contents: &Path, failures: &mut Vec<String>) {
    let shim = contents.join("Frameworks").join(STATUS_SHIM_FILE);
    if shim.is_file() && std::fs::metadata(&shim).is_ok_and(|meta| meta.len() > 0) {
        println!("ok: Frameworks/{STATUS_SHIM_FILE}");
    } else {
        failures.push(format!(
            "missing or empty Contents/Frameworks/{STATUS_SHIM_FILE}"
        ));
    }
}

/// The packaged app always embeds the Quick Look shim; a bundle without it
/// would silently lose the Quick Look actions.
#[cfg(target_os = "macos")]
fn check_quicklook_shim(contents: &Path, failures: &mut Vec<String>) {
    let shim = contents.join("Frameworks").join(QUICKLOOK_SHIM_FILE);
    if shim.is_file() && std::fs::metadata(&shim).is_ok_and(|meta| meta.len() > 0) {
        println!("ok: Frameworks/{QUICKLOOK_SHIM_FILE}");
    } else {
        failures.push(format!(
            "missing or empty Contents/Frameworks/{QUICKLOOK_SHIM_FILE}"
        ));
    }
}

/// The packaged app always embeds the native Trash shim used by the
/// bundled `limnium`/`limniumd` helpers for Finder-restorable Trash moves.
#[cfg(target_os = "macos")]
fn check_trash_shim(contents: &Path, failures: &mut Vec<String>) {
    let shim = contents.join("Frameworks").join(TRASH_SHIM_FILE);
    if shim.is_file() && std::fs::metadata(&shim).is_ok_and(|meta| meta.len() > 0) {
        println!("ok: Frameworks/{TRASH_SHIM_FILE}");
    } else {
        failures.push(format!(
            "missing or empty Contents/Frameworks/{TRASH_SHIM_FILE}"
        ));
    }
}

/// The packaged app always embeds the OS keychain shim used by the bundled
/// `limnium`/`limniumd` helpers and the app for `keychain:` credential
/// references.
#[cfg(target_os = "macos")]
fn check_keychain_shim(contents: &Path, failures: &mut Vec<String>) {
    let shim = contents.join("Frameworks").join(KEYCHAIN_SHIM_FILE);
    if shim.is_file() && std::fs::metadata(&shim).is_ok_and(|meta| meta.len() > 0) {
        println!("ok: Frameworks/{KEYCHAIN_SHIM_FILE}");
    } else {
        failures.push(format!(
            "missing or empty Contents/Frameworks/{KEYCHAIN_SHIM_FILE}"
        ));
    }
}

/// The packaged app always embeds the Authorization Services shim used by
/// the opt-in "Scan as administrator…" flow (#160).
#[cfg(target_os = "macos")]
fn check_privilege_shim(contents: &Path, failures: &mut Vec<String>) {
    let shim = contents.join("Frameworks").join(PRIVILEGE_SHIM_FILE);
    if shim.is_file() && std::fs::metadata(&shim).is_ok_and(|meta| meta.len() > 0) {
        println!("ok: Frameworks/{PRIVILEGE_SHIM_FILE}");
    } else {
        failures.push(format!(
            "missing or empty Contents/Frameworks/{PRIVILEGE_SHIM_FILE}"
        ));
    }
}

/// The packaged app always embeds the File Provider domain registration
/// shim used by Settings → Finder integration (#161).
#[cfg(target_os = "macos")]
fn check_file_provider_domain_shim(contents: &Path, failures: &mut Vec<String>) {
    let shim = contents
        .join("Frameworks")
        .join(FILE_PROVIDER_DOMAIN_SHIM_FILE);
    if shim.is_file() && std::fs::metadata(&shim).is_ok_and(|meta| meta.len() > 0) {
        println!("ok: Frameworks/{FILE_PROVIDER_DOMAIN_SHIM_FILE}");
    } else {
        failures.push(format!(
            "missing or empty Contents/Frameworks/{FILE_PROVIDER_DOMAIN_SHIM_FILE}"
        ));
    }
}

/// The packaged app always embeds the read-only Finder File Provider
/// extension appex; a bundle without it silently loses Finder browsing of
/// snapshots.
#[cfg(target_os = "macos")]
fn check_file_provider(contents: &Path, failures: &mut Vec<String>) {
    let appex = contents.join("PlugIns/LimniumFileProvider.appex");
    if !appex.is_dir() {
        failures.push("missing Contents/PlugIns/LimniumFileProvider.appex".to_string());
        return;
    }
    let plist = appex.join("Contents/Info.plist");
    match plist_info(&plist) {
        Ok(info) => check_file_provider_plist(&info, failures),
        Err(error) => failures.push(format!("File Provider extension Info.plist: {error}")),
    }
    let executable = appex.join("Contents/MacOS/LimniumFileProvider");
    if executable.is_file() && std::fs::metadata(&executable).is_ok_and(|meta| meta.len() > 0) {
        println!("ok: PlugIns/LimniumFileProvider.appex/Contents/MacOS/LimniumFileProvider");
    } else {
        failures.push(
            "missing or empty Contents/PlugIns/LimniumFileProvider.appex/Contents/MacOS/LimniumFileProvider"
                .to_string(),
        );
    }
}

#[cfg(target_os = "macos")]
fn check_file_provider_plist(info: &serde_json::Value, failures: &mut Vec<String>) {
    let string = |key: &str| info.get(key).and_then(serde_json::Value::as_str);
    let expect = |key: &str, want: &str, failures: &mut Vec<String>| match string(key) {
        Some(value) if value == want => {
            println!("ok: File Provider Info.plist {key} = {value}");
        }
        Some(value) => failures.push(format!(
            "File Provider Info.plist {key} = {value:?}, expected {want:?}"
        )),
        None => failures.push(format!("File Provider Info.plist missing {key}")),
    };
    expect("CFBundleIdentifier", FILE_PROVIDER_BUNDLE_ID, failures);
    expect("CFBundleExecutable", "LimniumFileProvider", failures);
    expect("CFBundlePackageType", "XPC!", failures);
    let extension = info.get("NSExtension");
    let extension_string = |key: &str| {
        extension
            .and_then(|value| value.get(key))
            .and_then(serde_json::Value::as_str)
    };
    match extension_string("NSExtensionPointIdentifier") {
        Some(value) if value == "com.apple.fileprovider-nonui" => {
            println!("ok: File Provider Info.plist NSExtensionPointIdentifier = {value}");
        }
        Some(value) => failures.push(format!(
            "File Provider Info.plist NSExtensionPointIdentifier = {value:?}, expected \"com.apple.fileprovider-nonui\""
        )),
        None => failures.push(
            "File Provider Info.plist missing NSExtension.NSExtensionPointIdentifier".to_string(),
        ),
    }
    match extension_string("NSExtensionPrincipalClass") {
        Some(value) if value == "LimniumFileProviderExtension" => {
            println!("ok: File Provider Info.plist NSExtensionPrincipalClass = {value}");
        }
        Some(value) => failures.push(format!(
            "File Provider Info.plist NSExtensionPrincipalClass = {value:?}, expected \"LimniumFileProviderExtension\""
        )),
        None => failures.push(
            "File Provider Info.plist missing NSExtension.NSExtensionPrincipalClass".to_string(),
        ),
    }
    for key in ["CFBundleShortVersionString", "CFBundleVersion"] {
        match string(key) {
            Some(value) if !value.is_empty() => {
                println!("ok: File Provider Info.plist {key} present");
            }
            _ => failures.push(format!("File Provider Info.plist missing or empty {key}")),
        }
    }
}

/// The packaged app always embeds the read-only Spotlight import
/// extension appex; a bundle without it silently loses snapshot-manifest
/// metadata in Spotlight.
#[cfg(target_os = "macos")]
fn check_spotlight(contents: &Path, failures: &mut Vec<String>) {
    let appex = contents.join("PlugIns/LimniumSpotlight.appex");
    if !appex.is_dir() {
        failures.push("missing Contents/PlugIns/LimniumSpotlight.appex".to_string());
        return;
    }
    let plist = appex.join("Contents/Info.plist");
    match plist_info(&plist) {
        Ok(info) => check_spotlight_plist(&info, failures),
        Err(error) => failures.push(format!("Spotlight extension Info.plist: {error}")),
    }
    let executable = appex.join("Contents/MacOS/LimniumSpotlight");
    if executable.is_file() && std::fs::metadata(&executable).is_ok_and(|meta| meta.len() > 0) {
        println!("ok: PlugIns/LimniumSpotlight.appex/Contents/MacOS/LimniumSpotlight");
    } else {
        failures.push(
            "missing or empty Contents/PlugIns/LimniumSpotlight.appex/Contents/MacOS/LimniumSpotlight"
                .to_string(),
        );
    }
}

#[cfg(target_os = "macos")]
fn check_spotlight_plist(info: &serde_json::Value, failures: &mut Vec<String>) {
    let string = |key: &str| info.get(key).and_then(serde_json::Value::as_str);
    let expect = |key: &str, want: &str, failures: &mut Vec<String>| match string(key) {
        Some(value) if value == want => {
            println!("ok: Spotlight Info.plist {key} = {value}");
        }
        Some(value) => failures.push(format!(
            "Spotlight Info.plist {key} = {value:?}, expected {want:?}"
        )),
        None => failures.push(format!("Spotlight Info.plist missing {key}")),
    };
    expect("CFBundleIdentifier", SPOTLIGHT_BUNDLE_ID, failures);
    expect("CFBundleExecutable", "LimniumSpotlight", failures);
    expect("CFBundlePackageType", "XPC!", failures);
    let extension = info.get("NSExtension");
    let extension_string = |key: &str| {
        extension
            .and_then(|value| value.get(key))
            .and_then(serde_json::Value::as_str)
    };
    match extension_string("NSExtensionPointIdentifier") {
        Some(value) if value == "com.apple.spotlight.import" => {
            println!("ok: Spotlight Info.plist NSExtensionPointIdentifier = {value}");
        }
        Some(value) => failures.push(format!(
            "Spotlight Info.plist NSExtensionPointIdentifier = {value:?}, expected \"com.apple.spotlight.import\""
        )),
        None => failures.push(
            "Spotlight Info.plist missing NSExtension.NSExtensionPointIdentifier".to_string(),
        ),
    }
    match extension_string("NSExtensionPrincipalClass") {
        Some(value) if value == "LimniumSpotlightImportExtension" => {
            println!("ok: Spotlight Info.plist NSExtensionPrincipalClass = {value}");
        }
        Some(value) => failures.push(format!(
            "Spotlight Info.plist NSExtensionPrincipalClass = {value:?}, expected \"LimniumSpotlightImportExtension\""
        )),
        None => failures.push(
            "Spotlight Info.plist missing NSExtension.NSExtensionPrincipalClass".to_string(),
        ),
    }
    let supported = extension
        .and_then(|value| value.get("NSExtensionAttributes"))
        .and_then(|value| value.get("CSSupportedContentTypes"))
        .and_then(serde_json::Value::as_array);
    let has_uti = supported.is_some_and(|types| {
        types
            .iter()
            .any(|entry| entry.as_str() == Some(SPOTLIGHT_UTI))
    });
    if has_uti {
        println!("ok: Spotlight Info.plist CSSupportedContentTypes contains {SPOTLIGHT_UTI}");
    } else {
        failures.push(format!(
            "Spotlight Info.plist CSSupportedContentTypes missing {SPOTLIGHT_UTI}"
        ));
    }
    for key in ["CFBundleShortVersionString", "CFBundleVersion"] {
        match string(key) {
            Some(value) if !value.is_empty() => {
                println!("ok: Spotlight Info.plist {key} present");
            }
            _ => failures.push(format!("Spotlight Info.plist missing or empty {key}")),
        }
    }
}

/// Classic `LaunchServices` UTI declaration check: does the main Info.plist
/// export the snapshot-manifest UTI for `.lim` files (so `.lim` manifests
/// route to the embedded Spotlight import extension)?
#[cfg(target_os = "macos")]
fn snapshot_uti_declared(info: &serde_json::Value) -> bool {
    let Some(declarations) = info
        .get("UTExportedTypeDeclarations")
        .and_then(serde_json::Value::as_array)
    else {
        return false;
    };
    declarations.iter().any(|declaration| {
        let identifier_ok = declaration
            .get("UTTypeIdentifier")
            .and_then(serde_json::Value::as_str)
            == Some(SPOTLIGHT_UTI);
        let extension_ok = declaration
            .get("UTTypeTagSpecification")
            .and_then(|spec| spec.get("public.filename-extension"))
            .and_then(serde_json::Value::as_array)
            .is_some_and(|extensions| extensions.iter().any(|entry| entry.as_str() == Some("lim")));
        identifier_ok && extension_ok
    })
}

/// Check the embedded Sparkle 2 runtime. A bundle without Sparkle still
/// passes (the app falls back to the releases page); a bundle that carries
/// the framework must also carry the shim that drives it.
#[cfg(target_os = "macos")]
fn check_sparkle(contents: &Path, failures: &mut Vec<String>) {
    let frameworks = contents.join("Frameworks");
    let sparkle = frameworks.join("Sparkle.framework");
    let shim = frameworks.join(SPARKLE_SHIM_FILE);
    if !sparkle.is_dir() {
        if shim.exists() {
            failures.push(format!(
                "Frameworks/{SPARKLE_SHIM_FILE} present without Sparkle.framework"
            ));
        } else {
            println!(
                "note: Sparkle.framework not embedded; Check for Updates uses the releases-page fallback"
            );
        }
        return;
    }
    let binary = sparkle.join("Sparkle");
    if binary.is_file() {
        let version = plist_info(&sparkle.join("Resources/Info.plist"))
            .ok()
            .and_then(|info| {
                info.get("CFBundleShortVersionString")
                    .and_then(serde_json::Value::as_str)
                    .map(str::to_string)
            });
        match version {
            Some(version) => println!("ok: Frameworks/Sparkle.framework (Sparkle {version})"),
            None => println!("ok: Frameworks/Sparkle.framework"),
        }
    } else {
        failures.push("Contents/Frameworks/Sparkle.framework missing its binary".to_string());
    }
    if shim.is_file() && std::fs::metadata(&shim).is_ok_and(|meta| meta.len() > 0) {
        println!("ok: Frameworks/{SPARKLE_SHIM_FILE}");
    } else {
        failures.push(format!(
            "missing or empty Contents/Frameworks/{SPARKLE_SHIM_FILE}"
        ));
    }
}

#[cfg(target_os = "macos")]
fn plist_info(path: &Path) -> Result<serde_json::Value, String> {
    if !path.is_file() {
        return Err(format!("missing {}", path.display()));
    }
    let output = Command::new("/usr/bin/plutil")
        .args(["-convert", "json", "-o", "-"])
        .arg(path)
        .output()
        .map_err(|error| format!("cannot run plutil: {error}"))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(format!(
            "plutil rejected {}: {}",
            path.display(),
            stderr.trim()
        ));
    }
    serde_json::from_slice(&output.stdout)
        .map_err(|error| format!("cannot parse plutil JSON output: {error}"))
}

#[cfg(target_os = "macos")]
fn check_plist(info: &serde_json::Value, failures: &mut Vec<String>) {
    let string = |key: &str| info.get(key).and_then(serde_json::Value::as_str);
    let expect = |key: &str, want: &str, failures: &mut Vec<String>| match string(key) {
        Some(value) if value == want => println!("ok: Info.plist {key} = {value}"),
        Some(value) => failures.push(format!("Info.plist {key} = {value:?}, expected {want:?}")),
        None => failures.push(format!("Info.plist missing {key}")),
    };

    expect("CFBundleIdentifier", BUNDLE_ID, failures);
    expect("CFBundleExecutable", EXECUTABLE_NAME, failures);
    match string("CFBundleShortVersionString") {
        Some(version) if version == VERSION || version.starts_with(&format!("{VERSION}-")) => {
            println!("ok: Info.plist CFBundleShortVersionString = {version}");
        }
        Some(version) => failures.push(format!(
            "Info.plist CFBundleShortVersionString = {version:?}, expected {VERSION:?}"
        )),
        None => failures.push("Info.plist missing CFBundleShortVersionString".to_string()),
    }
    match string("CFBundleVersion") {
        Some(build) if !build.is_empty() && build.chars().all(|c| c.is_ascii_digit()) => {
            println!("ok: Info.plist CFBundleVersion = {build}");
        }
        Some(build) => failures.push(format!(
            "Info.plist CFBundleVersion = {build:?}, expected a numeric build number"
        )),
        None => failures.push("Info.plist missing CFBundleVersion".to_string()),
    }
    for key in [
        "LSMinimumSystemVersion",
        "CFBundleIconFile",
        "SUPublicEDKey",
    ] {
        match string(key) {
            Some(value) if !value.is_empty() => println!("ok: Info.plist {key} present"),
            _ => failures.push(format!("Info.plist missing or empty {key}")),
        }
    }
    expect("SUFeedURL", APPCAST_URL, failures);
    match info
        .get("SUAutomaticallyUpdate")
        .and_then(serde_json::Value::as_bool)
    {
        Some(false) => println!("ok: Info.plist SUAutomaticallyUpdate = false"),
        Some(value) => failures.push(format!(
            "Info.plist SUAutomaticallyUpdate = {value}, expected false"
        )),
        None => failures.push("Info.plist missing SUAutomaticallyUpdate".to_string()),
    }
    match info
        .get("SUShowReleaseNotes")
        .and_then(serde_json::Value::as_bool)
    {
        Some(true) => println!("ok: Info.plist SUShowReleaseNotes = true"),
        Some(value) => failures.push(format!(
            "Info.plist SUShowReleaseNotes = {value}, expected true"
        )),
        None => failures.push("Info.plist missing SUShowReleaseNotes".to_string()),
    }
    match info
        .get("SUEnableAutomaticChecks")
        .and_then(serde_json::Value::as_bool)
    {
        Some(true) => println!("ok: Info.plist SUEnableAutomaticChecks = true"),
        Some(value) => failures.push(format!(
            "Info.plist SUEnableAutomaticChecks = {value}, expected true"
        )),
        None => failures.push("Info.plist missing SUEnableAutomaticChecks".to_string()),
    }
    match info
        .get("SUEnableInstallerLauncherService")
        .and_then(serde_json::Value::as_bool)
    {
        Some(true) => println!("ok: Info.plist SUEnableInstallerLauncherService = true"),
        Some(value) => failures.push(format!(
            "Info.plist SUEnableInstallerLauncherService = {value}, expected true"
        )),
        None => failures.push("Info.plist missing SUEnableInstallerLauncherService".to_string()),
    }
    match info
        .get("SUScheduledCheckInterval")
        .and_then(serde_json::Value::as_u64)
    {
        Some(604_800) => println!("ok: Info.plist SUScheduledCheckInterval = 604800"),
        Some(value) => failures.push(format!(
            "Info.plist SUScheduledCheckInterval = {value}, expected 604800"
        )),
        None => failures.push("Info.plist missing SUScheduledCheckInterval".to_string()),
    }
    if snapshot_uti_declared(info) {
        println!("ok: Info.plist UTExportedTypeDeclarations declares {SPOTLIGHT_UTI} (.lim)");
    } else {
        failures.push(format!(
            "Info.plist UTExportedTypeDeclarations missing {SPOTLIGHT_UTI} with public.filename-extension lim"
        ));
    }
}

fn helper_file_name(name: &str) -> String {
    if cfg!(windows) {
        format!("{name}.exe")
    } else {
        name.to_string()
    }
}

fn check_helper(dir: &Path, name: &str, failures: &mut Vec<String>) {
    let file_name = helper_file_name(name);
    let path = dir.join(&file_name);
    if !path.is_file() {
        failures.push(format!("helper {file_name} not found in {}", dir.display()));
        return;
    }
    match Command::new(&path).arg("--version").output() {
        Ok(output) if output.status.success() => {
            let text = String::from_utf8_lossy(&output.stdout);
            let line = text.trim();
            if line.contains(name) && line.contains(VERSION) {
                println!("ok: {file_name} --version -> {line}");
            } else {
                failures.push(format!(
                    "{name} --version printed {line:?}, expected {name} {VERSION}"
                ));
            }
        }
        Ok(output) => {
            let code = output.status.code().unwrap_or(-1);
            failures.push(format!("{file_name} --version exited with status {code}"));
        }
        Err(error) => failures.push(format!("cannot run {file_name} --version: {error}")),
    }
}

#[cfg(test)]
mod tests {
    use super::helper_file_name;

    #[test]
    fn helper_file_name_uses_platform_suffix() {
        if cfg!(windows) {
            assert_eq!(helper_file_name("limnium"), "limnium.exe");
        } else {
            assert_eq!(helper_file_name("limnium"), "limnium");
        }
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn privilege_shim_check_requires_a_nonempty_file() {
        let dir = std::env::temp_dir().join(format!(
            "limnium-selftest-privilege-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |duration| duration.as_nanos())
        ));
        let frameworks = dir.join("Frameworks");
        std::fs::create_dir_all(&frameworks).expect("test frameworks dir");

        let mut failures = Vec::new();
        super::check_privilege_shim(&dir, &mut failures);
        assert_eq!(failures.len(), 1, "missing shim fails: {failures:?}");

        std::fs::write(frameworks.join(super::PRIVILEGE_SHIM_FILE), b"stub").expect("stub shim");
        let mut failures = Vec::new();
        super::check_privilege_shim(&dir, &mut failures);
        assert!(failures.is_empty(), "non-empty shim passes: {failures:?}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn keychain_shim_check_requires_a_nonempty_file() {
        let dir = std::env::temp_dir().join(format!(
            "limnium-selftest-keychain-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |duration| duration.as_nanos())
        ));
        let frameworks = dir.join("Frameworks");
        std::fs::create_dir_all(&frameworks).expect("test frameworks dir");

        let mut failures = Vec::new();
        super::check_keychain_shim(&dir, &mut failures);
        assert_eq!(failures.len(), 1, "missing shim fails: {failures:?}");

        std::fs::write(frameworks.join(super::KEYCHAIN_SHIM_FILE), b"stub").expect("stub shim");
        let mut failures = Vec::new();
        super::check_keychain_shim(&dir, &mut failures);
        assert!(failures.is_empty(), "non-empty shim passes: {failures:?}");
        std::fs::remove_dir_all(&dir).expect("cleanup test dir");
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn file_provider_domain_shim_check_requires_a_nonempty_file() {
        let dir = std::env::temp_dir().join(format!(
            "limnium-selftest-fileprovider-domain-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |duration| duration.as_nanos())
        ));
        let frameworks = dir.join("Frameworks");
        std::fs::create_dir_all(&frameworks).expect("test frameworks dir");

        let mut failures = Vec::new();
        super::check_file_provider_domain_shim(&dir, &mut failures);
        assert_eq!(failures.len(), 1, "missing shim fails: {failures:?}");
        assert!(
            failures[0].contains("LimniumFileProviderDomain.dylib"),
            "missing shim is named: {failures:?}"
        );

        std::fs::write(
            frameworks.join(super::FILE_PROVIDER_DOMAIN_SHIM_FILE),
            b"stub",
        )
        .expect("stub shim");
        let mut failures = Vec::new();
        super::check_file_provider_domain_shim(&dir, &mut failures);
        assert!(failures.is_empty(), "non-empty shim passes: {failures:?}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn file_provider_check_requires_bundle_plist_and_executable() {
        let dir = std::env::temp_dir().join(format!(
            "limnium-selftest-fileprovider-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |duration| duration.as_nanos())
        ));
        std::fs::create_dir_all(&dir).expect("test bundle dir");

        let mut failures = Vec::new();
        super::check_file_provider(&dir, &mut failures);
        assert!(!failures.is_empty(), "missing appex fails: {failures:?}");

        let appex = dir.join("PlugIns/LimniumFileProvider.appex");
        std::fs::create_dir_all(appex.join("Contents/MacOS")).expect("appex dirs");
        std::fs::write(
            appex.join("Contents/Info.plist"),
            r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>CFBundleIdentifier</key><string>com.limnium.Limnium.FileProvider</string>
  <key>CFBundleExecutable</key><string>LimniumFileProvider</string>
  <key>CFBundlePackageType</key><string>XPC!</string>
  <key>CFBundleShortVersionString</key><string>1.0.0</string>
  <key>CFBundleVersion</key><string>1000000</string>
  <key>NSExtension</key>
  <dict>
    <key>NSExtensionPointIdentifier</key><string>com.apple.fileprovider-nonui</string>
    <key>NSExtensionPrincipalClass</key><string>LimniumFileProviderExtension</string>
  </dict>
</dict>
</plist>
"#,
        )
        .expect("appex plist");
        std::fs::write(appex.join("Contents/MacOS/LimniumFileProvider"), b"stub")
            .expect("appex executable");

        let mut failures = Vec::new();
        super::check_file_provider(&dir, &mut failures);
        assert!(
            failures.is_empty(),
            "well-formed appex passes: {failures:?}"
        );
        std::fs::remove_dir_all(&dir).expect("cleanup test dir");
    }

    #[cfg(target_os = "macos")]
    const SPOTLIGHT_PLIST: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>CFBundleIdentifier</key><string>com.limnium.Limnium.Spotlight</string>
  <key>CFBundleExecutable</key><string>LimniumSpotlight</string>
  <key>CFBundlePackageType</key><string>XPC!</string>
  <key>CFBundleShortVersionString</key><string>1.0.0</string>
  <key>CFBundleVersion</key><string>1000000</string>
  <key>NSExtension</key>
  <dict>
    <key>NSExtensionPointIdentifier</key><string>com.apple.spotlight.import</string>
    <key>NSExtensionPrincipalClass</key><string>LimniumSpotlightImportExtension</string>
    <key>NSExtensionAttributes</key>
    <dict>
      <key>CSSupportedContentTypes</key>
      <array><string>org.limnium.snapshot-manifest</string></array>
    </dict>
  </dict>
</dict>
</plist>
"#;

    #[cfg(target_os = "macos")]
    fn spotlight_fixture_dir() -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "limnium-selftest-spotlight-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |duration| duration.as_nanos())
        ));
        std::fs::create_dir_all(&dir).expect("test bundle dir");
        dir
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn spotlight_check_requires_bundle_plist_and_executable() {
        let dir = spotlight_fixture_dir();

        let mut failures = Vec::new();
        super::check_spotlight(&dir, &mut failures);
        assert!(!failures.is_empty(), "missing appex fails: {failures:?}");
        assert!(
            failures
                .iter()
                .any(|failure| failure.contains("LimniumSpotlight.appex")),
            "missing appex is named: {failures:?}"
        );

        let appex = dir.join("PlugIns/LimniumSpotlight.appex");
        std::fs::create_dir_all(appex.join("Contents/MacOS")).expect("appex dirs");
        std::fs::write(appex.join("Contents/Info.plist"), SPOTLIGHT_PLIST).expect("appex plist");
        std::fs::write(appex.join("Contents/MacOS/LimniumSpotlight"), b"stub")
            .expect("appex executable");

        let mut failures = Vec::new();
        super::check_spotlight(&dir, &mut failures);
        assert!(
            failures.is_empty(),
            "well-formed Spotlight appex passes: {failures:?}"
        );
        std::fs::remove_dir_all(&dir).expect("cleanup test dir");
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn spotlight_check_rejects_bad_plist_keys() {
        let dir = spotlight_fixture_dir();
        let appex = dir.join("PlugIns/LimniumSpotlight.appex");
        std::fs::create_dir_all(appex.join("Contents/MacOS")).expect("appex dirs");
        std::fs::write(
            appex.join("Contents/Info.plist"),
            r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>CFBundleIdentifier</key><string>com.example.Wrong</string>
  <key>CFBundleExecutable</key><string>WrongExecutable</string>
  <key>CFBundlePackageType</key><string>APPL</string>
  <key>NSExtension</key>
  <dict>
    <key>NSExtensionPointIdentifier</key><string>com.apple.fileprovider-nonui</string>
    <key>NSExtensionPrincipalClass</key><string>WrongClass</string>
    <key>NSExtensionAttributes</key>
    <dict>
      <key>CSSupportedContentTypes</key>
      <array><string>public.data</string></array>
    </dict>
  </dict>
</dict>
</plist>
"#,
        )
        .expect("bad appex plist");
        std::fs::write(appex.join("Contents/MacOS/LimniumSpotlight"), b"stub")
            .expect("appex executable");

        let mut failures = Vec::new();
        super::check_spotlight(&dir, &mut failures);
        for needle in [
            "CFBundleIdentifier",
            "CFBundleExecutable",
            "CFBundlePackageType",
            "NSExtensionPointIdentifier",
            "NSExtensionPrincipalClass",
            "CSSupportedContentTypes",
            "CFBundleShortVersionString",
            "CFBundleVersion",
        ] {
            assert!(
                failures.iter().any(|failure| failure.contains(needle)),
                "expected failure mentioning {needle}: {failures:?}"
            );
        }
        std::fs::remove_dir_all(&dir).expect("cleanup test dir");
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn snapshot_uti_declaration_requires_lim_extension() {
        let valid = serde_json::json!({
            "UTExportedTypeDeclarations": [{
                "UTTypeIdentifier": "org.limnium.snapshot-manifest",
                "UTTypeTagSpecification": {
                    "public.filename-extension": ["lim"]
                }
            }]
        });
        assert!(super::snapshot_uti_declared(&valid));

        let wrong_extension = serde_json::json!({
            "UTExportedTypeDeclarations": [{
                "UTTypeIdentifier": "org.limnium.snapshot-manifest",
                "UTTypeTagSpecification": {
                    "public.filename-extension": ["txt"]
                }
            }]
        });
        assert!(!super::snapshot_uti_declared(&wrong_extension));

        let wrong_identifier = serde_json::json!({
            "UTExportedTypeDeclarations": [{
                "UTTypeIdentifier": "org.example.other",
                "UTTypeTagSpecification": {
                    "public.filename-extension": ["lim"]
                }
            }]
        });
        assert!(!super::snapshot_uti_declared(&wrong_identifier));

        let missing = serde_json::json!({});
        assert!(!super::snapshot_uti_declared(&missing));
    }
}
