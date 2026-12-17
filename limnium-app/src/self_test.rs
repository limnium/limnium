//! `Limnium --self-test` — headless smoke checks over the packaged app
//! bundle. Used by the release workflow's smoke job and by local
//! packaging verification; it exits before any window is created.

use std::path::{Path, PathBuf};
use std::process::Command;

use crate::updater::APPCAST_URL;

const BUNDLE_ID: &str = "com.limnium.Limnium";
const EXECUTABLE_NAME: &str = "Limnium";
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
    let macos_dir = exe
        .parent()
        .map_or_else(|| PathBuf::from("."), Path::to_path_buf);
    let contents_dir = macos_dir
        .parent()
        .map_or_else(|| PathBuf::from("."), Path::to_path_buf);
    let in_bundle = macos_dir.file_name().is_some_and(|name| name == "MacOS")
        && contents_dir
            .file_name()
            .is_some_and(|name| name == "Contents");

    println!("executable: {}", exe.display());
    let helper_dir = if in_bundle {
        check_bundle(&contents_dir, &mut failures);
        // Helpers live in Contents/Helpers: Contents/MacOS is case-insensitive
        // on APFS, so a `limnium` helper there would collide with `Limnium`.
        contents_dir.join("Helpers")
    } else {
        println!(
            "note: not running from a Limnium.app bundle; skipping Info.plist/Resources checks"
        );
        macos_dir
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
}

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
}

fn check_helper(dir: &Path, name: &str, failures: &mut Vec<String>) {
    let path = dir.join(name);
    if !path.is_file() {
        failures.push(format!("helper {name} not found in {}", dir.display()));
        return;
    }
    match Command::new(&path).arg("--version").output() {
        Ok(output) if output.status.success() => {
            let text = String::from_utf8_lossy(&output.stdout);
            let line = text.trim();
            if line.contains(name) && line.contains(VERSION) {
                println!("ok: {name} --version -> {line}");
            } else {
                failures.push(format!(
                    "{name} --version printed {line:?}, expected {name} {VERSION}"
                ));
            }
        }
        Ok(output) => {
            let code = output.status.code().unwrap_or(-1);
            failures.push(format!("{name} --version exited with status {code}"));
        }
        Err(error) => failures.push(format!("cannot run {name} --version: {error}")),
    }
}
