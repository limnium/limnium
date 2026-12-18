//! CLI localization: `--locale`, `$LIMNIUM_LOCALE`, deterministic
//! English fallback, and catalog-backed error templates.

use std::path::PathBuf;
use std::process::{Command, Output};

fn bin() -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_limnium"));
    cmd.env_remove("LIMNIUM_LOCALE");
    cmd.env_remove("LANGUAGE");
    cmd.env_remove("LC_MESSAGES");
    cmd.env("LC_ALL", "C");
    cmd.env("LANG", "C");
    cmd
}

fn workdir(name: &str) -> PathBuf {
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "limnium-cli-i18n-{}-{name}-{n}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("workdir");
    dir
}

fn run(cmd: &mut Command) -> Output {
    cmd.output().expect("spawn limnium")
}

fn stdout(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).into_owned()
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

#[test]
fn help_is_localized_by_flag_and_environment() {
    let out = run(bin().args(["--locale", "de", "--help"]));
    assert!(out.status.success(), "{}", stderr(&out));
    let text = stdout(&out);
    assert!(text.contains("Limnium — der Ort des Sees"), "{text}");
    assert!(
        text.contains("Einen Quellbaum in den Vault sichern"),
        "{text}"
    );
    assert!(
        !text.contains("Snapshot a source tree into the vault"),
        "German help leaked English description: {text}"
    );

    let mut env_cmd = bin();
    env_cmd.env("LIMNIUM_LOCALE", "ja").args(["--help"]);
    let out = run(&mut env_cmd);
    assert!(out.status.success(), "{}", stderr(&out));
    let text = stdout(&out);
    assert!(text.contains("湖の場所"), "{text}");
    assert!(
        text.contains("ソースツリーをボールトにスナップショットします"),
        "{text}"
    );
}

#[test]
fn invalid_locale_falls_back_to_english_deterministically() {
    let out = run(bin().args(["--locale", "xx-YY", "--help"]));
    assert!(out.status.success(), "{}", stderr(&out));
    let text = stdout(&out);
    assert!(text.contains("Limnium — the place of the lake"), "{text}");
    assert!(
        text.contains("Snapshot a source tree into the vault"),
        "{text}"
    );
}

#[test]
fn error_prefix_and_templates_follow_the_selected_locale() {
    let work = workdir("errors");
    let vault = work.join("vault");
    let dest = work.join("restore-dest");

    let out = run(bin()
        .arg("--locale")
        .arg("de")
        .arg("--vault")
        .arg(&vault)
        .arg("restore")
        .arg("--to")
        .arg(&dest));
    assert!(!out.status.success());
    let text = stderr(&out);
    assert!(text.contains("Fehler:"), "{text}");
    assert!(
        text.contains("restore erfordert eine Snapshot-Sequenznummer (oder --from)"),
        "{text}"
    );

    let out = run(bin()
        .arg("--vault")
        .arg(&vault)
        .arg("restore")
        .arg("--to")
        .arg(&dest));
    assert!(!out.status.success());
    let text = stderr(&out);
    assert!(text.contains("error:"), "{text}");
    assert!(
        text.contains("restore requires a snapshot sequence number (or --from)"),
        "{text}"
    );

    let _ = std::fs::remove_dir_all(&work);
}
