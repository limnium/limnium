//! End-to-end CLI tests for the packaging helpers: `limnium completions`
//! and `limnium man` (#213).

use std::path::PathBuf;
use std::process::{Command, Output};

fn run(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_limnium"))
        .args(args)
        .env_remove("LIMNIUM_VAULT")
        .output()
        .expect("spawn limnium")
}

fn tmpdir(name: &str) -> PathBuf {
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "limnium-packaging-cli-{}-{name}-{n}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("tmpdir");
    dir
}

#[test]
fn completions_cover_all_shells_for_limnium_and_limniumd() {
    let cases: [(&str, &[&str]); 5] = [
        (
            "bash",
            &[
                "_limnium()",
                "_limniumd()",
                "complete -F _limniumd",
                "complete -F _limnium -o",
            ],
        ),
        (
            "zsh",
            &[
                "#compdef limnium",
                "compdef _limnium limnium",
                "compdef _limniumd limniumd",
            ],
        ),
        ("fish", &["complete -c limnium", "complete -c limniumd"]),
        (
            "powershell",
            &[
                "Register-ArgumentCompleter -Native -CommandName 'limnium'",
                "Register-ArgumentCompleter -Native -CommandName 'limniumd'",
            ],
        ),
        (
            "elvish",
            &[
                "set edit:completion:arg-completer[limnium]",
                "set edit:completion:arg-completer[limniumd]",
            ],
        ),
    ];
    for (shell, needles) in cases {
        let out = run(&["completions", "--shell", shell]);
        assert!(
            out.status.success(),
            "completions --shell {shell} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let text = String::from_utf8_lossy(&out.stdout);
        for needle in needles {
            assert!(
                text.contains(needle),
                "{shell} completion output lacks {needle:?}"
            );
        }
    }
    let default = run(&["completions"]);
    assert!(default.status.success());
    assert!(String::from_utf8_lossy(&default.stdout).contains("_limnium()"));
}

#[test]
fn man_renders_pages_for_limnium_subcommands_and_limniumd() {
    let dir = tmpdir("man");
    let out = run(&["man", "--out", dir.to_str().expect("utf8 path")]);
    assert!(
        out.status.success(),
        "man failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    for page in [
        "limnium.1",
        "limniumd.1",
        "limnium-backup.1",
        "limnium-key-add.1",
        "limnium-anchor-verify.1",
        "limnium-completions.1",
        "limnium-man.1",
    ] {
        let path = dir.join(page);
        assert!(path.is_file(), "missing man page {page}");
    }
    let top = std::fs::read_to_string(dir.join("limnium.1")).expect("read limnium.1");
    assert!(top.contains(".TH limnium 1"), "limnium.1 lacks .TH header");
    assert!(
        top.contains("completions"),
        "limnium.1 lacks the completions command"
    );
    let daemon = std::fs::read_to_string(dir.join("limniumd.1")).expect("read limniumd.1");
    assert!(
        daemon.contains(".TH limniumd 1"),
        "limniumd.1 lacks .TH header"
    );
    let sub = std::fs::read_to_string(dir.join("limnium-key-add.1")).expect("read subcommand page");
    assert!(
        sub.contains(".TH limnium-key-add 1"),
        "subcommand page lacks .TH header"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn man_creates_missing_output_directory() {
    let dir = tmpdir("man-new").join("nested");
    let out = run(&["man", "--out", dir.to_str().expect("utf8 path")]);
    assert!(out.status.success());
    assert!(dir.join("limnium.1").is_file());
    let _ = std::fs::remove_dir_all(dir.parent().expect("parent"));
}
