//! CLI acceptance tests for issue #305: VMDK/VHD/OCI/K8s restore
//! exports, NBD/iSCSI scripts, companion pairing/approvals, plugin SDK,
//! Python/JS/Rust SDKs, SBOM generation, packaging recipes, and docs.
#![allow(clippy::similar_names, clippy::assert_is_empty)]

use std::io::{BufRead as _, BufReader};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};

fn workdir(name: &str) -> PathBuf {
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "limnium-platform-cli-{}-{name}-{n}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("workdir");
    dir
}

struct Guard(PathBuf);

impl Drop for Guard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

struct ChildGuard(Option<Child>);

impl Drop for ChildGuard {
    fn drop(&mut self) {
        if let Some(mut child) = self.0.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("repo root")
        .to_path_buf()
}

fn run(args: &[&str], vault: &Path) -> Output {
    Command::new(env!("CARGO_BIN_EXE_limnium"))
        .args(args)
        .env("LIMNIUM_VAULT", vault)
        .output()
        .expect("spawn limnium")
}

fn run_ok(args: &[&str], vault: &Path) -> Output {
    let out = run(args, vault);
    assert!(
        out.status.success(),
        "`limnium {}` failed ({}):\nstdout: {}\nstderr: {}",
        args.join(" "),
        out.status,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
    out
}

fn run_json(args: &[&str], vault: &Path) -> serde_json::Value {
    let out = run_ok(args, vault);
    serde_json::from_slice(&out.stdout).unwrap_or_else(|error| {
        panic!(
            "`limnium {}` did not print JSON ({error}): {}",
            args.join(" "),
            String::from_utf8_lossy(&out.stdout)
        )
    })
}

fn run_fail(args: &[&str], vault: &Path) -> String {
    let out = run(args, vault);
    assert!(
        !out.status.success(),
        "`limnium {}` unexpectedly succeeded: {}",
        args.join(" "),
        String::from_utf8_lossy(&out.stdout)
    );
    format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    )
}

fn snapshot_vault(work: &Path) -> PathBuf {
    let vault = work.join("vault");
    let source = work.join("src");
    std::fs::create_dir_all(source.join("docs")).expect("docs");
    std::fs::create_dir_all(source.join("data")).expect("data");
    std::fs::write(source.join("docs/note.txt"), b"cli target note\n").expect("note");
    let payload: Vec<u8> = (0..64 * 1024).map(|i| ((i * 31) % 251) as u8).collect();
    std::fs::write(source.join("data/blob.bin"), payload).expect("blob");
    run_json(&["init", "--json"], &vault);
    run_json(
        &[
            "backup",
            source.to_str().expect("src"),
            "--tag",
            "t",
            "--json",
        ],
        &vault,
    );
    vault
}

fn find_program(candidates: &[&str]) -> Option<String> {
    candidates.iter().find_map(|candidate| {
        Command::new(candidate)
            .arg("--version")
            .output()
            .ok()
            .filter(|output| output.status.success())
            .map(|_| (*candidate).to_string())
    })
}

#[test]
#[allow(clippy::too_many_lines)]
fn cli_restore_exports_vmdk_vhd_oci_k8s_and_nbd_scripts() {
    let work = workdir("restore");
    let _guard = Guard(work.clone());
    let vault = snapshot_vault(&work);

    // VMDK: deterministic for the same basename, previously unknown kind rejected.
    let first_dir = work.join("first");
    let second_dir = work.join("second");
    std::fs::create_dir_all(&first_dir).expect("dir");
    std::fs::create_dir_all(&second_dir).expect("dir");
    let first_vmdk = first_dir.join("disk.vmdk");
    let second_vmdk = second_dir.join("disk.vmdk");
    let vmdk = run_json(
        &[
            "restore",
            "1",
            "--export",
            "vmdk",
            "--to",
            first_vmdk.to_str().expect("path"),
            "--json",
        ],
        &vault,
    );
    assert_eq!(vmdk["format"], "vmdk");
    assert_eq!(vmdk["files"], 2);
    assert_eq!(vmdk["sha256"].as_str().map(str::len), Some(64));
    assert!(vmdk["projected_cost"].is_object());
    assert_eq!(&std::fs::read(&first_vmdk).expect("vmdk")[..4], b"KDMV");
    let vmdk_again = run_json(
        &[
            "restore",
            "1",
            "--export",
            "vmdk",
            "--to",
            second_vmdk.to_str().expect("path"),
            "--json",
        ],
        &vault,
    );
    assert_eq!(vmdk["sha256"], vmdk_again["sha256"]);
    // Existing target refused without --overwrite.
    let refused = run_fail(
        &[
            "restore",
            "1",
            "--export",
            "vmdk",
            "--to",
            first_vmdk.to_str().expect("path"),
        ],
        &vault,
    );
    assert!(refused.contains("already exists"), "{refused}");

    // VHD fixed container footer.
    let vhd_path = work.join("disk.vhd");
    let vhd = run_json(
        &[
            "restore",
            "1",
            "--export",
            "vhd",
            "--to",
            vhd_path.to_str().expect("path"),
            "--json",
        ],
        &vault,
    );
    assert_eq!(vhd["format"], "vhd");
    let vhd_bytes = std::fs::read(&vhd_path).expect("vhd");
    assert_eq!(
        &vhd_bytes[vhd_bytes.len() - 512..vhd_bytes.len() - 504],
        b"conectix"
    );
    assert_eq!(
        vhd_bytes.len() as u64,
        vhd["virtual_size"].as_u64().expect("virtual size") + 512
    );

    // OCI image (and docker-image alias).
    let oci_path = work.join("image.tar");
    let oci = run_json(
        &[
            "restore",
            "1",
            "--export",
            "oci-image",
            "--to",
            oci_path.to_str().expect("path"),
            "--json",
        ],
        &vault,
    );
    assert_eq!(oci["format"], "oci-image");
    assert_eq!(oci["repo_tag"], "limnium/restore:snapshot-1");
    assert_eq!(oci["files"], 2);
    let oci_tar = std::fs::read(&oci_path).expect("oci tar");
    assert_eq!(&oci_tar[257..263], b"ustar\0");
    let oci_text = String::from_utf8_lossy(&oci_tar);
    assert!(oci_text.contains("oci-layout"));
    assert!(oci_text.contains("index.json"));
    let alias_path = work.join("image-alias.tar");
    let alias = run_json(
        &[
            "restore",
            "1",
            "--export",
            "docker-image",
            "--to",
            alias_path.to_str().expect("path"),
            "--json",
        ],
        &vault,
    );
    assert_eq!(alias["format"], "oci-image");
    assert_eq!(alias["sha256"], oci["sha256"]);

    // Kubernetes PVC directory and TAR packages.
    let pkg_dir = work.join("pvc-restore");
    let pvc = run_json(
        &[
            "restore",
            "1",
            "--export",
            "k8s-pvc",
            "--to",
            pkg_dir.to_str().expect("path"),
            "--json",
        ],
        &vault,
    );
    assert_eq!(pvc["format"], "k8s-pvc");
    assert_eq!(pvc["archive"], false);
    assert_eq!(pvc["pvc_name"], "pvc-restore");
    for file in [
        "data.tar.gz",
        "pvc.yaml",
        "restore-pod.yaml",
        "restore.sh",
        "manifest.json",
    ] {
        assert!(pkg_dir.join(file).is_file(), "missing {file}");
    }
    assert!(std::fs::read_to_string(pkg_dir.join("restore.sh"))
        .expect("restore.sh")
        .contains("kubectl cp data.tar.gz"));
    let pkg_tar = work.join("pvc-restore.tar");
    let pvc_tar = run_json(
        &[
            "restore",
            "1",
            "--export",
            "k8s-pvc",
            "--to",
            pkg_tar.to_str().expect("path"),
            "--json",
        ],
        &vault,
    );
    assert_eq!(pvc_tar["archive"], true);
    assert_eq!(pvc_tar["package_sha256"].as_str().map(str::len), Some(64));
    assert!(pkg_tar.is_file());

    // Validation errors.
    let unknown = run_fail(&["restore", "1", "--export", "bogus", "--to", "x"], &vault);
    assert!(
        unknown.contains("supported: docker-volume, oci-image, k8s-pvc, qcow2, vhdx, vmdk, vhd"),
        "{unknown}"
    );
    let path_error = run_fail(
        &[
            "restore",
            "1",
            "--export",
            "oci-image",
            "--path",
            "docs",
            "--to",
            "x.tar",
        ],
        &vault,
    );
    assert!(
        path_error.contains("does not support --path"),
        "{path_error}"
    );
    let initramfs_error = run_fail(
        &[
            "restore",
            "1",
            "--export",
            "oci-image",
            "--initramfs-to",
            "initramfs.cpio.gz",
            "--to",
            work.join("y.tar").to_str().expect("path"),
        ],
        &vault,
    );
    assert!(
        initramfs_error.contains("--initramfs-to"),
        "{initramfs_error}"
    );

    // NBD / iSCSI scripts.
    let scripts_dir = work.join("nbd-scripts");
    let scripts = run_json(
        &[
            "export",
            "nbd-scripts",
            "--snapshot",
            "1",
            "--listen",
            "unix:/tmp/limnium-nbd.sock",
            "--out",
            scripts_dir.to_str().expect("path"),
            "--json",
        ],
        &vault,
    );
    assert_eq!(scripts["format"], "nbd-connect-scripts");
    assert_eq!(scripts["auth_required"], false);
    assert_eq!(scripts["files"].as_array().expect("files").len(), 4);
    assert!(scripts_dir.join("nbd-linux.sh").is_file());
    assert!(scripts_dir.join("iscsi-gateway.sh").is_file());
    assert!(scripts_dir.join("iscsi-client.sh").is_file());
    assert!(scripts_dir.join("README.md").is_file());
    assert!(!scripts_dir.join("nbd_auth_proxy.py").exists());
    let linux = std::fs::read_to_string(scripts_dir.join("nbd-linux.sh")).expect("linux");
    assert!(
        linux.contains("nbd-client -unix '/tmp/limnium-nbd.sock'"),
        "{linux}"
    );
    assert!(linux.contains("mount -o ro"), "{linux}");
    let gateway = std::fs::read_to_string(scripts_dir.join("iscsi-gateway.sh")).expect("gateway");
    assert!(gateway.contains("targetcli"), "{gateway}");
    assert!(gateway.contains("restore-1"), "{gateway}");
    // Existing non-empty directory requires --overwrite.
    let overwrite_error = run_fail(
        &[
            "export",
            "nbd-scripts",
            "--snapshot",
            "1",
            "--listen",
            "unix:/tmp/limnium-nbd.sock",
            "--out",
            scripts_dir.to_str().expect("path"),
        ],
        &vault,
    );
    assert!(
        overwrite_error.contains("already exists"),
        "{overwrite_error}"
    );
    let auth_scripts_dir = work.join("nbd-auth-scripts");
    let auth_scripts = run_json(
        &[
            "export",
            "nbd-scripts",
            "--snapshot",
            "2",
            "--listen",
            "127.0.0.1:10809",
            "--auth-token-ref",
            "env:LIMNIUM_NBD_TOKEN",
            "--out",
            auth_scripts_dir.to_str().expect("path"),
            "--json",
        ],
        &vault,
    );
    assert_eq!(auth_scripts["auth_required"], true);
    assert_eq!(auth_scripts["files"].as_array().expect("files").len(), 5);
    assert!(auth_scripts_dir.join("nbd_auth_proxy.py").is_file());
    let all = std::fs::read_to_string(auth_scripts_dir.join("nbd-linux.sh")).expect("linux")
        + &std::fs::read_to_string(auth_scripts_dir.join("nbd_auth_proxy.py")).expect("proxy");
    assert!(!all.contains("Bearer lm"), "no token embedded");
    assert!(all.contains("LIMNIUM_NBD_TOKEN"));
    let bad_ref = run_fail(
        &[
            "export",
            "nbd-scripts",
            "--snapshot",
            "1",
            "--listen",
            "127.0.0.1:10809",
            "--auth-token-ref",
            "raw-secret",
            "--out",
            work.join("bad-scripts").to_str().expect("path"),
        ],
        &vault,
    );
    assert!(bad_ref.contains("credential reference"), "{bad_ref}");
}

#[test]
#[allow(clippy::too_many_lines)]
fn cli_companion_pair_alerts_approvals_and_serve_flag() {
    let work = workdir("companion");
    let _guard = Guard(work.clone());
    let vault = work.join("vault");
    run_json(&["init", "--json"], &vault);

    let pair = run_json(
        &[
            "companion",
            "pair",
            "--label",
            "phone",
            "--url",
            "https://vault.example:7878",
            "--snapshot",
            "1",
            "--path-prefix",
            "docs",
            "--approve",
            "--json",
        ],
        &vault,
    );
    assert_eq!(pair["format"], "limnium-companion-pair");
    let token = pair["token"].as_str().expect("token").to_string();
    assert!(token.starts_with("lms_"));
    let uri = pair["pairing_uri"].as_str().expect("uri");
    assert!(uri.starts_with("limnium://pair?"), "{uri}");
    assert!(uri.contains("approve=1"), "{uri}");
    assert!(uri.contains("https%3A%2F%2Fvault.example%3A7878"), "{uri}");
    assert_eq!(pair["approve"], true);
    assert_eq!(pair["path_prefix"], "docs");
    let serve_config = std::fs::read_to_string(vault.join("serve.json")).expect("serve.json");
    assert!(!serve_config.contains(&token), "raw token persisted");
    assert!(serve_config.contains("sha256:"));
    assert!(serve_config.contains("\"approve\": true"));
    let tokens = run_json(&["serve", "token", "list", "--json"], &vault);
    let listed = &tokens["tokens"][0];
    assert_eq!(listed["label"], "phone");
    assert_eq!(listed["approve"], true);
    assert_eq!(listed["write"], false);
    assert_eq!(listed["snapshots"], serde_json::json!([1]));
    assert_eq!(listed["path_prefix"], "docs");
    // Plain token without approve capability.
    run_json(
        &["serve", "token", "add", "--label", "viewer", "--json"],
        &vault,
    );
    let tokens = run_json(&["serve", "token", "list", "--json"], &vault);
    let viewer = tokens["tokens"]
        .as_array()
        .expect("tokens")
        .iter()
        .find(|token| token["label"] == "viewer")
        .expect("viewer");
    assert_eq!(viewer["approve"], false);

    // Approvals via CLI.
    let approval = run_json(
        &[
            "companion",
            "approvals",
            "request",
            "--action",
            "restore",
            "--summary",
            "Restore docs/note.txt",
            "--snapshot",
            "1",
            "--path",
            "docs",
            "--expires-in-minutes",
            "10",
            "--id",
            "apr-cli-1",
            "--json",
        ],
        &vault,
    );
    assert_eq!(approval["id"], "apr-cli-1");
    assert_eq!(approval["status"], "pending");
    let listed = run_json(
        &[
            "companion",
            "approvals",
            "list",
            "--status",
            "pending",
            "--json",
        ],
        &vault,
    );
    assert_eq!(listed["approvals"].as_array().expect("list").len(), 1);
    let decided = run_json(
        &[
            "companion",
            "approvals",
            "decide",
            "apr-cli-1",
            "--decision",
            "approve",
            "--approver",
            "phone",
            "--comment",
            "looks good",
            "--json",
        ],
        &vault,
    );
    assert_eq!(decided["status"], "approved");
    assert_eq!(decided["decided_by"], "phone");
    let again = run_fail(
        &[
            "companion",
            "approvals",
            "decide",
            "apr-cli-1",
            "--decision",
            "deny",
        ],
        &vault,
    );
    assert!(again.contains("cannot be decided"), "{again}");
    let denied = run_json(
        &[
            "companion",
            "approvals",
            "request",
            "--action",
            "mcp.tool",
            "--summary",
            "Run tool",
            "--id",
            "apr-cli-2",
            "--json",
        ],
        &vault,
    );
    assert_eq!(denied["status"], "pending");
    let denied = run_json(
        &[
            "companion",
            "approvals",
            "decide",
            "apr-cli-2",
            "--decision",
            "deny",
            "--approver",
            "phone",
            "--json",
        ],
        &vault,
    );
    assert_eq!(denied["status"], "denied");
    let missing = run_fail(
        &[
            "companion",
            "approvals",
            "decide",
            "apr-missing",
            "--decision",
            "approve",
        ],
        &vault,
    );
    assert!(missing.contains("not found"), "{missing}");
    // Audit log written by decisions.
    let audit = std::fs::read_to_string(vault.join("companion-audit.jsonl")).expect("audit");
    assert!(audit.contains("\"approval_id\":\"apr-cli-1\""), "{audit}");
    assert!(audit.contains("\"decision\":\"approved\""), "{audit}");

    // Alert center via CLI: seed alerts.json, list, ack.
    std::fs::create_dir_all(&vault).expect("vault");
    std::fs::write(
        vault.join("alerts.json"),
        serde_json::to_vec(&serde_json::json!({
            "schema": 1,
            "alerts": [
                {"ts_ms": 1000, "kind": "snapshot_failure", "title": "Snapshot failed", "message": "redacted message"},
                {"ts_ms": 2000, "kind": "low_space", "title": "Low space", "message": "disk almost full"}
            ]
        }))
        .expect("alerts json"),
    )
    .expect("write alerts");
    let alerts = run_json(&["companion", "alerts", "list", "--json"], &vault);
    let alert_list = alerts["alerts"].as_array().expect("alerts");
    assert_eq!(alert_list.len(), 2);
    assert_eq!(alert_list[0]["acked"], false);
    run_json(
        &["companion", "alerts", "ack", "--ts-ms", "1000", "--json"],
        &vault,
    );
    let alerts = run_json(&["companion", "alerts", "list", "--json"], &vault);
    assert_eq!(alerts["alerts"][0]["acked"], true);
    assert_eq!(alerts["alerts"][1]["acked"], false);
    assert!(
        run_fail(&["companion", "alerts", "ack", "--ts-ms", "999"], &vault).contains("not found")
    );

    // Live `limnium serve --companion` smoke test.
    let mut child = Command::new(env!("CARGO_BIN_EXE_limnium"))
        .args([
            "serve",
            "--bind",
            "127.0.0.1:0",
            "--token",
            "admin=serve-admin-token",
            "--companion",
            "--json",
        ])
        .env("LIMNIUM_VAULT", &vault)
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn serve");
    let stdout = child.stdout.take().expect("stdout");
    let mut reader = BufReader::new(stdout);
    let mut line = String::new();
    reader.read_line(&mut line).expect("read startup line");
    let startup: serde_json::Value = serde_json::from_str(line.trim())
        .unwrap_or_else(|error| panic!("startup json: {error}: {line}"));
    assert_eq!(startup["companion"], true);
    let base = startup["url"].as_str().expect("url").to_string();
    let guard = ChildGuard(Some(child));
    let client = limnium_core::http::HttpClient::new(&base, None).expect("client");
    let page = client.get("/companion").expect("companion page");
    assert_eq!(page.status, 200);
    assert!(page.body_text().contains("Limnium Companion"));
    let auth_client =
        limnium_core::http::HttpClient::new(&base, Some("serve-admin-token".to_string()))
            .expect("auth client");
    let caps = auth_client
        .get("/companion/api/capabilities")
        .expect("capabilities");
    assert_eq!(caps.status, 200);
    let caps: serde_json::Value = serde_json::from_slice(&caps.body).expect("caps json");
    assert_eq!(caps["approve"], true);
    assert_eq!(caps["scoped"], false);
    drop(guard);
}

#[test]
#[allow(clippy::too_many_lines)]
fn cli_plugin_sdk_validate_invoke_and_conformance() {
    let work = workdir("plugin");
    let _guard = Guard(work.clone());
    let vault = work.join("vault");
    let repo = repo_root();
    let example = repo.join("examples/plugins/echo-transform");

    let validated = run_json(
        &[
            "plugin",
            "validate",
            example.to_str().expect("path"),
            "--json",
        ],
        &vault,
    );
    assert_eq!(validated["valid"], true);
    assert_eq!(validated["manifest"]["name"], "echo-transform");
    assert_eq!(validated["manifest"]["kind"], "transform");
    assert_eq!(validated["manifest"]["api_version"], 1);
    let manifest_file = example.join("limnium-plugin.json");
    let validated_file = run_json(
        &[
            "plugin",
            "validate",
            manifest_file.to_str().expect("path"),
            "--json",
        ],
        &vault,
    );
    assert_eq!(validated_file["manifest"]["version"], "0.1.0");
    let listed = run_json(
        &[
            "plugin",
            "list",
            "--dir",
            repo.join("examples/plugins").to_str().expect("path"),
            "--json",
        ],
        &vault,
    );
    assert!(listed["plugins"]
        .as_array()
        .expect("plugins")
        .iter()
        .any(|plugin| plugin["name"] == "echo-transform" && plugin["kind"] == "transform"));
    // Invalid manifest.
    let bad_manifest = work.join("bad/limnium-plugin.json");
    std::fs::create_dir_all(bad_manifest.parent().expect("parent")).expect("bad dir");
    std::fs::write(
        &bad_manifest,
        r#"{"name":"Bad Name","version":"1","api_version":2,"kind":"transform","entrypoint":[]}"#,
    )
    .expect("bad manifest");
    let error = run_fail(
        &[
            "plugin",
            "validate",
            work.join("bad").to_str().expect("path"),
        ],
        &vault,
    );
    assert!(
        error.contains("invalid") || error.contains("name"),
        "{error}"
    );

    // Conformance vectors and schema files are present and valid JSON.
    let vectors: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(repo.join("conformance/plugins/echo_transform.json"))
            .expect("vectors"),
    )
    .expect("vectors json");
    assert_eq!(vectors["api_version"], 1);
    assert_eq!(vectors["cases"].as_array().expect("cases").len(), 3);
    let schema: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(repo.join("conformance/plugins/manifest.schema.json"))
            .expect("schema"),
    )
    .expect("schema json");
    assert_eq!(
        schema["$schema"],
        "https://json-schema.org/draft/2020-12/schema"
    );

    let Some(python) = find_program(&["python3", "python"]) else {
        eprintln!("skipping plugin execution: no python interpreter on PATH");
        return;
    };
    // Stage the example plugin with the detected interpreter.
    let staged = work.join("staged-echo");
    std::fs::create_dir_all(&staged).expect("staged");
    std::fs::copy(example.join("plugin.py"), staged.join("plugin.py")).expect("copy plugin");
    let mut manifest: serde_json::Value = serde_json::from_slice(
        &std::fs::read(example.join("limnium-plugin.json")).expect("manifest"),
    )
    .expect("manifest json");
    manifest["entrypoint"] = serde_json::json!([python, "plugin.py"]);
    std::fs::write(
        staged.join("limnium-plugin.json"),
        serde_json::to_vec_pretty(&manifest).expect("json"),
    )
    .expect("write staged manifest");
    let hello = run_json(
        &["plugin", "hello", staged.to_str().expect("path"), "--json"],
        &vault,
    );
    assert_eq!(hello["plugin"], "echo-transform");
    assert_eq!(hello["hello"]["kind"], "transform");
    assert_eq!(hello["hello"]["name"], "echo-transform");
    let transformed = run_json(
        &[
            "plugin",
            "invoke",
            staged.to_str().expect("path"),
            "--operation",
            "transform",
            "--context",
            r#"{"source":"docs","tag":"one"}"#,
            "--input",
            r#"{"text":"hello lake"}"#,
            "--json",
        ],
        &vault,
    );
    assert_eq!(
        transformed["result"]["output"],
        serde_json::json!({"text": "HELLO LAKE", "length": 10, "context_keys": ["source", "tag"]})
    );
    let stored = run_json(
        &[
            "plugin",
            "invoke",
            staged.to_str().expect("path"),
            "--operation",
            "transform",
            "--context",
            r#"{"alpha":"a","zeta":"z"}"#,
            "--input",
            r#"{"text":"Lake 2027"}"#,
            "--json",
        ],
        &vault,
    );
    assert_eq!(
        stored["result"]["output"],
        serde_json::json!({"text": "LAKE 2027", "length": 9, "context_keys": ["alpha", "zeta"]})
    );
    let bad_op = run_fail(
        &[
            "plugin",
            "invoke",
            staged.to_str().expect("path"),
            "--operation",
            "source.list",
        ],
        &vault,
    );
    assert!(
        bad_op.contains("not valid") || bad_op.contains("must be"),
        "{bad_op}"
    );
    let bad_context = run_fail(
        &[
            "plugin",
            "invoke",
            staged.to_str().expect("path"),
            "--operation",
            "transform",
            "--context",
            "{not json",
        ],
        &vault,
    );
    assert!(bad_context.contains("context"), "{bad_context}");
}

#[test]
#[allow(clippy::too_many_lines)]
fn sdk_python_node_sbom_and_rust_examples_pass_against_a_vault() {
    let work = workdir("sdk");
    let _guard = Guard(work.clone());
    let repo = repo_root();
    let binary = env!("CARGO_BIN_EXE_limnium");

    if let Some(python) = find_program(&["python3", "python"]) {
        let out = Command::new(&python)
            .arg(repo.join("sdk/python/test_sdk.py"))
            .env("LIMNIUM_BIN", binary)
            .output()
            .expect("run python sdk test");
        assert!(
            out.status.success(),
            "python sdk test failed:\nstdout: {}\nstderr: {}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(String::from_utf8_lossy(&out.stdout).contains("PYTHON_SDK_OK"));

        // SBOM generation is deterministic and well-formed.
        let sbom_one = work.join("sbom1.json");
        let sbom_two = work.join("sbom2.json");
        for target in [&sbom_one, &sbom_two] {
            let out = Command::new(&python)
                .arg(repo.join("scripts/generate-sbom.py"))
                .arg("--lock")
                .arg(repo.join("Cargo.lock"))
                .arg("--output")
                .arg(target)
                .env("SOURCE_DATE_EPOCH", "1700000000")
                .output()
                .expect("run sbom");
            assert!(
                out.status.success(),
                "sbom failed: {}",
                String::from_utf8_lossy(&out.stderr)
            );
        }
        let one = std::fs::read_to_string(&sbom_one).expect("sbom");
        let two = std::fs::read_to_string(&sbom_two).expect("sbom2");
        assert_eq!(one, two, "SBOM must be deterministic");
        let sbom: serde_json::Value = serde_json::from_str(&one).expect("sbom json");
        assert_eq!(sbom["bomFormat"], "CycloneDX");
        assert_eq!(sbom["specVersion"], "1.5");
        assert!(sbom["serialNumber"]
            .as_str()
            .expect("serial")
            .starts_with("urn:uuid:"));
        assert_eq!(sbom["metadata"]["timestamp"], "2023-11-14T22:13:20Z");
        let components = sbom["components"].as_array().expect("components");
        assert!(components.len() > 100, "{}", components.len());
        assert!(components.iter().all(|component| {
            component["purl"]
                .as_str()
                .is_some_and(|purl| purl.starts_with("pkg:cargo/"))
                && component["bom-ref"].as_str().is_some()
        }));
        assert!(components
            .iter()
            .any(|component| component["name"] == "serde" && component["version"].is_string()));
    } else {
        eprintln!("skipping Python SDK/SBOM tests: no python interpreter on PATH");
    }

    if let Some(node) = find_program(&["node"]) {
        let out = Command::new(&node)
            .arg(repo.join("sdk/js/test_sdk.mjs"))
            .env("LIMNIUM_BIN", binary)
            .output()
            .expect("run node sdk test");
        assert!(
            out.status.success(),
            "node sdk test failed:\nstdout: {}\nstderr: {}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(String::from_utf8_lossy(&out.stdout).contains("JS_SDK_OK"));
    } else {
        eprintln!("skipping JavaScript SDK test: node not on PATH");
    }

    // Rust SDK surface: limnium-core itself (mirrors sdk/rust/README.md).
    let vault_dir = work.join("rust-vault");
    let source = work.join("rust-src");
    std::fs::create_dir_all(&source).expect("src");
    std::fs::write(source.join("rust.txt"), b"rust sdk content\n").expect("file");
    {
        let mut vault = limnium_core::Vault::open(&vault_dir).expect("open vault");
        let report = vault
            .snapshot(
                &source,
                "rust-sdk",
                &limnium_core::SnapshotOptions::default(),
            )
            .expect("snapshot");
        assert_eq!(report.seq, 1);
        let restored = work.join("rust-restored");
        let restore = vault
            .restore_with(
                1,
                None,
                &restored,
                &limnium_core::RestoreOptions {
                    overwrite: true,
                    ..limnium_core::RestoreOptions::default()
                },
            )
            .expect("restore");
        assert!(restore.bytes > 0);
        assert_eq!(
            std::fs::read(restored.join("rust.txt")).expect("restored file"),
            b"rust sdk content\n"
        );
        let hits = limnium_core::search::search_vault(
            &mut vault,
            &limnium_core::search::SearchQuery {
                query: "rust".to_string(),
                ..limnium_core::search::SearchQuery::default()
            },
        )
        .expect("search");
        assert!(!hits.hits.is_empty());
    }
    let sdk_readme = std::fs::read_to_string(repo.join("sdk/rust/README.md")).expect("sdk readme");
    assert!(sdk_readme.contains("Python"));
    assert!(sdk_readme.contains("JavaScript"));
    assert!(sdk_readme.contains("limnium-core"));
}

#[test]
#[allow(clippy::too_many_lines)]
fn packaging_recipes_completions_manpages_and_docs_smoke_checks() {
    let work = workdir("packaging");
    let _guard = Guard(work.clone());
    let repo = repo_root();
    let read = |relative: &str| -> String {
        let path = repo.join(relative);
        std::fs::read_to_string(&path).unwrap_or_else(|error| panic!("{}: {error}", path.display()))
    };

    // Container recipe.
    let dockerfile = read("packaging/docker/Dockerfile");
    for needle in [
        "FROM rust:1.85",
        "cargo build --release --locked -p limnium-cli --bins",
        "useradd --system --uid 10001",
        "USER limnium",
        "HEALTHCHECK",
        "COPY packaging/docker/entrypoint.sh",
        "ENTRYPOINT [\"/usr/local/bin/limnium-entrypoint\"]",
    ] {
        assert!(dockerfile.contains(needle), "Dockerfile lacks {needle:?}");
    }
    assert!(!dockerfile.contains("limnium-app\""));
    let entrypoint = read("packaging/docker/entrypoint.sh");
    assert!(entrypoint.contains("limnium --vault"));
    assert!(entrypoint.contains("init"));
    assert!(entrypoint.contains("exec \"$@\""));

    // Helm chart.
    let chart = read("packaging/helm/limnium/Chart.yaml");
    assert!(chart.contains("apiVersion: v2"));
    assert!(chart.contains("name: limnium"));
    let cargo = read("Cargo.toml");
    let workspace_version = cargo
        .lines()
        .find_map(|line| {
            line.trim()
                .strip_prefix("version = \"")
                .and_then(|rest| rest.strip_suffix('"'))
        })
        .expect("workspace version");
    assert!(
        chart.contains(&format!("version: {workspace_version}")),
        "{chart}"
    );
    assert!(
        chart.contains(&format!("appVersion: \"{workspace_version}\"")),
        "{chart}"
    );
    let values = read("packaging/helm/limnium/values.yaml");
    for needle in [
        "repository: ghcr.io/limnium/limnium",
        "existingClaim",
        "readOnlyRootFilesystem: true",
        "runAsNonRoot: true",
        "existingSecret",
    ] {
        assert!(values.contains(needle), "values.yaml lacks {needle:?}");
    }
    let deployment = read("packaging/helm/limnium/templates/deployment.yaml");
    for needle in [
        "type: Recreate",
        "claimName:",
        "LIMNIUM_VAULT",
        "securityContext",
    ] {
        assert!(deployment.contains(needle), "deployment lacks {needle:?}");
    }
    assert!(
        read("packaging/helm/limnium/templates/pvc.yaml").contains("kind: PersistentVolumeClaim")
    );
    assert!(read("packaging/helm/limnium/templates/service.yaml").contains("kind: Service"));
    assert!(read("packaging/helm/limnium/templates/_helpers.tpl").contains("limnium.fullname"));

    // Ansible playbook.
    let ansible = read("packaging/ansible/limnium.yml");
    for needle in [
        "limniumd.service.j2",
        "ansible.builtin.systemd",
        "limnium_vault",
        "checksum: \"sha256:",
    ] {
        assert!(
            ansible.contains(needle),
            "ansible playbook lacks {needle:?}"
        );
    }
    let unit = read("packaging/ansible/limniumd.service.j2");
    for needle in [
        "ExecStart=/usr/local/bin/limniumd run",
        "NoNewPrivileges=true",
        "ProtectSystem=strict",
        "ReadWritePaths={{ limnium_vault }}",
    ] {
        assert!(unit.contains(needle), "systemd template lacks {needle:?}");
    }

    // Windows MSIX manifest.
    let msix = read("packaging/msix/AppxManifest.xml");
    for needle in [
        "<Identity",
        "Publisher=\"CN=Limnium\"",
        "Limnium.exe",
        "windows.protocol",
        "Name=\"limnium\"",
        "runFullTrust",
    ] {
        assert!(msix.contains(needle), "AppxManifest lacks {needle:?}");
    }
    assert!(!msix.contains(".pfx") && !msix.contains("BEGIN CERTIFICATE"));

    // Docs present with owner-gated guidance.
    for relative in [
        "docs/distribution.md",
        "docs/appliance.md",
        "docs/mobile-companion.md",
        "docs/plugin-sdk.md",
        "docs/marketplace.md",
        "docs/universal-restore.md",
    ] {
        assert!(repo.join(relative).is_file(), "missing doc {relative}");
    }
    let marketplace = read("docs/marketplace.md");
    assert!(marketplace.contains("owner-gated"));
    assert!(marketplace.contains("Owner"));
    assert!(marketplace.contains("MSIX"));
    assert!(marketplace.contains("GHCR"));
    let distribution = read("docs/distribution.md");
    assert!(distribution.contains("packaging/helm/limnium/"));
    assert!(distribution.contains("generate-sbom.py"));
    let restore_doc = read("docs/universal-restore.md");
    assert!(restore_doc.contains("VMDK and VHD disk images"));
    assert!(restore_doc.contains("OCI / Docker container image"));
    assert!(restore_doc.contains("Kubernetes PVC restore package"));
    assert!(restore_doc.contains("NBD / iSCSI client scripts"));

    // Examples, conformance vectors, SDK files.
    for relative in [
        "examples/plugins/echo-transform/limnium-plugin.json",
        "examples/plugins/echo-transform/plugin.py",
        "examples/plugins/pre-snapshot-hook.sh",
        "conformance/plugins/manifest.schema.json",
        "conformance/plugins/echo_transform.json",
        "sdk/python/limnium/__init__.py",
        "sdk/python/test_sdk.py",
        "sdk/js/limnium.mjs",
        "sdk/js/test_sdk.mjs",
        "sdk/js/package.json",
        "scripts/generate-sbom.py",
    ] {
        assert!(repo.join(relative).is_file(), "missing {relative}");
    }
    let package_json: serde_json::Value =
        serde_json::from_str(&read("sdk/js/package.json")).expect("package.json");
    assert_eq!(package_json["type"], "module");
    assert_eq!(package_json["version"], workspace_version);
    assert_eq!(package_json["engines"]["node"], ">=18");

    // Shell completions and man pages cover the new commands.
    let vault = work.join("vault");
    let completions = run(&["completions", "--shell", "bash"], &vault);
    assert!(completions.status.success());
    let completions_text = String::from_utf8_lossy(&completions.stdout);
    for command in ["companion", "plugin", "nbd-scripts", "export", "restore"] {
        assert!(
            completions_text.contains(command),
            "bash completions lack {command}"
        );
    }
    let man_dir = work.join("man");
    let man = run(&["man", "--out", man_dir.to_str().expect("path")], &vault);
    assert!(
        man.status.success(),
        "{}",
        String::from_utf8_lossy(&man.stderr)
    );
    for page in [
        "limnium-companion.1",
        "limnium-plugin.1",
        "limnium-export.1",
        "limnium-restore.1",
    ] {
        assert!(man_dir.join(page).is_file(), "missing man page {page}");
    }

    let _ = vault;
}
