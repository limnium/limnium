//! Acceptance tests for the `BagIt` 1.0 and RO-Crate export/verify (#327).

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use limnium_core::bagit::{
    export_bagit, verify_bagit, BagitOptions, ROCRATE_FILE, SNAPSHOT_TAG_FILE,
};
use limnium_core::{SnapshotOptions, Vault};

fn workdir(name: &str) -> PathBuf {
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("limnium-bagit-{}-{name}-{n}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("workdir");
    dir
}

struct Guard(PathBuf);

impl Drop for Guard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn write(path: &Path, bytes: &[u8]) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).expect("parent");
    }
    fs::write(path, bytes).expect("write");
}

fn tree(dir: &Path) -> BTreeMap<String, Vec<u8>> {
    fn walk(root: &Path, dir: &Path, out: &mut BTreeMap<String, Vec<u8>>) {
        let mut entries = fs::read_dir(dir)
            .expect("read_dir")
            .collect::<std::io::Result<Vec<_>>>()
            .expect("entries");
        entries.sort_by_key(std::fs::DirEntry::file_name);
        for entry in entries {
            let path = entry.path();
            let rel = path
                .strip_prefix(root)
                .expect("rel")
                .to_string_lossy()
                .replace('\\', "/");
            let meta = fs::symlink_metadata(&path).expect("meta");
            if meta.file_type().is_symlink() {
                let target = fs::read_link(&path).expect("target");
                out.insert(
                    format!("symlink:{rel}"),
                    target.to_string_lossy().as_bytes().to_vec(),
                );
            } else if meta.is_dir() {
                out.insert(format!("dir:{rel}"), Vec::new());
                walk(root, &path, out);
            } else {
                out.insert(rel, fs::read(&path).expect("read"));
            }
        }
    }
    let mut out = BTreeMap::new();
    walk(dir, dir, &mut out);
    out
}

fn setup(name: &str) -> (PathBuf, Guard, PathBuf, u64) {
    let work = workdir(name);
    let guard = Guard(work.clone());
    let vault_dir = work.join("vault");
    let src = work.join("src");
    write(&src.join("docs/alpha.txt"), b"alpha snapshot content\n");
    write(&src.join("docs/100% done.txt"), b"percent in name\n");
    write(&src.join("root.bin"), &[0u8, 1, 2, 3, 255, 128, 64]);
    fs::create_dir_all(src.join("empty")).expect("empty dir");
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink("root.bin", src.join("link.bin")).expect("symlink");
    }
    let mut vault = Vault::open(&vault_dir).expect("open");
    let seq = 1;
    let entry = vault
        .snapshot(&src, "preservation", &SnapshotOptions::default())
        .expect("snapshot");
    assert_eq!(entry.seq, seq);
    (work, guard, vault_dir, seq)
}

#[test]
#[allow(clippy::too_many_lines)]
fn bagit_export_is_valid_deterministic_and_roundtrips_payload() {
    let (work, _guard, vault_dir, seq) = setup("export");
    let mut vault = Vault::open(&vault_dir).expect("open");
    let bag_one = work.join("bag-one");
    let options = BagitOptions {
        rocrate: true,
        source_organization: Some("Example Archive".to_string()),
        contact: Some("Ada Lovelace <ada@example.org>".to_string()),
        description: Some("Board minutes 2027".to_string()),
    };
    let report = export_bagit(&mut vault, seq, &bag_one, &options).expect("export");
    assert_eq!(report.snapshot, seq);
    assert_eq!(report.bagit_version, "1.0");
    assert_eq!(report.payload_files, 3);
    assert!(report.rocrate);
    assert_eq!(report.bagging_date.len(), 10);
    assert!(report
        .external_identifier
        .starts_with("urn:limnium:snapshot:1:"));

    // BagIt structure and bag-info.
    let bagit = fs::read_to_string(bag_one.join("bagit.txt")).expect("bagit.txt");
    assert_eq!(
        bagit,
        "BagIt-Version: 1.0\nTag-File-Character-Encoding: UTF-8\n"
    );
    let bag_info = fs::read_to_string(bag_one.join("bag-info.txt")).expect("bag-info");
    assert!(bag_info.contains("Source-Organization: Example Archive\n"));
    assert!(bag_info.contains("Contact-Name: Ada Lovelace\n"));
    assert!(bag_info.contains("Contact-Email: ada@example.org\n"));
    assert!(bag_info.contains("External-Description: Board minutes 2027\n"));
    assert!(bag_info.contains(&format!("Bagging-Date: {}\n", report.bagging_date)));
    assert!(bag_info.contains(&format!(
        "Payload-Oxum: {}.{}\n",
        report.payload_bytes, report.payload_files
    )));
    assert!(bag_info.contains(&format!("Limnium-Snapshot-Seq: {seq}\n")));

    // Payload manifest uses SHA-256, percent-encodes `%`, and includes data/ paths.
    let manifest = fs::read_to_string(bag_one.join("manifest-sha256.txt")).expect("manifest");
    assert!(manifest.contains("  data/docs/alpha.txt\n"));
    assert!(manifest.contains("  data/docs/100%25 done.txt\n"));
    assert!(manifest.contains("  data/root.bin\n"));
    assert!(
        !manifest.contains("link.bin"),
        "symlinks are not hashed as files"
    );

    // Snapshot tag records symlinks (unix) + root.
    let tag: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(bag_one.join(SNAPSHOT_TAG_FILE)).expect("tag"))
            .expect("tag json");
    assert_eq!(tag["snapshot"]["seq"], seq);
    assert_eq!(tag["snapshot"]["root"], report.manifest_root.as_str());
    #[cfg(unix)]
    {
        assert_eq!(tag["symlinks"][0]["path"], "link.bin");
        assert_eq!(tag["symlinks"][0]["target"], "root.bin");
    }

    // RO-Crate describes the payload with sizes and sha256.
    let rocrate: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(bag_one.join(ROCRATE_FILE)).expect("rocrate"))
            .expect("rocrate json");
    assert_eq!(rocrate["@context"], "https://w3id.org/ro/crate/1.1/context");
    let graph = rocrate["@graph"].as_array().expect("graph");
    let dataset = graph
        .iter()
        .find(|node| node["@id"] == "./")
        .expect("dataset");
    assert_eq!(dataset["@type"], "Dataset");
    assert_eq!(dataset["description"], "Board minutes 2027");
    assert_eq!(dataset["hasPart"].as_array().expect("parts").len(), 3);
    let alpha = graph
        .iter()
        .find(|node| node["@id"] == "data/docs/alpha.txt")
        .expect("alpha entity");
    assert_eq!(alpha["@type"], "File");
    assert_eq!(alpha["contentSize"], 23);
    assert_eq!(alpha["sha256"].as_str().expect("sha").len(), 64);

    // Tag manifest covers every tag file.
    let tagmanifest =
        fs::read_to_string(bag_one.join("tagmanifest-sha256.txt")).expect("tagmanifest");
    for name in [
        "bagit.txt",
        "bag-info.txt",
        "manifest-sha256.txt",
        SNAPSHOT_TAG_FILE,
        ROCRATE_FILE,
    ] {
        assert!(
            tagmanifest.contains(&format!("  {name}\n")),
            "missing {name}"
        );
    }

    // Restored payload matches the source bytes.
    assert_eq!(
        fs::read(bag_one.join("data/docs/alpha.txt")).expect("alpha"),
        b"alpha snapshot content\n"
    );
    assert_eq!(
        fs::read(bag_one.join("data/docs/100% done.txt")).expect("percent"),
        b"percent in name\n"
    );
    assert!(bag_one.join("data/empty").is_dir());
    #[cfg(unix)]
    {
        let meta = fs::symlink_metadata(bag_one.join("data/link.bin")).expect("link meta");
        assert!(meta.file_type().is_symlink());
        assert_eq!(
            fs::read_link(bag_one.join("data/link.bin")).expect("link"),
            PathBuf::from("root.bin")
        );
    }

    // Verify passes.
    let verification = verify_bagit(&bag_one).expect("verify");
    assert!(verification.ok, "errors: {:?}", verification.errors);
    assert_eq!(verification.payload_files, 3);
    assert_eq!(verification.payload_bytes, report.payload_bytes);
    assert_eq!(verification.snapshot, Some(seq));
    assert_eq!(
        verification.manifest_root,
        Some(report.manifest_root.clone())
    );
    assert!(verification.rocrate);
    assert_eq!(verification.tag_files, 5);

    // Deterministic: a second export has byte-identical files.
    let bag_two = work.join("bag-two");
    let _second = export_bagit(&mut vault, seq, &bag_two, &options).expect("export two");
    assert_eq!(tree(&bag_one), tree(&bag_two));

    // Non-empty destination is refused.
    let error = export_bagit(&mut vault, seq, &bag_one, &options).expect_err("non-empty");
    assert!(error.to_string().contains("not empty"));
    // Missing snapshot is refused.
    let error = export_bagit(&mut vault, 99, &work.join("missing"), &options).expect_err("seq");
    assert!(error.to_string().contains("snapshot 99 not found"));
}

#[test]
fn bagit_verify_detects_tampering_in_payload_tags_and_metadata() {
    let (work, _guard, vault_dir, seq) = setup("tamper");
    let mut vault = Vault::open(&vault_dir).expect("open");
    let options = BagitOptions {
        rocrate: true,
        ..BagitOptions::default()
    };

    // Modified payload file.
    let bag = work.join("payload-modified");
    export_bagit(&mut vault, seq, &bag, &options).expect("export");
    fs::write(bag.join("data/docs/alpha.txt"), b"tampered").expect("tamper");
    let verification = verify_bagit(&bag).expect("verify");
    assert!(!verification.ok);
    assert!(verification
        .errors
        .iter()
        .any(|error| error.contains("sha256 mismatch for \"data/docs/alpha.txt\"")));

    // Missing payload file + extra payload file.
    let bag = work.join("payload-missing");
    export_bagit(&mut vault, seq, &bag, &options).expect("export");
    fs::remove_file(bag.join("data/root.bin")).expect("remove");
    write(&bag.join("data/extra.txt"), b"not in manifest");
    let verification = verify_bagit(&bag).expect("verify");
    assert!(!verification.ok);
    assert!(verification
        .errors
        .iter()
        .any(|error| error.contains("missing payload file \"data/root.bin\"")));
    assert!(verification
        .errors
        .iter()
        .any(|error| error.contains("not listed in manifest: \"data/extra.txt\"")));

    // Payload-Oxum mismatch.
    let bag = work.join("oxum");
    export_bagit(&mut vault, seq, &bag, &options).expect("export");
    let info = fs::read_to_string(bag.join("bag-info.txt")).expect("info");
    let tampered = info
        .lines()
        .map(|line| {
            if line.starts_with("Payload-Oxum:") {
                "Payload-Oxum: 1.1"
            } else {
                line
            }
        })
        .collect::<Vec<_>>()
        .join("\n")
        + "\n";
    fs::write(bag.join("bag-info.txt"), tampered).expect("oxum");
    let verification = verify_bagit(&bag).expect("verify");
    assert!(!verification.ok);
    assert!(verification
        .errors
        .iter()
        .any(|error| error.contains("Payload-Oxum mismatch")));
    // The tagmanifest also catches the changed tag file.
    assert!(verification
        .errors
        .iter()
        .any(|error| error.contains("sha256 mismatch for tag file \"bag-info.txt\"")));

    // Malformed RO-Crate metadata.
    let bag = work.join("rocrate");
    export_bagit(&mut vault, seq, &bag, &options).expect("export");
    fs::write(bag.join(ROCRATE_FILE), b"{ not json").expect("rocrate");
    let verification = verify_bagit(&bag).expect("verify");
    assert!(!verification.ok);
    assert!(verification
        .errors
        .iter()
        .any(|error| error.contains("ro-crate-metadata.json")));

    // Missing tagmanifest.
    let bag = work.join("tagmanifest");
    export_bagit(&mut vault, seq, &bag, &options).expect("export");
    fs::remove_file(bag.join("tagmanifest-sha256.txt")).expect("remove tagmanifest");
    let verification = verify_bagit(&bag).expect("verify");
    assert!(!verification.ok);
    assert!(verification
        .errors
        .iter()
        .any(|error| error.contains("tagmanifest-sha256.txt: missing")));

    // Missing directory is an error, not a panic.
    let error = verify_bagit(&work.join("does-not-exist")).expect_err("missing dir");
    assert!(error
        .to_string()
        .contains("destination must be a directory"));
}

#[cfg(unix)]
#[test]
fn bagit_verify_checks_symlink_targets() {
    let (work, _guard, vault_dir, seq) = setup("symlink");
    let mut vault = Vault::open(&vault_dir).expect("open");
    let bag = work.join("bag");
    export_bagit(&mut vault, seq, &bag, &BagitOptions::default()).expect("export");
    let verification = verify_bagit(&bag).expect("verify");
    assert!(verification.ok, "errors: {:?}", verification.errors);

    // Replace the symlink with one pointing elsewhere.
    fs::remove_file(bag.join("data/link.bin")).expect("remove symlink");
    std::os::unix::fs::symlink("docs/alpha.txt", bag.join("data/link.bin")).expect("new link");
    let verification = verify_bagit(&bag).expect("verify");
    assert!(!verification.ok);
    assert!(verification
        .errors
        .iter()
        .any(|error| error.contains("symlink target mismatch for \"link.bin\"")));
}
