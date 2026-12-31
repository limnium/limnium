//! Plugin/hook SDK tests (#305): manifest validation, JSON-RPC 2.0
//! protocol codec, conformance vectors, and the example Python plugin
//! invoked over real stdio.
#![allow(clippy::similar_names, clippy::assert_is_empty)]

use std::path::PathBuf;
use std::time::Duration;

use limnium_core::plugin::{
    manifest_schema, validate_invoke, validate_plugin_dir, JsonRpcRequest, JsonRpcResponse,
    PluginHost, PluginKind, PluginManifest, METHOD_HELLO, METHOD_INVOKE, METHOD_SHUTDOWN,
};
use serde_json::{json, Value};

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("repo root")
        .to_path_buf()
}

fn example_plugin_dir() -> PathBuf {
    repo_root().join("examples/plugins/echo-transform")
}

fn example_manifest() -> PluginManifest {
    PluginManifest::load_from_dir(&example_plugin_dir()).expect("example manifest")
}

#[test]
fn manifest_validation_schema_and_event_subscriptions() {
    let manifest = example_manifest();
    assert_eq!(manifest.name, "echo-transform");
    assert_eq!(manifest.kind, PluginKind::Transform);
    assert_eq!(manifest.api_version, 1);
    assert!(manifest.subscribes_to("snapshot.completed"));
    assert!(!manifest.subscribes_to("snapshot.failed"));
    assert_eq!(PluginKind::parse("SOURCE"), Some(PluginKind::Source));
    assert_eq!(PluginKind::Destination.as_str(), "destination");
    assert_eq!(PluginKind::Transform.operations(), &["transform"]);

    let schema = manifest_schema();
    assert_eq!(
        schema["$schema"],
        "https://json-schema.org/draft/2020-12/schema"
    );
    assert_eq!(
        schema["required"],
        json!(["name", "version", "api_version", "kind", "entrypoint"])
    );
    assert_eq!(schema["properties"]["api_version"]["const"], 1);
    assert_eq!(
        schema["properties"]["kind"]["enum"],
        json!(["source", "destination", "transform"])
    );

    let minimal = br#"{"name":"tag-source","version":"1.2.3","api_version":1,"kind":"source","entrypoint":["tag-source"]}"#;
    let parsed = PluginManifest::parse(minimal).expect("minimal manifest");
    assert_eq!(parsed.description, "");
    assert!(parsed.capabilities.is_empty());
    assert!(parsed.events.is_empty());
    assert!(parsed.kind.operations().contains(&"source.list"));
    let prefix = PluginManifest::parse(
        br#"{"name":"hook","version":"0.1.0","api_version":1,"kind":"destination","entrypoint":["hook"],"events":["snapshot.*","audit.login"]}"#,
    )
    .expect("event prefix manifest");
    assert!(prefix.subscribes_to("snapshot.completed"));
    assert!(prefix.subscribes_to("audit.login"));
    assert!(!prefix.subscribes_to("audit.denied"));

    // Invalid manifests.
    let bad_cases: [(&str, &str); 9] = [
        (
            r#"{"name":"Bad Name","version":"0.1.0","api_version":1,"kind":"transform","entrypoint":["x"]}"#,
            "name",
        ),
        (
            r#"{"name":"x","version":"0.1.0","api_version":2,"kind":"transform","entrypoint":["x"]}"#,
            "api_version",
        ),
        (
            r#"{"name":"x","version":"0.1.0","api_version":1,"kind":"database","entrypoint":["x"]}"#,
            "database",
        ),
        (
            r#"{"name":"x","version":"0.1.0","api_version":1,"kind":"transform","entrypoint":[]}"#,
            "entrypoint",
        ),
        (
            r#"{"name":"x","version":"0.1.0","api_version":1,"kind":"transform","entrypoint":["x"],"capabilities":["read","read"]}"#,
            "duplicate",
        ),
        (
            r#"{"name":"x","version":"0.1.0","api_version":1,"kind":"transform","entrypoint":["x"],"events":["Bad Event!"]}"#,
            "event",
        ),
        (
            r#"{"name":"x","version":"0.1.0","api_version":1,"kind":"transform","entrypoint":["x"],"unknown":true}"#,
            "unknown",
        ),
        (
            r#"{"name":"x","version":"","api_version":1,"kind":"transform","entrypoint":["x"]}"#,
            "version",
        ),
        (
            r#"{"name":"x","version":"0.1.0","api_version":1,"kind":"transform"}"#,
            "entrypoint",
        ),
    ];
    for (bytes, needle) in bad_cases {
        let error = PluginManifest::parse(bytes.as_bytes())
            .expect_err(&format!("must reject manifest missing {needle}"));
        assert!(
            error.to_string().to_lowercase().contains(needle),
            "error `{error}` should mention {needle}"
        );
    }
    // validate_plugin_dir checks missing relative entrypoints.
    let work = std::env::temp_dir().join(format!("limnium-plugin-dir-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&work);
    std::fs::create_dir_all(&work).expect("dir");
    std::fs::write(
        work.join("limnium-plugin.json"),
        r#"{"name":"missing-script","version":"0.1.0","api_version":1,"kind":"transform","entrypoint":["./missing.py"]}"#,
    )
    .expect("manifest");
    let error = validate_plugin_dir(&work).expect_err("missing entrypoint");
    assert!(error.to_string().contains("not found"), "{error}");
    let _ = std::fs::remove_dir_all(&work);
}

#[test]
fn json_rpc_codec_and_invoke_validation() {
    let request = JsonRpcRequest::new(7, METHOD_HELLO, json!({"api_version": 1}));
    let line = request.to_line().expect("line");
    assert!(line.ends_with('\n'));
    let parsed = JsonRpcRequest::parse_line(&line).expect("parse");
    assert_eq!(parsed, request);
    assert!(JsonRpcRequest::parse_line("not json").is_err());
    assert!(JsonRpcRequest::parse_line(r#"{"jsonrpc":"1.0","id":1,"method":"x"}"#).is_err());

    let ok = JsonRpcResponse::ok(7, json!({"ok": true}));
    let ok_line = ok.to_line().expect("ok line");
    assert_eq!(JsonRpcResponse::parse_line(&ok_line).expect("parse ok"), ok);
    let err = JsonRpcResponse::error(8, -32601, "method not found");
    let err_line = err.to_line().expect("err line");
    let parsed_err = JsonRpcResponse::parse_line(&err_line).expect("parse err");
    assert_eq!(parsed_err.error.expect("error").code, -32601);
    assert!(parsed_err.result.is_none());

    let manifest = example_manifest();
    assert!(validate_invoke(&manifest, "transform", &json!({}), &json!({"text": "x"})).is_ok());
    assert!(validate_invoke(&manifest, "source.list", &json!({}), &json!({})).is_err());
    assert!(validate_invoke(&manifest, "transform", &json!("not-object"), &json!({})).is_err());
    assert!(validate_invoke(&manifest, "transform", &json!({}), &Value::Null).is_err());
    let source = PluginManifest::parse(
        br#"{"name":"src","version":"1","api_version":1,"kind":"source","entrypoint":["src"]}"#,
    )
    .expect("source manifest");
    assert!(validate_invoke(&source, "source.list", &json!({}), &json!({})).is_ok());
    assert!(validate_invoke(&source, "transform", &json!({}), &json!({})).is_err());
}

fn find_python() -> Option<&'static str> {
    ["python3", "python"].into_iter().find(|candidate| {
        std::process::Command::new(candidate)
            .arg("--version")
            .output()
            .is_ok_and(|output| output.status.success())
    })
}

fn staging_dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "limnium-plugin-{}-{name}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |duration| duration.as_nanos())
    ));
    std::fs::create_dir_all(&dir).expect("staging dir");
    dir
}

fn staged_example_plugin(python: &str) -> (PathBuf, PluginManifest) {
    let dir = staging_dir("echo");
    let source = example_plugin_dir();
    std::fs::copy(source.join("plugin.py"), dir.join("plugin.py")).expect("copy plugin");
    let manifest = PluginManifest {
        entrypoint: vec![python.to_string(), "plugin.py".to_string()],
        ..example_manifest()
    };
    std::fs::write(
        dir.join("limnium-plugin.json"),
        serde_json::to_vec_pretty(&manifest).expect("manifest json"),
    )
    .expect("write manifest");
    (dir, manifest)
}

#[test]
fn conformance_vectors_and_example_plugin_over_stdio() {
    let vectors_path = repo_root().join("conformance/plugins/echo_transform.json");
    let vectors: Value =
        serde_json::from_str(&std::fs::read_to_string(&vectors_path).expect("read vectors"))
            .expect("vectors json");
    assert_eq!(vectors["api_version"], 1);
    assert_eq!(vectors["protocol"], "limnium-plugin/1");
    let cases = vectors["cases"].as_array().expect("cases");
    assert_eq!(cases.len(), 3);
    assert_eq!(vectors["hello"]["kind"], "transform");
    assert_eq!(vectors["hello"]["api_version"], 1);
    // Conformance vector manifests must validate against the schema rules.
    let manifest_path = repo_root().join(vectors["manifest"].as_str().expect("manifest path"));
    let manifest_bytes = std::fs::read(&manifest_path).expect("manifest bytes");
    let vector_manifest = PluginManifest::parse(&manifest_bytes).expect("vector manifest valid");
    assert_eq!(vector_manifest.name, "echo-transform");

    let Some(python) = find_python() else {
        eprintln!("skipping plugin execution: no python interpreter on PATH");
        return;
    };
    let (staged, manifest) = staged_example_plugin(python);
    let _guard = PluginDirGuard(staged.clone());
    let validated = validate_plugin_dir(&staged).expect("staged plugin validates");
    assert_eq!(validated.name, "echo-transform");
    assert_eq!(validated.kind, PluginKind::Transform);

    let mut host = PluginHost::spawn_in(Some(&staged), &manifest, Duration::from_secs(10))
        .expect("spawn plugin");
    let hello = host.hello().expect("hello");
    assert_eq!(hello["name"], "echo-transform");
    assert_eq!(hello["kind"], "transform");
    assert_eq!(hello["api_version"], 1);
    assert_eq!(hello["capabilities"], json!(["read"]));

    for case in cases {
        let name = case["name"].as_str().expect("case name");
        let method = case["method"].as_str().unwrap_or(METHOD_INVOKE);
        let params = case["params"].clone();
        assert_eq!(method, METHOD_INVOKE, "{name}");
        let operation = params["operation"].as_str().expect("operation");
        let result = host
            .invoke(operation, &params["context"], &params["input"])
            .unwrap_or_else(|error| panic!("{name}: {error}"));
        assert_eq!(result, case["expect"], "vector {name}");
    }
    // Error paths: unknown operation and invalid invoke parameters.
    let error = host
        .invoke("unknown-op", &json!({}), &json!({}))
        .expect_err("unknown op should error");
    assert!(
        error.to_string().contains("unknown operation") || error.to_string().contains("not valid"),
        "{error}"
    );
    let error = host
        .invoke("transform", &json!({}), &json!({"text": 5}))
        .expect_err("bad input");
    assert!(!error.to_string().is_empty());
    let error = host
        .call("limnium.unknown", json!({}))
        .expect_err("unknown method");
    assert!(error.to_string().contains("-32601"), "{error}");
    host.shutdown().expect("shutdown");

    // Direct protocol: speak limnium.hello/shutdown over stdio like a host.
    let mut direct = PluginHost::spawn_in(Some(&staged), &manifest, Duration::from_secs(10))
        .expect("spawn direct");
    let response = direct
        .call(
            METHOD_HELLO,
            json!({"api_version": 1, "protocol": "limnium-plugin/1"}),
        )
        .expect("direct hello");
    assert_eq!(response["name"], "echo-transform");
    let shutdown = direct
        .call(METHOD_SHUTDOWN, json!({}))
        .expect("direct shutdown");
    assert_eq!(shutdown["ok"], true);
    drop(direct);
}

struct PluginDirGuard(PathBuf);

impl Drop for PluginDirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[test]
fn discover_plugins_lists_manifest_directories() {
    let root = staging_dir("discover");
    let _guard = PluginDirGuard(root.clone());
    let plugin = root.join("echo");
    std::fs::create_dir_all(&plugin).expect("plugin dir");
    std::fs::write(
        plugin.join("limnium-plugin.json"),
        serde_json::to_vec_pretty(&example_manifest()).expect("json"),
    )
    .expect("write");
    // A directory without a manifest is ignored.
    std::fs::create_dir_all(root.join("not-a-plugin")).expect("other dir");
    let plugins = limnium_core::plugin::discover_plugins(&root).expect("discover");
    assert_eq!(plugins.len(), 1);
    assert_eq!(plugins[0].1.name, "echo-transform");
    assert_eq!(plugins[0].0, plugin);
    assert!(
        limnium_core::plugin::discover_plugins(&root.join("missing"))
            .expect("missing")
            .is_empty()
    );
}
