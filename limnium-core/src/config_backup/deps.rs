#![allow(clippy::case_sensitive_file_extension_comparisons)]

//! Configuration-file classification and dependency extraction (#298).
//!
//! Classification recognizes CI/CD workflows, Kubernetes manifests,
//! Helm charts/values, DNS zone files, runbooks, and generic config
//! files by their path. Reference extraction is deliberately simple and
//! deterministic (no regex, no YAML/JSON schema dependency): it scans for
//! Kubernetes `secretKeyRef`/`secretName`/`serviceAccountName`, CI
//! `secrets.<name>` expressions, explicit service-account fields, and
//! `identity://`, `secret://`, `cert://`, `data://` URIs so the restore
//! planner can order identity and secret material before the config
//! files that need it.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

/// One extracted configuration dependency.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct ConfigReference {
    /// `identity`, `secret`, `certificate`, or `data`.
    pub kind: String,
    pub name: String,
    /// Source-relative file path the reference was extracted from.
    pub source: String,
    /// Field/syntax the reference came from.
    pub field: String,
}

/// Classify a config file by its relative path (and name).
#[must_use]
pub fn classify_config_file(rel_path: &str) -> String {
    let lower = rel_path.replace('\\', "/").to_ascii_lowercase();
    let name = lower.rsplit('/').next().unwrap_or("");
    if lower.contains(".github/workflows/")
        || lower.contains(".gitlab-ci")
        || lower.contains(".circleci/")
        || name == "jenkinsfile"
        || name == "azure-pipelines.yml"
        || name == "bitbucket-pipelines.yml"
        || lower.contains(".buildkite/")
        || lower.contains("ci/")
    {
        return "ci-workflow".to_string();
    }
    if name == "chart.yaml" || name == "chart.yml" || lower.contains("/charts/") {
        return "helm-chart".to_string();
    }
    if (name.starts_with("values") && (name.ends_with(".yaml") || name.ends_with(".yml")))
        || lower.contains("helm/values")
    {
        return "helm-values".to_string();
    }
    if lower.ends_with(".zone")
        || name == "named.conf"
        || lower.contains("dnsconfig")
        || lower.contains("/dns/")
        || lower.contains("route53")
        || lower.contains("cloudflare-zone")
    {
        return "dns-zone".to_string();
    }
    if lower.ends_with(".md") && (lower.contains("runbook") || lower.contains("/runbooks/")) {
        return "runbook".to_string();
    }
    if lower.contains("k8s/") || lower.contains("kubernetes/") || lower.contains("kustomize/") {
        return "kubernetes-manifest".to_string();
    }
    if lower.ends_with(".yaml") || lower.ends_with(".yml") {
        return "config-file".to_string();
    }
    "config-file".to_string()
}

fn push_ref(refs: &mut Vec<ConfigReference>, kind: &str, name: &str, source: &str, field: &str) {
    let name = name
        .trim()
        .trim_matches(|c| c == '"' || c == '\'' || c == '`');
    if name.is_empty() || name.contains('$') || name.contains(' ') {
        return;
    }
    refs.push(ConfigReference {
        kind: kind.to_string(),
        name: name.to_string(),
        source: source.to_string(),
        field: field.to_string(),
    });
}

fn value_after_colon(line: &str) -> Option<&str> {
    let (_, value) = line.split_once(':')?;
    let value = value.trim();
    let value = value.trim_matches(|c| c == '"' || c == '\'');
    if value.is_empty() {
        None
    } else {
        Some(value)
    }
}

fn scan_uris(refs: &mut Vec<ConfigReference>, source: &str, content: &str) {
    for (prefix, kind) in [
        ("identity://", "identity"),
        ("secret://", "secret"),
        ("cert://", "certificate"),
        ("data://", "data"),
    ] {
        let mut rest = content;
        while let Some(index) = rest.find(prefix) {
            let after = &rest[index + prefix.len()..];
            let name: String = after
                .chars()
                .take_while(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | '/'))
                .collect();
            let name = name.trim_end_matches('/');
            if !name.is_empty() {
                push_ref(refs, kind, name, source, prefix.trim_end_matches("://"));
            }
            rest = after;
        }
    }
}

fn scan_ci_secrets(refs: &mut Vec<ConfigReference>, source: &str, content: &str) {
    let lowered = content.to_ascii_lowercase();
    for (needle, field) in [("secrets.", "secrets._"), ("secrets[", "secrets[_.'")] {
        let mut rest = lowered.as_str();
        let mut offset = 0usize;
        while let Some(index) = rest.find(needle) {
            let absolute = offset + index + needle.len();
            let after = &content[absolute..];
            let mut name = String::new();
            for ch in after.chars() {
                if ch.is_ascii_alphanumeric() || ch == '_' || ch == '-' {
                    name.push(ch);
                } else if !(name.is_empty() && matches!(ch, '\'' | '"' | '[' | '.')) {
                    break;
                }
            }
            // `secrets.NAME` in CI expressions is usually `${{ secrets.NAME }}`;
            // skip `secrets` in prose unless the token looks like a secret name.
            if !name.is_empty() && name.len() <= 80 && !name.eq_ignore_ascii_case("secrets") {
                push_ref(refs, "secret", &name, source, field);
            }
            rest = &lowered[absolute..];
            offset = absolute;
        }
    }
}

fn scan_k8s(refs: &mut Vec<ConfigReference>, source: &str, content: &str) {
    let lines: Vec<&str> = content.lines().collect();
    for (index, line) in lines.iter().enumerate() {
        let raw = line.trim();
        let trimmed = raw.strip_prefix('-').map_or(raw, str::trim);
        let lower = trimmed.to_ascii_lowercase();
        if lower.starts_with("secretkeyref") {
            // Look ahead for the `name:` of the referenced secret.
            for follow in lines.iter().skip(index + 1).take(3) {
                let follow_trimmed = follow.trim();
                let follow_lower = follow_trimmed.to_ascii_lowercase();
                if follow_lower.starts_with("name:") {
                    if let Some(value) = value_after_colon(follow_trimmed) {
                        push_ref(refs, "secret", value, source, "secretKeyRef");
                    }
                    break;
                }
            }
            continue;
        }
        for (field, kind) in [
            ("secretname", "secret"),
            ("existingsecret", "secret"),
            ("passwordsecret", "secret"),
            ("tlssecretname", "certificate"),
            ("serviceaccountname", "identity"),
            ("serviceaccount", "identity"),
        ] {
            if lower.starts_with(&format!("{field}:")) {
                if let Some(value) = value_after_colon(trimmed) {
                    if !value.starts_with('{') && !value.starts_with('[') {
                        push_ref(refs, kind, value, source, field);
                    }
                }
            }
        }
    }
}

/// Extract configuration references from one file's text.
#[must_use]
pub fn extract_references(rel_path: &str, file_kind: &str, content: &str) -> Vec<ConfigReference> {
    let mut refs = Vec::new();
    scan_uris(&mut refs, rel_path, content);
    match file_kind {
        "ci-workflow" => {
            scan_ci_secrets(&mut refs, rel_path, content);
            for line in content.lines() {
                let trimmed = line.trim();
                let lower = trimmed.to_ascii_lowercase();
                if lower.starts_with("serviceaccount:") || lower.starts_with("service_account:") {
                    if let Some(value) = value_after_colon(trimmed) {
                        push_ref(&mut refs, "identity", value, rel_path, "serviceAccount");
                    }
                }
            }
        }
        "kubernetes-manifest" | "helm-values" | "helm-chart" => {
            scan_k8s(&mut refs, rel_path, content);
        }
        "runbook" => {}
        _ => {
            // Generic configs may carry inline secret references too.
            if content.contains("secretKeyRef")
                || content.contains("secretName")
                || content.contains("serviceAccountName")
            {
                scan_k8s(&mut refs, rel_path, content);
            }
        }
    }
    refs.sort();
    refs.dedup();
    refs
}

/// A node in the dependency graph.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GraphNode {
    pub id: String,
    pub stage: String,
    pub kind: String,
    pub label: String,
}

/// A directed dependency edge (`from` is needed by `to`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DependencyEdge {
    pub from: String,
    pub to: String,
    pub kind: String,
    pub detail: String,
}

/// What one service needs from identity/secret/config protection.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServiceNeeds {
    pub service: String,
    pub config_source: String,
    #[serde(default)]
    pub identity: Vec<String>,
    #[serde(default)]
    pub secrets: Vec<String>,
    #[serde(default)]
    pub certificates: Vec<String>,
    #[serde(default)]
    pub configs: Vec<String>,
}

/// The dependency graph across identity, secret, certificate, and config
/// sources (`limnium config graph`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfigDependencyGraph {
    #[serde(default = "default_graph_version")]
    pub version: u32,
    pub nodes: Vec<GraphNode>,
    pub edges: Vec<DependencyEdge>,
    pub services: Vec<ServiceNeeds>,
    pub unknown_references: Vec<ConfigReference>,
}

fn default_graph_version() -> u32 {
    1
}

/// Internal summary of one config source for graph/plan building.
#[derive(Clone, Debug)]
pub struct SourceView {
    pub id: String,
    pub kind: String,
    pub service: Option<String>,
    pub identity_source: Option<String>,
    pub depends_on: Vec<String>,
    pub sealed: bool,
    pub references: Vec<ConfigReference>,
    pub secret_entries: Vec<String>,
    pub file_count: usize,
    pub tree_digest: Option<String>,
    pub available: bool,
}

/// Build the service/identity/secret dependency graph over `sources`
/// and the configured identity source ids.
#[allow(clippy::too_many_lines)]
#[must_use]
pub fn build_dependency_graph(
    sources: &[SourceView],
    identity_ids: &[String],
) -> ConfigDependencyGraph {
    let mut nodes = Vec::new();
    let mut edges = Vec::new();
    let mut unknown_references = Vec::new();
    let mut services = Vec::new();
    let sorted_identities: BTreeSet<&String> = identity_ids.iter().collect();
    for identity in identity_ids {
        nodes.push(GraphNode {
            id: format!("identity:{identity}"),
            stage: "identity".to_string(),
            kind: "identity".to_string(),
            label: identity.clone(),
        });
    }
    for source in sources {
        let stage = if source.sealed {
            if source.kind == "certificates" {
                "certificates"
            } else {
                "secrets"
            }
        } else {
            "config"
        };
        let node_id = format!("{stage}:{}", source.id);
        let service = source.service.clone().unwrap_or_else(|| source.id.clone());
        nodes.push(GraphNode {
            id: node_id.clone(),
            stage: stage.to_string(),
            kind: source.kind.clone(),
            label: format!("{} ({})", source.id, service),
        });
        let mut needs = ServiceNeeds {
            service: service.clone(),
            config_source: source.id.clone(),
            identity: Vec::new(),
            secrets: Vec::new(),
            certificates: Vec::new(),
            configs: Vec::new(),
        };
        if let Some(identity) = &source.identity_source {
            if sorted_identities.contains(identity) {
                edges.push(DependencyEdge {
                    from: format!("identity:{identity}"),
                    to: node_id.clone(),
                    kind: "identity".to_string(),
                    detail: format!(
                        "source `{}` declares identity_source `{identity}`",
                        source.id
                    ),
                });
                needs.identity.push(identity.clone());
            } else {
                unknown_references.push(ConfigReference {
                    kind: "identity".to_string(),
                    name: identity.clone(),
                    source: source.id.clone(),
                    field: "identity_source".to_string(),
                });
            }
        }
        for dependency in &source.depends_on {
            if sources.iter().any(|other| other.id == *dependency) {
                edges.push(DependencyEdge {
                    from: format!("config:{dependency}"),
                    to: node_id.clone(),
                    kind: "config".to_string(),
                    detail: format!("source `{}` depends on `{dependency}`", source.id),
                });
                needs.configs.push(dependency.clone());
            }
        }
        for reference in &source.references {
            match reference.kind.as_str() {
                "identity" => {
                    let matched = sorted_identities
                        .iter()
                        .find(|id| {
                            id.as_str() == reference.name || id.as_str().contains(&reference.name)
                        })
                        .map(|id| (*id).clone());
                    if let Some(identity) = matched {
                        edges.push(DependencyEdge {
                            from: format!("identity:{identity}"),
                            to: node_id.clone(),
                            kind: "identity".to_string(),
                            detail: format!(
                                "{} `{}` referenced in `{}`",
                                reference.field, reference.name, reference.source
                            ),
                        });
                        if !needs.identity.contains(&identity) {
                            needs.identity.push(identity);
                        }
                    } else {
                        unknown_references.push(reference.clone());
                    }
                }
                "secret" | "certificate" => {
                    let matched: Vec<&SourceView> = sources
                        .iter()
                        .filter(|other| other.sealed)
                        .filter(|other| {
                            other.secret_entries.iter().any(|entry| {
                                let stem = std::path::Path::new(entry)
                                    .file_stem()
                                    .and_then(|stem| stem.to_str())
                                    .unwrap_or("");
                                stem == reference.name
                                    || entry == &reference.name
                                    || entry.ends_with(&format!("/{}", reference.name))
                            })
                        })
                        .collect();
                    if matched.is_empty() {
                        unknown_references.push(reference.clone());
                    }
                    for other in matched {
                        let other_stage = if other.kind == "certificates" {
                            "certificates"
                        } else {
                            "secrets"
                        };
                        edges.push(DependencyEdge {
                            from: format!("{other_stage}:{}", other.id),
                            to: node_id.clone(),
                            kind: reference.kind.clone(),
                            detail: format!(
                                "{} `{}` referenced in `{}`",
                                reference.field, reference.name, reference.source
                            ),
                        });
                        if reference.kind == "certificate" || other_stage == "certificates" {
                            if !needs.certificates.contains(&other.id) {
                                needs.certificates.push(other.id.clone());
                            }
                        } else if !needs.secrets.contains(&other.id) {
                            needs.secrets.push(other.id.clone());
                        }
                    }
                }
                "data" => {
                    edges.push(DependencyEdge {
                        from: "data:vault".to_string(),
                        to: node_id.clone(),
                        kind: "data".to_string(),
                        detail: format!(
                            "{} `{}` referenced in `{}`",
                            reference.field, reference.name, reference.source
                        ),
                    });
                }
                _ => unknown_references.push(reference.clone()),
            }
        }
        needs.identity.sort();
        needs.identity.dedup();
        needs.secrets.sort();
        needs.secrets.dedup();
        needs.certificates.sort();
        needs.certificates.dedup();
        needs.configs.sort();
        needs.configs.dedup();
        services.push(needs);
    }
    nodes.sort_by(|a, b| a.id.cmp(&b.id));
    edges.sort_by(|a, b| (&a.from, &a.to, &a.kind).cmp(&(&b.from, &b.to, &b.kind)));
    edges.dedup();
    services.sort_by(|a, b| a.config_source.cmp(&b.config_source));
    unknown_references.sort();
    unknown_references.dedup();
    ConfigDependencyGraph {
        version: 1,
        nodes,
        edges,
        services,
        unknown_references,
    }
}

/// Manifest references grouped by kind (helper for plan building).
#[must_use]
pub fn group_references(refs: &[ConfigReference]) -> BTreeMap<String, Vec<String>> {
    let mut grouped: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for reference in refs {
        grouped
            .entry(reference.kind.clone())
            .or_default()
            .push(reference.name.clone());
    }
    for names in grouped.values_mut() {
        names.sort();
        names.dedup();
    }
    grouped
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_common_config_paths() {
        assert_eq!(
            classify_config_file(".github/workflows/ci.yml"),
            "ci-workflow"
        );
        assert_eq!(classify_config_file("charts/web/Chart.yaml"), "helm-chart");
        assert_eq!(
            classify_config_file("charts/web/values-prod.yaml"),
            "helm-values"
        );
        assert_eq!(classify_config_file("dns/example.com.zone"), "dns-zone");
        assert_eq!(classify_config_file("docs/runbooks/restore.md"), "runbook");
        assert_eq!(classify_config_file("config/app.toml"), "config-file");
    }

    #[test]
    fn extracts_k8s_ci_and_uri_references() {
        let k8s = r"
apiVersion: v1
kind: Pod
spec:
  serviceAccountName: payments-sa
  containers:
  - name: app
    env:
    - name: DB_PASSWORD
      valueFrom:
        secretKeyRef:
          name: db-password
          key: password
  volumes:
  - name: tls
    secretName: api-tls
";
        let refs = extract_references("k8s/payments.yaml", "kubernetes-manifest", k8s);
        assert!(refs
            .iter()
            .any(|r| r.kind == "identity" && r.name == "payments-sa"));
        assert!(refs
            .iter()
            .any(|r| r.kind == "secret" && r.name == "db-password"));
        assert!(refs
            .iter()
            .any(|r| r.kind == "secret" && r.name == "api-tls"));
        let ci = "jobs:\n  build:\n    steps:\n      - run: echo ${{ secrets.REGISTRY_TOKEN }}\n        env:\n          KEY: ${{ secrets.SIGNING_KEY }}\n";
        let refs = extract_references(".github/workflows/release.yml", "ci-workflow", ci);
        assert!(refs
            .iter()
            .any(|r| r.kind == "secret" && r.name == "REGISTRY_TOKEN"));
        assert!(refs
            .iter()
            .any(|r| r.kind == "secret" && r.name == "SIGNING_KEY"));
        let uris = "connect identity://corp-ad using secret://db-password and cert://api-tls";
        let refs = extract_references("docs/runbook.md", "runbook", uris);
        assert!(refs
            .iter()
            .any(|r| r.kind == "identity" && r.name == "corp-ad"));
        assert!(refs
            .iter()
            .any(|r| r.kind == "secret" && r.name == "db-password"));
        assert!(refs
            .iter()
            .any(|r| r.kind == "certificate" && r.name == "api-tls"));
    }
}
