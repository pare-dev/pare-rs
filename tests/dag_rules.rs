use pare_rs::config::{discover_config, parse_config_str, Config, RuleLevel};
use pare_rs::graph::build_crate_graph;
use pare_rs::rules::dag::check_dag;
use pare_rs::{run_check, CheckOptions, Severity, Strength};
use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

fn temp_dir(prefix: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("{prefix}-{}-{nanos}", std::process::id()));
    fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

#[test]
fn config_merges_rust_overrides_and_ignores_other_languages() {
    let raw = r#"
version = 1

[rules.dag]
max_transitive_imports = 25

[languages.python.rules.dag]
include_local_imports = false

[languages.rust.rules.dag]
max_transitive_imports = 12
import-budget = "error"
"#;
    let cfg = parse_config_str(raw).expect("valid config");
    assert_eq!(cfg.rules.dag.max_transitive_imports, 12);
    assert_eq!(cfg.rules.dag.import_budget, RuleLevel::Error);
    assert_eq!(cfg.rules.dag.import_cycle, RuleLevel::Error);
}

#[test]
fn config_rejects_unknown_top_level_and_rust_keys() {
    assert!(parse_config_str("bogus_key = 1\n").is_err());
    assert!(parse_config_str("[languages.rust]\nbogus = true\n").is_err());
}

#[test]
fn config_discovers_cargo_metadata_pare_when_no_pare_toml() {
    let root = temp_dir("pare-rs-cargo-cfg");
    fs::create_dir_all(root.join(".git")).expect(".git");
    fs::write(
        root.join("Cargo.toml"),
        r#"
[package]
name = "demo"
version = "0.1.0"

[workspace.metadata.pare.rules.dag]
max_transitive_imports = 7
"#,
    )
    .expect("Cargo.toml");

    let (found, cfg) = discover_config(&root).expect("discover");
    assert_eq!(found, Some(root.join("Cargo.toml")));
    assert_eq!(cfg.rules.dag.max_transitive_imports, 7);

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn graph_resolves_crate_self_super_groups_and_skips_cfg_test() {
    let root = temp_dir("pare-rs-graph");
    fs::create_dir_all(root.join("src/sub")).expect("src/sub");
    fs::write(
        root.join("src/lib.rs"),
        r#"
pub mod a;
pub mod sub;
pub mod inline_mod {
    use super::a::alpha;
    pub fn use_alpha() { alpha(); }
}

#[cfg(test)]
mod tests {
    use crate::sub::beta;
    #[test]
    fn t() { beta(); }
}
"#,
    )
    .expect("lib.rs");
    fs::write(root.join("src/a.rs"), "pub fn alpha() {}\n").expect("a.rs");
    fs::write(
        root.join("src/sub/mod.rs"),
        "pub mod inner;\nuse self::inner::{gamma as g, *};\nuse crate::a::alpha;\npub fn beta() { g(); alpha(); }\n",
    )
    .expect("sub/mod.rs");
    fs::write(root.join("src/sub/inner.rs"), "pub fn gamma() {}\n").expect("inner.rs");

    let graph = build_crate_graph(&root.join("src/lib.rs")).expect("graph");
    assert!(graph.modules.contains_key("crate"));
    assert!(graph.modules.contains_key("crate::a"));
    assert!(graph.modules.contains_key("crate::sub"));
    assert!(graph.modules.contains_key("crate::sub::inner"));
    assert!(graph.modules.contains_key("crate::inline_mod"));
    assert!(!graph.modules.contains_key("crate::tests"));

    assert!(graph.edges["crate::inline_mod"].contains("crate::a"));
    assert!(graph.edges["crate::sub"].contains("crate::sub::inner"));
    assert!(graph.edges["crate::sub"].contains("crate::a"));
    assert!(graph.edges["crate::a"].is_empty());

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn dag_detects_import_cycle_and_passes_clean_dag() {
    let root = temp_dir("pare-rs-cycle");
    fs::create_dir_all(root.join("src")).expect("src");
    fs::write(
        root.join("Cargo.toml"),
        "[package]\nname=\"demo\"\nversion=\"0.1.0\"\n",
    )
    .expect("Cargo.toml");
    fs::write(root.join("src/lib.rs"), "pub mod a;\npub mod b;\n").expect("lib.rs");
    fs::write(
        root.join("src/a.rs"),
        "use crate::b::fb;\npub fn fa() { fb(); }\n",
    )
    .expect("a.rs");
    fs::write(
        root.join("src/b.rs"),
        "use crate::a::fa;\npub fn fb() { fa(); }\n",
    )
    .expect("b.rs");

    let report = run_check(&CheckOptions {
        path: root.clone(),
        ..CheckOptions::default()
    })
    .expect("check");
    assert_eq!(report.summary.errors, 1);
    assert_eq!(report.diagnostics.len(), 1);
    assert_eq!(report.diagnostics[0].rule_id, "dag/import-cycle");
    assert_eq!(report.diagnostics[0].severity, Severity::Error);
    assert_eq!(report.diagnostics[0].strength, Strength::Hard);
    assert!(report.diagnostics[0]
        .message
        .contains("crate::a -> crate::b -> crate::a"));

    // Break the cycle and verify 0 diagnostics
    fs::write(root.join("src/b.rs"), "pub fn fb() {}\n").expect("b.rs clean");
    let clean = run_check(&CheckOptions {
        path: root.clone(),
        ..CheckOptions::default()
    })
    .expect("check clean");
    assert_eq!(clean.summary.errors, 0);
    assert!(clean.diagnostics.is_empty());

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn dag_enforces_import_budget_and_layer_violation() {
    let root = temp_dir("pare-rs-budget-layer");
    fs::create_dir_all(root.join("src")).expect("src");
    fs::write(
        root.join("src/lib.rs"),
        "pub mod core;\npub mod cli;\npub mod util;\n",
    )
    .expect("lib.rs");
    fs::write(root.join("src/util.rs"), "pub fn u() {}\n").expect("util.rs");
    fs::write(
        root.join("src/core.rs"),
        "use crate::cli::c;\nuse crate::util::u;\npub fn k() { c(); u(); }\n",
    )
    .expect("core.rs");
    fs::write(
        root.join("src/cli.rs"),
        "use crate::util::u;\npub fn c() { u(); }\n",
    )
    .expect("cli.rs");

    let graph = build_crate_graph(&root.join("src/lib.rs")).expect("graph");
    let mut cfg = Config::default();
    cfg.rules.dag.max_transitive_imports = 1;
    let mut layers = BTreeMap::new();
    layers.insert(
        "crate::core".to_string(),
        vec!["crate::core".to_string(), "crate::util".to_string()],
    );
    cfg.rules.dag.layers = layers;

    let diags = check_dag(&graph, &cfg, &root);
    assert!(diags.iter().any(|d| d.rule_id == "dag/import-budget"));
    assert!(diags.iter().any(|d| {
        d.rule_id == "dag/layer-violation"
            && d.message.contains("crate::core")
            && d.message.contains("crate::cli")
    }));

    let _ = fs::remove_dir_all(&root);
}
