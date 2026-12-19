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

#[test]
fn config_edge_cases_and_package_metadata() {
    let mut base = Config::default();
    base.governance.inline_config = pare_rs::config::InlineConfigPolicy::Forbid;
    let unchanged =
        pare_rs::config::apply_inline_config(&base, "[rules.dag]\nimport-cycle = \"off\"\n")
            .unwrap();
    assert_eq!(unchanged.rules.dag.import_cycle, RuleLevel::Error);

    base.governance.inline_config = pare_rs::config::InlineConfigPolicy::Allow;
    assert!(pare_rs::config::apply_inline_config(&base, "not valid [[ toml").is_err());

    assert!(parse_config_str("languages = 123\n").is_err());
    assert!(parse_config_str("[languages]\nrust = 123\n").is_err());
    assert!(parse_config_str("extend = \"base.toml\"\nversion = 1\n").is_ok());
    assert!(parse_config_str("[languages.go]\n").is_ok());
    assert!(parse_config_str("[languages.rust.rules.dag]\nmax_transitive_imports = 5\n").is_ok());
    assert!(parse_config_str("version = \"bad\"\n").is_err());

    let root = temp_dir("pare-rs-pkg-meta");
    fs::create_dir_all(root.join(".git")).expect(".git");
    fs::write(
        root.join("Cargo.toml"),
        "[package]\nname=\"p\"\nversion=\"0.1.0\"\n[package.metadata.pare.rules.dag]\nmax_transitive_imports = 9\n",
    )
    .expect("Cargo.toml");
    let (_, cfg) = discover_config(&root.join("Cargo.toml")).expect("discover");
    assert_eq!(cfg.rules.dag.max_transitive_imports, 9);
    let _ = fs::remove_dir_all(&root);

    let walk_root = temp_dir("pare-rs-cfg-walk");
    fs::create_dir_all(walk_root.join(".git")).unwrap();
    fs::create_dir_all(walk_root.join("sub/deep")).unwrap();
    fs::write(
        walk_root.join("Cargo.toml"),
        "[package]\nname=\"x\"\nversion=\"0.1.0\"\n",
    )
    .unwrap();
    fs::write(walk_root.join("sub/.pare.toml"), "version = 1\n").unwrap();
    let (found, _) = discover_config(&walk_root.join("sub/deep")).unwrap();
    assert_eq!(found, Some(walk_root.join("sub/.pare.toml")));
    let (none_found, _) = discover_config(&walk_root).unwrap();
    assert!(none_found.is_none());
    let (root_none, _) = discover_config(std::path::Path::new("/")).unwrap();
    assert!(root_none.is_none());
    let _ = fs::remove_dir_all(&walk_root);
}

#[test]
fn graph_main_rs_nested_mods_and_dag_off() {
    let root = temp_dir("pare-rs-graph-main");
    fs::create_dir_all(root.join("src/a")).expect("src/a");
    fs::write(
        root.join("Cargo.toml"),
        "[package]\nname=\"m\"\nversion=\"0.1.0\"\n",
    )
    .unwrap();
    fs::write(
        root.join("src/main.rs"),
        "mod a;\n#[cfg(test)]\nuse crate::a::b;\n#[cfg(test)]\nfn helper() {}\nfn main() {}\n",
    )
    .unwrap();
    fs::write(root.join("src/a.rs"), "pub mod b;\n").unwrap();
    fs::write(
        root.join("src/a/b.rs"),
        "use std::fs;\nuse super::super::a;\npub mod inner { pub mod deep { use super::super::a; } }\n",
    )
    .unwrap();

    let roots = pare_rs::graph::discover_crate_roots(&root).unwrap();
    assert_eq!(roots, vec![root.join("src/main.rs")]);
    assert_eq!(
        pare_rs::graph::discover_crate_roots(&root.join("src/main.rs"))
            .unwrap()
            .len(),
        1
    );
    assert!(
        pare_rs::graph::discover_crate_roots(&root.join("Cargo.toml"))
            .unwrap()
            .is_empty()
    );

    let graph = build_crate_graph(&root.join("src/main.rs")).unwrap();
    assert!(graph.modules.contains_key("crate::a::b::inner::deep"));
    let _ = fs::remove_dir_all(&root);

    let bare = temp_dir("pare-rs-bare");
    fs::write(bare.join("lib.rs"), "mod missing_mod;\n").unwrap();
    let bare_roots = pare_rs::graph::discover_crate_roots(&bare).unwrap();
    assert_eq!(bare_roots, vec![bare.join("lib.rs")]);
    let g = build_crate_graph(&bare.join("lib.rs")).unwrap();
    assert!(g.modules.contains_key("crate"));
    let _ = fs::remove_dir_all(&bare);

    let dag_dir = temp_dir("pare-rs-dag-off");
    fs::create_dir_all(dag_dir.join("src")).unwrap();
    fs::write(
        dag_dir.join("src/lib.rs"),
        "pub mod a;\npub mod b;\npub mod c;\n",
    )
    .unwrap();
    fs::write(
        dag_dir.join("src/a.rs"),
        "// /// pare\n// [rules.dag]\n// import-cycle = \"off\"\n// import-budget = \"off\"\n// layer-violation = \"off\"\n// ///\nuse crate::b::fb;\npub fn fa() { fb(); }\n",
    )
    .unwrap();
    fs::write(
        dag_dir.join("src/b.rs"),
        "use crate::c::fc;\npub fn fb() { fc(); }\n",
    )
    .unwrap();
    fs::write(
        dag_dir.join("src/c.rs"),
        "use crate::a::fa;\npub fn fc() { fa(); }\n",
    )
    .unwrap();
    let g2 = build_crate_graph(&dag_dir.join("src/lib.rs")).unwrap();
    let diags = check_dag(&g2, &Config::default(), &dag_dir);
    assert!(diags.is_empty());
    let _ = fs::remove_dir_all(&dag_dir);
}

#[test]
fn dag_diamond_transitive_and_unmatched_layer() {
    let root = temp_dir("pare-rs-dag-diamond");
    fs::create_dir_all(root.join("src")).unwrap();
    fs::write(
        root.join("src/lib.rs"),
        "pub mod a;\npub mod b;\npub mod c;\npub mod d;\n",
    )
    .unwrap();
    fs::write(
        root.join("src/a.rs"),
        "use crate::b::fb;\nuse crate::c::fc;\npub fn fa() { fb(); fc(); }\n",
    )
    .unwrap();
    fs::write(
        root.join("src/b.rs"),
        "use crate::d::fd;\npub fn fb() { fd(); }\n",
    )
    .unwrap();
    fs::write(
        root.join("src/c.rs"),
        "use crate::d::fd;\npub fn fc() { fd(); }\n",
    )
    .unwrap();
    fs::write(root.join("src/d.rs"), "pub fn fd() {}\n").unwrap();

    let graph = build_crate_graph(&root.join("src/lib.rs")).unwrap();
    let mut cfg = Config::default();
    cfg.rules.dag.layers.insert(
        "crate::nonexistent".to_string(),
        vec!["crate::d".to_string()],
    );
    let diags = check_dag(&graph, &cfg, &root);
    assert!(diags.is_empty());

    assert!(build_crate_graph(&root.join("nonexistent.rs")).is_err());
    let broken = root.join("src/broken.rs");
    fs::write(&broken, "fn broken( { {").unwrap();
    assert!(build_crate_graph(&broken).is_err());

    let cfg_rs = root.join("src/cfg_mod.rs");
    fs::write(
        &cfg_rs,
        "// /// pare\n// invalid [[ toml\n// ///\n#[cfg]\n#[cfg(unix)]\npub mod u {\n    pub mod sub;\n    pub mod missing;\n    use self::sub;\n    use super::super;\n    use super::super::super::u;\n}\npub mod u2 {}\n",
    )
    .unwrap();
    fs::create_dir_all(root.join("src/cfg_mod")).unwrap();
    fs::write(root.join("src/cfg_mod/sub.rs"), "pub fn s() {}\n").unwrap();
    let cfg_graph = build_crate_graph(&cfg_rs).unwrap();
    assert!(cfg_graph.modules.contains_key("crate::u::sub"));

    // Cargo.toml with neither src/lib.rs nor src/main.rs
    let empty_crate = root.join("empty_crate");
    fs::create_dir_all(&empty_crate).unwrap();
    fs::write(
        empty_crate.join("Cargo.toml"),
        "[package]\nname=\"e\"\nversion=\"0.1.0\"\n",
    )
    .unwrap();

    // layer-violation with nested prefix match + Off
    let mut layer_cfg = Config::default();
    layer_cfg.rules.dag.layers.insert(
        "crate::u".to_string(),
        vec!["crate::u".to_string(), "crate".to_string()],
    );
    assert!(check_dag(&cfg_graph, &layer_cfg, &root).is_empty());

    // layer-violation Off + pruned dir in walk_for_crate_roots
    fs::create_dir_all(root.join("target/sub")).unwrap();
    fs::write(
        root.join("target/sub/Cargo.toml"),
        "[package]\nname=\"x\"\nversion=\"0.1.0\"\n",
    )
    .unwrap();
    let _ = pare_rs::graph::discover_crate_roots(&root).unwrap();

    let mut off_layer_cfg = Config::default();
    off_layer_cfg.rules.dag.layer_violation = RuleLevel::Off;
    off_layer_cfg
        .rules
        .dag
        .layers
        .insert("crate::u".to_string(), vec!["crate::u".to_string()]);
    assert!(check_dag(&cfg_graph, &off_layer_cfg, &root).is_empty());

    let _ = fs::remove_dir_all(&root);
}
