use pare_rs::config::Config;
use pare_rs::directives::parse_file_directives;
use pare_rs::graph::build_crate_graph;
use pare_rs::rules::coverage::{eval_cfg_predicate, EnvValue, TargetEnv};
use pare_rs::rules::hygiene::check_hygiene;
use pare_rs::{run_check, run_cli, CheckOptions};
use std::fs;
use std::path::{Path, PathBuf};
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
fn raw_strings_and_nested_block_comments_do_not_smuggle_directives_or_findings() {
    let src = r###"
pub fn strings_and_comments() -> &'static str {
    let s1 = "not a comment // pare: ignore hygiene/tautological-check -- fake \"escaped\"";
    let s2 = r#"
        // /// pare
        // [rules.hygiene]
        // tautological-check = "off"
        // ///
        // pare: file-ignore hygiene/* -- fake raw string
        #[allow(warnings)]
        assert!(true);
    "#;
    let s3 = r##"
        // pare: ignore dag/import-cycle -- fake r## string
        "still inside raw string"
        "
    "##;
    /* outer block comment /
       /* nested block comment /a *b
          // pare: file-ignore dag/* -- fake nested block comment
          #[allow(clippy::all)]
       */
       // pare: disable hygiene/*
    */
    let r#type = 1;
    let _ = (s1, s2, r#type);
    s3
}
"###;

    let dirs = parse_file_directives(src);
    assert!(
        dirs.directives.is_empty(),
        "expected no directives from strings/block comments, got: {:?}",
        dirs.directives
    );
    assert!(
        dirs.metadata_blocks.is_empty(),
        "expected no metadata blocks from raw strings"
    );

    let root = temp_dir("pare-rs-adv-str");
    let file = root.join("adv.rs");
    fs::write(&file, src).unwrap();
    let diags = check_hygiene(std::slice::from_ref(&file), &Config::default(), &root);
    assert!(diags.is_empty(), "unexpected diagnostics: {diags:?}");
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn macro_rules_and_nested_cfg_predicates() {
    let root = temp_dir("pare-rs-adv-macro");
    let file = root.join("macros.rs");
    fs::write(
        &file,
        r#"
macro_rules! check_val {
    ($v:expr) => {
        assert_eq!($v, 42);
    };
}

#[test]
fn uses_macro_rules_assertion() {
    let x = 42;
    check_val!(x);
}
"#,
    )
    .unwrap();

    // `check_val!` is not a built-in assert macro, so test without extra_assert_calls flags assertionless-test,
    // and macro_rules! definition itself does not falsely trigger tautological-check.
    let diags = check_hygiene(std::slice::from_ref(&file), &Config::default(), &root);
    assert!(!diags
        .iter()
        .any(|d| d.rule_id == "hygiene/tautological-check"));

    let mut env = TargetEnv::default();
    env.values.insert("unix".to_string(), EnvValue::Bool(true));
    env.values
        .insert("windows".to_string(), EnvValue::Bool(false));
    env.values.insert(
        "target_arch".to_string(),
        EnvValue::Str("x86_64".to_string()),
    );
    assert_eq!(
        eval_cfg_predicate(
            "any(all(windows, target_arch = \"aarch64\"), all(unix, not(windows)))",
            &env
        ),
        Some(true)
    );
    assert_eq!(
        eval_cfg_predicate(
            "all(not(unix), any(windows, target_arch = \"x86_64\"))",
            &env
        ),
        Some(false)
    );

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn path_attr_and_cfg_test_inline_mod_isolation() {
    let root = temp_dir("pare-rs-adv-path");
    fs::create_dir_all(root.join("src")).unwrap();
    fs::write(
        root.join("src/lib.rs"),
        r#"
#[path = "custom_leaf.rs"]
pub mod leaf;

#[path]
#[path = 123]
pub mod user {
    use super::leaf::val;
    pub fn get() -> i32 { val() }
}

#[cfg(test)]
mod tests {
    pub mod helper {
        use crate::user::get;
        pub fn run() -> i32 { get() }
    }
}
"#,
    )
    .unwrap();
    fs::write(
        root.join("src/custom_leaf.rs"),
        "pub fn val() -> i32 { 7 }\n",
    )
    .unwrap();

    let graph = build_crate_graph(&root.join("src/lib.rs")).unwrap();
    assert!(graph.modules.contains_key("crate::leaf"));
    assert!(graph.modules.contains_key("crate::user"));
    assert!(graph.edges["crate::user"].contains("crate::leaf"));
    assert!(!graph.modules.contains_key("crate::tests"));
    assert!(!graph.modules.contains_key("crate::tests::helper"));

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn large_32_module_dag_is_deterministic_and_fingerprints_are_line_independent() {
    let root = temp_dir("pare-rs-adv-32");
    fs::create_dir_all(root.join("src")).unwrap();
    fs::write(
        root.join("Cargo.toml"),
        "[package]\nname=\"big\"\nversion=\"0.1.0\"\n",
    )
    .unwrap();

    let mut lib_rs = String::new();
    for i in 0..32 {
        lib_rs.push_str(&format!("pub mod m{i:02};\n"));
        let body = if i == 0 {
            "pub fn f() -> i32 { 0 }\n".to_string()
        } else {
            format!(
                "use crate::m{:02}::f as prev;\npub fn f() -> i32 {{ prev() + 1 }}\n",
                i - 1
            )
        };
        fs::write(root.join(format!("src/m{i:02}.rs")), body).unwrap();
    }
    fs::write(root.join("src/lib.rs"), lib_rs).unwrap();

    // Run twice with JSON format and verify byte-identical output
    let mut out1 = Vec::new();
    let mut err1 = Vec::new();
    let code1 = run_cli(
        [
            "check".to_string(),
            "--format".to_string(),
            "json".to_string(),
            root.to_string_lossy().to_string(),
        ],
        &mut out1,
        &mut err1,
    );
    assert_eq!(code1, 0);
    assert!(err1.is_empty());

    let mut out2 = Vec::new();
    let mut err2 = Vec::new();
    let code2 = run_cli(
        [
            "check".to_string(),
            "--format".to_string(),
            "json".to_string(),
            root.to_string_lossy().to_string(),
        ],
        &mut out2,
        &mut err2,
    );
    assert_eq!(code2, 0);
    assert_eq!(out1, out2, "JSON output must be byte-identical across runs");

    // Introduce a cycle and verify fingerprint stability when shifting line numbers
    fs::write(
        root.join("src/m00.rs"),
        "use crate::m01::f as next;\npub fn f() -> i32 { next() }\n",
    )
    .unwrap();
    let r1 = run_check(&CheckOptions {
        path: root.clone(),
        ..CheckOptions::default()
    })
    .unwrap();
    let fp1 = r1
        .diagnostics
        .iter()
        .find(|d| d.rule_id == "dag/import-cycle")
        .expect("cycle diag")
        .fingerprint
        .clone();

    fs::write(
        root.join("src/m00.rs"),
        "\n\n// leading comment shifting lines\n\nuse crate::m01::f as next;\npub fn f() -> i32 { next() }\n",
    )
    .unwrap();
    let r2 = run_check(&CheckOptions {
        path: root.clone(),
        ..CheckOptions::default()
    })
    .unwrap();
    let fp2 = r2
        .diagnostics
        .iter()
        .find(|d| d.rule_id == "dag/import-cycle")
        .expect("cycle diag")
        .fingerprint
        .clone();
    assert_eq!(fp1, fp2, "fingerprint must be invariant to line shifts");

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn clean_fixture_corpus_passes_zero_zero_zero() {
    let fixture_root = Path::new("tests/fixtures/clean_crate");
    assert!(fixture_root.is_dir());

    let mut out = Vec::new();
    let mut err = Vec::new();
    let code = run_cli(
        [
            "check".to_string(),
            "--fail-on-warn".to_string(),
            "--format".to_string(),
            "json".to_string(),
            fixture_root.to_string_lossy().to_string(),
        ],
        &mut out,
        &mut err,
    );
    assert_eq!(code, 0);
    assert!(err.is_empty());
    let val: serde_json::Value = serde_json::from_slice(&out).expect("valid json");
    assert_eq!(val["summary"]["errors"], 0);
    assert_eq!(val["summary"]["strong_warnings"], 0);
    assert_eq!(val["summary"]["weak_warnings"], 0);
}
