//! Tautological-check conformance tests matching `pare-spec/conformance/cases/tautological-check.json`.

use pare_rs::config::Config;
use pare_rs::rules::hygiene::check_hygiene;
use std::fs;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

fn run_hygiene_on_snippet(tag: &str, code: &str) -> Vec<String> {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_nanos();
    let dir: PathBuf =
        std::env::temp_dir().join(format!("pare-rs-taut-{tag}-{}-{nanos}", std::process::id()));
    fs::create_dir_all(&dir).expect("mkdir");
    let file = dir.join("case.rs");
    fs::write(&file, code).expect("write");

    let diags = check_hygiene(&[file], &Config::default(), &dir);
    let _ = fs::remove_dir_all(&dir);
    diags.into_iter().map(|d| d.rule_id).collect()
}

#[test]
fn self_comparison_flagged() {
    let rules = run_hygiene_on_snippet(
        "self-cmp",
        "#[test]\nfn t() { let x = 1; assert!(x == x); }\n",
    );
    assert!(rules.contains(&"hygiene/tautological-check".to_string()));
}

#[test]
fn constant_comparison_flagged() {
    let rules = run_hygiene_on_snippet("const-cmp", "#[test]\nfn t() { assert!(1 == 1); }\n");
    assert!(rules.contains(&"hygiene/tautological-check".to_string()));
}

#[test]
fn always_true_assertion_flagged() {
    let rules = run_hygiene_on_snippet("always-true", "#[test]\nfn t() { assert!(true); }\n");
    assert!(rules.contains(&"hygiene/tautological-check".to_string()));
}

#[test]
fn dead_false_guard_does_not_satisfy_assertionless_test() {
    let rules = run_hygiene_on_snippet(
        "dead-false",
        "#[test]\nfn t() { if false { panic!(\"unreachable\"); } }\n",
    );
    assert!(rules.contains(&"hygiene/tautological-check".to_string()));
    assert!(rules.contains(&"hygiene/assertionless-test".to_string()));
}

#[test]
fn distinct_operands_pass() {
    let rules = run_hygiene_on_snippet(
        "distinct",
        "#[test]\nfn t() { let got = 1; let want = 2; assert!(got == want); }\n",
    );
    assert!(rules.is_empty());
}
