use pare_rs::config::Config;
use pare_rs::rules::dedup::check_dedup;
use pare_rs::rules::hygiene::check_hygiene;
use pare_rs::{Severity, Strength};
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
fn dedup_flags_alpha_renamed_ast_clone_above_threshold() {
    let root = temp_dir("pare-rs-dedup");
    let a = root.join("a.rs");
    let b = root.join("b.rs");

    fs::write(
        &a,
        r#"
pub fn compute_alpha(input: i32) -> i32 {
    let x = input + 1;
    let y = x * 2;
    let z = y - 3;
    let w = z + 4;
    let p = w * 5;
    let q = p - 6;
    let r = q + 7;
    r
}
"#,
    )
    .expect("a.rs");

    fs::write(
        &b,
        r#"
// Different comments & local variable names, identical normalized AST
pub fn compute_beta(input: i32) -> i32 {
    let a1 = input + 1;
    let b1 = a1 * 2;
    let c1 = b1 - 3;
    let d1 = c1 + 4;
    let e1 = d1 * 5;
    let f1 = e1 - 6;
    let g1 = f1 + 7;
    g1
}
"#,
    )
    .expect("b.rs");

    let cfg = Config::default();
    let diags = check_dedup(&[a, b], &cfg, &root);
    assert_eq!(diags.len(), 1);
    assert_eq!(diags[0].rule_id, "dedup/exact-ast-clone");
    assert_eq!(diags[0].severity, Severity::Error);
    assert!(diags[0].message.contains("compute_beta"));

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn dedup_ignores_trivial_functions_below_min_statements() {
    let root = temp_dir("pare-rs-dedup-trivial");
    let a = root.join("a.rs");
    fs::write(
        &a,
        r#"
pub fn one() -> i32 { let x = 1; x }
pub fn two() -> i32 { let y = 1; y }
"#,
    )
    .expect("a.rs");

    let cfg = Config::default();
    let diags = check_dedup(&[a], &cfg, &root);
    assert!(diags.is_empty());

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn hygiene_flags_assertionless_test_but_allows_should_panic_and_assertions() {
    let root = temp_dir("pare-rs-hygiene-test");
    let f = root.join("tests.rs");
    fs::write(
        &f,
        r#"
#[test]
fn hollow_test() {
    let x = 1 + 1;
    let _ = x;
}

#[test]
#[should_panic]
fn expected_panic_test() {
    let _ = 1;
}

#[test]
fn real_test() {
    let got = 2 + 2;
    assert_eq!(got, 4);
}
"#,
    )
    .expect("tests.rs");

    let cfg = Config::default();
    let diags = check_hygiene(&[f], &cfg, &root);
    assert_eq!(diags.len(), 1);
    assert_eq!(diags[0].rule_id, "hygiene/assertionless-test");
    assert!(diags[0].message.contains("hollow_test"));

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn hygiene_flags_blanket_allow_and_honors_inline_suppression() {
    let root = temp_dir("pare-rs-hygiene-bypass");
    let f = root.join("bypass.rs");
    fs::write(
        &f,
        r#"
#[allow(clippy::all)]
pub fn noisy() {}

#[allow(warnings)] // pare: ignore hygiene/ad-hoc-bypass -- generated FFI shim
pub fn documented() {}
"#,
    )
    .expect("bypass.rs");

    let cfg = Config::default();
    let diags = check_hygiene(&[f], &cfg, &root);
    assert_eq!(diags.len(), 2);

    let noisy = diags
        .iter()
        .find(|d| d.message.contains("noisy"))
        .expect("noisy diag");
    assert_eq!(noisy.rule_id, "hygiene/ad-hoc-bypass");
    assert_eq!(noisy.severity, Severity::Warning);
    assert_eq!(noisy.strength, Strength::Strong);
    assert!(!noisy.suppressed);

    let documented = diags
        .iter()
        .find(|d| d.message.contains("documented"))
        .expect("documented diag");
    assert_eq!(documented.rule_id, "hygiene/ad-hoc-bypass");
    assert_eq!(documented.severity, Severity::Note);
    assert_eq!(documented.strength, Strength::Weak);
    assert!(documented.suppressed);
    assert_eq!(
        documented.suppression_reason.as_deref(),
        Some("generated FFI shim")
    );

    let _ = fs::remove_dir_all(&root);
}
