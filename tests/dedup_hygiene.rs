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

#[test]
fn dedup_impl_warn_and_hygiene_extra_branches() {
    let root = temp_dir("pare-rs-dedup-hygiene-extra");
    let f = root.join("extra.rs");
    fs::write(
        &f,
        r#"
#![allow(clippy::all)]
#[allow(clippy::all)]
pub mod m {}

struct S;
impl S {
    fn m1(&self, x: i32) -> i32 {
        fn inner() {}
        let a = x + 1;
        let b = a.abs();
        let c = if b > 0 { "pos" } else { "neg" };
        let _ = c.len();
        let d = true;
        let _ = 1.5;
        if d { return b; }
        inner();
        println!("done");
        0
    }
    fn m2(&self, x: i32) -> i32 {
        fn inner() {}
        let p = x + 1;
        let q = p.abs();
        let r = if q > 0 { "pos" } else { "neg" };
        let _ = r.len();
        let s = true;
        let _ = 1.5;
        if s { return q; }
        inner();
        println!("done");
        0
    }
}

#[test]
fn extra_hygiene_cases() {
    assert!(false);
    assert_eq!(1, 1);
    debug_assert_eq!(1, 1);
    if false {
        panic!("dead");
    } else {
        my_custom_assert();
    }
}
fn my_custom_assert() {}
"#,
    )
    .unwrap();

    let mut cfg = Config::default();
    cfg.rules.dedup.exact_ast_clone = pare_rs::config::RuleLevel::Warn;
    cfg.rules
        .hygiene
        .extra_assert_calls
        .push("my_custom_assert".to_string());

    let dedup = check_dedup(std::slice::from_ref(&f), &cfg, &root);
    assert_eq!(dedup.len(), 1);
    assert_eq!(dedup[0].severity, Severity::Warning);

    let hyg = check_hygiene(std::slice::from_ref(&f), &cfg, &root);
    assert!(hyg.iter().any(|d| d.rule_id == "hygiene/ad-hoc-bypass"));
    assert!(hyg
        .iter()
        .any(|d| d.rule_id == "hygiene/tautological-check"));
    assert!(!hyg
        .iter()
        .any(|d| d.rule_id == "hygiene/assertionless-test"));

    let bad_rs = root.join("bad.rs");
    fs::write(&bad_rs, "fn broken( { {").unwrap();
    let mut off_cfg = Config::default();
    off_cfg.rules.dedup.exact_ast_clone = pare_rs::config::RuleLevel::Off;
    off_cfg.rules.hygiene.assertionless_test = pare_rs::config::RuleLevel::Off;
    off_cfg.rules.hygiene.tautological_check = pare_rs::config::RuleLevel::Off;
    off_cfg.rules.hygiene.ad_hoc_bypass = pare_rs::config::RuleLevel::Off;
    assert!(check_dedup(std::slice::from_ref(&bad_rs), &off_cfg, &root).is_empty());
    assert!(check_hygiene(std::slice::from_ref(&bad_rs), &off_cfg, &root).is_empty());
    assert!(check_dedup(&[root.join("nonexistent.rs")], &off_cfg, &root).is_empty());
    assert!(check_hygiene(&[root.join("nonexistent.rs")], &off_cfg, &root).is_empty());

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn dedup_off_and_uninit_local_and_hygiene_edge_cases() {
    let root = temp_dir("pare-rs-dedup-hyg-edges");
    let f = root.join("e.rs");
    fs::write(
        &f,
        r#"
pub fn uninit_a() -> i32 {
    let x;
    x = 1;
    let a = x + 1;
    let b = a + 2;
    let c = b + 3;
    let d = c + 4;
    let e = d + 5;
    e
}
pub fn uninit_b() -> i32 {
    let y;
    y = 1;
    let p = y + 1;
    let q = p + 2;
    let r = q + 3;
    let s = r + 4;
    let t = s + 5;
    t
}

#[test]
fn non_cmp_and_plain_call_test() {
    let a = true;
    let b = true;
    let n = 2;
    assert!(1 == n);
    assert!();
    assert!(@@@);
    assert_eq!(a);
    assert_eq!(@@@);
    assert!(a && b);
    assert_eq!(a, b);
    println!("ok");
    if a {
        assert_ok();
        verify_ok();
        check_ok();
    }
    if false {
        let _ = 1;
    }
    plain_helper();
    let f = plain_helper;
    (f)();
}
#[allow]
#[allow(dead_code)]
fn plain_helper() {}
fn assert_ok() {}
fn verify_ok() {}
fn check_ok() {}
"#,
    )
    .unwrap();

    let mut off_cfg = Config::default();
    off_cfg.rules.dedup.exact_ast_clone = pare_rs::config::RuleLevel::Off;
    off_cfg.rules.hygiene.assertionless_test = pare_rs::config::RuleLevel::Off;
    off_cfg.rules.hygiene.tautological_check = pare_rs::config::RuleLevel::Off;
    off_cfg.rules.hygiene.ad_hoc_bypass = pare_rs::config::RuleLevel::Off;
    assert!(check_dedup(std::slice::from_ref(&f), &off_cfg, &root).is_empty());
    assert!(check_hygiene(std::slice::from_ref(&f), &off_cfg, &root).is_empty());

    let _ = fs::remove_dir_all(&root);
}
