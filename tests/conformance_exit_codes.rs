//! Exit-code conformance tests matching `pare-spec/conformance/cases/exit-codes.json`.

use pare_rs::{compute_exit_code, run_cli, Summary};

#[test]
fn clean_repo_exits_zero() {
    let summary = Summary {
        errors: 0,
        strong_warnings: 0,
        weak_warnings: 0,
        ..Summary::default()
    };
    assert_eq!(compute_exit_code(&summary, false), 0);
}

#[test]
fn strong_warnings_without_fail_on_warn_exits_zero() {
    let summary = Summary {
        errors: 0,
        strong_warnings: 2,
        weak_warnings: 1,
        ..Summary::default()
    };
    assert_eq!(compute_exit_code(&summary, false), 0);
}

#[test]
fn strong_warnings_with_fail_on_warn_exits_one() {
    let summary = Summary {
        errors: 0,
        strong_warnings: 1,
        weak_warnings: 0,
        ..Summary::default()
    };
    assert_eq!(compute_exit_code(&summary, true), 1);
}

#[test]
fn policy_error_exits_one() {
    let summary = Summary {
        errors: 1,
        strong_warnings: 0,
        weak_warnings: 0,
        ..Summary::default()
    };
    assert_eq!(compute_exit_code(&summary, false), 1);
}

#[test]
fn invalid_config_or_unknown_flag_exits_two() {
    let mut out = Vec::new();
    let mut err = Vec::new();
    let code = run_cli(
        ["check".to_string(), "--nonexistent-flag".to_string()],
        &mut out,
        &mut err,
    );
    assert_eq!(code, 2);
    assert!(!err.is_empty());
}
