//! Suppression-visibility conformance tests matching `pare-spec/conformance/cases/suppression-visibility.json`.

use pare_rs::config::GovernanceConfig;
use pare_rs::directives::{apply_suppression, parse_file_directives};
use pare_rs::{compute_exit_code, fingerprint, Diagnostic, Report, Severity, Strength};

fn make_diag(rule_id: &str, line: usize) -> Diagnostic {
    Diagnostic {
        rule_id: rule_id.to_string(),
        severity: Severity::Error,
        strength: Strength::Hard,
        suppressed: false,
        suppression_reason: None,
        file: "src/a.rs".to_string(),
        line,
        col: 1,
        end_line: None,
        end_col: None,
        message: "violation".to_string(),
        fingerprint: fingerprint(rule_id),
        hint: None,
    }
}

#[test]
fn unreasoned_suppression_emits_strong_warning() {
    let dirs = parse_file_directives("fn a() {} // pare: ignore dedup/near-ast-clone\n");
    let gov = GovernanceConfig {
        require_suppression_reason: false,
        ..GovernanceConfig::default()
    };
    let mut diag = make_diag("dedup/near-ast-clone", 1);
    apply_suppression(&mut diag, &dirs, &gov);
    let report = Report::from_diagnostics(vec![diag]);
    assert!(report.diagnostics[0].suppressed);
    assert_eq!(report.diagnostics[0].suppression_reason, None);
    assert_eq!(report.diagnostics[0].severity, Severity::Warning);
    assert_eq!(report.diagnostics[0].strength, Strength::Strong);
    assert_eq!(compute_exit_code(&report.summary, false), 0);
    assert_eq!(compute_exit_code(&report.summary, true), 1);
}

#[test]
fn blank_reason_treated_as_unreasoned() {
    let dirs = parse_file_directives("fn a() {} // pare: ignore dedup/near-ast-clone --    \n");
    let gov = GovernanceConfig {
        require_suppression_reason: false,
        ..GovernanceConfig::default()
    };
    let mut diag = make_diag("dedup/near-ast-clone", 1);
    apply_suppression(&mut diag, &dirs, &gov);
    let report = Report::from_diagnostics(vec![diag]);
    assert!(report.diagnostics[0].suppressed);
    assert_eq!(report.diagnostics[0].suppression_reason, None);
    assert_eq!(report.diagnostics[0].severity, Severity::Warning);
    assert_eq!(report.diagnostics[0].strength, Strength::Strong);
    assert_eq!(compute_exit_code(&report.summary, false), 0);
}

#[test]
fn reasoned_suppression_emits_weak_warning() {
    let dirs = parse_file_directives(
        "fn a() {} // pare: ignore dedup/near-ast-clone -- intentionally mirrors wire protocol v1/v2\n",
    );
    let gov = GovernanceConfig {
        require_suppression_reason: true,
        ..GovernanceConfig::default()
    };
    let mut diag = make_diag("dedup/near-ast-clone", 1);
    apply_suppression(&mut diag, &dirs, &gov);
    let report = Report::from_diagnostics(vec![diag]);
    assert!(report.diagnostics[0].suppressed);
    assert_eq!(
        report.diagnostics[0].suppression_reason.as_deref(),
        Some("intentionally mirrors wire protocol v1/v2")
    );
    assert_eq!(report.diagnostics[0].severity, Severity::Note);
    assert_eq!(report.diagnostics[0].strength, Strength::Weak);
    assert_eq!(compute_exit_code(&report.summary, false), 0);
}

#[test]
fn wildcard_namespace_suppression_matches() {
    let dirs = parse_file_directives(
        "// pare: file-ignore rust/* -- posix-only pty integration suite\nfn a() {}\n",
    );
    let gov = GovernanceConfig {
        require_suppression_reason: false,
        ..GovernanceConfig::default()
    };
    let mut diag = make_diag("rust/unstubbed-termios-tty", 2);
    apply_suppression(&mut diag, &dirs, &gov);
    let report = Report::from_diagnostics(vec![diag]);
    assert!(report.diagnostics[0].suppressed);
    assert_eq!(
        report.diagnostics[0].suppression_reason.as_deref(),
        Some("posix-only pty integration suite")
    );
    assert_eq!(report.diagnostics[0].severity, Severity::Note);
    assert_eq!(report.diagnostics[0].strength, Strength::Weak);
    assert_eq!(compute_exit_code(&report.summary, false), 0);
}
