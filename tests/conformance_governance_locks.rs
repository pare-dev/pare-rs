//! Governance-lock conformance tests matching `pare-spec/conformance/cases/governance-locks.json`.

use pare_rs::config::{apply_inline_config, Config, InlineConfigPolicy, RuleLevel};
use pare_rs::directives::{apply_suppression, parse_file_directives};
use pare_rs::{compute_exit_code, fingerprint, Diagnostic, Report, Severity, Strength};

fn sample_diag(rule_id: &str) -> Diagnostic {
    Diagnostic {
        rule_id: rule_id.to_string(),
        severity: Severity::Error,
        strength: Strength::Hard,
        suppressed: false,
        suppression_reason: None,
        file: "src/a.rs".to_string(),
        line: 5,
        col: 1,
        end_line: None,
        end_col: None,
        message: "violation".to_string(),
        fingerprint: fingerprint(rule_id),
        hint: None,
    }
}

#[test]
fn inline_cannot_relax_require_suppression_reason() {
    let mut repo_cfg = Config::default();
    repo_cfg.governance.inline_config = InlineConfigPolicy::Allow;
    repo_cfg.governance.require_suppression_reason = true;

    let src = "\
// /// pare
// [governance]
// require_suppression_reason = false
// ///
fn f() {} // pare: ignore dedup/similar-signature
";
    let dirs = parse_file_directives(src);
    let eff_cfg = apply_inline_config(&repo_cfg, &dirs.metadata_blocks[0]).expect("inline");
    assert!(eff_cfg.governance.require_suppression_reason);

    let mut diag = sample_diag("dedup/similar-signature");
    apply_suppression(&mut diag, &dirs, &eff_cfg.governance);
    let report = Report::from_diagnostics(vec![diag]);
    assert_eq!(report.diagnostics[0].severity, Severity::Error);
    assert_eq!(report.diagnostics[0].strength, Strength::Hard);
    assert_eq!(compute_exit_code(&report.summary, false), 1);
}

#[test]
fn inline_cannot_relax_forbid_inline_suppressions() {
    let mut repo_cfg = Config::default();
    repo_cfg.governance.inline_config = InlineConfigPolicy::Allow;
    repo_cfg.governance.forbid_inline_suppressions = true;

    let src = "\
// /// pare
// [governance]
// forbid_inline_suppressions = false
// ///
fn f() {} // pare: ignore hygiene/tracker-test-name -- intentional phase test
";
    let dirs = parse_file_directives(src);
    let eff_cfg = apply_inline_config(&repo_cfg, &dirs.metadata_blocks[0]).expect("inline");
    assert!(eff_cfg.governance.forbid_inline_suppressions);

    let mut diag = sample_diag("hygiene/tracker-test-name");
    apply_suppression(&mut diag, &dirs, &eff_cfg.governance);
    let report = Report::from_diagnostics(vec![diag]);
    assert_eq!(report.diagnostics[0].severity, Severity::Error);
    assert_eq!(report.diagnostics[0].strength, Strength::Hard);
    assert_eq!(compute_exit_code(&report.summary, false), 1);
}

#[test]
fn inline_can_override_non_governance_rule() {
    let mut repo_cfg = Config::default();
    repo_cfg.governance.inline_config = InlineConfigPolicy::Allow;
    repo_cfg.rules.dag.import_cycle = RuleLevel::Error;

    let src = "\
// /// pare
// [rules.dag]
// import-cycle = \"warn\"
// ///
";
    let dirs = parse_file_directives(src);
    let eff_cfg = apply_inline_config(&repo_cfg, &dirs.metadata_blocks[0]).expect("inline");
    assert_eq!(eff_cfg.rules.dag.import_cycle, RuleLevel::Warn);
}
