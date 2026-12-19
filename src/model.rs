use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

pub const SCHEMA_VERSION: &str = "0.1";
pub const TOOL_NAME: &str = "pare-rs";
pub const TOOL_VERSION: &str = env!("CARGO_PKG_VERSION");
pub const SPEC_REF: &str = "v0.1.0";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Error,
    Warning,
    Note,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Strength {
    Hard,
    Strong,
    Weak,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Summary {
    pub errors: usize,
    pub strong_warnings: usize,
    pub weak_warnings: usize,
    pub suppressed_unreasoned: usize,
    pub suppressed_reasoned: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Diagnostic {
    pub rule_id: String,
    pub severity: Severity,
    pub strength: Strength,
    pub suppressed: bool,
    pub suppression_reason: Option<String>,
    pub file: String,
    pub line: usize,
    pub col: usize,
    pub end_line: Option<usize>,
    pub end_col: Option<usize>,
    pub message: String,
    pub fingerprint: String,
    pub hint: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FileCoverageSummary {
    pub file: String,
    pub lines_covered: usize,
    pub lines_total: usize,
    pub line_percent: f64,
    pub regions_covered: usize,
    pub regions_total: usize,
    pub region_percent: f64,
    pub branches_covered: usize,
    pub branches_total: usize,
    pub branch_percent: f64,
    pub uncovered_lines: Vec<usize>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CoverageSummary {
    pub files: Vec<FileCoverageSummary>,
    pub lines_covered: usize,
    pub lines_total: usize,
    pub line_percent: f64,
    pub regions_covered: usize,
    pub regions_total: usize,
    pub region_percent: f64,
    pub branches_covered: usize,
    pub branches_total: usize,
    pub branch_percent: f64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Report {
    pub schema_version: String,
    pub tool: String,
    pub tool_version: String,
    pub spec_ref: String,
    pub summary: Summary,
    pub diagnostics: Vec<Diagnostic>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub coverage_summary: Option<CoverageSummary>,
}

impl Report {
    pub fn from_diagnostics(mut diagnostics: Vec<Diagnostic>) -> Self {
        diagnostics.sort_by(|a, b| {
            (&a.file, a.line, a.col, &a.rule_id, &a.fingerprint).cmp(&(
                &b.file,
                b.line,
                b.col,
                &b.rule_id,
                &b.fingerprint,
            ))
        });

        let mut summary = Summary::default();
        for d in &diagnostics {
            match d.severity {
                Severity::Error => summary.errors += 1,
                Severity::Warning => summary.strong_warnings += 1,
                Severity::Note => summary.weak_warnings += 1,
            }
            if d.suppressed {
                if d.suppression_reason.is_some() {
                    summary.suppressed_reasoned += 1;
                } else {
                    summary.suppressed_unreasoned += 1;
                }
            }
        }

        Self {
            schema_version: SCHEMA_VERSION.to_string(),
            tool: TOOL_NAME.to_string(),
            tool_version: TOOL_VERSION.to_string(),
            spec_ref: SPEC_REF.to_string(),
            summary,
            diagnostics,
            coverage_summary: None,
        }
    }
}

pub fn fingerprint(seed: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(seed.as_bytes());
    let digest = hasher.finalize();
    let mut hex = String::with_capacity(64);
    for byte in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut hex, "{byte:02x}");
    }
    format!("sha256:{hex}")
}

pub fn compute_exit_code(summary: &Summary, fail_on_warn: bool) -> i32 {
    if summary.errors > 0 || (fail_on_warn && summary.strong_warnings > 0) {
        1
    } else {
        0
    }
}
