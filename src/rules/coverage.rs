use crate::config::{Config, CoverageConfig, RuleLevel};
use crate::model::{
    fingerprint, CoverageSummary, Diagnostic, FileCoverageSummary, Severity, Strength,
};
use serde::Deserialize;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

fn level_to_severity(level: RuleLevel) -> Option<(Severity, Strength)> {
    match level {
        RuleLevel::Error => Some((Severity::Error, Strength::Hard)),
        RuleLevel::Warn => Some((Severity::Warning, Strength::Strong)),
        RuleLevel::Off => None,
    }
}

/// Static value in `[rules.coverage.env]`.
#[derive(Debug, Clone, PartialEq)]
pub enum EnvValue {
    Str(String),
    Int(i64),
    Bool(bool),
}

/// Target environment for three-valued static guard evaluation.
#[derive(Debug, Clone, Default)]
pub struct TargetEnv {
    pub values: BTreeMap<String, EnvValue>,
}

impl TargetEnv {
    /// Build a `TargetEnv` from `[rules.coverage.env]`, falling back to host Rust constants when empty.
    pub fn from_config(cfg: &CoverageConfig) -> Self {
        if cfg.env.is_empty() {
            return Self::host_default();
        }
        let mut values = BTreeMap::new();
        for (k, v) in &cfg.env {
            match v {
                toml::Value::String(s) => {
                    values.insert(k.clone(), EnvValue::Str(s.clone()));
                }
                toml::Value::Integer(i) => {
                    values.insert(k.clone(), EnvValue::Int(*i));
                }
                toml::Value::Boolean(b) => {
                    values.insert(k.clone(), EnvValue::Bool(*b));
                }
                _ => {}
            }
        }
        Self { values }
    }

    pub fn host_default() -> Self {
        let os = std::env::consts::OS;
        let arch = std::env::consts::ARCH;
        let is_windows = os == "windows";
        let is_unix = !is_windows;
        let mut values = BTreeMap::new();
        values.insert("target_os".to_string(), EnvValue::Str(os.to_string()));
        values.insert("target_arch".to_string(), EnvValue::Str(arch.to_string()));
        values.insert(
            "std::env::consts::OS".to_string(),
            EnvValue::Str(os.to_string()),
        );
        values.insert(
            "std::env::consts::ARCH".to_string(),
            EnvValue::Str(arch.to_string()),
        );
        values.insert("unix".to_string(), EnvValue::Bool(is_unix));
        values.insert("windows".to_string(), EnvValue::Bool(is_windows));
        Self { values }
    }
}

/// Three-valued evaluation of a `#[cfg(...)]` inner predicate (e.g. `target_os = "windows"`,
/// `unix`, `not(windows)`, `all(unix, target_arch = "x86_64")`, `any(windows, target_os = "macos")`).
pub fn eval_cfg_predicate(pred: &str, env: &TargetEnv) -> Option<bool> {
    let trimmed = pred.trim();
    if let Some(inner) = trimmed
        .strip_prefix("not(")
        .and_then(|s| s.strip_suffix(')'))
    {
        return eval_cfg_predicate(inner, env).map(|b| !b);
    }
    if let Some(inner) = trimmed
        .strip_prefix("all(")
        .and_then(|s| s.strip_suffix(')'))
    {
        let mut has_unknown = false;
        for part in split_top_level_commas(inner) {
            match eval_cfg_predicate(part, env) {
                Some(false) => return Some(false),
                Some(true) => {}
                None => has_unknown = true,
            }
        }
        return if has_unknown { None } else { Some(true) };
    }
    if let Some(inner) = trimmed
        .strip_prefix("any(")
        .and_then(|s| s.strip_suffix(')'))
    {
        let mut has_unknown = false;
        for part in split_top_level_commas(inner) {
            match eval_cfg_predicate(part, env) {
                Some(true) => return Some(true),
                Some(false) => {}
                None => has_unknown = true,
            }
        }
        return if has_unknown { None } else { Some(false) };
    }

    if let Some((k, v)) = trimmed.split_once('=') {
        let key = k.trim();
        let expected = v.trim().trim_matches('"').trim_matches('\'');
        return match env.values.get(key) {
            Some(EnvValue::Str(actual)) => Some(actual == expected),
            _ => None,
        };
    }

    match env.values.get(trimmed) {
        Some(EnvValue::Bool(b)) => Some(*b),
        _ => None,
    }
}

fn split_top_level_commas(s: &str) -> Vec<&str> {
    let mut parts = Vec::new();
    let mut depth = 0usize;
    let mut start = 0usize;
    for (i, ch) in s.char_indices() {
        match ch {
            '(' => depth += 1,
            ')' => depth = depth.saturating_sub(1),
            ',' if depth == 0 => {
                parts.push(s[start..i].trim());
                start = i + 1;
            }
            _ => {}
        }
    }
    let tail = s[start..].trim();
    if !tail.is_empty() {
        parts.push(tail);
    }
    parts
}

/// Three-valued evaluation of a comparison guard expression (e.g. `std::env::consts::OS == "windows"`,
/// `sys.getandroidapilevel() >= 37`, `TARGET_PLATFORM == 'ios'`).
/// Returns `None` (unknown) whenever the symbol is not configured in `env`.
pub fn eval_guard_expr(expr: &str, env: &TargetEnv) -> Option<bool> {
    let ops = ["==", "!=", ">=", "<=", ">", "<"];
    for op in ops {
        if let Some((lhs_raw, rhs_raw)) = expr.split_once(op) {
            let lhs = lhs_raw.trim();
            let rhs = rhs_raw.trim();
            let val = env.values.get(lhs)?;
            return match val {
                EnvValue::Str(actual) => {
                    let expected = rhs.trim_matches('"').trim_matches('\'');
                    match op {
                        "==" => Some(actual == expected),
                        "!=" => Some(actual != expected),
                        _ => None,
                    }
                }
                EnvValue::Int(actual) => {
                    let expected: i64 = rhs.parse().ok()?;
                    match op {
                        "==" => Some(*actual == expected),
                        "!=" => Some(*actual != expected),
                        ">=" => Some(*actual >= expected),
                        "<=" => Some(*actual <= expected),
                        ">" => Some(*actual > expected),
                        _ => Some(*actual < expected),
                    }
                }
                EnvValue::Bool(actual) => {
                    let expected: bool = rhs.parse().ok()?;
                    match op {
                        "==" => Some(*actual == expected),
                        "!=" => Some(*actual != expected),
                        _ => None,
                    }
                }
            };
        }
    }
    None
}

/// Compute 1-based line numbers masked out by provably-false `#[cfg(...)]` attributes
/// or `if <guard>` blocks in Rust source code.
pub fn masked_lines_for_source(src: &str, env: &TargetEnv) -> BTreeSet<usize> {
    let mut masked = BTreeSet::new();
    let lines: Vec<&str> = src.lines().collect();
    let mut i = 0usize;

    while i < lines.len() {
        let trimmed = lines[i].trim();
        let is_false_cfg = trimmed
            .strip_prefix("#[cfg(")
            .and_then(|s| s.strip_suffix(")]"))
            .is_some_and(|pred| eval_cfg_predicate(pred, env) == Some(false));

        let is_false_if = trimmed
            .strip_prefix("if ")
            .and_then(|s| s.strip_suffix('{'))
            .is_some_and(|cond| eval_guard_expr(cond.trim(), env) == Some(false));

        if is_false_cfg || is_false_if {
            let start = i;
            let mut depth = 0i32;
            let mut saw_brace = false;
            let mut j = i;
            while j < lines.len() {
                masked.insert(j + 1);
                for ch in lines[j].chars() {
                    if ch == '{' {
                        depth += 1;
                        saw_brace = true;
                    } else if ch == '}' {
                        depth -= 1;
                    }
                }
                if saw_brace && depth <= 0 {
                    break;
                }
                if !saw_brace && j > start && lines[j].trim().ends_with(';') {
                    break;
                }
                j += 1;
            }
            i = j + 1;
            continue;
        }
        i += 1;
    }

    masked
}

/// Simple deterministic glob matcher (`*` matches any sequence, `?` matches any single char).
pub fn glob_matches(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = text.chars().collect();
    let (mut pi, mut ti) = (0usize, 0usize);
    let (mut star_p, mut star_t) = (None, 0usize);

    while ti < t.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star_p = Some(pi);
            pi += 1;
            star_t = ti;
        } else if let Some(sp) = star_p {
            pi = sp + 1;
            star_t += 1;
            ti = star_t;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

/// Effective `(line_floor, branch_floor)` for `file`, enforcing strict precedence:
/// `file_min` > `groups` (longest matching glob) > global `line_floor` / `branch_floor` (falling back to `project_min`, then `80.0`).
pub fn effective_file_floors(cfg: &CoverageConfig, rel_file: &str) -> (f64, f64) {
    if let Some(fm) = cfg.file_min {
        return (fm, fm);
    }

    if let Some((_, group_floor)) = cfg
        .groups
        .iter()
        .filter(|(pat, _)| glob_matches(pat, rel_file))
        .max_by_key(|(pat, _)| pat.len())
    {
        return (*group_floor, *group_floor);
    }

    let line = cfg.line_floor.or(cfg.project_min).unwrap_or(80.0);
    let branch = cfg.branch_floor.or(cfg.project_min).unwrap_or(80.0);
    (line, branch)
}

pub fn effective_project_floors(cfg: &CoverageConfig) -> (f64, f64) {
    let line = cfg.line_floor.or(cfg.project_min).unwrap_or(80.0);
    let branch = cfg.branch_floor.or(cfg.project_min).unwrap_or(80.0);
    (line, branch)
}

#[derive(Debug, Deserialize)]
struct LlvmCovExport {
    data: Vec<LlvmCovData>,
}

#[derive(Debug, Deserialize)]
struct LlvmCovData {
    files: Vec<LlvmCovFile>,
}

#[derive(Debug, Deserialize)]
struct LlvmCovFile {
    filename: String,
    summary: LlvmCovSummary,
    #[serde(default)]
    segments: Vec<serde_json::Value>,
}

#[derive(Debug, Deserialize)]
struct LlvmCovSummary {
    lines: LlvmCovMetric,
    #[serde(default)]
    regions: LlvmCovMetric,
    #[serde(default)]
    branches: LlvmCovMetric,
}

#[derive(Debug, Default, Deserialize)]
struct LlvmCovMetric {
    count: usize,
    covered: usize,
}

fn rel_path_str(file: &Path, root: &Path) -> String {
    let rel = file.strip_prefix(root).unwrap_or(file);
    rel.to_string_lossy().replace('\\', "/")
}

fn pct(covered: usize, total: usize) -> f64 {
    if total == 0 {
        100.0
    } else {
        (covered as f64 / total as f64) * 100.0
    }
}

/// Ingest a `cargo llvm-cov --json` file and run `coverage/project-floor` and `coverage/file-floor`.
pub fn check_coverage(
    cov_path: &Path,
    cfg: &Config,
    display_root: &Path,
) -> Result<Vec<Diagnostic>, String> {
    Ok(check_coverage_with_summary(cov_path, cfg, display_root)?.0)
}

/// Ingest a `cargo llvm-cov --json` file and return both diagnostics and the per-file/project summary.
pub fn check_coverage_with_summary(
    cov_path: &Path,
    cfg: &Config,
    display_root: &Path,
) -> Result<(Vec<Diagnostic>, CoverageSummary), String> {
    let raw = fs::read_to_string(cov_path)
        .map_err(|e| format!("failed to read coverage file {}: {e}", cov_path.display()))?;
    let export: LlvmCovExport = serde_json::from_str(&raw)
        .map_err(|e| format!("invalid llvm-cov JSON {}: {e}", cov_path.display()))?;

    let env = TargetEnv::from_config(&cfg.rules.coverage);
    let mut file_summaries: BTreeMap<String, FileCoverageSummary> = BTreeMap::new();

    for entry in export.data {
        for f in entry.files {
            let file_path = Path::new(&f.filename);
            let rel_file = rel_path_str(file_path, display_root);

            let (line_cov, line_tot, uncovered_lines) =
                compute_masked_lines(&f, display_root, &env);
            let region_cov = f.summary.regions.covered;
            let region_tot = f.summary.regions.count;
            let branch_cov = f.summary.branches.covered;
            let branch_tot = f.summary.branches.count;

            file_summaries.insert(
                rel_file.clone(),
                FileCoverageSummary {
                    file: rel_file,
                    lines_covered: line_cov,
                    lines_total: line_tot,
                    line_percent: pct(line_cov, line_tot),
                    regions_covered: region_cov,
                    regions_total: region_tot,
                    region_percent: pct(region_cov, region_tot),
                    branches_covered: branch_cov,
                    branches_total: branch_tot,
                    branch_percent: pct(branch_cov, branch_tot),
                    uncovered_lines,
                },
            );
        }
    }

    let mut total_line_cov = 0usize;
    let mut total_line_tot = 0usize;
    let mut total_region_cov = 0usize;
    let mut total_region_tot = 0usize;
    let mut total_branch_cov = 0usize;
    let mut total_branch_tot = 0usize;

    let mut diagnostics = Vec::new();
    let files_vec: Vec<FileCoverageSummary> = file_summaries.into_values().collect();

    for fs_item in &files_vec {
        total_line_cov += fs_item.lines_covered;
        total_line_tot += fs_item.lines_total;
        total_region_cov += fs_item.regions_covered;
        total_region_tot += fs_item.regions_total;
        total_branch_cov += fs_item.branches_covered;
        total_branch_tot += fs_item.branches_total;

        if let Some((severity, strength)) = level_to_severity(cfg.rules.coverage.file_floor) {
            let (line_floor, branch_floor) =
                effective_file_floors(&cfg.rules.coverage, &fs_item.file);
            if fs_item.lines_total > 0 && fs_item.line_percent + 1e-9 < line_floor {
                diagnostics.push(Diagnostic {
                    rule_id: "coverage/file-floor".to_string(),
                    severity,
                    strength,
                    suppressed: false,
                    suppression_reason: None,
                    file: fs_item.file.clone(),
                    line: 1,
                    col: 1,
                    end_line: None,
                    end_col: None,
                    message: format!(
                        "File line coverage {:.1}% is below floor {:.1}% ({}/{})",
                        fs_item.line_percent,
                        line_floor,
                        fs_item.lines_covered,
                        fs_item.lines_total
                    ),
                    fingerprint: fingerprint(&format!("coverage/file-floor:line:{}", fs_item.file)),
                    hint: Some("Add tests covering uncovered lines in this file".to_string()),
                });
            }

            if fs_item.branches_total > 0 && fs_item.branch_percent + 1e-9 < branch_floor {
                diagnostics.push(Diagnostic {
                    rule_id: "coverage/file-floor".to_string(),
                    severity,
                    strength,
                    suppressed: false,
                    suppression_reason: None,
                    file: fs_item.file.clone(),
                    line: 1,
                    col: 1,
                    end_line: None,
                    end_col: None,
                    message: format!(
                        "File branch coverage {:.1}% is below floor {:.1}% ({}/{})",
                        fs_item.branch_percent,
                        branch_floor,
                        fs_item.branches_covered,
                        fs_item.branches_total
                    ),
                    fingerprint: fingerprint(&format!(
                        "coverage/file-floor:branch:{}",
                        fs_item.file
                    )),
                    hint: Some("Add tests covering uncovered branches in this file".to_string()),
                });
            }
        }
    }

    if let Some((severity, strength)) = level_to_severity(cfg.rules.coverage.project_floor) {
        let (proj_line_floor, proj_branch_floor) = effective_project_floors(&cfg.rules.coverage);

        let proj_line_pct = pct(total_line_cov, total_line_tot);
        if total_line_tot > 0 && proj_line_pct + 1e-9 < proj_line_floor {
            diagnostics.push(Diagnostic {
                rule_id: "coverage/project-floor".to_string(),
                severity,
                strength,
                suppressed: false,
                suppression_reason: None,
                file: "<project>".to_string(),
                line: 1,
                col: 1,
                end_line: None,
                end_col: None,
                message: format!(
                    "Project line coverage {proj_line_pct:.1}% is below floor {proj_line_floor:.1}% ({total_line_cov}/{total_line_tot})"
                ),
                fingerprint: fingerprint("coverage/project-floor:line"),
                hint: Some("Increase test coverage across the crate".to_string()),
            });
        }

        let proj_branch_pct = pct(total_branch_cov, total_branch_tot);
        if total_branch_tot > 0 && proj_branch_pct + 1e-9 < proj_branch_floor {
            diagnostics.push(Diagnostic {
                rule_id: "coverage/project-floor".to_string(),
                severity,
                strength,
                suppressed: false,
                suppression_reason: None,
                file: "<project>".to_string(),
                line: 1,
                col: 1,
                end_line: None,
                end_col: None,
                message: format!(
                    "Project branch coverage {proj_branch_pct:.1}% is below floor {proj_branch_floor:.1}% ({total_branch_cov}/{total_branch_tot})"
                ),
                fingerprint: fingerprint("coverage/project-floor:branch"),
                hint: Some("Increase branch test coverage across the crate".to_string()),
            });
        }
    }

    let summary = CoverageSummary {
        files: files_vec,
        lines_covered: total_line_cov,
        lines_total: total_line_tot,
        line_percent: pct(total_line_cov, total_line_tot),
        regions_covered: total_region_cov,
        regions_total: total_region_tot,
        region_percent: pct(total_region_cov, total_region_tot),
        branches_covered: total_branch_cov,
        branches_total: total_branch_tot,
        branch_percent: pct(total_branch_cov, total_branch_tot),
    };

    Ok((diagnostics, summary))
}

fn compute_masked_lines(
    f: &LlvmCovFile,
    display_root: &Path,
    env: &TargetEnv,
) -> (usize, usize, Vec<usize>) {
    if f.segments.is_empty() {
        return (f.summary.lines.covered, f.summary.lines.count, Vec::new());
    }

    let candidate_path = {
        let p = Path::new(&f.filename);
        if p.is_file() {
            Some(p.to_path_buf())
        } else {
            let joined = display_root.join(p);
            if joined.is_file() {
                Some(joined)
            } else {
                None
            }
        }
    };

    let masked = candidate_path
        .and_then(|p| fs::read_to_string(p).ok())
        .map(|src| masked_lines_for_source(&src, env))
        .unwrap_or_default();

    let mut line_hits: BTreeMap<usize, u64> = BTreeMap::new();
    for seg in &f.segments {
        let Some(arr) = seg.as_array() else {
            continue;
        };
        if arr.len() < 4 {
            continue;
        }
        let Some(line) = arr[0].as_u64().map(|v| v as usize) else {
            continue;
        };
        let count = arr[2].as_u64().unwrap_or(0);
        let has_count = arr[3].as_bool().unwrap_or(false);
        if !has_count || masked.contains(&line) {
            continue;
        }
        let entry = line_hits.entry(line).or_insert(0);
        if count > *entry {
            *entry = count;
        }
    }

    if line_hits.is_empty() {
        return (f.summary.lines.covered, f.summary.lines.count, Vec::new());
    }

    let total = line_hits.len();
    let covered = line_hits.values().filter(|&&c| c > 0).count();
    let uncovered: Vec<usize> = line_hits
        .iter()
        .filter(|(_, &c)| c == 0)
        .map(|(&line, _)| line)
        .collect();
    (covered, total, uncovered)
}
