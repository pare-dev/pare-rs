pub mod config;
pub mod directives;
pub mod graph;
pub mod model;
pub mod rules;

pub use graph::PRUNED_DIRS;
pub use model::{
    compute_exit_code, fingerprint, Diagnostic, Report, Severity, Strength, Summary,
    SCHEMA_VERSION, SPEC_REF, TOOL_NAME, TOOL_VERSION,
};

use config::{discover_config, parse_config_str};
use directives::rule_pattern_matches;
use graph::{build_crate_graph, discover_crate_roots};
use rules::coverage::check_coverage_with_summary;
use rules::dag::check_dag;
use rules::dedup::check_dedup;
use rules::hygiene::check_hygiene;
use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};

pub const BUNDLED_SKILL: &str = include_str!("../skills/pare-rs/SKILL.md");

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OutputFormat {
    Text,
    Json,
    Sarif,
}

#[derive(Debug, Clone)]
pub struct CheckOptions {
    pub path: PathBuf,
    pub format: OutputFormat,
    pub fail_on_warn: bool,
    pub config: Option<PathBuf>,
    pub coverage: Option<PathBuf>,
    pub select: Vec<String>,
    pub ignore: Vec<String>,
    pub forbid_inline: bool,
    pub strict: bool,
}

impl Default for CheckOptions {
    fn default() -> Self {
        Self {
            path: PathBuf::from("."),
            format: OutputFormat::Text,
            fail_on_warn: false,
            config: None,
            coverage: None,
            select: Vec::new(),
            ignore: Vec::new(),
            forbid_inline: false,
            strict: false,
        }
    }
}

pub fn discover_rust_files(root: &Path) -> io::Result<Vec<PathBuf>> {
    let mut files = Vec::new();
    if root.is_file() {
        if root.extension().and_then(|e| e.to_str()) == Some("rs") {
            files.push(root.to_path_buf());
        }
        return Ok(files);
    }
    walk_dir(root, &mut files);
    files.sort();
    Ok(files)
}

fn walk_dir(dir: &Path, out: &mut Vec<PathBuf>) {
    let mut entries: Vec<PathBuf> = fs::read_dir(dir)
        .into_iter()
        .flatten()
        .flatten()
        .map(|e| e.path())
        .collect();
    entries.sort();

    for path in entries {
        if path.is_dir() {
            let pruned = path
                .file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|name| PRUNED_DIRS.contains(&name));
            if pruned {
                continue;
            }
            walk_dir(&path, out);
        } else if path.extension().and_then(|e| e.to_str()) == Some("rs") {
            out.push(path);
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SkillInstallOutcome {
    Installed(PathBuf),
    SkippedUnchanged(PathBuf),
    DryRun(PathBuf),
}

pub fn default_skill_dest() -> Result<PathBuf, String> {
    #[cfg(windows)]
    let home = std::env::var_os("USERPROFILE")
        .ok_or_else(|| "unable to determine home directory (USERPROFILE unset)".to_string())?;
    #[cfg(not(windows))]
    let home = std::env::var_os("HOME")
        .ok_or_else(|| "unable to determine home directory (HOME unset)".to_string())?;
    Ok(PathBuf::from(home)
        .join(".gemini")
        .join("config")
        .join("skills")
        .join(TOOL_NAME)
        .join("SKILL.md"))
}

pub fn skill_install(dest: Option<&Path>, dry_run: bool) -> Result<SkillInstallOutcome, String> {
    let target = match dest {
        Some(p) => p.to_path_buf(),
        None => default_skill_dest()?,
    };

    if let Ok(existing) = fs::read(&target) {
        if existing == BUNDLED_SKILL.as_bytes() {
            return Ok(SkillInstallOutcome::SkippedUnchanged(target));
        }
    }

    if dry_run {
        return Ok(SkillInstallOutcome::DryRun(target));
    }

    let parent = target.parent().unwrap_or(Path::new("."));
    fs::create_dir_all(parent)
        .map_err(|e| format!("failed to create directory {}: {e}", parent.display()))?;

    let tmp_name = format!(
        ".{}.tmp.{}",
        target.file_name().and_then(|n| n.to_str()).unwrap_or("s"),
        std::process::id()
    );
    let tmp_path = target.with_file_name(tmp_name);

    fs::write(&tmp_path, BUNDLED_SKILL.as_bytes())
        .map_err(|e| format!("failed to write temp file {}: {e}", tmp_path.display()))?;

    #[cfg(windows)]
    if target.exists() {
        let _ = fs::remove_file(&target);
    }

    if let Err(e) = fs::rename(&tmp_path, &target) {
        let _ = fs::remove_file(&tmp_path);
        return Err(format!(
            "failed to install skill to {}: {e}",
            target.display()
        ));
    }

    Ok(SkillInstallOutcome::Installed(target))
}

fn render_report(report: &Report, format: OutputFormat) -> String {
    match format {
        OutputFormat::Json => serde_json::to_string_pretty(report).unwrap_or_default(),
        OutputFormat::Sarif => {
            let results: Vec<serde_json::Value> = report
                .diagnostics
                .iter()
                .map(|d| {
                    let level = match d.severity {
                        Severity::Error => "error",
                        Severity::Warning => "warning",
                        Severity::Note => "note",
                    };
                    serde_json::json!({
                        "ruleId": d.rule_id,
                        "level": level,
                        "message": { "text": d.message },
                        "locations": [{
                            "physicalLocation": {
                                "artifactLocation": { "uri": d.file },
                                "region": { "startLine": d.line, "startColumn": d.col }
                            }
                        }]
                    })
                })
                .collect();
            let sarif = serde_json::json!({
                "version": "2.1.0",
                "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
                "runs": [{
                    "tool": {
                        "driver": {
                            "name": report.tool,
                            "version": report.tool_version,
                        }
                    },
                    "results": results
                }]
            });
            serde_json::to_string_pretty(&sarif).unwrap_or_default()
        }
        OutputFormat::Text => {
            let mut lines = Vec::new();
            for d in &report.diagnostics {
                let label = match d.severity {
                    Severity::Error => "error",
                    Severity::Warning => "warn",
                    Severity::Note => "note",
                };
                lines.push(format!(
                    "{}:{}:{} [{}] {}: {}",
                    d.file, d.line, d.col, label, d.rule_id, d.message
                ));
            }
            if let Some(cov) = &report.coverage_summary {
                lines.push("Coverage summary:".to_string());
                for f in &cov.files {
                    let missing = if f.uncovered_lines.is_empty() {
                        String::new()
                    } else {
                        let nums: Vec<String> =
                            f.uncovered_lines.iter().map(|n| n.to_string()).collect();
                        format!(" | uncovered lines: {}", nums.join(", "))
                    };
                    lines.push(format!(
                        "  {}: lines {}/{} ({:.1}%), regions {}/{} ({:.1}%), branches {}/{} ({:.1}%){}",
                        f.file,
                        f.lines_covered,
                        f.lines_total,
                        f.line_percent,
                        f.regions_covered,
                        f.regions_total,
                        f.region_percent,
                        f.branches_covered,
                        f.branches_total,
                        f.branch_percent,
                        missing
                    ));
                }
                lines.push(format!(
                    "  TOTAL: lines {}/{} ({:.1}%), regions {}/{} ({:.1}%), branches {}/{} ({:.1}%)",
                    cov.lines_covered,
                    cov.lines_total,
                    cov.line_percent,
                    cov.regions_covered,
                    cov.regions_total,
                    cov.region_percent,
                    cov.branches_covered,
                    cov.branches_total,
                    cov.branch_percent,
                ));
            }
            lines.push(format!(
                "{} {}: {} errors, {} strong warnings, {} weak warnings",
                report.tool,
                report.tool_version,
                report.summary.errors,
                report.summary.strong_warnings,
                report.summary.weak_warnings
            ));
            lines.join("\n")
        }
    }
}

pub fn run_check(opts: &CheckOptions) -> Result<Report, String> {
    if !opts.path.exists() {
        return Err(format!("target path not found: {}", opts.path.display()));
    }

    let mut cfg = if let Some(cfg_path) = &opts.config {
        let raw = fs::read_to_string(cfg_path)
            .map_err(|e| format!("failed to read config {}: {e}", cfg_path.display()))?;
        parse_config_str(&raw)?
    } else {
        discover_config(&opts.path)?.1
    };

    if opts.forbid_inline {
        cfg.governance.forbid_inline_suppressions = true;
    }

    let crate_roots = discover_crate_roots(&opts.path).unwrap_or_default();
    let rust_files = discover_rust_files(&opts.path).unwrap_or_default();

    let mut diagnostics = Vec::new();
    for root in crate_roots {
        let graph = build_crate_graph(&root)?;
        diagnostics.extend(check_dag(&graph, &cfg, &opts.path));
    }
    diagnostics.extend(check_dedup(&rust_files, &cfg, &opts.path));
    diagnostics.extend(check_hygiene(&rust_files, &cfg, &opts.path));

    let cov_path = opts
        .coverage
        .clone()
        .or_else(|| cfg.rules.coverage.path.as_ref().map(PathBuf::from));
    let mut coverage_summary = None;
    if let Some(cov) = cov_path {
        if opts.coverage.is_some() || cov.is_file() {
            let (cov_diags, summary) = check_coverage_with_summary(&cov, &cfg, &opts.path)?;
            diagnostics.extend(cov_diags);
            coverage_summary = Some(summary);
        }
    }

    // Apply CLI --select / --ignore filters.
    if !opts.select.is_empty() {
        diagnostics.retain(|d| {
            opts.select
                .iter()
                .any(|pat| rule_pattern_matches(pat, &d.rule_id))
        });
    }
    if !opts.ignore.is_empty() {
        diagnostics.retain(|d| {
            !opts
                .ignore
                .iter()
                .any(|pat| rule_pattern_matches(pat, &d.rule_id))
        });
    }

    let mut report = Report::from_diagnostics(diagnostics);
    report.coverage_summary = coverage_summary;
    Ok(report)
}

pub fn run_cli<I>(args: I, out: &mut dyn Write, err: &mut dyn Write) -> i32
where
    I: IntoIterator<Item = String>,
{
    let args: Vec<String> = args.into_iter().collect();
    run_cli_args(&args, out, err)
}

fn run_cli_args(args: &[String], out: &mut dyn Write, err: &mut dyn Write) -> i32 {
    if args.is_empty() || args[0] == "--help" || args[0] == "-h" {
        let _ = writeln!(
            out,
            "Usage: {TOOL_NAME} [--version] <check|skill> [options]"
        );
        return 0;
    }

    if args[0] == "--version" || args[0] == "-V" {
        let _ = writeln!(out, "{TOOL_NAME} {TOOL_VERSION}");
        return 0;
    }

    match args[0].as_str() {
        "check" => handle_check(&args[1..], out, err),
        "skill" => handle_skill(&args[1..], out, err),
        other => {
            let _ = writeln!(err, "error: unknown command '{other}'");
            2
        }
    }
}

fn handle_check(args: &[String], out: &mut dyn Write, err: &mut dyn Write) -> i32 {
    let mut opts = CheckOptions::default();
    let mut path_set = false;
    let mut i = 0;

    while i < args.len() {
        match args[i].as_str() {
            "--format" => {
                i += 1;
                let Some(val) = args.get(i) else {
                    let _ = writeln!(err, "error: --format requires a value (text|json|sarif)");
                    return 2;
                };
                opts.format = match val.as_str() {
                    "text" => OutputFormat::Text,
                    "json" => OutputFormat::Json,
                    "sarif" => OutputFormat::Sarif,
                    _ => {
                        let _ = writeln!(err, "error: invalid --format '{val}'");
                        return 2;
                    }
                };
            }
            "--fail-on-warn" => opts.fail_on_warn = true,
            "--forbid-inline" => opts.forbid_inline = true,
            "--strict" => opts.strict = true,
            "--config" => {
                i += 1;
                let Some(val) = args.get(i) else {
                    let _ = writeln!(err, "error: --config requires a path");
                    return 2;
                };
                opts.config = Some(PathBuf::from(val));
            }
            "--coverage" => {
                i += 1;
                let Some(val) = args.get(i) else {
                    let _ = writeln!(err, "error: --coverage requires a path");
                    return 2;
                };
                opts.coverage = Some(PathBuf::from(val));
            }
            "--select" => {
                i += 1;
                let Some(val) = args.get(i) else {
                    let _ = writeln!(err, "error: --select requires a rule pattern");
                    return 2;
                };
                opts.select.push(val.clone());
            }
            "--ignore" => {
                i += 1;
                let Some(val) = args.get(i) else {
                    let _ = writeln!(err, "error: --ignore requires a rule pattern");
                    return 2;
                };
                opts.ignore.push(val.clone());
            }
            flag if flag.starts_with('-') => {
                let _ = writeln!(err, "error: unknown flag '{flag}'");
                return 2;
            }
            positional => {
                if path_set {
                    let _ = writeln!(err, "error: unexpected extra path '{positional}'");
                    return 2;
                }
                opts.path = PathBuf::from(positional);
                path_set = true;
            }
        }
        i += 1;
    }

    let report = match run_check(&opts) {
        Ok(r) => r,
        Err(msg) => {
            let _ = writeln!(err, "error: {msg}");
            return 2;
        }
    };

    let rendered = render_report(&report, opts.format);
    let _ = writeln!(out, "{rendered}");
    compute_exit_code(&report.summary, opts.fail_on_warn)
}

fn handle_skill(args: &[String], out: &mut dyn Write, err: &mut dyn Write) -> i32 {
    if args.first().map(String::as_str) != Some("install") {
        let _ = writeln!(
            err,
            "error: expected 'skill install [--dest <path>] [--dry-run]'"
        );
        return 2;
    }

    let mut dest: Option<PathBuf> = None;
    let mut dry_run = false;
    let mut i = 1;

    while i < args.len() {
        match args[i].as_str() {
            "--dest" => {
                i += 1;
                let Some(val) = args.get(i) else {
                    let _ = writeln!(err, "error: --dest requires a path");
                    return 2;
                };
                dest = Some(PathBuf::from(val));
            }
            "--dry-run" => dry_run = true,
            flag => {
                let _ = writeln!(err, "error: unknown flag '{flag}'");
                return 2;
            }
        }
        i += 1;
    }

    match skill_install(dest.as_deref(), dry_run) {
        Ok(SkillInstallOutcome::Installed(p)) => {
            let _ = writeln!(out, "installed skill to {}", p.display());
            0
        }
        Ok(SkillInstallOutcome::SkippedUnchanged(p)) => {
            let _ = writeln!(out, "skill unchanged at {}", p.display());
            0
        }
        Ok(SkillInstallOutcome::DryRun(p)) => {
            let _ = writeln!(out, "dry-run: would install skill to {}", p.display());
            0
        }
        Err(msg) => {
            let _ = writeln!(err, "error: {msg}");
            2
        }
    }
}
