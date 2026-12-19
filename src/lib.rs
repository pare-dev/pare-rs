use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};

pub const SCHEMA_VERSION: &str = "0.1";
pub const TOOL_NAME: &str = "pare-rs";
pub const TOOL_VERSION: &str = env!("CARGO_PKG_VERSION");
pub const SPEC_REF: &str = "v0.1.0";
pub const BUNDLED_SKILL: &str = include_str!("../skills/pare-rs/SKILL.md");

pub const PRUNED_DIRS: &[&str] = &[
    ".git",
    "target",
    ".venv",
    "node_modules",
    "vendor",
    "dist",
    ".lake",
];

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

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Report {
    pub schema_version: String,
    pub tool: String,
    pub tool_version: String,
    pub spec_ref: String,
    pub summary: Summary,
    pub diagnostics: Vec<Diagnostic>,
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OutputFormat {
    Text,
    Json,
    Sarif,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckOptions {
    pub path: PathBuf,
    pub format: OutputFormat,
    pub fail_on_warn: bool,
    pub config: Option<PathBuf>,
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
    walk_dir(root, &mut files)?;
    files.sort();
    Ok(files)
}

fn walk_dir(dir: &Path, out: &mut Vec<PathBuf>) -> io::Result<()> {
    let mut entries: Vec<PathBuf> = fs::read_dir(dir)?
        .collect::<Result<Vec<_>, _>>()?
        .into_iter()
        .map(|e| e.path())
        .collect();
    entries.sort();

    for path in entries {
        if path.is_dir() {
            if let Some(name) = path.file_name().and_then(|n| n.to_str()) {
                if PRUNED_DIRS.contains(&name) {
                    continue;
                }
            }
            walk_dir(&path, out)?;
        } else if path.extension().and_then(|e| e.to_str()) == Some("rs") {
            out.push(path);
        }
    }
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SkillInstallOutcome {
    Installed(PathBuf),
    SkippedUnchanged(PathBuf),
    DryRun(PathBuf),
}

pub fn default_skill_dest() -> Result<PathBuf, String> {
    let home = std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .ok_or_else(|| "unable to determine home directory (HOME/USERPROFILE unset)".to_string())?;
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

    if let Some(parent) = target.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| format!("failed to create directory {}: {e}", parent.display()))?;
    }

    let tmp_name = format!(
        ".{}.tmp.{}",
        target
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("SKILL.md"),
        std::process::id()
    );
    let tmp_path = target.with_file_name(tmp_name);

    fs::write(&tmp_path, BUNDLED_SKILL.as_bytes())
        .map_err(|e| format!("failed to write temp file {}: {e}", tmp_path.display()))?;

    #[cfg(windows)]
    if target.exists() {
        let _ = fs::remove_file(&target);
    }

    fs::rename(&tmp_path, &target).map_err(|e| {
        let _ = fs::remove_file(&tmp_path);
        format!("failed to install skill to {}: {e}", target.display())
    })?;

    Ok(SkillInstallOutcome::Installed(target))
}

fn render_report(report: &Report, format: OutputFormat) -> Result<String, String> {
    match format {
        OutputFormat::Json => serde_json::to_string_pretty(report)
            .map_err(|e| format!("failed to serialize JSON report: {e}")),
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
            serde_json::to_string_pretty(&sarif)
                .map_err(|e| format!("failed to serialize SARIF report: {e}"))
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
            lines.push(format!(
                "{} {}: {} errors, {} strong warnings, {} weak warnings",
                report.tool,
                report.tool_version,
                report.summary.errors,
                report.summary.strong_warnings,
                report.summary.weak_warnings
            ));
            Ok(lines.join("\n"))
        }
    }
}

pub fn run_check(opts: &CheckOptions) -> Result<Report, String> {
    if let Some(cfg) = &opts.config {
        if !cfg.exists() {
            return Err(format!("config file not found: {}", cfg.display()));
        }
        let raw = fs::read_to_string(cfg)
            .map_err(|e| format!("failed to read config {}: {e}", cfg.display()))?;
        toml::from_str::<toml::Value>(&raw)
            .map_err(|e| format!("invalid TOML config {}: {e}", cfg.display()))?;
    }

    if !opts.path.exists() {
        return Err(format!("target path not found: {}", opts.path.display()));
    }

    let _files = discover_rust_files(&opts.path)
        .map_err(|e| format!("failed to walk {}: {e}", opts.path.display()))?;

    Ok(Report::from_diagnostics(Vec::new()))
}

pub fn run_cli<I>(args: I, out: &mut dyn Write, err: &mut dyn Write) -> i32
where
    I: IntoIterator<Item = String>,
{
    let args: Vec<String> = args.into_iter().collect();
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

    match render_report(&report, opts.format) {
        Ok(rendered) => {
            let _ = writeln!(out, "{rendered}");
            compute_exit_code(&report.summary, opts.fail_on_warn)
        }
        Err(msg) => {
            let _ = writeln!(err, "error: {msg}");
            2
        }
    }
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
