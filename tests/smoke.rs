use pare_rs::{
    discover_rust_files, fingerprint, run_cli, skill_install, SkillInstallOutcome, BUNDLED_SKILL,
    SCHEMA_VERSION, SPEC_REF, TOOL_NAME, TOOL_VERSION,
};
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
fn version_flag_prints_tool_and_version() {
    for flag in ["--version", "-V"] {
        let mut out = Vec::new();
        let mut err = Vec::new();
        let code = run_cli([flag.to_string()], &mut out, &mut err);
        assert_eq!(code, 0);
        assert!(err.is_empty());
        let stdout = String::from_utf8(out).expect("utf8");
        assert_eq!(stdout.trim(), format!("{TOOL_NAME} {TOOL_VERSION}"));
    }
}

#[test]
fn check_json_matches_report_schema_envelope() {
    let mut out = Vec::new();
    let mut err = Vec::new();
    let code = run_cli(
        [
            "check".to_string(),
            "--format".to_string(),
            "json".to_string(),
            ".".to_string(),
        ],
        &mut out,
        &mut err,
    );
    assert_eq!(code, 0);
    assert!(err.is_empty());

    let val: serde_json::Value = serde_json::from_slice(&out).expect("valid json");
    assert_eq!(val["schema_version"], SCHEMA_VERSION);
    assert_eq!(val["tool"], TOOL_NAME);
    assert_eq!(val["tool_version"], TOOL_VERSION);
    assert_eq!(val["spec_ref"], SPEC_REF);
    assert_eq!(val["summary"]["errors"], 0);
    assert_eq!(val["summary"]["strong_warnings"], 0);
    assert_eq!(val["summary"]["weak_warnings"], 0);
    assert_eq!(val["summary"]["suppressed_unreasoned"], 0);
    assert_eq!(val["summary"]["suppressed_reasoned"], 0);
    assert!(val["diagnostics"].is_array());
}

#[test]
fn skill_install_dry_run_and_idempotent_dest() {
    let root = temp_dir("pare-rs-skill");
    let dest = root.join("nested").join("SKILL.md");

    // Dry-run does not create the file
    let dry = skill_install(Some(&dest), true).expect("dry-run");
    assert_eq!(dry, SkillInstallOutcome::DryRun(dest.clone()));
    assert!(!dest.exists());

    // Real install writes exact bundled skill
    let installed = skill_install(Some(&dest), false).expect("install");
    assert_eq!(installed, SkillInstallOutcome::Installed(dest.clone()));
    assert_eq!(fs::read_to_string(&dest).expect("read"), BUNDLED_SKILL);

    // Second install is idempotent (skip_if_unchanged)
    let skipped = skill_install(Some(&dest), false).expect("skip");
    assert_eq!(skipped, SkillInstallOutcome::SkippedUnchanged(dest.clone()));

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn discover_rust_files_prunes_junk_dirs() {
    let root = temp_dir("pare-rs-walk");
    fs::create_dir_all(root.join("src")).expect("src");
    fs::create_dir_all(root.join("target/debug")).expect("target");
    fs::create_dir_all(root.join(".git")).expect(".git");
    fs::write(root.join("src/lib.rs"), "pub fn ok() {}\n").expect("lib.rs");
    fs::write(root.join("target/debug/gen.rs"), "fn ignored() {}\n").expect("gen.rs");
    fs::write(root.join(".git/hook.rs"), "fn ignored() {}\n").expect("hook.rs");

    let files = discover_rust_files(&root).expect("walk");
    assert_eq!(files, vec![root.join("src/lib.rs")]);

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn fingerprint_is_deterministic_sha256() {
    let fp = fingerprint("dag/import-cycle:crate::a->crate::b");
    assert!(fp.starts_with("sha256:"));
    assert_eq!(fp.len(), 7 + 64);
    assert_eq!(fp, fingerprint("dag/import-cycle:crate::a->crate::b"));
}
