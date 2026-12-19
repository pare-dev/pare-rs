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
    assert_ne!(dry, installed);
    assert_ne!(
        SkillInstallOutcome::DryRun(dest.clone()),
        SkillInstallOutcome::DryRun(root.clone())
    );
    assert_ne!(
        SkillInstallOutcome::Installed(dest.clone()),
        SkillInstallOutcome::Installed(root.clone())
    );
    assert_ne!(
        SkillInstallOutcome::SkippedUnchanged(dest.clone()),
        SkillInstallOutcome::SkippedUnchanged(root.clone())
    );

    // Config-specified coverage path (existing file)
    let cov_json = root.join("cov.json");
    fs::write(
        &cov_json,
        r#"{"data":[{"files":[{"filename":"src/a.rs","summary":{"lines":{"count":1,"covered":1},"regions":{"count":1,"covered":1},"branches":{"count":0,"covered":0}}}]}]}"#,
    )
    .unwrap();
    let cfg_with_cov = root.join("cov.toml");
    fs::write(
        &cfg_with_cov,
        format!(
            "version = 1\n[rules.coverage]\npath = \"{}\"\n",
            cov_json.to_string_lossy().replace('\\', "\\\\")
        ),
    )
    .unwrap();
    let mut out_cc = Vec::new();
    let mut err_cc = Vec::new();
    let _ = run_cli(
        [
            "check".to_string(),
            "--config".to_string(),
            cfg_with_cov.to_string_lossy().to_string(),
            root.to_string_lossy().to_string(),
        ],
        &mut out_cc,
        &mut err_cc,
    );
    assert!(err_cc.is_empty());

    // Config-specified coverage path that does not exist skips cleanly
    let cfg_missing_cov = root.join("cov_missing.toml");
    fs::write(
        &cfg_missing_cov,
        "version = 1\n[rules.coverage]\npath = \"/nonexistent/pare-cov.json\"\n",
    )
    .unwrap();
    let mut out_cm = Vec::new();
    let mut err_cm = Vec::new();
    let _ = run_cli(
        [
            "check".to_string(),
            "--config".to_string(),
            cfg_missing_cov.to_string_lossy().to_string(),
            root.to_string_lossy().to_string(),
        ],
        &mut out_cm,
        &mut err_cm,
    );
    assert!(err_cm.is_empty());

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

    // Config-specified coverage path (existing file)
    let cov_json = root.join("cov.json");
    fs::write(
        &cov_json,
        r#"{"data":[{"files":[{"filename":"src/a.rs","summary":{"lines":{"count":1,"covered":1},"regions":{"count":1,"covered":1},"branches":{"count":0,"covered":0}}}]}]}"#,
    )
    .unwrap();
    let cfg_with_cov = root.join("cov.toml");
    fs::write(
        &cfg_with_cov,
        format!(
            "version = 1\n[rules.coverage]\npath = \"{}\"\n",
            cov_json.to_string_lossy().replace('\\', "\\\\")
        ),
    )
    .unwrap();
    let mut out_cc = Vec::new();
    let mut err_cc = Vec::new();
    let _ = run_cli(
        [
            "check".to_string(),
            "--config".to_string(),
            cfg_with_cov.to_string_lossy().to_string(),
            root.to_string_lossy().to_string(),
        ],
        &mut out_cc,
        &mut err_cc,
    );
    assert!(err_cc.is_empty());

    // Config-specified coverage path that does not exist skips cleanly
    let cfg_missing_cov = root.join("cov_missing.toml");
    fs::write(
        &cfg_missing_cov,
        "version = 1\n[rules.coverage]\npath = \"/nonexistent/pare-cov.json\"\n",
    )
    .unwrap();
    let mut out_cm = Vec::new();
    let mut err_cm = Vec::new();
    let _ = run_cli(
        [
            "check".to_string(),
            "--config".to_string(),
            cfg_missing_cov.to_string_lossy().to_string(),
            root.to_string_lossy().to_string(),
        ],
        &mut out_cm,
        &mut err_cm,
    );
    assert!(err_cm.is_empty());

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn fingerprint_is_deterministic_sha256() {
    let fp = fingerprint("dag/import-cycle:crate::a->crate::b");
    assert!(fp.starts_with("sha256:"));
    assert_eq!(fp.len(), 7 + 64);
    assert_eq!(fp, fingerprint("dag/import-cycle:crate::a->crate::b"));
}

#[test]
fn binary_entrypoint_version() {
    let bin = env!("CARGO_BIN_EXE_pare-rs");
    let out = std::process::Command::new(bin)
        .arg("--version")
        .output()
        .expect("run bin");
    assert!(out.status.success());
    let stdout = String::from_utf8(out.stdout).expect("utf8");
    assert!(stdout.starts_with("pare-rs "));

    // Unset HOME and USERPROFILE -> default_skill_dest returns error (exit 2) on all OSes
    let no_home = std::process::Command::new(bin)
        .env_remove("HOME")
        .env_remove("USERPROFILE")
        .args(["skill", "install", "--dry-run"])
        .output()
        .expect("run bin without HOME/USERPROFILE");
    assert_eq!(no_home.status.code(), Some(2));

    // Read-only directory -> fs::write temp file fails cleanly
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let ro_root = temp_dir("pare-rs-ro");
        fs::set_permissions(&ro_root, fs::Permissions::from_mode(0o555)).unwrap();
        assert!(skill_install(Some(&ro_root.join("SKILL.md")), false).is_err());
        fs::set_permissions(&ro_root, fs::Permissions::from_mode(0o755)).unwrap();
        let _ = fs::remove_dir_all(&ro_root);
    }
}

#[test]
fn cli_help_unknown_and_flag_errors() {
    for args in [vec![], vec!["--help".to_string()], vec!["-h".to_string()]] {
        let mut out = Vec::new();
        let mut err = Vec::new();
        assert_eq!(run_cli(args, &mut out, &mut err), 0);
        assert!(String::from_utf8(out).unwrap().contains("Usage:"));
    }

    let blocker_root = temp_dir("pare-rs-blocker");
    let blocker_file = blocker_root.join("file_not_dir");
    fs::write(&blocker_file, "x").expect("write blocker file");
    let impossible_dest = blocker_file
        .join("impossible")
        .join("SKILL.md")
        .to_string_lossy()
        .to_string();

    let error_cases: Vec<Vec<&str>> = vec![
        vec!["bogus"],
        vec!["check", "--format"],
        vec!["check", "--format", "xml"],
        vec!["check", "--config"],
        vec!["check", "--coverage"],
        vec!["check", "--select"],
        vec!["check", "--ignore"],
        vec!["check", "a", "b"],
        vec!["check", "/nonexistent/path/pare-rs-xyz"],
        vec!["check", "--config", "/nonexistent/pare.toml", "."],
        vec!["skill"],
        vec!["skill", "remove"],
        vec!["skill", "install", "--dest"],
        vec!["skill", "install", "--unknown"],
        vec!["skill", "install", "--dest", &impossible_dest],
    ];

    for case in error_cases {
        let mut out = Vec::new();
        let mut err = Vec::new();
        let args: Vec<String> = case.into_iter().map(String::from).collect();
        assert_eq!(run_cli(args, &mut out, &mut err), 2);
        assert!(!err.is_empty());
    }

    let _ = fs::remove_dir_all(&blocker_root);
}

#[test]
fn cli_formats_filters_and_skill_install_subcommand() {
    let root = temp_dir("pare-rs-cli-all");
    fs::create_dir_all(root.join("src")).expect("src");
    fs::write(
        root.join("Cargo.toml"),
        "[package]\nname=\"demo\"\nversion=\"0.1.0\"\n",
    )
    .expect("Cargo.toml");
    fs::write(root.join("src/lib.rs"), "pub mod a;\npub mod b;\n").expect("lib.rs");
    fs::write(
        root.join("src/a.rs"),
        "use crate::b::fb;\npub fn fa() { fb(); }\n",
    )
    .expect("a.rs");
    fs::write(
        root.join("src/b.rs"),
        "use crate::a::fa;\n#[allow(clippy::all)]\npub fn fb() { fa(); }\n#[allow(warnings)] // pare: ignore hygiene/ad-hoc-bypass -- reason\npub fn fc() {}\n",
    )
    .expect("b.rs");

    let mut out = Vec::new();
    let mut err = Vec::new();
    let code = run_cli(
        [
            "check".to_string(),
            "--format".to_string(),
            "text".to_string(),
            "--strict".to_string(),
            root.to_string_lossy().to_string(),
        ],
        &mut out,
        &mut err,
    );
    assert_eq!(code, 1);
    let text = String::from_utf8(out).unwrap();
    assert!(text.contains("[error]"));
    assert!(text.contains("[warn]"));
    assert!(text.contains("[note]"));

    let mut out_sarif = Vec::new();
    let mut err_sarif = Vec::new();
    let code_sarif = run_cli(
        [
            "check".to_string(),
            "--format".to_string(),
            "sarif".to_string(),
            root.to_string_lossy().to_string(),
        ],
        &mut out_sarif,
        &mut err_sarif,
    );
    assert_eq!(code_sarif, 1);
    let sarif: serde_json::Value = serde_json::from_slice(&out_sarif).expect("sarif json");
    assert_eq!(sarif["version"], "2.1.0");

    let mut out_forbid = Vec::new();
    let mut err_forbid = Vec::new();
    assert_eq!(
        run_cli(
            [
                "check".to_string(),
                "--fail-on-warn".to_string(),
                "--forbid-inline".to_string(),
                root.to_string_lossy().to_string(),
            ],
            &mut out_forbid,
            &mut err_forbid,
        ),
        1
    );

    let mut out_sel = Vec::new();
    let mut err_sel = Vec::new();
    let code_sel = run_cli(
        [
            "check".to_string(),
            "--select".to_string(),
            "dag/*".to_string(),
            "--ignore".to_string(),
            "dag/import-cycle".to_string(),
            root.to_string_lossy().to_string(),
        ],
        &mut out_sel,
        &mut err_sel,
    );
    assert_eq!(code_sel, 0);

    let mut out_ign = Vec::new();
    let mut err_ign = Vec::new();
    assert_eq!(
        run_cli(
            [
                "check".to_string(),
                "--ignore".to_string(),
                "hygiene/*".to_string(),
                root.to_string_lossy().to_string(),
            ],
            &mut out_ign,
            &mut err_ign,
        ),
        1
    );

    let cfg_path = root.join("custom.toml");
    fs::write(&cfg_path, "version = 1\n").expect("cfg");
    let mut out_cfg = Vec::new();
    let mut err_cfg = Vec::new();
    let _ = run_cli(
        [
            "check".to_string(),
            "--config".to_string(),
            cfg_path.to_string_lossy().to_string(),
            root.to_string_lossy().to_string(),
        ],
        &mut out_cfg,
        &mut err_cfg,
    );
    assert!(err_cfg.is_empty());

    let dest = root.join("skills/SKILL.md");
    fs::create_dir_all(dest.parent().unwrap()).unwrap();
    fs::write(&dest, "outdated skill").unwrap();
    for extra in [vec!["--dry-run"], vec![], vec![]] {
        let mut args = vec![
            "skill".to_string(),
            "install".to_string(),
            "--dest".to_string(),
            dest.to_string_lossy().to_string(),
        ];
        args.extend(extra.into_iter().map(String::from));
        let mut o = Vec::new();
        let mut e = Vec::new();
        assert_eq!(run_cli(args, &mut o, &mut e), 0);
        assert!(e.is_empty());
    }
    assert!(skill_install(None, true).is_ok());
    // Target is an existing directory -> rename fails cleanly
    let dir_target = root.join("dir_target");
    fs::create_dir_all(&dir_target).unwrap();
    assert!(skill_install(Some(&dir_target), false).is_err());

    assert!(pare_rs::default_skill_dest().is_ok());
    assert_eq!(
        discover_rust_files(&root.join("src/a.rs")).unwrap().len(),
        1
    );
    assert_eq!(
        discover_rust_files(&root.join("Cargo.toml")).unwrap().len(),
        0
    );
    assert_eq!(
        pare_rs::compute_exit_code(&pare_rs::Summary::default(), true),
        0
    );

    // Config-specified coverage path (existing file)
    let cov_json = root.join("cov.json");
    fs::write(
        &cov_json,
        r#"{"data":[{"files":[{"filename":"src/a.rs","summary":{"lines":{"count":1,"covered":1},"regions":{"count":1,"covered":1},"branches":{"count":0,"covered":0}}}]}]}"#,
    )
    .unwrap();
    let cfg_with_cov = root.join("cov.toml");
    fs::write(
        &cfg_with_cov,
        format!(
            "version = 1\n[rules.coverage]\npath = \"{}\"\n",
            cov_json.to_string_lossy().replace('\\', "\\\\")
        ),
    )
    .unwrap();
    let mut out_cc = Vec::new();
    let mut err_cc = Vec::new();
    let _ = run_cli(
        [
            "check".to_string(),
            "--config".to_string(),
            cfg_with_cov.to_string_lossy().to_string(),
            root.to_string_lossy().to_string(),
        ],
        &mut out_cc,
        &mut err_cc,
    );
    assert!(err_cc.is_empty());

    // Config-specified coverage path that does not exist skips cleanly
    let cfg_missing_cov = root.join("cov_missing.toml");
    fs::write(
        &cfg_missing_cov,
        "version = 1\n[rules.coverage]\npath = \"/nonexistent/pare-cov.json\"\n",
    )
    .unwrap();
    let mut out_cm = Vec::new();
    let mut err_cm = Vec::new();
    let _ = run_cli(
        [
            "check".to_string(),
            "--config".to_string(),
            cfg_missing_cov.to_string_lossy().to_string(),
            root.to_string_lossy().to_string(),
        ],
        &mut out_cm,
        &mut err_cm,
    );
    assert!(err_cm.is_empty());

    let _ = fs::remove_dir_all(&root);
}
