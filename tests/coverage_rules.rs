use pare_rs::config::Config;
use pare_rs::rules::coverage::{check_coverage, eval_cfg_predicate, EnvValue, TargetEnv};
use pare_rs::{run_cli, Severity};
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
fn coverage_project_and_file_floors_enforced_from_llvm_cov_json() {
    let root = temp_dir("pare-rs-cov");
    let cov_file = root.join("cov.json");
    fs::write(
        &cov_file,
        r#"{
  "data": [{
    "files": [{
      "filename": "src/core.rs",
      "summary": {
        "lines": { "count": 10, "covered": 7 },
        "branches": { "count": 4, "covered": 2 }
      }
    }]
  }]
}"#,
    )
    .expect("cov.json");

    let mut cfg = Config::default();
    cfg.rules.coverage.project_min = Some(80.0);

    let diags = check_coverage(&cov_file, &cfg, &root).expect("check_coverage");
    assert!(diags
        .iter()
        .any(|d| d.rule_id == "coverage/project-floor" && d.message.contains("line")));
    assert!(diags
        .iter()
        .any(|d| d.rule_id == "coverage/project-floor" && d.message.contains("branch")));
    assert!(diags
        .iter()
        .any(|d| d.rule_id == "coverage/file-floor" && d.severity == Severity::Warning));

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn coverage_masks_inactive_cfg_target_os_lines() {
    let root = temp_dir("pare-rs-cov-mask");
    fs::create_dir_all(root.join("src")).expect("src");
    let rs_file = root.join("src/plat.rs");
    fs::write(
        &rs_file,
        "pub fn active() -> i32 {\n    42\n}\n#[cfg(target_os = \"windows\")]\npub fn win_only() -> i32 {\n    99\n}\n",
    )
    .expect("plat.rs");

    // Lines 1-3 covered; lines 5-7 uncovered but inside #[cfg(target_os = "windows")]
    let cov_file = root.join("cov.json");
    fs::write(
        &cov_file,
        format!(
            r#"{{
  "data": [{{
    "files": [{{
      "filename": "{}",
      "summary": {{
        "lines": {{ "count": 6, "covered": 3 }},
        "branches": {{ "count": 0, "covered": 0 }}
      }},
      "segments": [
        [1, 1, 1, true, true],
        [2, 1, 1, true, false],
        [3, 1, 1, true, false],
        [5, 1, 0, true, true],
        [6, 1, 0, true, false],
        [7, 1, 0, true, false]
      ]
    }}]
  }}]
}}"#,
            rs_file.to_string_lossy().replace('\\', "\\\\")
        ),
    )
    .expect("cov.json");

    let mut cfg = Config::default();
    cfg.rules.coverage.project_min = Some(100.0);
    cfg.rules.coverage.env.insert(
        "target_os".to_string(),
        toml::Value::String("linux".to_string()),
    );

    let diags = check_coverage(&cov_file, &cfg, &root).expect("check_coverage");
    assert!(diags.is_empty(), "expected 100% after masking: {diags:?}");

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn cfg_predicate_three_valued_logic() {
    let mut env = TargetEnv::default();
    env.values
        .insert("target_os".to_string(), EnvValue::Str("linux".to_string()));
    env.values.insert("unix".to_string(), EnvValue::Bool(true));
    env.values
        .insert("windows".to_string(), EnvValue::Bool(false));

    assert_eq!(
        eval_cfg_predicate("target_os = \"linux\"", &env),
        Some(true)
    );
    assert_eq!(
        eval_cfg_predicate("target_os = \"windows\"", &env),
        Some(false)
    );
    assert_eq!(eval_cfg_predicate("not(windows)", &env), Some(true));
    assert_eq!(
        eval_cfg_predicate("all(unix, target_os = \"linux\")", &env),
        Some(true)
    );
    assert_eq!(
        eval_cfg_predicate("any(windows, target_os = \"macos\")", &env),
        Some(false)
    );
    assert_eq!(eval_cfg_predicate("feature = \"foo\"", &env), None);
}

#[test]
fn malformed_coverage_json_exits_two_and_missing_optional_skips_cleanly() {
    let root = temp_dir("pare-rs-cov-cli");
    let bad_cov = root.join("bad.json");
    fs::write(&bad_cov, "{ not valid json").expect("bad.json");

    let mut out = Vec::new();
    let mut err = Vec::new();
    let code = run_cli(
        [
            "check".to_string(),
            "--coverage".to_string(),
            bad_cov.to_string_lossy().to_string(),
            root.to_string_lossy().to_string(),
        ],
        &mut out,
        &mut err,
    );
    assert_eq!(code, 2);
    assert!(!err.is_empty());

    // Without --coverage, check skips coverage cleanly and exits 0.
    let mut out2 = Vec::new();
    let mut err2 = Vec::new();
    let code2 = run_cli(
        ["check".to_string(), root.to_string_lossy().to_string()],
        &mut out2,
        &mut err2,
    );
    assert_eq!(code2, 0);
    assert!(err2.is_empty());

    let _ = fs::remove_dir_all(&root);
}
