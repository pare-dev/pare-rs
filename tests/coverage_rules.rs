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

#[test]
fn coverage_evaluators_glob_if_guard_and_summary() {
    let host = TargetEnv::host_default();
    assert!(host.values.contains_key("target_os"));

    let mut cov_cfg = Config::default();
    cov_cfg
        .rules
        .coverage
        .env
        .insert("N".to_string(), toml::Value::Integer(5));
    cov_cfg
        .rules
        .coverage
        .env
        .insert("B".to_string(), toml::Value::Boolean(true));
    cov_cfg
        .rules
        .coverage
        .env
        .insert("F".to_string(), toml::Value::Float(1.5));
    let tenv = TargetEnv::from_config(&cov_cfg.rules.coverage);
    assert_eq!(tenv.values.get("N"), Some(&EnvValue::Int(5)));
    assert_eq!(tenv.values.get("B"), Some(&EnvValue::Bool(true)));
    assert_eq!(eval_cfg_predicate("any(B, UNKNOWN)", &tenv), Some(true));

    let mut env = TargetEnv::default();
    env.values
        .insert("OS".to_string(), EnvValue::Str("linux".to_string()));
    env.values.insert("VER".to_string(), EnvValue::Int(10));
    env.values.insert("FLAG".to_string(), EnvValue::Bool(true));

    assert_eq!(
        pare_rs::rules::coverage::eval_guard_expr("OS != 'windows'", &env),
        Some(true)
    );
    assert_eq!(
        pare_rs::rules::coverage::eval_guard_expr("VER <= 10", &env),
        Some(true)
    );
    assert_eq!(
        pare_rs::rules::coverage::eval_guard_expr("VER > 5", &env),
        Some(true)
    );
    assert_eq!(
        pare_rs::rules::coverage::eval_guard_expr("VER < 5", &env),
        Some(false)
    );
    assert_eq!(
        pare_rs::rules::coverage::eval_guard_expr("VER != 9", &env),
        Some(true)
    );
    assert_eq!(
        pare_rs::rules::coverage::eval_guard_expr("VER == 10", &env),
        Some(true)
    );
    assert_eq!(
        pare_rs::rules::coverage::eval_guard_expr("FLAG == true", &env),
        Some(true)
    );
    assert_eq!(
        pare_rs::rules::coverage::eval_guard_expr("FLAG != false", &env),
        Some(true)
    );
    assert_eq!(
        pare_rs::rules::coverage::eval_guard_expr("NO_OP", &env),
        None
    );

    assert_eq!(eval_cfg_predicate("all(FLAG, UNKNOWN)", &env), None);
    assert_eq!(eval_cfg_predicate("any(FLAG, UNKNOWN)", &env), Some(true));
    assert_eq!(eval_cfg_predicate("any(UNKNOWN, OTHER)", &env), None);
    assert_eq!(eval_cfg_predicate("not(UNKNOWN)", &env), None);

    assert!(pare_rs::rules::coverage::glob_matches(
        "src/a?c/*.rs",
        "src/abc/foo.rs"
    ));
    assert!(!pare_rs::rules::coverage::glob_matches(
        "src/core/*",
        "src/cli/main.rs"
    ));

    let src = "fn f() {\n    if OS == \"windows\" {\n        println!(\"win\");\n    }\n}\n#[cfg(not(FLAG))]\nconst X: i32 = 1;\n";
    let masked = pare_rs::rules::coverage::masked_lines_for_source(src, &env);
    assert!(masked.contains(&2));
    assert!(masked.contains(&3));
    assert!(masked.contains(&6));
    assert!(masked.contains(&7));

    let root = temp_dir("pare-rs-cov-summary");
    let cov = root.join("cov.json");
    fs::write(
        &cov,
        r#"{
  "data": [{
    "files": [
      {
        "filename": "src/ok.rs",
        "summary": {
          "lines": { "count": 2, "covered": 2 },
          "regions": { "count": 2, "covered": 2 },
          "branches": { "count": 2, "covered": 2 }
        },
        "segments": [[1, 1, 5, true, true], [1, 10, 2, true, false], [2, 1, 1, true, false]]
      },
      {
        "filename": "src/miss.rs",
        "summary": {
          "lines": { "count": 2, "covered": 1 },
          "regions": { "count": 2, "covered": 1 },
          "branches": { "count": 2, "covered": 1 }
        },
        "segments": [[1, 1, 1, true, true], [2, 1, 0, true, false]]
      }
    ]
  }]
}"#,
    )
    .unwrap();

    let mut off_cfg = Config::default();
    off_cfg.rules.coverage.project_floor = pare_rs::config::RuleLevel::Off;
    off_cfg.rules.coverage.file_floor = pare_rs::config::RuleLevel::Off;
    assert!(check_coverage(&cov, &off_cfg, &root).unwrap().is_empty());

    let mut out = Vec::new();
    let mut err = Vec::new();
    let code = run_cli(
        [
            "check".to_string(),
            "--coverage".to_string(),
            cov.to_string_lossy().to_string(),
            root.to_string_lossy().to_string(),
        ],
        &mut out,
        &mut err,
    );
    assert_eq!(code, 1);
    let text = String::from_utf8(out).unwrap();
    assert!(text.contains("Coverage summary:"));
    assert!(text.contains("uncovered lines: 2"));
    assert!(text.contains("TOTAL: lines 3/4"));

    let mut out_json = Vec::new();
    let mut err_json = Vec::new();
    let _ = run_cli(
        [
            "check".to_string(),
            "--format".to_string(),
            "json".to_string(),
            "--coverage".to_string(),
            cov.to_string_lossy().to_string(),
            root.to_string_lossy().to_string(),
        ],
        &mut out_json,
        &mut err_json,
    );
    let val: serde_json::Value = serde_json::from_slice(&out_json).unwrap();
    assert_eq!(val["coverage_summary"]["lines_covered"], 3);
    assert_eq!(val["coverage_summary"]["branches_covered"], 3);

    // 100% project & file branch coverage passes cleanly
    let cov_ok = root.join("cov_ok.json");
    fs::write(
        &cov_ok,
        r#"{"data":[{"files":[{"filename":"src/ok.rs","summary":{"lines":{"count":2,"covered":2},"regions":{"count":2,"covered":2},"branches":{"count":2,"covered":2}}}]}]}"#,
    )
    .unwrap();
    assert!(check_coverage(&cov_ok, &Config::default(), &root)
        .unwrap()
        .is_empty());

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn coverage_nested_cfg_invalid_ops_and_malformed_segments() {
    let mut env = TargetEnv::default();
    env.values
        .insert("OS".to_string(), EnvValue::Str("linux".to_string()));
    env.values.insert("VER".to_string(), EnvValue::Int(10));
    env.values.insert("FLAG".to_string(), EnvValue::Bool(true));
    env.values
        .insert("windows".to_string(), EnvValue::Bool(false));
    env.values.insert("unix".to_string(), EnvValue::Bool(true));

    assert_eq!(eval_cfg_predicate("all(windows, unix)", &env), Some(false));
    assert_eq!(
        eval_cfg_predicate("all(not(windows), unix)", &env),
        Some(true)
    );
    assert_eq!(
        pare_rs::rules::coverage::eval_guard_expr("OS > 'a'", &env),
        None
    );
    assert_eq!(
        pare_rs::rules::coverage::eval_guard_expr("VER == 'abc'", &env),
        None
    );
    assert_eq!(
        pare_rs::rules::coverage::eval_guard_expr("FLAG > true", &env),
        None
    );
    assert_eq!(
        pare_rs::rules::coverage::eval_guard_expr("FLAG == notabool", &env),
        None
    );
    assert!(pare_rs::rules::coverage::glob_matches("src/**", "src/a"));

    let root = temp_dir("pare-rs-cov-segs");
    fs::create_dir_all(root.join("src")).unwrap();
    fs::write(root.join("src/rel.rs"), "pub fn f() {}\n").unwrap();
    let cov = root.join("cov.json");
    fs::write(
        &cov,
        r#"{
  "data": [{
    "files": [{
      "filename": "src/rel.rs",
      "summary": {
        "lines": { "count": 0, "covered": 0 },
        "regions": { "count": 0, "covered": 0 },
        "branches": { "count": 0, "covered": 0 }
      },
      "segments": [
        "not_an_array",
        [1, 2],
        ["bad_line", 1, 1, true],
        [1, 1, 0, false]
      ]
    }]
  }]
}"#,
    )
    .unwrap();
    assert!(pare_rs::rules::coverage::glob_matches("src/a*", "src/a"));
    assert!(!pare_rs::rules::coverage::glob_matches("src/ab", "src/a"));
    assert!(!pare_rs::rules::coverage::glob_matches("a", "ab"));
    let multi_src =
        "#[cfg(not(unix))]\nconst Y: i32 =\n    1;\n#[cfg(not(unix))]\nconst Z: i32 = 1\n";
    let multi_masked = pare_rs::rules::coverage::masked_lines_for_source(multi_src, &env);
    assert!(multi_masked.contains(&2));
    assert!(multi_masked.contains(&3));
    assert_eq!(eval_cfg_predicate("all(unix,)", &env), Some(true));
    assert_eq!(
        eval_cfg_predicate("all(any(unix, windows), unix)", &env),
        Some(true)
    );
    assert!(check_coverage(&root.join("missing.json"), &Config::default(), &root).is_err());
    assert!(check_coverage(&cov, &Config::default(), &root)
        .unwrap()
        .is_empty());
    let _ = fs::remove_dir_all(&root);
}
