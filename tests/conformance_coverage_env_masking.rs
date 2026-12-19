//! Coverage env masking conformance tests matching `pare-spec/conformance/cases/coverage-env-masking.json`.

use pare_rs::rules::coverage::{eval_guard_expr, EnvValue, TargetEnv};

#[test]
fn granular_sdk_level_masks_higher_api_branch() {
    let mut env = TargetEnv::default();
    env.values.insert(
        "sys.platform".to_string(),
        EnvValue::Str("android".to_string()),
    );
    env.values
        .insert("sys.getandroidapilevel()".to_string(), EnvValue::Int(34));

    let val = eval_guard_expr("sys.getandroidapilevel() >= 37", &env);
    assert_eq!(val, Some(false));
}

#[test]
fn custom_target_constant_masks_inactive_platform() {
    let mut env = TargetEnv::default();
    env.values.insert(
        "TARGET_PLATFORM".to_string(),
        EnvValue::Str("switch".to_string()),
    );

    let val = eval_guard_expr("TARGET_PLATFORM == 'ios'", &env);
    assert_eq!(val, Some(false));
}

#[test]
fn unconfigured_symbol_evaluates_unknown_and_masks_nothing() {
    let mut env = TargetEnv::default();
    env.values.insert(
        "sys.platform".to_string(),
        EnvValue::Str("linux".to_string()),
    );

    let val = eval_guard_expr("RUNTIME_FEATURE_FLAG == 'enabled'", &env);
    assert_eq!(val, None);
}
