//! Coverage floor precedence conformance tests matching `pare-spec/conformance/cases/coverage-floor-precedence.json`.

use pare_rs::config::CoverageConfig;
use pare_rs::rules::coverage::effective_file_floors;
use std::collections::BTreeMap;

#[test]
fn file_min_overrides_group_and_global_floors() {
    let mut groups = BTreeMap::new();
    groups.insert("pkg/core/*".to_string(), 90.0);
    let cfg = CoverageConfig {
        line_floor: Some(80.0),
        branch_floor: Some(80.0),
        groups,
        file_min: Some(95.0),
        ..CoverageConfig::default()
    };
    assert_eq!(
        effective_file_floors(&cfg, "pkg/core/engine.rs"),
        (95.0, 95.0)
    );
}

#[test]
fn group_floor_overrides_global_floor_when_file_min_unset() {
    let mut groups = BTreeMap::new();
    groups.insert("pkg/core/*".to_string(), 90.0);
    let cfg = CoverageConfig {
        line_floor: Some(80.0),
        branch_floor: Some(80.0),
        groups,
        file_min: None,
        ..CoverageConfig::default()
    };
    assert_eq!(
        effective_file_floors(&cfg, "pkg/core/engine.rs"),
        (90.0, 90.0)
    );
}

#[test]
fn global_floor_applies_when_no_file_min_or_group_matches() {
    let mut groups = BTreeMap::new();
    groups.insert("pkg/core/*".to_string(), 90.0);
    let cfg = CoverageConfig {
        line_floor: Some(80.0),
        branch_floor: Some(75.0),
        groups,
        file_min: None,
        ..CoverageConfig::default()
    };
    assert_eq!(
        effective_file_floors(&cfg, "pkg/util/format.rs"),
        (80.0, 75.0)
    );
}
