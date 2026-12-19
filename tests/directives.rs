use pare_rs::directives::{
    parse_directive_comment, parse_file_directives, rule_pattern_matches, DirectiveAction,
};

#[test]
fn directives_ranges_and_edge_cases() {
    let src = "\
// pare: disable dag/* -- temp disabled
line2
// pare: enable dag/*
// pare: ignore-next-line hygiene/tautological-check -- ok
line5
// /// pare
// [rules.dag]
not_a_comment_resets_block
";
    let dirs = parse_file_directives(src);
    assert_eq!(dirs.directives.len(), 3);
    assert_eq!(dirs.directives[0].action, DirectiveAction::Disable);
    assert_eq!(dirs.directives[1].action, DirectiveAction::Enable);
    assert_eq!(dirs.directives[2].action, DirectiveAction::IgnoreNextLine);
    assert!(dirs.metadata_blocks.is_empty());

    assert!(dirs.find_suppression(2, "dag/import-cycle").is_some());
    assert!(dirs.find_suppression(4, "dag/import-cycle").is_none());
    assert!(dirs
        .find_suppression(5, "hygiene/tautological-check")
        .is_some());

    assert!(parse_directive_comment("pare:", 1).is_none());
    assert!(parse_directive_comment("pare: ignore", 1).is_none());
    assert!(parse_directive_comment("pare: bogus dag/x", 1).is_none());
    assert!(parse_directive_comment("pare: ignore Bad/Rule", 1).is_none());
    assert!(parse_directive_comment("pare: ignore no_slash", 1).is_none());
    assert!(parse_directive_comment("pare: ignore /empty", 1).is_none());
    assert!(parse_directive_comment("pare: ignore dag/", 1).is_none());
    assert!(parse_directive_comment("pare: ignore 1bad/rule", 1).is_none());
    assert!(parse_directive_comment("pare: ignore dag/1bad", 1).is_none());
    assert!(parse_directive_comment("pare: ignore v2/rule-1", 1).is_some());
    assert!(!rule_pattern_matches("dag/*", "hygiene/x"));
    assert!(!rule_pattern_matches("dag/*", "no_slash"));
}

#[test]
fn directives_disable_after_line_and_non_matching_file_ignore() {
    let dirs = parse_file_directives("line1\n// pare: disable dag/* -- later\nline3\n");
    assert!(dirs.find_suppression(1, "dag/import-cycle").is_none());

    let dirs2 = parse_file_directives(
        "// /// pare\n//[rules.dag]\n// ///\n// pare: file-ignore other/*\n// pare: ignore dag/import-cycle\n// pare: disable other/rule\nfn f() {}\n",
    );
    assert_eq!(dirs2.metadata_blocks.len(), 1);
    assert!(dirs2.find_suppression(5, "hygiene/rule").is_none());
    assert!(dirs2.find_suppression(7, "dag/import-cycle").is_none());
    assert!(parse_file_directives("r#\n1 / 2\n1 /\n/* *\n*/\n")
        .directives
        .is_empty());
}
