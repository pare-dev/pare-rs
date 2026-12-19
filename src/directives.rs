use crate::config::GovernanceConfig;
use crate::model::{Diagnostic, Severity, Strength};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DirectiveAction {
    Ignore,
    IgnoreNextLine,
    Disable,
    Enable,
    FileIgnore,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Directive {
    pub line: usize,
    pub action: DirectiveAction,
    pub rules: Vec<String>,
    pub reason: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FileDirectives {
    pub directives: Vec<Directive>,
    pub metadata_blocks: Vec<String>,
}

pub fn rule_pattern_matches(pattern: &str, rule_id: &str) -> bool {
    if pattern == rule_id {
        return true;
    }
    if let Some(prefix) = pattern.strip_suffix("/*") {
        if let Some((ns, _slug)) = rule_id.split_once('/') {
            return ns == prefix;
        }
    }
    false
}

fn is_valid_rule_pat(pat: &str) -> bool {
    let Some((ns, slug)) = pat.split_once('/') else {
        return false;
    };
    if ns.is_empty() || slug.is_empty() {
        return false;
    }
    let ns_ok = ns
        .bytes()
        .enumerate()
        .all(|(i, b)| b.is_ascii_lowercase() || (i > 0 && b.is_ascii_digit()));
    if !ns_ok {
        return false;
    }
    if slug == "*" {
        return true;
    }
    slug.bytes()
        .enumerate()
        .all(|(i, b)| b.is_ascii_lowercase() || (i > 0 && (b.is_ascii_digit() || b == b'-')))
}

pub fn parse_directive_comment(comment_body: &str, line: usize) -> Option<Directive> {
    let trimmed = comment_body.trim();
    let rest = trimmed.strip_prefix("pare:")?.trim_start();
    if rest.is_empty() {
        return None;
    }

    let (action_str, after_action) = match rest.split_once(char::is_whitespace) {
        Some((a, b)) => (a, b.trim_start()),
        None => return None,
    };

    let action = match action_str {
        "ignore" => DirectiveAction::Ignore,
        "ignore-next-line" => DirectiveAction::IgnoreNextLine,
        "disable" => DirectiveAction::Disable,
        "enable" => DirectiveAction::Enable,
        "file-ignore" => DirectiveAction::FileIgnore,
        _ => return None,
    };

    let (rules_part, reason) = match after_action.split_once("--") {
        Some((r, why)) => {
            let trimmed_why = why.trim();
            let reason = if trimmed_why.is_empty() {
                None
            } else {
                Some(trimmed_why.to_string())
            };
            (r.trim(), reason)
        }
        None => (after_action.trim(), None),
    };

    let mut rules = Vec::new();
    for raw_pat in rules_part.split(',') {
        let pat = raw_pat.trim();
        if !is_valid_rule_pat(pat) {
            return None;
        }
        rules.push(pat.to_string());
    }

    Some(Directive {
        line,
        action,
        rules,
        reason,
    })
}

#[derive(Default)]
struct LexState {
    block_depth: usize,
    raw_hashes: Option<usize>,
}

/// Extract the real `//` line comment (if any) from `line`, ignoring `//` inside
/// string literals, raw strings (`r#"..."#`), and nested block comments (`/* /* ... */ */`).
fn extract_line_comment<'a>(line: &'a str, st: &mut LexState) -> Option<&'a str> {
    let bytes = line.as_bytes();
    let mut i = 0usize;
    let mut in_str = false;

    while i < bytes.len() {
        if let Some(hashes) = st.raw_hashes {
            if bytes[i] == b'"'
                && bytes
                    .get(i + 1..i + 1 + hashes)
                    .is_some_and(|s| s.iter().all(|&b| b == b'#'))
            {
                st.raw_hashes = None;
                i += 1 + hashes;
                continue;
            }
            i += 1;
            continue;
        }

        if st.block_depth > 0 {
            if bytes[i] == b'/' && bytes.get(i + 1) == Some(&b'*') {
                st.block_depth += 1;
                i += 2;
                continue;
            }
            if bytes[i] == b'*' && bytes.get(i + 1) == Some(&b'/') {
                st.block_depth -= 1;
                i += 2;
                continue;
            }
            i += 1;
            continue;
        }

        if in_str {
            if bytes[i] == b'\\' {
                i += 2;
                continue;
            }
            if bytes[i] == b'"' {
                in_str = false;
            }
            i += 1;
            continue;
        }

        if bytes[i] == b'/' && bytes.get(i + 1) == Some(&b'/') {
            return Some(&line[i + 2..]);
        }
        if bytes[i] == b'/' && bytes.get(i + 1) == Some(&b'*') {
            st.block_depth += 1;
            i += 2;
            continue;
        }
        if bytes[i] == b'r' {
            let mut j = i + 1;
            while j < bytes.len() && bytes[j] == b'#' {
                j += 1;
            }
            if j > i + 1 && bytes.get(j) == Some(&b'"') {
                st.raw_hashes = Some(j - i - 1);
                i = j + 1;
                continue;
            }
        }
        if bytes[i] == b'"' {
            in_str = true;
        }
        i += 1;
    }

    None
}

pub fn parse_file_directives(source: &str) -> FileDirectives {
    let mut result = FileDirectives::default();
    let mut in_meta_block = false;
    let mut current_meta = Vec::new();
    let mut lex = LexState::default();

    for (idx, raw_line) in source.lines().enumerate() {
        let line_no = idx + 1;
        let comment = extract_line_comment(raw_line, &mut lex);

        if in_meta_block {
            if let Some(c) = comment {
                if c.trim() == "///" {
                    result.metadata_blocks.push(current_meta.join("\n"));
                    current_meta.clear();
                    in_meta_block = false;
                } else {
                    let body = c.strip_prefix(' ').unwrap_or(c);
                    current_meta.push(body.to_string());
                }
            } else {
                current_meta.clear();
                in_meta_block = false;
            }
            continue;
        }

        if let Some(c) = comment {
            if c.trim() == "/// pare" {
                in_meta_block = true;
                current_meta.clear();
            } else if let Some(dir) = parse_directive_comment(c, line_no) {
                result.directives.push(dir);
            }
        }
    }

    result
}

impl FileDirectives {
    /// Find the matching suppression directive (if any) for a diagnostic at `line` and `rule_id`.
    pub fn find_suppression(&self, line: usize, rule_id: &str) -> Option<&Directive> {
        // 1. file-ignore applies to the whole file
        for dir in &self.directives {
            if dir.action == DirectiveAction::FileIgnore
                && dir.rules.iter().any(|p| rule_pattern_matches(p, rule_id))
            {
                return Some(dir);
            }
        }

        // 2. line-specific ignore / ignore-next-line
        for dir in &self.directives {
            let matches_line = match dir.action {
                DirectiveAction::Ignore => dir.line == line,
                DirectiveAction::IgnoreNextLine => dir.line + 1 == line,
                _ => false,
            };
            if matches_line && dir.rules.iter().any(|p| rule_pattern_matches(p, rule_id)) {
                return Some(dir);
            }
        }

        // 3. disable / enable range tracking
        let mut active_disable: Option<&Directive> = None;
        for dir in &self.directives {
            if dir.line > line {
                break;
            }
            if !dir.rules.iter().any(|p| rule_pattern_matches(p, rule_id)) {
                continue;
            }
            match dir.action {
                DirectiveAction::Disable => active_disable = Some(dir),
                DirectiveAction::Enable => active_disable = None,
                _ => {}
            }
        }

        active_disable
    }
}

/// Apply never-silent suppression semantics to `diag` according to `directives` and `governance`.
pub fn apply_suppression(
    diag: &mut Diagnostic,
    directives: &FileDirectives,
    governance: &GovernanceConfig,
) {
    let Some(dir) = directives.find_suppression(diag.line, &diag.rule_id) else {
        return;
    };

    if governance.forbid_inline_suppressions {
        diag.severity = Severity::Error;
        diag.strength = Strength::Hard;
        diag.suppressed = false;
        diag.suppression_reason = None;
        return;
    }

    diag.suppressed = true;
    match &dir.reason {
        Some(reason) => {
            diag.suppression_reason = Some(reason.clone());
            diag.severity = Severity::Note;
            diag.strength = Strength::Weak;
        }
        None => {
            diag.suppression_reason = None;
            if governance.require_suppression_reason {
                diag.severity = Severity::Error;
                diag.strength = Strength::Hard;
            } else {
                diag.severity = Severity::Warning;
                diag.strength = Strength::Strong;
            }
        }
    }
}
