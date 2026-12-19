use crate::config::{apply_inline_config, Config, RuleLevel};
use crate::directives::{apply_suppression, parse_file_directives};
use crate::model::{fingerprint, Diagnostic, Severity, Strength};
use std::fs;
use std::path::{Path, PathBuf};
use syn::punctuated::Punctuated;
use syn::visit::{self, Visit};
use syn::{Attribute, BinOp, Expr, ExprIf, ItemFn, Lit, Macro, Token};

fn level_to_severity(level: RuleLevel) -> Option<(Severity, Strength)> {
    match level {
        RuleLevel::Error => Some((Severity::Error, Strength::Hard)),
        RuleLevel::Warn => Some((Severity::Warning, Strength::Strong)),
        RuleLevel::Off => None,
    }
}

fn rel_path_str(file: &Path, root: &Path) -> String {
    let rel = file.strip_prefix(root).unwrap_or(file);
    rel.to_string_lossy().replace('\\', "/")
}

/// Run `hygiene/*` rules across all provided Rust source files.
pub fn check_hygiene(files: &[PathBuf], cfg: &Config, display_root: &Path) -> Vec<Diagnostic> {
    let mut diagnostics = Vec::new();

    for file in files {
        let Ok(src) = fs::read_to_string(file) else {
            continue;
        };
        let Ok(syntax) = syn::parse_file(&src) else {
            continue;
        };

        let directives = parse_file_directives(&src);
        let mut eff_cfg = cfg.clone();
        for block in &directives.metadata_blocks {
            if let Ok(updated) = apply_inline_config(&eff_cfg, block) {
                eff_cfg = updated;
            }
        }

        let rel_file = rel_path_str(file, display_root);
        let mut visitor = HygieneVisitor {
            rel_file: &rel_file,
            src: &src,
            cfg: &eff_cfg,
            findings: Vec::new(),
        };
        visitor.visit_file(&syntax);

        for mut diag in visitor.findings {
            apply_suppression(&mut diag, &directives, &eff_cfg.governance);
            diagnostics.push(diag);
        }
    }

    diagnostics
}

struct HygieneVisitor<'a> {
    rel_file: &'a str,
    src: &'a str,
    cfg: &'a Config,
    findings: Vec<Diagnostic>,
}

impl<'a> HygieneVisitor<'a> {
    fn push_finding(
        &mut self,
        rule_id: &str,
        level: RuleLevel,
        line: usize,
        message: String,
        fp_seed: String,
        hint: Option<String>,
    ) {
        let Some((severity, strength)) = level_to_severity(level) else {
            return;
        };
        self.findings.push(Diagnostic {
            rule_id: rule_id.to_string(),
            severity,
            strength,
            suppressed: false,
            suppression_reason: None,
            file: self.rel_file.to_string(),
            line,
            col: 1,
            end_line: None,
            end_col: None,
            message,
            fingerprint: fingerprint(&fp_seed),
            hint,
        });
    }

    fn check_attrs_for_bypass(&mut self, attrs: &[Attribute], context_name: &str) {
        for attr in attrs {
            if !attr.path().is_ident("allow") {
                continue;
            }
            let Ok(meta_list) = attr.meta.require_list() else {
                continue;
            };
            let tokens = meta_list.tokens.to_string().replace(' ', "");
            let is_blanket = tokens
                .split(',')
                .any(|item| matches!(item, "clippy::all" | "warnings"));
            if is_blanket {
                let needle = format!("allow({tokens})");
                let line = find_line_containing(self.src, &needle);
                self.push_finding(
                    "hygiene/ad-hoc-bypass",
                    self.cfg.rules.hygiene.ad_hoc_bypass,
                    line,
                    format!("Blanket `#[allow({tokens})]` bypass on `{context_name}`"),
                    format!("hygiene/ad-hoc-bypass:{}:{context_name}:{tokens}", self.rel_file),
                    Some(
                        "Replace with a specific lint name or document with `// pare: ignore hygiene/ad-hoc-bypass -- <reason>`"
                            .to_string(),
                    ),
                );
            }
        }
    }
}

impl<'ast> Visit<'ast> for HygieneVisitor<'_> {
    fn visit_file(&mut self, node: &'ast syn::File) {
        self.check_attrs_for_bypass(&node.attrs, "crate");
        visit::visit_file(self, node);
    }

    fn visit_item_fn(&mut self, node: &'ast ItemFn) {
        let fn_name = node.sig.ident.to_string();
        self.check_attrs_for_bypass(&node.attrs, &fn_name);

        if is_test_fn(&node.attrs) && !has_should_panic(&node.attrs) {
            let has_assert =
                block_has_live_assertion(&node.block, &self.cfg.rules.hygiene.extra_assert_calls);
            if !has_assert {
                let line = find_line_containing(self.src, &format!("fn {fn_name}"));
                self.push_finding(
                    "hygiene/assertionless-test",
                    self.cfg.rules.hygiene.assertionless_test,
                    line,
                    format!("Test function '{fn_name}' contains no recognized assertions"),
                    format!("hygiene/assertionless-test:{}:{fn_name}", self.rel_file),
                    Some(
                        "Add an assertion (`assert!`, `assert_eq!`, `assert_ne!`) or `#[should_panic]`"
                            .to_string(),
                    ),
                );
            }
        }

        visit::visit_item_fn(self, node);
    }

    fn visit_item_mod(&mut self, node: &'ast syn::ItemMod) {
        self.check_attrs_for_bypass(&node.attrs, &node.ident.to_string());
        visit::visit_item_mod(self, node);
    }

    fn visit_expr_if(&mut self, node: &'ast ExprIf) {
        if is_bool_lit(&node.cond, false) {
            let line = find_line_containing(self.src, "if false");
            self.push_finding(
                "hygiene/tautological-check",
                self.cfg.rules.hygiene.tautological_check,
                line,
                "Dead `if false` guard is always unreachable".to_string(),
                format!("hygiene/tautological-check:{}:if-false", self.rel_file),
                Some("Remove the dead `if false` guard".to_string()),
            );
        }
        visit::visit_expr_if(self, node);
    }

    fn visit_macro(&mut self, node: &'ast Macro) {
        let ident = node
            .path
            .segments
            .last()
            .expect("syn macro path has segment")
            .ident
            .to_string();

        match ident.as_str() {
            "assert" | "debug_assert" => {
                if let Ok(args) =
                    node.parse_body_with(Punctuated::<Expr, Token![,]>::parse_terminated)
                {
                    if let Some(first) = args.first() {
                        if let Some(reason) = tautological_expr_reason(first) {
                            let line = find_line_containing(self.src, &format!("{ident}!("));
                            self.push_finding(
                                "hygiene/tautological-check",
                                self.cfg.rules.hygiene.tautological_check,
                                line,
                                format!("Tautological `{ident}!`: {reason}"),
                                format!(
                                    "hygiene/tautological-check:{}:{ident}:{reason}",
                                    self.rel_file
                                ),
                                Some("Assert a meaningful runtime condition instead".to_string()),
                            );
                        }
                    }
                }
            }
            "assert_eq" | "assert_ne" | "debug_assert_eq" | "debug_assert_ne" => {
                if let Ok(args) =
                    node.parse_body_with(Punctuated::<Expr, Token![,]>::parse_terminated)
                {
                    if args.len() >= 2 && expr_structurally_equal(&args[0], &args[1]) {
                        let line = find_line_containing(self.src, &format!("{ident}!("));
                        self.push_finding(
                            "hygiene/tautological-check",
                            self.cfg.rules.hygiene.tautological_check,
                            line,
                            format!("Tautological `{ident}!`: comparing identical operands"),
                            format!(
                                "hygiene/tautological-check:{}:{ident}:identical-operands",
                                self.rel_file
                            ),
                            Some("Compare distinct actual and expected values".to_string()),
                        );
                    }
                }
            }
            _ => {}
        }

        visit::visit_macro(self, node);
    }
}

fn find_line_containing(src: &str, needle: &str) -> usize {
    src.lines()
        .position(|line| line.contains(needle))
        .map_or(1, |idx| idx + 1)
}

fn is_test_fn(attrs: &[Attribute]) -> bool {
    attrs.iter().any(|attr| {
        attr.path()
            .segments
            .last()
            .is_some_and(|seg| seg.ident == "test")
    })
}

fn has_should_panic(attrs: &[Attribute]) -> bool {
    attrs
        .iter()
        .any(|attr| attr.path().is_ident("should_panic"))
}

fn is_bool_lit(expr: &Expr, expected: bool) -> bool {
    matches!(expr, Expr::Lit(l) if matches!(&l.lit, Lit::Bool(b) if b.value == expected))
}

fn is_literal(expr: &Expr) -> bool {
    matches!(expr, Expr::Lit(_))
}

fn expr_structurally_equal(a: &Expr, b: &Expr) -> bool {
    format!("{a:?}") == format!("{b:?}")
}

fn tautological_expr_reason(expr: &Expr) -> Option<&'static str> {
    if is_bool_lit(expr, true) {
        return Some("always-true boolean literal");
    }
    if is_bool_lit(expr, false) {
        return Some("always-false boolean literal");
    }
    if let Expr::Binary(bin) = expr {
        let is_cmp = matches!(
            bin.op,
            BinOp::Eq(_) | BinOp::Ne(_) | BinOp::Lt(_) | BinOp::Le(_) | BinOp::Gt(_) | BinOp::Ge(_)
        );
        if is_cmp {
            if is_literal(&bin.left) && is_literal(&bin.right) {
                return Some("constant comparison");
            }
            if expr_structurally_equal(&bin.left, &bin.right) {
                return Some("self-comparison");
            }
        }
    }
    None
}

fn block_has_live_assertion(block: &syn::Block, extra_calls: &[String]) -> bool {
    struct AssertFinder<'a> {
        extra_calls: &'a [String],
        found: bool,
    }

    impl<'ast> Visit<'ast> for AssertFinder<'_> {
        fn visit_expr_if(&mut self, node: &'ast ExprIf) {
            // Assertions inside dead `if false { ... }` blocks do NOT satisfy assertionless-test.
            if is_bool_lit(&node.cond, false) {
                if let Some((_, else_branch)) = &node.else_branch {
                    self.visit_expr(else_branch);
                }
                return;
            }
            visit::visit_expr_if(self, node);
        }

        fn visit_macro(&mut self, node: &'ast Macro) {
            let ident = node
                .path
                .segments
                .last()
                .expect("syn macro path has segment")
                .ident
                .to_string();
            if matches!(
                ident.as_str(),
                "assert"
                    | "assert_eq"
                    | "assert_ne"
                    | "debug_assert"
                    | "debug_assert_eq"
                    | "debug_assert_ne"
                    | "assert_matches"
                    | "panic"
                    | "unreachable"
            ) {
                self.found = true;
                return;
            }
            visit::visit_macro(self, node);
        }

        fn visit_expr_call(&mut self, node: &'ast syn::ExprCall) {
            if let Expr::Path(p) = &*node.func {
                let ident = p
                    .path
                    .segments
                    .last()
                    .expect("syn path has segment")
                    .ident
                    .to_string();
                if ident.starts_with("assert_")
                    || ident.starts_with("verify_")
                    || ident.starts_with("check_")
                    || self.extra_calls.iter().any(|c| c == &ident)
                {
                    self.found = true;
                    return;
                }
            }
            visit::visit_expr_call(self, node);
        }
    }

    let mut finder = AssertFinder {
        extra_calls,
        found: false,
    };
    finder.visit_block(block);
    finder.found
}
