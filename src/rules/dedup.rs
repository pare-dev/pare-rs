use crate::config::{apply_inline_config, Config, RuleLevel};
use crate::directives::{apply_suppression, parse_file_directives, FileDirectives};
use crate::model::{fingerprint, Diagnostic, Severity, Strength};
use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::path::{Path, PathBuf};
use syn::visit::{self, Visit};
use syn::{Block, Expr, ImplItemFn, ItemFn, Lit, Pat, Stmt};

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

#[derive(Debug, Clone)]
struct FnUnit {
    name: String,
    rel_file: String,
    line: usize,
    norm_hash: String,
}

/// Run `dedup/*` rules across all provided Rust source files.
pub fn check_dedup(files: &[PathBuf], cfg: &Config, display_root: &Path) -> Vec<Diagnostic> {
    let mut groups: BTreeMap<String, Vec<FnUnit>> = BTreeMap::new();
    let mut file_ctx: BTreeMap<String, (FileDirectives, Config)> = BTreeMap::new();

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
        let min_stmts = eff_cfg.rules.dedup.min_statements;
        file_ctx.insert(rel_file.clone(), (directives, eff_cfg));

        let mut collector = FnCollector {
            min_statements: min_stmts,
            rel_file,
            src: &src,
            units: Vec::new(),
        };
        collector.visit_file(&syntax);

        for unit in collector.units {
            groups.entry(unit.norm_hash.clone()).or_default().push(unit);
        }
    }

    let mut diagnostics = Vec::new();
    for (hash, mut units) in groups {
        if units.len() < 2 {
            continue;
        }
        units.sort_by(|a, b| (&a.rel_file, a.line, &a.name).cmp(&(&b.rel_file, b.line, &b.name)));

        let primary = &units[0];
        let peer_names: Vec<String> = units[1..]
            .iter()
            .map(|u| format!("{} ({})", u.name, u.rel_file))
            .collect();

        for unit in &units[1..] {
            let Some((directives, eff_cfg)) = file_ctx.get(&unit.rel_file) else {
                continue;
            };
            let Some((severity, strength)) = level_to_severity(eff_cfg.rules.dedup.exact_ast_clone)
            else {
                continue;
            };

            let fp = fingerprint(&format!(
                "dedup/exact-ast-clone:{}:{}:{}",
                unit.rel_file, unit.name, hash
            ));
            let mut diag = Diagnostic {
                rule_id: "dedup/exact-ast-clone".to_string(),
                severity,
                strength,
                suppressed: false,
                suppression_reason: None,
                file: unit.rel_file.clone(),
                line: unit.line,
                col: 1,
                end_line: None,
                end_col: None,
                message: format!(
                    "Function '{}' is a normalized AST clone of '{}' ({})",
                    unit.name, primary.name, primary.rel_file
                ),
                fingerprint: fp,
                hint: Some(format!(
                    "Extract shared logic into a helper (duplicates: {})",
                    peer_names.join(", ")
                )),
            };
            apply_suppression(&mut diag, directives, &eff_cfg.governance);
            diagnostics.push(diag);
        }
    }

    diagnostics
}

fn find_fn_line(src: &str, name: &str) -> usize {
    let needle = format!("fn {name}");
    for (idx, line) in src.lines().enumerate() {
        if line.contains(&needle) {
            return idx + 1;
        }
    }
    1
}

struct FnCollector<'a> {
    min_statements: usize,
    rel_file: String,
    src: &'a str,
    units: Vec<FnUnit>,
}

impl<'a> FnCollector<'a> {
    fn record_fn(&mut self, name: String, block: &Block) {
        let count = count_statements(block);
        if count < self.min_statements {
            return;
        }
        let normalized = normalize_block(block);
        let norm_hash = fingerprint(&normalized);
        let line = find_fn_line(self.src, &name);
        self.units.push(FnUnit {
            name,
            rel_file: self.rel_file.clone(),
            line,
            norm_hash,
        });
    }
}

impl<'ast> Visit<'ast> for FnCollector<'_> {
    fn visit_item_fn(&mut self, node: &'ast ItemFn) {
        self.record_fn(node.sig.ident.to_string(), &node.block);
        visit::visit_item_fn(self, node);
    }

    fn visit_impl_item_fn(&mut self, node: &'ast ImplItemFn) {
        self.record_fn(node.sig.ident.to_string(), &node.block);
        visit::visit_impl_item_fn(self, node);
    }
}

fn count_statements(block: &Block) -> usize {
    struct StmtCounter(usize);
    impl<'ast> Visit<'ast> for StmtCounter {
        fn visit_stmt(&mut self, node: &'ast Stmt) {
            self.0 += 1;
            visit::visit_stmt(self, node);
        }
    }
    let mut c = StmtCounter(0);
    c.visit_block(block);
    c.0
}

/// Produce a canonical structural representation of `block`, normalizing local variable names
/// and ignoring comments, whitespace, and spans.
fn normalize_block(block: &Block) -> String {
    struct Normalizer {
        out: String,
        locals: HashMap<String, usize>,
    }

    impl Normalizer {
        fn bind_local(&mut self, name: &str) -> String {
            let next = self.locals.len();
            let id = *self.locals.entry(name.to_string()).or_insert(next);
            format!("$v{id}")
        }

        fn lookup_or_keep(&self, name: &str) -> String {
            if let Some(id) = self.locals.get(name) {
                format!("$v{id}")
            } else {
                name.to_string()
            }
        }
    }

    impl<'ast> Visit<'ast> for Normalizer {
        fn visit_stmt(&mut self, node: &'ast Stmt) {
            match node {
                Stmt::Local(local) => {
                    self.out.push_str("let(");
                    self.visit_pat(&local.pat);
                    if let Some(init) = &local.init {
                        self.out.push('=');
                        self.visit_expr(&init.expr);
                    }
                    self.out.push_str(");");
                }
                Stmt::Expr(expr, semi) => {
                    self.visit_expr(expr);
                    if semi.is_some() {
                        self.out.push(';');
                    }
                }
                Stmt::Item(_) => self.out.push_str("item;"),
                Stmt::Macro(m) => {
                    let path = m
                        .mac
                        .path
                        .segments
                        .iter()
                        .map(|s| s.ident.to_string())
                        .collect::<Vec<_>>()
                        .join("::");
                    self.out.push_str(&format!("mac({path}:{});", m.mac.tokens));
                }
            }
        }

        fn visit_pat(&mut self, node: &'ast Pat) {
            match node {
                Pat::Ident(pi) => {
                    let sym = self.bind_local(&pi.ident.to_string());
                    self.out.push_str(&sym);
                }
                _ => visit::visit_pat(self, node),
            }
        }

        fn visit_expr(&mut self, node: &'ast Expr) {
            match node {
                Expr::Path(p) => {
                    if p.path.segments.len() == 1 {
                        let ident = p.path.segments[0].ident.to_string();
                        self.out.push_str(&self.lookup_or_keep(&ident));
                    } else {
                        let joined = p
                            .path
                            .segments
                            .iter()
                            .map(|s| s.ident.to_string())
                            .collect::<Vec<_>>()
                            .join("::");
                        self.out.push_str(&joined);
                    }
                }
                Expr::Binary(b) => {
                    self.out.push_str("bin(");
                    self.visit_expr(&b.left);
                    self.out.push_str(&format!(",{:?},", b.op));
                    self.visit_expr(&b.right);
                    self.out.push(')');
                }
                Expr::Call(c) => {
                    self.out.push_str("call(");
                    self.visit_expr(&c.func);
                    for arg in &c.args {
                        self.out.push(',');
                        self.visit_expr(arg);
                    }
                    self.out.push(')');
                }
                Expr::MethodCall(m) => {
                    self.out.push_str("mcall(");
                    self.visit_expr(&m.receiver);
                    self.out.push('.');
                    self.out.push_str(&m.method.to_string());
                    for arg in &m.args {
                        self.out.push(',');
                        self.visit_expr(arg);
                    }
                    self.out.push(')');
                }
                Expr::If(i) => {
                    self.out.push_str("if(");
                    self.visit_expr(&i.cond);
                    self.out.push('{');
                    self.visit_block(&i.then_branch);
                    self.out.push('}');
                    if let Some((_, else_expr)) = &i.else_branch {
                        self.out.push_str("else{");
                        self.visit_expr(else_expr);
                        self.out.push('}');
                    }
                    self.out.push(')');
                }
                Expr::Return(r) => {
                    self.out.push_str("ret(");
                    if let Some(e) = &r.expr {
                        self.visit_expr(e);
                    }
                    self.out.push(')');
                }
                Expr::Lit(l) => match &l.lit {
                    Lit::Int(i) => self.out.push_str(&format!("int({})", i.base10_digits())),
                    Lit::Bool(b) => self.out.push_str(&format!("bool({})", b.value)),
                    Lit::Str(s) => self.out.push_str(&format!("str({:?})", s.value())),
                    _ => self.out.push_str("lit"),
                },
                _ => visit::visit_expr(self, node),
            }
        }
    }

    let mut norm = Normalizer {
        out: String::new(),
        locals: HashMap::new(),
    };
    norm.visit_block(block);
    norm.out
}
