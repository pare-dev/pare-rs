use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use syn::visit::{self, Visit};
use syn::{Attribute, ItemMod, ItemUse, UseTree};

pub const PRUNED_DIRS: &[&str] = &[
    ".git",
    "target",
    ".venv",
    "node_modules",
    "vendor",
    "dist",
    ".lake",
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModuleNode {
    pub path: String,
    pub file: PathBuf,
    pub raw_uses: Vec<Vec<String>>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CrateGraph {
    pub crate_root: PathBuf,
    pub modules: BTreeMap<String, ModuleNode>,
    pub edges: BTreeMap<String, BTreeSet<String>>,
}

/// Discover crate root files (`src/lib.rs` or `src/main.rs`) under `root`, pruning junk dirs.
pub fn discover_crate_roots(root: &Path) -> io::Result<Vec<PathBuf>> {
    if root.is_file() {
        return if root.extension().and_then(|e| e.to_str()) == Some("rs") {
            Ok(vec![root.to_path_buf()])
        } else {
            Ok(Vec::new())
        };
    }

    let mut roots = Vec::new();
    walk_for_crate_roots(root, &mut roots)?;

    // Fallback for bare test directories without Cargo.toml.
    if roots.is_empty() {
        for candidate in ["src/lib.rs", "src/main.rs", "lib.rs", "main.rs"] {
            let p = root.join(candidate);
            if p.is_file() {
                roots.push(p);
                break;
            }
        }
    }

    roots.sort();
    roots.dedup();
    Ok(roots)
}

fn walk_for_crate_roots(dir: &Path, out: &mut Vec<PathBuf>) -> io::Result<()> {
    let cargo_toml = dir.join("Cargo.toml");
    if cargo_toml.is_file() {
        let lib_rs = dir.join("src").join("lib.rs");
        let main_rs = dir.join("src").join("main.rs");
        if lib_rs.is_file() {
            out.push(lib_rs);
        } else if main_rs.is_file() {
            out.push(main_rs);
        }
    }

    let mut entries: Vec<PathBuf> = fs::read_dir(dir)
        .into_iter()
        .flatten()
        .flatten()
        .map(|e| e.path())
        .collect();
    entries.sort();

    for path in entries {
        if path.is_dir() {
            let pruned = path
                .file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|name| PRUNED_DIRS.contains(&name));
            if pruned {
                continue;
            }
            walk_for_crate_roots(&path, out)?;
        }
    }
    Ok(())
}

/// Build the intra-crate module and `use` dependency graph starting from `crate_root`.
pub fn build_crate_graph(crate_root: &Path) -> Result<CrateGraph, String> {
    let mut modules = BTreeMap::new();
    collect_module_file(crate_root, "crate", &mut modules)?;

    let mut edges: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for mod_path in modules.keys() {
        edges.insert(mod_path.clone(), BTreeSet::new());
    }

    for (from_mod, node) in &modules {
        for raw_use in &node.raw_uses {
            if let Some(target) = resolve_use_to_module(from_mod, raw_use, &modules) {
                if target != *from_mod {
                    edges.entry(from_mod.clone()).or_default().insert(target);
                }
            }
        }
    }

    Ok(CrateGraph {
        crate_root: crate_root.to_path_buf(),
        modules,
        edges,
    })
}

fn collect_module_file(
    file_path: &Path,
    mod_path: &str,
    modules: &mut BTreeMap<String, ModuleNode>,
) -> Result<(), String> {
    let src = fs::read_to_string(file_path)
        .map_err(|e| format!("failed to read {}: {e}", file_path.display()))?;
    let syntax = syn::parse_file(&src)
        .map_err(|e| format!("failed to parse {}: {e}", file_path.display()))?;

    let mut collector = ModuleItemCollector {
        raw_uses: Vec::new(),
        child_mods: Vec::new(),
    };
    collector.visit_file(&syntax);

    modules.insert(
        mod_path.to_string(),
        ModuleNode {
            path: mod_path.to_string(),
            file: file_path.to_path_buf(),
            raw_uses: collector.raw_uses,
        },
    );

    for child in collector.child_mods {
        let child_mod_path = format!("{mod_path}::{}", child.name);
        match child.inline_items {
            Some(items) => {
                collect_inline_module(file_path, &child_mod_path, &items, modules)?;
            }
            None => {
                if let Some(cf) = resolve_child_mod_path(file_path, &child) {
                    collect_module_file(&cf, &child_mod_path, modules)?;
                }
            }
        }
    }

    Ok(())
}

fn collect_inline_module(
    file_path: &Path,
    mod_path: &str,
    items: &[syn::Item],
    modules: &mut BTreeMap<String, ModuleNode>,
) -> Result<(), String> {
    let mut collector = ModuleItemCollector {
        raw_uses: Vec::new(),
        child_mods: Vec::new(),
    };
    for item in items {
        collector.visit_item(item);
    }

    modules.insert(
        mod_path.to_string(),
        ModuleNode {
            path: mod_path.to_string(),
            file: file_path.to_path_buf(),
            raw_uses: collector.raw_uses,
        },
    );

    for child in collector.child_mods {
        let child_mod_path = format!("{mod_path}::{}", child.name);
        match child.inline_items {
            Some(sub_items) => {
                collect_inline_module(file_path, &child_mod_path, &sub_items, modules)?;
            }
            None => {
                if let Some(cf) = resolve_child_mod_path(file_path, &child) {
                    collect_module_file(&cf, &child_mod_path, modules)?;
                }
            }
        }
    }

    Ok(())
}

fn resolve_child_mod_path(parent_file: &Path, child: &ChildMod) -> Option<PathBuf> {
    match &child.explicit_path {
        Some(rel) => parent_file
            .parent()
            .map(|d| d.join(rel))
            .filter(|p| p.is_file()),
        None => resolve_child_mod_file(parent_file, &child.name),
    }
}

fn resolve_child_mod_file(parent_file: &Path, mod_name: &str) -> Option<PathBuf> {
    let parent_dir = parent_file.parent()?;
    let stem = parent_file.file_stem().and_then(|s| s.to_str())?;
    let base_dir = if matches!(stem, "lib" | "main" | "mod") {
        parent_dir.to_path_buf()
    } else {
        parent_dir.join(stem)
    };

    let flat = base_dir.join(format!("{mod_name}.rs"));
    if flat.is_file() {
        return Some(flat);
    }
    let nested = base_dir.join(mod_name).join("mod.rs");
    if nested.is_file() {
        return Some(nested);
    }
    None
}

struct ChildMod {
    name: String,
    explicit_path: Option<String>,
    inline_items: Option<Vec<syn::Item>>,
}

fn extract_path_attr(attrs: &[Attribute]) -> Option<String> {
    for attr in attrs {
        if attr.path().is_ident("path") {
            if let Ok(nv) = attr.meta.require_name_value() {
                if let syn::Expr::Lit(syn::ExprLit {
                    lit: syn::Lit::Str(s),
                    ..
                }) = &nv.value
                {
                    return Some(s.value());
                }
            }
        }
    }
    None
}

struct ModuleItemCollector {
    raw_uses: Vec<Vec<String>>,
    child_mods: Vec<ChildMod>,
}

impl<'ast> Visit<'ast> for ModuleItemCollector {
    fn visit_item_mod(&mut self, node: &'ast ItemMod) {
        if has_cfg_test(&node.attrs) {
            return;
        }
        let inline_items = node.content.as_ref().map(|(_, items)| items.clone());
        self.child_mods.push(ChildMod {
            name: node.ident.to_string(),
            explicit_path: extract_path_attr(&node.attrs),
            inline_items,
        });
        // Do not recurse here; collect_inline_module handles nested items with their own mod path.
    }

    fn visit_item_use(&mut self, node: &'ast ItemUse) {
        if has_cfg_test(&node.attrs) {
            return;
        }
        let mut prefix = Vec::new();
        flatten_use_tree(&node.tree, &mut prefix, &mut self.raw_uses);
    }

    fn visit_item_fn(&mut self, node: &'ast syn::ItemFn) {
        if has_cfg_test(&node.attrs) {
            return;
        }
        visit::visit_item_fn(self, node);
    }
}

fn has_cfg_test(attrs: &[Attribute]) -> bool {
    for attr in attrs {
        if attr.path().is_ident("cfg") {
            if let Ok(meta_list) = attr.meta.require_list() {
                let tokens = meta_list.tokens.to_string();
                if tokens.trim() == "test" {
                    return true;
                }
            }
        }
    }
    false
}

fn flatten_use_tree(tree: &UseTree, prefix: &mut Vec<String>, out: &mut Vec<Vec<String>>) {
    match tree {
        UseTree::Path(p) => {
            prefix.push(p.ident.to_string());
            flatten_use_tree(&p.tree, prefix, out);
            prefix.pop();
        }
        UseTree::Name(n) => {
            let mut full = prefix.clone();
            full.push(n.ident.to_string());
            out.push(full);
        }
        UseTree::Rename(r) => {
            let mut full = prefix.clone();
            full.push(r.ident.to_string());
            out.push(full);
        }
        UseTree::Glob(_) => {
            out.push(prefix.clone());
        }
        UseTree::Group(g) => {
            for item in &g.items {
                flatten_use_tree(item, prefix, out);
            }
        }
    }
}

fn resolve_use_to_module(
    from_mod: &str,
    segments: &[String],
    modules: &BTreeMap<String, ModuleNode>,
) -> Option<String> {
    let first = segments.first()?.as_str();
    let mut resolved: Vec<String> = match first {
        "crate" => segments.to_vec(),
        "self" => {
            let mut base: Vec<String> = from_mod.split("::").map(String::from).collect();
            base.extend_from_slice(&segments[1..]);
            base
        }
        "super" => {
            let mut base: Vec<String> = from_mod.split("::").map(String::from).collect();
            let mut idx = 0;
            while idx < segments.len() && segments[idx] == "super" {
                if base.len() > 1 {
                    base.pop();
                }
                idx += 1;
            }
            base.extend_from_slice(&segments[idx..]);
            base
        }
        _ => return None,
    };

    // Walk from longest prefix to shortest to find the deepest known module (always at least `crate`).
    loop {
        let candidate = resolved.join("::");
        if modules.contains_key(&candidate) {
            return Some(candidate);
        }
        resolved.pop();
    }
}
