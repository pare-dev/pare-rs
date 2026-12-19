use crate::config::{apply_inline_config, Config, RuleLevel};
use crate::directives::{apply_suppression, parse_file_directives, FileDirectives};
use crate::graph::CrateGraph;
use crate::model::{fingerprint, Diagnostic, Severity, Strength};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fs;
use std::path::Path;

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

fn load_file_context(file: &Path, base_cfg: &Config) -> (FileDirectives, Config) {
    let Ok(src) = fs::read_to_string(file) else {
        return (FileDirectives::default(), base_cfg.clone());
    };
    let directives = parse_file_directives(&src);
    let mut effective_cfg = base_cfg.clone();
    for block in &directives.metadata_blocks {
        if let Ok(updated) = apply_inline_config(&effective_cfg, block) {
            effective_cfg = updated;
        }
    }
    (directives, effective_cfg)
}

/// Run all `dag/*` rules on `graph`.
pub fn check_dag(graph: &CrateGraph, cfg: &Config, display_root: &Path) -> Vec<Diagnostic> {
    let mut diagnostics = Vec::new();
    let mut file_cache: BTreeMap<String, (FileDirectives, Config)> = BTreeMap::new();

    let mut get_ctx = |file: &Path| -> (FileDirectives, Config) {
        let key = file.to_string_lossy().to_string();
        file_cache
            .entry(key)
            .or_insert_with(|| load_file_context(file, cfg))
            .clone()
    };

    // 1. dag/import-cycle (Tarjan SCC)
    let sccs = tarjan_sccs(&graph.edges);
    for mut scc in sccs {
        if scc.len() < 2 {
            continue;
        }
        scc.sort();
        let first_mod = &scc[0];
        let Some(node) = graph.modules.get(first_mod) else {
            continue;
        };
        let (directives, eff_cfg) = get_ctx(&node.file);
        let Some((severity, strength)) = level_to_severity(eff_cfg.rules.dag.import_cycle) else {
            continue;
        };

        let mut chain = scc.clone();
        chain.push(first_mod.clone());
        let fp = fingerprint(&format!("dag/import-cycle:{}", scc.join(",")));
        let mut diag = Diagnostic {
            rule_id: "dag/import-cycle".to_string(),
            severity,
            strength,
            suppressed: false,
            suppression_reason: None,
            file: rel_path_str(&node.file, display_root),
            line: 1,
            col: 1,
            end_line: None,
            end_col: None,
            message: format!("Intra-crate module import cycle: {}", chain.join(" -> ")),
            fingerprint: fp,
            hint: Some("Break the cycle by extracting shared types into a leaf module".to_string()),
        };
        apply_suppression(&mut diag, &directives, &eff_cfg.governance);
        diagnostics.push(diag);
    }

    // 2. dag/import-budget (transitive intra-crate imports)
    for (mod_path, node) in &graph.modules {
        let (directives, eff_cfg) = get_ctx(&node.file);
        let Some((severity, strength)) = level_to_severity(eff_cfg.rules.dag.import_budget) else {
            continue;
        };
        let transitive = transitive_imports(mod_path, &graph.edges);
        let limit = eff_cfg.rules.dag.max_transitive_imports;
        if transitive.len() > limit {
            let fp = fingerprint(&format!("dag/import-budget:{mod_path}"));
            let mut diag = Diagnostic {
                rule_id: "dag/import-budget".to_string(),
                severity,
                strength,
                suppressed: false,
                suppression_reason: None,
                file: rel_path_str(&node.file, display_root),
                line: 1,
                col: 1,
                end_line: None,
                end_col: None,
                message: format!(
                    "Module '{mod_path}' has {} transitive intra-crate imports (limit: {limit})",
                    transitive.len()
                ),
                fingerprint: fp,
                hint: Some("Reduce module coupling or split responsibilities".to_string()),
            };
            apply_suppression(&mut diag, &directives, &eff_cfg.governance);
            diagnostics.push(diag);
        }
    }

    // 3. dag/layer-violation
    for (from_mod, targets) in &graph.edges {
        let Some(node) = graph.modules.get(from_mod) else {
            continue;
        };
        let (directives, eff_cfg) = get_ctx(&node.file);
        if eff_cfg.rules.dag.layers.is_empty() {
            continue;
        }
        let Some((severity, strength)) = level_to_severity(eff_cfg.rules.dag.layer_violation)
        else {
            continue;
        };

        let Some((layer_key, allowed)) =
            longest_matching_layer(from_mod, &eff_cfg.rules.dag.layers)
        else {
            continue;
        };

        for to_mod in targets {
            let is_allowed = allowed
                .iter()
                .any(|prefix| mod_matches_prefix(to_mod, prefix));
            if !is_allowed {
                let fp = fingerprint(&format!("dag/layer-violation:{from_mod}->{to_mod}"));
                let mut diag = Diagnostic {
                    rule_id: "dag/layer-violation".to_string(),
                    severity,
                    strength,
                    suppressed: false,
                    suppression_reason: None,
                    file: rel_path_str(&node.file, display_root),
                    line: 1,
                    col: 1,
                    end_line: None,
                    end_col: None,
                    message: format!(
                        "Module '{from_mod}' (layer '{layer_key}') must not import '{to_mod}'"
                    ),
                    fingerprint: fp,
                    hint: Some(format!(
                        "Allowed dependency prefixes for '{layer_key}': {}",
                        allowed.join(", ")
                    )),
                };
                apply_suppression(&mut diag, &directives, &eff_cfg.governance);
                diagnostics.push(diag);
            }
        }
    }

    diagnostics
}

fn mod_matches_prefix(mod_path: &str, prefix: &str) -> bool {
    mod_path == prefix
        || mod_path
            .strip_prefix(prefix)
            .is_some_and(|rest| rest.starts_with("::"))
}

fn longest_matching_layer<'a>(
    mod_path: &str,
    layers: &'a BTreeMap<String, Vec<String>>,
) -> Option<(&'a String, &'a Vec<String>)> {
    layers
        .iter()
        .filter(|(prefix, _)| mod_matches_prefix(mod_path, prefix))
        .max_by_key(|(prefix, _)| prefix.len())
}

fn transitive_imports(start: &str, edges: &BTreeMap<String, BTreeSet<String>>) -> BTreeSet<String> {
    let mut visited = BTreeSet::new();
    let mut queue = VecDeque::new();
    if let Some(neighbors) = edges.get(start) {
        for n in neighbors {
            if n != start && visited.insert(n.clone()) {
                queue.push_back(n.clone());
            }
        }
    }
    while let Some(cur) = queue.pop_front() {
        if let Some(neighbors) = edges.get(&cur) {
            for n in neighbors {
                if n != start && visited.insert(n.clone()) {
                    queue.push_back(n.clone());
                }
            }
        }
    }
    visited
}

fn tarjan_sccs(edges: &BTreeMap<String, BTreeSet<String>>) -> Vec<Vec<String>> {
    struct State<'a> {
        edges: &'a BTreeMap<String, BTreeSet<String>>,
        index: usize,
        indices: BTreeMap<String, usize>,
        lowlink: BTreeMap<String, usize>,
        on_stack: BTreeSet<String>,
        stack: Vec<String>,
        sccs: Vec<Vec<String>>,
    }

    fn strongconnect(v: &str, st: &mut State<'_>) {
        st.indices.insert(v.to_string(), st.index);
        st.lowlink.insert(v.to_string(), st.index);
        st.index += 1;
        st.stack.push(v.to_string());
        st.on_stack.insert(v.to_string());

        if let Some(neighbors) = st.edges.get(v) {
            for w in neighbors {
                if !st.indices.contains_key(w) {
                    strongconnect(w, st);
                    let lw = st.lowlink[w];
                    let lv = st.lowlink[v];
                    if lw < lv {
                        st.lowlink.insert(v.to_string(), lw);
                    }
                } else if st.on_stack.contains(w) {
                    let iw = st.indices[w];
                    let lv = st.lowlink[v];
                    if iw < lv {
                        st.lowlink.insert(v.to_string(), iw);
                    }
                }
            }
        }

        if st.lowlink[v] == st.indices[v] {
            let mut scc = Vec::new();
            while let Some(w) = st.stack.pop() {
                st.on_stack.remove(&w);
                let done = w == v;
                scc.push(w);
                if done {
                    break;
                }
            }
            st.sccs.push(scc);
        }
    }

    let mut st = State {
        edges,
        index: 0,
        indices: BTreeMap::new(),
        lowlink: BTreeMap::new(),
        on_stack: BTreeSet::new(),
        stack: Vec::new(),
        sccs: Vec::new(),
    };

    for node in edges.keys() {
        if !st.indices.contains_key(node) {
            strongconnect(node, &mut st);
        }
    }

    st.sccs
}
