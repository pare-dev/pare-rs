use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RuleLevel {
    Error,
    Warn,
    Off,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum InlineConfigPolicy {
    #[default]
    Allow,
    Warn,
    Forbid,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProjectConfig {
    #[serde(default)]
    pub include: Vec<String>,
    #[serde(default)]
    pub exclude: Vec<String>,
    #[serde(default = "default_preset")]
    pub preset: String,
    #[serde(default)]
    pub baseline: Option<String>,
}

fn default_preset() -> String {
    "default".to_string()
}

impl Default for ProjectConfig {
    fn default() -> Self {
        Self {
            include: Vec::new(),
            exclude: Vec::new(),
            preset: default_preset(),
            baseline: None,
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct GovernanceConfig {
    #[serde(default)]
    pub inline_config: InlineConfigPolicy,
    #[serde(default)]
    pub forbid_inline_suppressions: bool,
    #[serde(default)]
    pub require_suppression_reason: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DagConfig {
    #[serde(rename = "import-cycle", default = "default_error")]
    pub import_cycle: RuleLevel,
    #[serde(rename = "layer-violation", default = "default_error")]
    pub layer_violation: RuleLevel,
    #[serde(rename = "import-budget", default = "default_warn")]
    pub import_budget: RuleLevel,
    #[serde(default = "default_max_transitive_imports")]
    pub max_transitive_imports: usize,
    /// Optional layer contract: module prefix -> allowed dependency module prefixes.
    #[serde(default)]
    pub layers: BTreeMap<String, Vec<String>>,
}

fn default_error() -> RuleLevel {
    RuleLevel::Error
}

fn default_warn() -> RuleLevel {
    RuleLevel::Warn
}

fn default_max_transitive_imports() -> usize {
    25
}

impl Default for DagConfig {
    fn default() -> Self {
        Self {
            import_cycle: RuleLevel::Error,
            layer_violation: RuleLevel::Error,
            import_budget: RuleLevel::Warn,
            max_transitive_imports: default_max_transitive_imports(),
            layers: BTreeMap::new(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DedupConfig {
    #[serde(rename = "exact-ast-clone", default = "default_error")]
    pub exact_ast_clone: RuleLevel,
    #[serde(default = "default_min_statements")]
    pub min_statements: usize,
    #[serde(default = "default_burst_threshold")]
    pub burst_threshold: usize,
}

fn default_min_statements() -> usize {
    8
}

fn default_burst_threshold() -> usize {
    10
}

impl Default for DedupConfig {
    fn default() -> Self {
        Self {
            exact_ast_clone: RuleLevel::Error,
            min_statements: default_min_statements(),
            burst_threshold: default_burst_threshold(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HygieneConfig {
    #[serde(rename = "assertionless-test", default = "default_error")]
    pub assertionless_test: RuleLevel,
    #[serde(rename = "tautological-check", default = "default_error")]
    pub tautological_check: RuleLevel,
    #[serde(rename = "ad-hoc-bypass", default = "default_warn")]
    pub ad_hoc_bypass: RuleLevel,
    #[serde(default)]
    pub extra_assert_calls: Vec<String>,
}

impl Default for HygieneConfig {
    fn default() -> Self {
        Self {
            assertionless_test: RuleLevel::Error,
            tautological_check: RuleLevel::Error,
            ad_hoc_bypass: RuleLevel::Warn,
            extra_assert_calls: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CoverageConfig {
    #[serde(rename = "project-floor", default = "default_error")]
    pub project_floor: RuleLevel,
    #[serde(rename = "file-floor", default = "default_warn")]
    pub file_floor: RuleLevel,
    #[serde(default)]
    pub project_min: Option<f64>,
    #[serde(default)]
    pub line_floor: Option<f64>,
    #[serde(default)]
    pub branch_floor: Option<f64>,
    #[serde(default)]
    pub file_min: Option<f64>,
    #[serde(default)]
    pub groups: BTreeMap<String, f64>,
    #[serde(default)]
    pub env: BTreeMap<String, toml::Value>,
    #[serde(default)]
    pub path: Option<String>,
}

impl Default for CoverageConfig {
    fn default() -> Self {
        Self {
            project_floor: RuleLevel::Error,
            file_floor: RuleLevel::Warn,
            project_min: None,
            line_floor: None,
            branch_floor: None,
            file_min: None,
            groups: BTreeMap::new(),
            env: BTreeMap::new(),
            path: None,
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct RulesConfig {
    #[serde(default)]
    pub dag: DagConfig,
    #[serde(default)]
    pub dedup: DedupConfig,
    #[serde(default)]
    pub hygiene: HygieneConfig,
    #[serde(default)]
    pub coverage: CoverageConfig,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Config {
    #[serde(default = "default_version")]
    pub version: u32,
    #[serde(default)]
    pub project: ProjectConfig,
    #[serde(default)]
    pub governance: GovernanceConfig,
    #[serde(default)]
    pub rules: RulesConfig,
}

fn default_version() -> u32 {
    1
}

impl Default for Config {
    fn default() -> Self {
        Self {
            version: 1,
            project: ProjectConfig::default(),
            governance: GovernanceConfig::default(),
            rules: RulesConfig::default(),
        }
    }
}

const ALLOWED_TOP_KEYS: &[&str] = &[
    "version",
    "project",
    "governance",
    "rules",
    "languages",
    "extend",
];
const ALLOWED_RUST_LANG_KEYS: &[&str] = &["rules", "ext"];

fn deep_merge(base: &mut toml::Value, overlay: toml::Value) {
    match (base, overlay) {
        (toml::Value::Table(base_map), toml::Value::Table(overlay_map)) => {
            for (k, v) in overlay_map {
                match base_map.get_mut(&k) {
                    Some(existing) => deep_merge(existing, v),
                    None => {
                        base_map.insert(k, v);
                    }
                }
            }
        }
        (slot, new_val) => {
            *slot = new_val;
        }
    }
}

pub fn parse_config_str(raw: &str) -> Result<Config, String> {
    let mut val: toml::Value =
        toml::from_str(raw).map_err(|e| format!("invalid TOML config: {e}"))?;
    parse_config_value(&mut val)
}

fn parse_config_value(val: &mut toml::Value) -> Result<Config, String> {
    let table = val
        .as_table_mut()
        .ok_or_else(|| "config root must be a TOML table".to_string())?;

    for key in table.keys() {
        if !ALLOWED_TOP_KEYS.contains(&key.as_str()) {
            return Err(format!("unknown top-level config key '{key}'"));
        }
    }

    // Extract `[languages.rust]` and silently ignore other `[languages.<other>]`.
    let rust_rules_overlay = if let Some(langs) = table.remove("languages") {
        let langs_table = langs
            .as_table()
            .ok_or_else(|| "'languages' must be a TOML table".to_string())?;
        if let Some(rust_val) = langs_table.get("rust") {
            let rust_table = rust_val
                .as_table()
                .ok_or_else(|| "'languages.rust' must be a TOML table".to_string())?;
            for key in rust_table.keys() {
                if !ALLOWED_RUST_LANG_KEYS.contains(&key.as_str()) {
                    return Err(format!("unknown key '{key}' in [languages.rust]"));
                }
            }
            rust_table.get("rules").cloned()
        } else {
            None
        }
    } else {
        None
    };

    if let Some(overlay) = rust_rules_overlay {
        let rules_slot = table
            .entry("rules".to_string())
            .or_insert_with(|| toml::Value::Table(toml::map::Map::new()));
        deep_merge(rules_slot, overlay);
    }

    // Remove `extend` before deserializing into Config.
    table.remove("extend");

    val.clone()
        .try_into::<Config>()
        .map_err(|e| format!("invalid config schema: {e}"))
}

/// Discover config walking upward from `start` to VCS root (`.git`) or filesystem root.
/// Priority at each directory: `pare.toml` > `.pare.toml` > `[workspace.metadata.pare]` in `Cargo.toml`.
pub fn discover_config(start: &Path) -> Result<(Option<PathBuf>, Config), String> {
    let start_dir = if start.is_file() {
        start.parent().unwrap_or(start)
    } else {
        start
    };
    let mut cur = start_dir.to_path_buf();

    loop {
        for candidate in ["pare.toml", ".pare.toml"] {
            let path = cur.join(candidate);
            if path.is_file() {
                let raw = fs::read_to_string(&path)
                    .map_err(|e| format!("failed to read {}: {e}", path.display()))?;
                let cfg = parse_config_str(&raw)?;
                return Ok((Some(path), cfg));
            }
        }

        let cargo_toml = cur.join("Cargo.toml");
        if cargo_toml.is_file() {
            if let Some(cfg) = load_cargo_metadata_pare(&cargo_toml)? {
                return Ok((Some(cargo_toml), cfg));
            }
        }

        if cur.join(".git").exists() {
            break;
        }
        if !cur.pop() {
            break;
        }
    }

    Ok((None, Config::default()))
}

fn load_cargo_metadata_pare(path: &Path) -> Result<Option<Config>, String> {
    let raw =
        fs::read_to_string(path).map_err(|e| format!("failed to read {}: {e}", path.display()))?;
    let val: toml::Value =
        toml::from_str(&raw).map_err(|e| format!("invalid TOML in {}: {e}", path.display()))?;
    let pare_val = val
        .get("workspace")
        .and_then(|w| w.get("metadata"))
        .and_then(|m| m.get("pare"))
        .or_else(|| {
            val.get("package")
                .and_then(|p| p.get("metadata"))
                .and_then(|m| m.get("pare"))
        });

    match pare_val {
        Some(v) => {
            let mut cloned = v.clone();
            Ok(Some(parse_config_value(&mut cloned)?))
        }
        None => Ok(None),
    }
}

/// Apply an inline `/// pare` TOML metadata block onto `base`, enforcing immutable `[governance]` locks.
pub fn apply_inline_config(base: &Config, inline_toml: &str) -> Result<Config, String> {
    if base.governance.inline_config == InlineConfigPolicy::Forbid {
        return Ok(base.clone());
    }

    let mut inline_val: toml::Value =
        toml::from_str(inline_toml).map_err(|e| format!("invalid inline pare metadata: {e}"))?;
    let Some(inline_table) = inline_val.as_table_mut() else {
        return Err("inline pare metadata must be a TOML table".to_string());
    };

    // Governance locks are IMMUTABLE from inline metadata blocks.
    inline_table.remove("governance");

    let mut merged = toml::Value::try_from(base.clone())
        .map_err(|e| format!("failed to serialize base config: {e}"))?;
    deep_merge(&mut merged, inline_val);

    let mut cfg = parse_config_value(&mut merged)?;
    // Belt-and-suspenders: restore base governance verbatim.
    cfg.governance = base.governance.clone();
    Ok(cfg)
}
