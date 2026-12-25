//! Self-discovery of WASI 0.3 base toolbox manifests (`nanocell-toolbox.toml` /
//! `toolbox-manifest.json`).
//!
//! When `NanocellEngine` loads a toolbox directory (`wasm_dir`), it checks for a
//! declarative manifest in:
//!   1. `<wasm_dir>/nanocell-toolbox.toml`
//!   2. `<wasm_dir>/../nanocell-toolbox.toml` (e.g. `@nanocell/toolbox` npm package layout)
//!   3. `<wasm_dir>/toolbox-manifest.json`
//!   4. `<wasm_dir>/../toolbox-manifest.json`
//!
//! If a valid manifest is found, component filenames, command/alias mappings,
//! multicall `argv[0]` prefixes, and HTTP network capabilities are discovered
//! dynamically without requiring hardcoded tables in `nanocell-engine`.
//! Directories without a manifest seamlessly fall back to the built-in static
//! catalog for backwards compatibility with older toolbox bundles.

use std::collections::HashSet;
use std::path::{Component, Path, PathBuf};

use serde::Deserialize;

use crate::registry::{
    DEFAULT_TOOLBOX_WASM_FILES, NATIVE_BUILTIN_COMMANDS, UUTILS_COREUTILS_COMMANDS,
    WASM_TOOLBOX_COMMANDS, default_toolbox_commands,
};

/// A single WASI 0.3 CLI component discovered from a toolbox manifest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiscoveredToolboxComponent {
    pub id: String,
    pub file: String,
    pub wasm_path: PathBuf,
    pub component_name: String,
    pub multicall_argv0: Option<String>,
    pub commands: Vec<String>,
    pub aliases: Vec<String>,
    pub needs_http: bool,
}

/// Authoritative catalog of WASI 0.3 toolbox files and command lists, either
/// dynamically discovered from a toolbox manifest or derived from the static fallback.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ToolboxMetadata {
    pub wasm_files: Vec<String>,
    pub coreutils_commands: Vec<String>,
    pub native_builtin_commands: Vec<String>,
    pub wasm_toolbox_commands: Vec<String>,
    pub default_commands: Vec<String>,
}

#[derive(Debug, Deserialize)]
struct TomlToolboxManifest {
    #[serde(default = "default_schema_version")]
    schema_version: u32,
    #[serde(default)]
    id: String,
    #[serde(default)]
    components: Vec<TomlComponentEntry>,
}

#[derive(Debug, Deserialize)]
struct TomlComponentEntry {
    id: String,
    wasm: String,
    #[serde(default)]
    component_name: Option<String>,
    #[serde(default)]
    multicall_argv0: Option<String>,
    #[serde(default)]
    commands: Vec<String>,
    #[serde(default)]
    aliases: Vec<String>,
    #[serde(default)]
    capabilities: Option<ManifestCapabilities>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct JsonToolboxManifest {
    #[serde(default = "default_schema_version")]
    schema_version: u32,
    #[serde(default)]
    components: Vec<JsonComponentEntry>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct JsonComponentEntry {
    #[serde(default)]
    id: Option<String>,
    #[serde(default)]
    file: Option<String>,
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    wasm: Option<String>,
    #[serde(default)]
    component_name: Option<String>,
    #[serde(default)]
    multicall_argv0: Option<String>,
    #[serde(default)]
    commands: Vec<String>,
    #[serde(default)]
    aliases: Vec<String>,
    #[serde(default)]
    capabilities: Option<ManifestCapabilities>,
}

#[derive(Debug, Default, Deserialize)]
struct ManifestCapabilities {
    #[serde(default)]
    network: bool,
}

fn default_schema_version() -> u32 {
    1
}

/// Reject absolute paths or `..` traversal in manifest-relative `.wasm` paths.
fn is_safe_relative_path(rel: &Path) -> bool {
    if rel.is_absolute() {
        return false;
    }
    rel.components().all(|c| {
        matches!(
            c,
            Component::Normal(_) | Component::CurDir
        )
    })
}

/// Resolve a component's `.wasm` path relative to either `manifest_dir` (npm/archive
/// layout like `wasm/utils.wasm`) or flat inside `wasm_dir` (e.g. `dist/toolbox-wasm/base/utils.wasm`).
fn resolve_component_wasm_path(
    manifest_dir: &Path,
    wasm_dir: &Path,
    raw_wasm: &str,
) -> Option<(String, PathBuf)> {
    let rel = Path::new(raw_wasm);
    if !is_safe_relative_path(rel) {
        return None;
    }
    let file_name = rel.file_name()?.to_str()?.to_string();
    if !file_name.ends_with(".wasm") {
        return None;
    }

    let direct_from_wasm_dir = wasm_dir.join(&file_name);
    let from_manifest_dir = manifest_dir.join(rel);

    // Prefer `wasm_dir/<file>` when it exists so callers overriding `wasm_dir` directly
    // (or flat release directories) always resolve within `wasm_dir`; otherwise use
    // `<manifest_dir>/<wasm>`.
    let resolved = if direct_from_wasm_dir.exists() {
        direct_from_wasm_dir
    } else if from_manifest_dir.exists() {
        from_manifest_dir
    } else {
        // Still return the expected path under `wasm_dir` so metadata discovery works
        // consistently even when some optional components are omitted on disk.
        direct_from_wasm_dir
    };

    Some((file_name, resolved))
}

fn clean_command_list(raw: Vec<String>) -> Vec<String> {
    raw.into_iter()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty() && !s.chars().any(char::is_whitespace))
        .collect()
}

fn normalize_commands_for_component(file: &str, raw: Vec<String>) -> Vec<String> {
    let cleaned = clean_command_list(raw);
    // Legacy `toolbox-manifest.json` used a placeholder string `"coreutils (78 GNU utilities)"`.
    if file == "coreutils.wasm" && cleaned.is_empty() {
        return UUTILS_COREUTILS_COMMANDS
            .iter()
            .map(|s| (*s).to_string())
            .collect();
    }
    cleaned
}

fn infer_default_multicall_argv0(file: &str) -> Option<String> {
    match file {
        "coreutils.wasm" => Some("coreutils".to_string()),
        "diffutils.wasm" => Some("diffutils".to_string()),
        _ => None,
    }
}

fn infer_default_network_capability(file: &str, commands: &[String]) -> bool {
    matches!(file, "curl.wasm" | "wget.wasm" | "xh.wasm" | "git.wasm")
        || commands
            .iter()
            .any(|c| matches!(c.as_str(), "curl" | "wget" | "xh" | "http" | "https" | "git"))
}

fn parse_toml_manifest(
    manifest_path: &Path,
    wasm_dir: &Path,
) -> Option<Vec<DiscoveredToolboxComponent>> {
    let text = std::fs::read_to_string(manifest_path).ok()?;
    let parsed: TomlToolboxManifest = toml::from_str(&text).ok()?;
    if parsed.schema_version != 1 || parsed.components.is_empty() {
        return None;
    }
    let manifest_dir = manifest_path.parent()?;
    let pack_id = if parsed.id.trim().is_empty() {
        "base"
    } else {
        parsed.id.trim()
    };

    let mut out = Vec::with_capacity(parsed.components.len());
    for entry in parsed.components {
        let Some((file, wasm_path)) =
            resolve_component_wasm_path(manifest_dir, wasm_dir, entry.wasm.trim())
        else {
            continue;
        };
        let commands = normalize_commands_for_component(&file, entry.commands);
        if commands.is_empty() {
            continue;
        }
        let aliases = clean_command_list(entry.aliases);
        let id = entry.id.trim().to_string();
        let component_name = entry
            .component_name
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| format!("nanocell-toolbox-{pack_id}-{id}"));
        let multicall_argv0 = entry
            .multicall_argv0
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .or_else(|| infer_default_multicall_argv0(&file));
        let needs_http = entry
            .capabilities
            .map(|c| c.network)
            .unwrap_or_else(|| infer_default_network_capability(&file, &commands));

        out.push(DiscoveredToolboxComponent {
            id,
            file,
            wasm_path,
            component_name,
            multicall_argv0,
            commands,
            aliases,
            needs_http,
        });
    }

    if out.is_empty() { None } else { Some(out) }
}

fn parse_json_manifest(
    manifest_path: &Path,
    wasm_dir: &Path,
) -> Option<Vec<DiscoveredToolboxComponent>> {
    let text = std::fs::read_to_string(manifest_path).ok()?;
    let parsed: JsonToolboxManifest = serde_json::from_str(&text).ok()?;
    if parsed.schema_version != 1 || parsed.components.is_empty() {
        return None;
    }
    let manifest_dir = manifest_path.parent()?;

    let mut out = Vec::with_capacity(parsed.components.len());
    for entry in parsed.components {
        let raw_wasm = entry
            .wasm
            .as_deref()
            .or(entry.file.as_deref())
            .or(entry.name.as_deref())?
            .trim();
        let Some((file, wasm_path)) =
            resolve_component_wasm_path(manifest_dir, wasm_dir, raw_wasm)
        else {
            continue;
        };
        let commands = normalize_commands_for_component(&file, entry.commands);
        if commands.is_empty() {
            continue;
        }
        let aliases = clean_command_list(entry.aliases);
        let stem = file.trim_end_matches(".wasm");
        let id = entry
            .id
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| stem.to_string());
        let component_name = entry
            .component_name
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| format!("nanocell-{stem}"));
        let multicall_argv0 = entry
            .multicall_argv0
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .or_else(|| infer_default_multicall_argv0(&file));
        let needs_http = entry
            .capabilities
            .map(|c| c.network)
            .unwrap_or_else(|| infer_default_network_capability(&file, &commands));

        out.push(DiscoveredToolboxComponent {
            id,
            file,
            wasm_path,
            component_name,
            multicall_argv0,
            commands,
            aliases,
            needs_http,
        });
    }

    if out.is_empty() { None } else { Some(out) }
}

/// Locate and parse the base toolbox manifest associated with `wasm_dir`.
///
/// Checks `nanocell-toolbox.toml` before `toolbox-manifest.json`, searching first inside
/// `wasm_dir` itself and then in `wasm_dir`'s parent directory (matching the standard
/// `@nanocell/toolbox` npm package layout where `WASM_DIR` is `packages/toolbox/wasm`).
pub fn discover_toolbox_manifest(wasm_dir: &Path) -> Option<Vec<DiscoveredToolboxComponent>> {
    let mut candidates: Vec<(PathBuf, bool)> = Vec::with_capacity(4);
    candidates.push((wasm_dir.join("nanocell-toolbox.toml"), true));
    if let Some(parent) = wasm_dir.parent() {
        candidates.push((parent.join("nanocell-toolbox.toml"), true));
    }
    candidates.push((wasm_dir.join("toolbox-manifest.json"), false));
    if let Some(parent) = wasm_dir.parent() {
        candidates.push((parent.join("toolbox-manifest.json"), false));
    }

    for (path, is_toml) in candidates {
        if !path.is_file() {
            continue;
        }
        let parsed = if is_toml {
            parse_toml_manifest(&path, wasm_dir)
        } else {
            parse_json_manifest(&path, wasm_dir)
        };
        if let Some(components) = parsed {
            return Some(components);
        }
    }
    None
}

/// Return static fallback metadata derived from the built-in component tables.
pub fn static_toolbox_metadata() -> ToolboxMetadata {
    ToolboxMetadata {
        wasm_files: DEFAULT_TOOLBOX_WASM_FILES
            .iter()
            .map(|s| (*s).to_string())
            .collect(),
        coreutils_commands: UUTILS_COREUTILS_COMMANDS
            .iter()
            .map(|s| (*s).to_string())
            .collect(),
        native_builtin_commands: NATIVE_BUILTIN_COMMANDS
            .iter()
            .map(|s| (*s).to_string())
            .collect(),
        wasm_toolbox_commands: WASM_TOOLBOX_COMMANDS
            .iter()
            .map(|s| (*s).to_string())
            .collect(),
        default_commands: default_toolbox_commands(),
    }
}

/// Discover authoritative toolbox metadata for `wasm_dir` by reading its
/// `nanocell-toolbox.toml` / `toolbox-manifest.json` manifest when available,
/// falling back cleanly to [`static_toolbox_metadata`] when no manifest is present.
pub fn discover_toolbox_metadata(wasm_dir: Option<&Path>) -> ToolboxMetadata {
    let Some(dir) = wasm_dir else {
        return static_toolbox_metadata();
    };
    let Some(components) = discover_toolbox_manifest(dir) else {
        return static_toolbox_metadata();
    };

    let mut wasm_files: Vec<String> = Vec::with_capacity(components.len() + 1);
    let mut seen_files: HashSet<String> = HashSet::new();
    if dir.join("brush.wasm").exists() {
        seen_files.insert("brush.wasm".to_string());
        wasm_files.push("brush.wasm".to_string());
    }

    let mut coreutils_commands: Vec<String> = Vec::new();
    let mut wasm_toolbox_commands: Vec<String> = Vec::new();

    for comp in &components {
        if seen_files.insert(comp.file.clone()) {
            wasm_files.push(comp.file.clone());
        }
        if comp.file == "coreutils.wasm" {
            coreutils_commands.extend(comp.commands.iter().cloned());
            coreutils_commands.extend(comp.aliases.iter().cloned());
        } else {
            wasm_toolbox_commands.extend(comp.commands.iter().cloned());
            wasm_toolbox_commands.extend(comp.aliases.iter().cloned());
        }
    }

    if coreutils_commands.is_empty() {
        coreutils_commands = UUTILS_COREUTILS_COMMANDS
            .iter()
            .map(|s| (*s).to_string())
            .collect();
    }
    wasm_toolbox_commands.sort();
    wasm_toolbox_commands.dedup();

    let native_builtin_commands: Vec<String> = NATIVE_BUILTIN_COMMANDS
        .iter()
        .map(|s| (*s).to_string())
        .collect();

    let mut default_commands: Vec<String> = coreutils_commands
        .iter()
        .chain(native_builtin_commands.iter())
        .chain(wasm_toolbox_commands.iter())
        .cloned()
        .collect();
    default_commands.sort();
    default_commands.dedup();

    ToolboxMetadata {
        wasm_files,
        coreutils_commands,
        native_builtin_commands,
        wasm_toolbox_commands,
        default_commands,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn discovers_toml_manifest_from_parent_package_layout() {
        let tmp = tempfile::tempdir().unwrap();
        let wasm_dir = tmp.path().join("wasm");
        std::fs::create_dir_all(&wasm_dir).unwrap();
        std::fs::write(wasm_dir.join("utils.wasm"), b"\0asm\x0d\0\x01\0").unwrap();
        std::fs::write(wasm_dir.join("curl.wasm"), b"\0asm\x0d\0\x01\0").unwrap();
        std::fs::write(
            tmp.path().join("nanocell-toolbox.toml"),
            r#"
schema_version = 1
id = "base"
name = "@nanocell/toolbox"
version = "0.3.1"
abi = "wasip3"

[[components]]
id = "utils"
wasm = "wasm/utils.wasm"
component_name = "nanocell-utils"
commands = ["strings", "envsubst", "uuidgen", "ulid"]
aliases = ["uuid"]
capabilities = { network = false }

[[components]]
id = "curl"
wasm = "wasm/curl.wasm"
component_name = "nanocell-curl"
commands = ["curl", "wget", "xh", "http", "https"]
capabilities = { network = true }
"#,
        )
        .unwrap();

        let discovered = discover_toolbox_manifest(&wasm_dir).expect("should find parent toml");
        assert_eq!(discovered.len(), 2);
        assert_eq!(discovered[0].file, "utils.wasm");
        assert_eq!(discovered[0].wasm_path, wasm_dir.join("utils.wasm"));
        assert_eq!(discovered[0].aliases, vec!["uuid"]);
        assert!(!discovered[0].needs_http);
        assert_eq!(discovered[1].file, "curl.wasm");
        assert!(discovered[1].needs_http);

        let meta = discover_toolbox_metadata(Some(&wasm_dir));
        assert_eq!(meta.wasm_files, vec!["utils.wasm", "curl.wasm"]);
        assert!(meta.wasm_toolbox_commands.contains(&"envsubst".to_string()));
        assert!(meta.wasm_toolbox_commands.contains(&"uuid".to_string()));
        assert!(meta.wasm_toolbox_commands.contains(&"wget".to_string()));
        assert!(meta.default_commands.contains(&"ulid".to_string()));
    }

    #[test]
    fn discovers_flat_release_dir_with_toml_or_json_manifest() {
        let tmp = tempfile::tempdir().unwrap();
        std::fs::write(tmp.path().join("xml.wasm"), b"\0asm\x0d\0\x01\0").unwrap();
        std::fs::write(
            tmp.path().join("toolbox-manifest.json"),
            r#"{
  "schemaVersion": 1,
  "package": "nanocell-toolbox",
  "components": [
    {
      "id": "xml",
      "file": "wasm/xml.wasm",
      "name": "xml.wasm",
      "componentName": "nanocell-xml",
      "commands": ["xmllint", "xmlstarlet", "htmlq", "html2md"],
      "aliases": [],
      "capabilities": { "network": false }
    }
  ]
}"#,
        )
        .unwrap();

        let discovered = discover_toolbox_manifest(tmp.path()).expect("should parse json");
        assert_eq!(discovered.len(), 1);
        assert_eq!(discovered[0].file, "xml.wasm");
        assert_eq!(discovered[0].wasm_path, tmp.path().join("xml.wasm"));
        assert_eq!(
            discovered[0].commands,
            vec!["xmllint", "xmlstarlet", "htmlq", "html2md"]
        );
    }

    #[test]
    fn rejects_path_traversal_entries_and_falls_back_when_no_manifest() {
        let tmp = tempfile::tempdir().unwrap();
        assert!(discover_toolbox_manifest(tmp.path()).is_none());
        let fallback = discover_toolbox_metadata(Some(tmp.path()));
        assert_eq!(fallback, static_toolbox_metadata());

        std::fs::write(
            tmp.path().join("nanocell-toolbox.toml"),
            r#"
schema_version = 1
id = "bad"
[[components]]
id = "escape"
wasm = "../../etc/evil.wasm"
commands = ["evil"]
"#,
        )
        .unwrap();
        assert!(discover_toolbox_manifest(tmp.path()).is_none());
    }
}
