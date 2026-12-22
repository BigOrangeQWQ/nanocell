//! Virtual `/usr/bin` CLI catalog builder and mounter shared by Rust `NanocellSession`,
//! C-ABI FFI, and Node.js N-API bindings.

use std::collections::{BTreeMap, BTreeSet};

use nanocell_vfs::{MountVfs, VfsResult};

use crate::shell_bridge::{PYTHON_BRIDGE_COMMANDS, QUICKJS_BRIDGE_COMMANDS};

const OS_COMMON_COMMANDS: &[&str] = &[
    "ash", "bunzip2", "bzcat", "bzip2", "chgrp", "chown", "dmesg", "free", "hostname", "id", "ip",
    "kill", "mount", "patch", "ping", "ps", "top", "umount", "unxz", "uptime", "vi", "watch",
    "wget", "whoami", "xz", "xzcat",
];

const OS_DEBIAN_EXTRA: &[&str] = &[
    "apt", "apt-cache", "apt-get", "curl", "dash", "dpkg", "git", "gpg", "lsblk", "lscpu", "su",
];

const OS_ALPINE_EXTRA: &[&str] = &["apk", "busybox", "curl", "git", "ifconfig"];

const OS_BUSYBOX_EXTRA: &[&str] = &["busybox", "ifconfig"];

/// Return the known OS Sandbox Linux distro CLI commands advertised lazily in `/usr/bin`.
pub fn os_distro_commands(distro: &str) -> Vec<&'static str> {
    let normalized = distro.trim().to_ascii_lowercase();
    let extra: &[&str] = match normalized.as_str() {
        "alpine" => OS_ALPINE_EXTRA,
        "busybox" => OS_BUSYBOX_EXTRA,
        _ => OS_DEBIAN_EXTRA,
    };
    let mut cmds: Vec<&'static str> = OS_COMMON_COMMANDS
        .iter()
        .chain(extra.iter())
        .copied()
        .collect();
    cmds.sort_unstable();
    cmds.dedup();
    cmds
}

fn is_embedded_interpreter(cmd: &str) -> bool {
    QUICKJS_BRIDGE_COMMANDS.contains(&cmd) || PYTHON_BRIDGE_COMMANDS.contains(&cmd)
}

#[derive(Debug, Clone)]
pub struct VirtualBinConfig {
    /// Commands registered on the Core Sandbox `EngineRegistry` (coreutils, builtins, WASI toolbox).
    pub engine_commands: Vec<String>,
    /// Host-registered CLI commands (`HostCommandBus` / external CLI handler).
    pub host_commands: Vec<String>,
    /// User-registered CLI tools that override interpreter masking when `register_shell_interpreters == false`.
    pub user_registered_tools: Vec<String>,
    /// Whether embedded interpreters (`node`/`qjs`/`js`/`ts`/`tsx`/`python`/`python3`) are active in Bash.
    pub register_shell_interpreters: bool,
    /// Whether embedded Python (`python`/`python3`) is enabled on the runtime.
    pub enable_python: bool,
    /// Whether embedded JS/TS (`node`/`qjs`/`js`/`ts`/`tsx`) is enabled on the runtime.
    pub enable_js: bool,
    /// Whether the optional OS Sandbox layer is enabled.
    pub os_available: bool,
    /// OS Sandbox distro key (`"debian"`, `"alpine"`, `"busybox"`). Defaults to `"debian"`.
    pub os_distro: Option<String>,
}

impl Default for VirtualBinConfig {
    fn default() -> Self {
        Self {
            engine_commands: Vec::new(),
            host_commands: Vec::new(),
            user_registered_tools: Vec::new(),
            register_shell_interpreters: true,
            enable_python: true,
            enable_js: true,
            os_available: false,
            os_distro: None,
        }
    }
}

/// Build the sorted map of `command -> sorted runtimes` (`"core"`, `"os"`) for `/usr/bin` discovery.
pub fn build_virtual_bin_catalog(cfg: &VirtualBinConfig) -> BTreeMap<String, Vec<&'static str>> {
    let mut map: BTreeMap<String, BTreeSet<&'static str>> = BTreeMap::new();
    let mut add = |name: &str, runtime: &'static str| {
        if name.is_empty() || name.contains('/') || name.starts_with("host.") {
            return;
        }
        map.entry(name.to_string()).or_default().insert(runtime);
    };

    for cmd in &cfg.host_commands {
        add(cmd, "core");
        if !is_embedded_interpreter(cmd) && cfg.os_available {
            add(cmd, "os");
        }
    }

    if cfg.register_shell_interpreters {
        if cfg.enable_js {
            for cmd in QUICKJS_BRIDGE_COMMANDS {
                add(cmd, "core");
            }
        }
        if cfg.enable_python {
            for cmd in PYTHON_BRIDGE_COMMANDS {
                add(cmd, "core");
            }
        }
    }

    let user_tools: BTreeSet<&str> = cfg.user_registered_tools.iter().map(String::as_str).collect();
    for cmd in &cfg.engine_commands {
        let is_py = PYTHON_BRIDGE_COMMANDS.contains(&cmd.as_str());
        let is_js = QUICKJS_BRIDGE_COMMANDS.contains(&cmd.as_str());
        let interpreter_disabled =
            (is_py && (!cfg.register_shell_interpreters || !cfg.enable_python))
                || (is_js && (!cfg.register_shell_interpreters || !cfg.enable_js));
        if interpreter_disabled && !user_tools.contains(cmd.as_str()) {
            continue;
        }
        add(cmd, "core");
    }

    if cfg.os_available {
        let distro = cfg
            .os_distro
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("debian");
        for cmd in os_distro_commands(distro) {
            add(cmd, "os");
        }
    }

    map.into_iter()
        .map(|(k, v)| (k, v.into_iter().collect()))
        .collect()
}

/// Render the executable stub file contents for `/usr/bin/<cmd>`.
pub fn build_virtual_bin_files(cfg: &VirtualBinConfig) -> BTreeMap<String, String> {
    build_virtual_bin_catalog(cfg)
        .into_iter()
        .map(|(name, runtimes)| {
            let content = format!(
                "#!/usr/bin/env nanocell\n# command: {name}\n# runtime: {}\n",
                runtimes.join(", ")
            );
            (name, content)
        })
        .collect()
}

/// Build and mount (or atomically replace) the read-only virtual `/usr/bin` directory (`0o755`).
/// Returns the sorted list of mounted CLI command names.
pub fn mount_virtual_bin(mount: &mut MountVfs, cfg: &VirtualBinConfig) -> VfsResult<Vec<String>> {
    let files = build_virtual_bin_files(cfg);
    let commands: Vec<String> = files.keys().cloned().collect();
    mount.mount_virtual_files("/usr/bin", files, 0o755)?;
    Ok(commands)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_catalog_with_core_and_os_and_respects_interpreter_masking() {
        let cfg = VirtualBinConfig {
            engine_commands: vec![
                "cat".into(),
                "python3".into(),
                "node".into(),
                "rg".into(),
            ],
            host_commands: vec!["nanocell-mount".into()],
            user_registered_tools: vec!["node".into()],
            register_shell_interpreters: false,
            enable_python: true,
            enable_js: true,
            os_available: true,
            os_distro: Some("alpine".into()),
        };
        let catalog = build_virtual_bin_catalog(&cfg);
        assert!(catalog.contains_key("cat"));
        assert!(catalog.contains_key("apk"));
        assert!(!catalog.contains_key("python3"));
        assert!(catalog.contains_key("node"));
        assert_eq!(catalog.get("cat").unwrap(), &vec!["core"]);
        assert_eq!(catalog.get("apk").unwrap(), &vec!["os"]);
        assert_eq!(catalog.get("nanocell-mount").unwrap(), &vec!["core", "os"]);

        let files = build_virtual_bin_files(&cfg);
        assert!(files["cat"].contains("# runtime: core\n"));
        assert!(files["apk"].contains("# runtime: os\n"));
        assert!(files["nanocell-mount"].contains("# runtime: core, os\n"));
    }

    #[test]
    fn respects_disabled_python_or_js_and_case_insensitive_distro() {
        let cfg = VirtualBinConfig {
            engine_commands: vec!["cat".into(), "python3".into(), "node".into(), "ts".into()],
            host_commands: Vec::new(),
            user_registered_tools: Vec::new(),
            register_shell_interpreters: true,
            enable_python: false,
            enable_js: true,
            os_available: true,
            os_distro: Some(" Alpine ".into()),
        };
        let catalog = build_virtual_bin_catalog(&cfg);
        assert!(!catalog.contains_key("python3"));
        assert!(!catalog.contains_key("python"));
        assert!(catalog.contains_key("node"));
        assert!(catalog.contains_key("ts"));
        assert!(catalog.contains_key("apk"));

        let js_off = VirtualBinConfig {
            enable_python: true,
            enable_js: false,
            ..cfg
        };
        let js_off_catalog = build_virtual_bin_catalog(&js_off);
        assert!(js_off_catalog.contains_key("python3"));
        assert!(!js_off_catalog.contains_key("node"));
        assert!(!js_off_catalog.contains_key("ts"));
    }
}
