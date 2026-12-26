//! Virtual `/usr/bin` CLI catalog builder and mounter shared by Rust `NanocellSession`,
//! C-ABI FFI, and Node.js N-API bindings.

use std::collections::{BTreeMap, HashMap, HashSet};

use nanocell_vfs::{MountVfs, VfsResult};

use crate::shell_bridge::{PYTHON_BRIDGE_COMMANDS, QUICKJS_BRIDGE_COMMANDS};

/// Pre-sorted, deduplicated OS Sandbox CLI command lists per distro (zero runtime sort/alloc).
const OS_DEBIAN_COMMANDS: &[&str] = &[
    "apt", "apt-cache", "apt-get", "ash", "bunzip2", "bzcat", "bzip2", "chgrp", "chown", "curl",
    "dash", "dmesg", "dpkg", "free", "git", "gpg", "hostname", "id", "ip", "kill", "lsblk",
    "lscpu", "mount", "patch", "ping", "ps", "su", "top", "umount", "unxz", "uptime", "vi",
    "watch", "wget", "whoami", "xz", "xzcat",
];

const OS_ALPINE_COMMANDS: &[&str] = &[
    "apk", "ash", "bunzip2", "busybox", "bzcat", "bzip2", "chgrp", "chown", "curl", "dmesg",
    "free", "git", "hostname", "id", "ifconfig", "ip", "kill", "mount", "patch", "ping", "ps",
    "top", "umount", "unxz", "uptime", "vi", "watch", "wget", "whoami", "xz", "xzcat",
];

const OS_BUSYBOX_COMMANDS: &[&str] = &[
    "ash", "bunzip2", "busybox", "bzcat", "bzip2", "chgrp", "chown", "dmesg", "free", "hostname",
    "id", "ifconfig", "ip", "kill", "mount", "patch", "ping", "ps", "top", "umount", "unxz",
    "uptime", "vi", "watch", "wget", "whoami", "xz", "xzcat",
];

const RT_CORE: u8 = 1 << 0;
const RT_OS: u8 = 1 << 1;

#[inline]
fn os_distro_commands_slice(distro: &str) -> &'static [&'static str] {
    let trimmed = distro.trim();
    if trimmed.eq_ignore_ascii_case("alpine") {
        OS_ALPINE_COMMANDS
    } else if trimmed.eq_ignore_ascii_case("busybox") {
        OS_BUSYBOX_COMMANDS
    } else {
        OS_DEBIAN_COMMANDS
    }
}

/// Return the known OS Sandbox Linux distro CLI commands advertised lazily in `/usr/bin`.
pub fn os_distro_commands(distro: &str) -> Vec<&'static str> {
    os_distro_commands_slice(distro).to_vec()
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

/// Internal compact representation mapping borrowed `command -> runtime bitmask` (`RT_CORE | RT_OS`),
/// avoiding intermediate `String` keys, `BTreeSet`s, and double `BTreeMap` construction.
fn build_virtual_bin_masks<'a>(cfg: &'a VirtualBinConfig) -> HashMap<&'a str, u8> {
    let est = cfg.engine_commands.len()
        + cfg.host_commands.len()
        + if cfg.os_available { 40 } else { 8 };
    let mut map: HashMap<&'a str, u8> = HashMap::with_capacity(est);
    let mut add = |name: &'a str, runtime_bit: u8| {
        if name.is_empty() || name.contains('/') || name.starts_with("host.") {
            return;
        }
        *map.entry(name).or_insert(0) |= runtime_bit;
    };

    for cmd in &cfg.host_commands {
        let mut bits = RT_CORE;
        if cfg.os_available && !is_embedded_interpreter(cmd) {
            bits |= RT_OS;
        }
        add(cmd.as_str(), bits);
    }

    let py_enabled = cfg.register_shell_interpreters && cfg.enable_python;
    let js_enabled = cfg.register_shell_interpreters && cfg.enable_js;

    if js_enabled {
        for &cmd in QUICKJS_BRIDGE_COMMANDS {
            add(cmd, RT_CORE);
        }
    }
    if py_enabled {
        for &cmd in PYTHON_BRIDGE_COMMANDS {
            add(cmd, RT_CORE);
        }
    }

    let need_mask_check = !py_enabled || !js_enabled;
    let user_tools: Option<HashSet<&str>> = if need_mask_check && !cfg.user_registered_tools.is_empty()
    {
        Some(cfg.user_registered_tools.iter().map(String::as_str).collect())
    } else {
        None
    };

    for cmd in &cfg.engine_commands {
        let s = cmd.as_str();
        if need_mask_check {
            let interpreter_disabled = (!py_enabled && PYTHON_BRIDGE_COMMANDS.contains(&s))
                || (!js_enabled && QUICKJS_BRIDGE_COMMANDS.contains(&s));
            if interpreter_disabled
                && !user_tools.as_ref().is_some_and(|set| set.contains(s))
            {
                continue;
            }
        }
        add(s, RT_CORE);
    }

    if cfg.os_available {
        let distro = cfg
            .os_distro
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("debian");
        for &cmd in os_distro_commands_slice(distro) {
            add(cmd, RT_OS);
        }
    }

    map
}

/// Build the sorted map of `command -> sorted runtimes` (`"core"`, `"os"`) for `/usr/bin` discovery.
pub fn build_virtual_bin_catalog(cfg: &VirtualBinConfig) -> BTreeMap<String, Vec<&'static str>> {
    build_virtual_bin_masks(cfg)
        .into_iter()
        .map(|(k, mask)| {
            let runtimes = match mask {
                RT_CORE => vec!["core"],
                RT_OS => vec!["os"],
                _ => vec!["core", "os"],
            };
            (k.to_string(), runtimes)
        })
        .collect()
}

/// Render the executable stub file contents for `/usr/bin/<cmd>`.
pub fn build_virtual_bin_files(cfg: &VirtualBinConfig) -> BTreeMap<String, String> {
    build_virtual_bin_masks(cfg)
        .into_iter()
        .map(|(name, mask)| {
            let runtime_str = match mask {
                RT_CORE => "core",
                RT_OS => "os",
                _ => "core, os",
            };
            const PREFIX: &str = "#!/usr/bin/env nanocell\n# command: ";
            const MID: &str = "\n# runtime: ";
            let mut content =
                String::with_capacity(PREFIX.len() + name.len() + MID.len() + runtime_str.len() + 1);
            content.push_str(PREFIX);
            content.push_str(name);
            content.push_str(MID);
            content.push_str(runtime_str);
            content.push('\n');
            (name.to_string(), content)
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

    #[test]
    fn static_os_distro_command_lists_are_sorted_and_deduplicated() {
        for distro in ["debian", "alpine", "busybox", "unknown"] {
            let cmds = os_distro_commands(distro);
            let mut expected = cmds.clone();
            expected.sort_unstable();
            expected.dedup();
            assert_eq!(cmds, expected, "distro '{distro}' command list must be sorted and unique");
        }
    }
}
