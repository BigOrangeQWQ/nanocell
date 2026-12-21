//! Virtual `/usr/bin` CLI catalog builder and mounter shared by Rust `NanocellSession`,
//! C-ABI FFI, and Node.js N-API bindings.

use std::collections::{BTreeMap, BTreeSet};

use nanocell_vfs::{MountVfs, VfsResult};

use crate::shell_bridge::{L1_PYTHON_COMMANDS, L1_QUICKJS_COMMANDS};

const L3_COMMON_COMMANDS: &[&str] = &[
    "ash", "bunzip2", "bzcat", "bzip2", "chgrp", "chown", "dmesg", "free", "hostname", "id", "ip",
    "kill", "mount", "patch", "ping", "ps", "top", "umount", "unxz", "uptime", "vi", "watch",
    "wget", "whoami", "xz", "xzcat",
];

const L3_DEBIAN_EXTRA: &[&str] = &[
    "apt", "apt-cache", "apt-get", "curl", "dash", "dpkg", "git", "gpg", "lsblk", "lscpu", "su",
];

const L3_ALPINE_EXTRA: &[&str] = &["apk", "busybox", "curl", "git", "ifconfig"];

const L3_BUSYBOX_EXTRA: &[&str] = &["busybox", "ifconfig"];

/// Return the known L3 Linux distro CLI commands advertised lazily in `/usr/bin`.
pub fn l3_distro_commands(distro: &str) -> Vec<&'static str> {
    let extra: &[&str] = match distro {
        "alpine" => L3_ALPINE_EXTRA,
        "busybox" => L3_BUSYBOX_EXTRA,
        _ => L3_DEBIAN_EXTRA,
    };
    let mut cmds: Vec<&'static str> = L3_COMMON_COMMANDS
        .iter()
        .chain(extra.iter())
        .copied()
        .collect();
    cmds.sort_unstable();
    cmds.dedup();
    cmds
}

fn is_l1_interpreter(cmd: &str) -> bool {
    L1_QUICKJS_COMMANDS.contains(&cmd) || L1_PYTHON_COMMANDS.contains(&cmd)
}

#[derive(Debug, Clone)]
pub struct VirtualBinConfig {
    /// Commands registered on the L2 `EngineRegistry` (coreutils, builtins, RIIR + dynamic Wasm).
    pub l2_commands: Vec<String>,
    /// Host-registered CLI commands (`HostCommandBus` / external CLI handler).
    pub host_commands: Vec<String>,
    /// User-registered CLI tools that override interpreter masking when `register_shell_interpreters == false`.
    pub user_registered_tools: Vec<String>,
    /// Whether L1 interpreters (`node`/`qjs`/`js`/`ts`/`tsx`/`python`/`python3`) are active in L2 Bash.
    pub register_shell_interpreters: bool,
    /// Whether optional L3 Linux fallback is enabled.
    pub l3_available: bool,
    /// L3 distro key (`"debian"`, `"alpine"`, `"busybox"`). Defaults to `"debian"`.
    pub l3_distro: Option<String>,
}

impl Default for VirtualBinConfig {
    fn default() -> Self {
        Self {
            l2_commands: Vec::new(),
            host_commands: Vec::new(),
            user_registered_tools: Vec::new(),
            register_shell_interpreters: true,
            l3_available: false,
            l3_distro: None,
        }
    }
}

/// Build the sorted map of `command -> sorted tiers` for `/usr/bin` discovery.
pub fn build_virtual_bin_catalog(cfg: &VirtualBinConfig) -> BTreeMap<String, Vec<&'static str>> {
    let mut map: BTreeMap<String, BTreeSet<&'static str>> = BTreeMap::new();
    let mut add = |name: &str, tier: &'static str| {
        if name.is_empty() || name.contains('/') || name.starts_with("host.") {
            return;
        }
        map.entry(name.to_string()).or_default().insert(tier);
    };

    for cmd in &cfg.host_commands {
        if is_l1_interpreter(cmd) {
            add(cmd, "l1");
        } else {
            add(cmd, "l2");
            if cfg.l3_available {
                add(cmd, "l3");
            }
        }
    }

    if cfg.register_shell_interpreters {
        for cmd in L1_QUICKJS_COMMANDS.iter().chain(L1_PYTHON_COMMANDS.iter()) {
            add(cmd, "l1");
        }
    }

    let user_tools: BTreeSet<&str> = cfg.user_registered_tools.iter().map(String::as_str).collect();
    for cmd in &cfg.l2_commands {
        if !cfg.register_shell_interpreters
            && is_l1_interpreter(cmd)
            && !user_tools.contains(cmd.as_str())
        {
            continue;
        }
        add(cmd, "l2");
    }

    if cfg.l3_available {
        let distro = cfg
            .l3_distro
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("debian");
        for cmd in l3_distro_commands(distro) {
            add(cmd, "l3");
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
        .map(|(name, tiers)| {
            let content = format!(
                "#!/usr/bin/env nanocell\n# command: {name}\n# tier: {}\n",
                tiers.join(", ")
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
    fn builds_catalog_with_l1_l2_l3_and_respects_interpreter_masking() {
        let cfg = VirtualBinConfig {
            l2_commands: vec![
                "cat".into(),
                "python3".into(),
                "node".into(),
                "rg".into(),
            ],
            host_commands: vec!["nanocell-mount".into()],
            user_registered_tools: vec!["node".into()],
            register_shell_interpreters: false,
            l3_available: true,
            l3_distro: Some("alpine".into()),
        };
        let catalog = build_virtual_bin_catalog(&cfg);
        assert!(catalog.contains_key("cat"));
        assert!(catalog.contains_key("apk"));
        assert!(!catalog.contains_key("python3"));
        assert!(catalog.contains_key("node"));
        assert_eq!(catalog.get("nanocell-mount").unwrap(), &vec!["l2", "l3"]);
    }
}
