//! Cross-platform host storage path resolution aligned with Nanocell's unified XDG/Windows layout.

use std::path::{Path, PathBuf};

/// Expand leading `~`, `~/`, or `~\` using `HOME` on Unix and `USERPROFILE` on Windows.
pub fn expand_tilde(path: &Path) -> PathBuf {
    let Some(raw) = path.to_str() else {
        return path.to_path_buf();
    };
    expand_tilde_with(raw, |k| std::env::var(k).ok(), cfg!(unix))
}

fn expand_tilde_with<F>(raw: &str, get_env: F, is_unix: bool) -> PathBuf
where
    F: Fn(&str) -> Option<String>,
{
    let trimmed = raw.trim();
    let rest = if trimmed == "~" {
        Some("")
    } else {
        trimmed
            .strip_prefix("~/")
            .or_else(|| trimmed.strip_prefix("~\\"))
    };
    if let Some(sub) = rest {
        let home_key = if is_unix { "HOME" } else { "USERPROFILE" };
        if let Some(home) = get_env(home_key) {
            let home_trimmed = home.trim();
            if !home_trimmed.is_empty() {
                let base = PathBuf::from(home_trimmed);
                return if sub.is_empty() { base } else { base.join(sub) };
            }
        }
    }
    PathBuf::from(trimmed)
}

fn non_empty_path(path: Option<&Path>) -> Option<PathBuf> {
    let p = path?;
    let trimmed = p.to_string_lossy();
    if trimmed.trim().is_empty() {
        return None;
    }
    Some(expand_tilde(p))
}

/// Resolve the default host cache directory for Nanocell (`NANOCELL_CACHE_DIR` >
/// `XDG_CACHE_HOME/nanocell` > `%LOCALAPPDATA%\nanocell\cache` on Windows > `~/.cache/nanocell`).
pub fn resolve_cache_dir(explicit: Option<&Path>) -> PathBuf {
    if let Some(dir) = non_empty_path(explicit) {
        return dir;
    }
    resolve_cache_dir_with(|k| std::env::var(k).ok(), cfg!(unix))
}

fn resolve_cache_dir_with<F>(get_env: F, is_unix: bool) -> PathBuf
where
    F: Fn(&str) -> Option<String>,
{
    if let Some(v) = get_env("NANOCELL_CACHE_DIR") {
        let t = v.trim();
        if !t.is_empty() {
            return expand_tilde_with(t, &get_env, is_unix);
        }
    }
    if let Some(v) = get_env("XDG_CACHE_HOME") {
        let t = v.trim();
        if !t.is_empty() {
            return expand_tilde_with(t, &get_env, is_unix).join("nanocell");
        }
    }
    if is_unix {
        if let Some(h) = get_env("HOME") {
            let t = h.trim();
            if !t.is_empty() {
                return PathBuf::from(t).join(".cache").join("nanocell");
            }
        }
    } else {
        if let Some(lad) = get_env("LOCALAPPDATA") {
            let t = lad.trim();
            if !t.is_empty() {
                return PathBuf::from(t).join("nanocell").join("cache");
            }
        }
        if let Some(up) = get_env("USERPROFILE") {
            let t = up.trim();
            if !t.is_empty() {
                return PathBuf::from(t).join(".cache").join("nanocell");
            }
        }
    }
    std::env::temp_dir().join("nanocell").join("cache")
}

/// Resolve the default durable host data directory for Nanocell (`NANOCELL_DATA_DIR` >
/// `NANOCELL_HOME` > `XDG_DATA_HOME/nanocell` > `%LOCALAPPDATA%\nanocell\data` on Windows >
/// `~/.local/share/nanocell`).
pub fn resolve_data_dir(explicit: Option<&Path>) -> PathBuf {
    if let Some(dir) = non_empty_path(explicit) {
        return dir;
    }
    resolve_data_dir_with(|k| std::env::var(k).ok(), cfg!(unix))
}

fn resolve_data_dir_with<F>(get_env: F, is_unix: bool) -> PathBuf
where
    F: Fn(&str) -> Option<String>,
{
    for key in ["NANOCELL_DATA_DIR", "NANOCELL_HOME"] {
        if let Some(v) = get_env(key) {
            let t = v.trim();
            if !t.is_empty() {
                return expand_tilde_with(t, &get_env, is_unix);
            }
        }
    }
    if let Some(v) = get_env("XDG_DATA_HOME") {
        let t = v.trim();
        if !t.is_empty() {
            return expand_tilde_with(t, &get_env, is_unix).join("nanocell");
        }
    }
    if is_unix {
        if let Some(h) = get_env("HOME") {
            let t = h.trim();
            if !t.is_empty() {
                return PathBuf::from(t)
                    .join(".local")
                    .join("share")
                    .join("nanocell");
            }
        }
    } else {
        if let Some(lad) = get_env("LOCALAPPDATA") {
            let t = lad.trim();
            if !t.is_empty() {
                return PathBuf::from(t).join("nanocell").join("data");
            }
        }
        if let Some(up) = get_env("USERPROFILE") {
            let t = up.trim();
            if !t.is_empty() {
                return PathBuf::from(t)
                    .join(".local")
                    .join("share")
                    .join("nanocell");
            }
        }
    }
    std::env::temp_dir().join("nanocell").join("data")
}

/// Resolve the OS Sandbox image cache directory (`<cacheDir>/os-images`).
pub fn resolve_os_image_cache_dir(
    explicit_distro_cache: Option<&Path>,
    explicit_cache_dir: Option<&Path>,
) -> PathBuf {
    if let Some(dir) = non_empty_path(explicit_distro_cache) {
        return dir;
    }
    resolve_cache_dir(explicit_cache_dir).join("os-images")
}

/// Resolve the durable persistent overlay disk path (`<dataDir>/os/<distro>-data.img`).
pub fn resolve_os_data_disk_path(distro: &str, explicit_data_dir: Option<&Path>) -> PathBuf {
    let safe_distro: String = distro
        .trim()
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c.to_ascii_lowercase()
            } else {
                '_'
            }
        })
        .collect();
    let name = if safe_distro.is_empty() {
        "debian".to_string()
    } else {
        safe_distro
    };
    resolve_data_dir(explicit_data_dir)
        .join("os")
        .join(format!("{name}-data.img"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    #[test]
    fn resolves_windows_and_unix_storage_precedence() {
        let mut env_win = HashMap::new();
        env_win.insert("LOCALAPPDATA", r"C:\Users\dev\AppData\Local");
        env_win.insert("USERPROFILE", r"C:\Users\dev");
        assert_eq!(
            resolve_cache_dir_with(|k| env_win.get(k).map(|s| (*s).to_string()), false),
            PathBuf::from(r"C:\Users\dev\AppData\Local")
                .join("nanocell")
                .join("cache")
        );
        assert_eq!(
            resolve_data_dir_with(|k| env_win.get(k).map(|s| (*s).to_string()), false),
            PathBuf::from(r"C:\Users\dev\AppData\Local")
                .join("nanocell")
                .join("data")
        );

        env_win.insert("NANOCELL_CACHE_DIR", r"~\custom-cache");
        assert_eq!(
            resolve_cache_dir_with(|k| env_win.get(k).map(|s| (*s).to_string()), false),
            PathBuf::from(r"C:\Users\dev").join("custom-cache")
        );

        let mut env_unix = HashMap::new();
        env_unix.insert("HOME", "/home/alice");
        env_unix.insert("XDG_CACHE_HOME", "/var/cache/alice");
        assert_eq!(
            resolve_cache_dir_with(|k| env_unix.get(k).map(|s| (*s).to_string()), true),
            PathBuf::from("/var/cache/alice").join("nanocell")
        );
    }
}
