//! Cross-platform host storage path resolution aligned with Nanocell's unified XDG/Windows layout.

use std::path::{Component, Path, PathBuf};

use sha2::{Digest, Sha256};

/// Expand leading `~`, `~/` (and `~\` on Windows) using `HOME` on Unix and `USERPROFILE` on Windows.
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
    let rest = if raw == "~" {
        Some("")
    } else if is_unix {
        raw.strip_prefix("~/")
    } else {
        raw.strip_prefix("~/").or_else(|| raw.strip_prefix("~\\"))
    };
    if let Some(sub) = rest {
        let home_key = if is_unix { "HOME" } else { "USERPROFILE" };
        if let Some(home) = get_env(home_key) {
            let home_trimmed = home.trim();
            if !home_trimmed.is_empty() {
                let base = PathBuf::from(home_trimmed);
                let trimmed = if is_unix {
                    sub.trim_start_matches('/')
                } else {
                    sub.trim_start_matches(['/', '\\'])
                };
                if trimmed.is_empty() {
                    return base;
                }
                let has_windows_drive_prefix = !is_unix
                    && trimmed.len() >= 2
                    && trimmed.as_bytes()[0].is_ascii_alphabetic()
                    && trimmed.as_bytes()[1] == b':';
                if !has_windows_drive_prefix
                    && matches!(
                        Path::new(trimmed).components().next(),
                        None | Some(Component::Normal(_))
                    )
                {
                    return base.join(trimmed);
                }
            }
        }
    }
    PathBuf::from(raw)
}

fn temp_nanocell_root(is_unix: bool) -> PathBuf {
    if is_unix {
        #[cfg(unix)]
        {
            // SAFETY: `libc::geteuid` is an infallible POSIX syscall with no preconditions.
            let uid = unsafe { libc::geteuid() };
            return std::env::temp_dir().join(format!("nanocell-{uid}"));
        }
    }
    std::env::temp_dir().join("nanocell")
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
    temp_nanocell_root(is_unix).join("cache")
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
    temp_nanocell_root(is_unix).join("data")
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
    let raw_trimmed = distro.trim();
    let safe_distro: String = raw_trimmed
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
    } else if safe_distro.len() > 64 {
        let digest = Sha256::digest(raw_trimmed.as_bytes());
        format!(
            "{}_{:02x}{:02x}{:02x}{:02x}",
            &safe_distro[..55],
            digest[0],
            digest[1],
            digest[2],
            digest[3]
        )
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

        // Unix must not strip `~\`, and long custom distro names stay bounded in length.
        assert_eq!(
            expand_tilde_with(r"~\literal", |_| Some("/home/alice".to_string()), true),
            PathBuf::from(r"~\literal")
        );
        let long_distro = format!("/very/long/path/{}/custom.erofs", "a".repeat(200));
        let disk = resolve_os_data_disk_path(&long_distro, Some(Path::new("/tmp/data")));
        let fname = disk.file_name().unwrap().to_string_lossy();
        assert!(fname.len() < 96, "filename too long: {fname}");
    }

    #[test]
    fn expand_tilde_strips_repeated_separators_and_rejects_drive_prefix() {
        let unix_home = |k: &str| (k == "HOME").then(|| "/home/alice".to_string());
        assert_eq!(
            expand_tilde_with("~//cache", unix_home, true),
            PathBuf::from("/home/alice/cache")
        );
        assert_eq!(
            expand_tilde_with("~///a/b", unix_home, true),
            PathBuf::from("/home/alice/a/b")
        );
        assert_eq!(
            expand_tilde_with("~///", unix_home, true),
            PathBuf::from("/home/alice")
        );

        let win_home = |k: &str| (k == "USERPROFILE").then(|| r"C:\Users\dev".to_string());
        assert_eq!(
            expand_tilde_with("~//cache", win_home, false),
            PathBuf::from(r"C:\Users\dev").join("cache")
        );
        assert_eq!(
            expand_tilde_with(r"~\\\a\b", win_home, false),
            PathBuf::from(r"C:\Users\dev").join(r"a\b")
        );
        assert_eq!(
            expand_tilde_with(r"~/C:\Windows", win_home, false),
            PathBuf::from(r"~/C:\Windows")
        );
        assert_eq!(
            expand_tilde_with(r"~\D:foo", win_home, false),
            PathBuf::from(r"~\D:foo")
        );
    }
}
