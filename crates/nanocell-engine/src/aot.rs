use std::borrow::Cow;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use wasmtime::component::Component;
use wasmtime::error::Context;
use wasmtime::{Engine, Result};

#[cfg(unix)]
use std::os::unix::fs::{MetadataExt, PermissionsExt};

pub const ENGINE_CONFIG_TAG: &str = "wasmtime-51.0.1-p3-cow-epoch-size-nogc-v3";

#[derive(Debug, Clone, PartialEq, Eq)]
struct WasmStatFingerprint {
    len: u64,
    mtime_sec: i64,
    mtime_nsec: u32,
    dev: u64,
    ino: u64,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct WasmStatIndexEntry {
    len: u64,
    mtime_sec: i64,
    mtime_nsec: u32,
    dev: u64,
    ino: u64,
    config_tag: String,
    key: String,
}

#[derive(Debug, Clone)]
pub struct AotLoadStats {
    pub name: String,
    pub wasm_bytes: usize,
    pub cwasm_bytes: usize,
    pub cache_hit: bool,
    pub compile_ms: Option<f64>,
    pub load_ms: f64,
}

#[derive(Clone)]
pub struct AotCache {
    dir: Option<PathBuf>,
    config_tag: String,
}

impl AotCache {
    /// Resolve default AOT cache dir:
    ///   1. `$NANOCELL_CACHE_DIR/aot`
    ///   2. `$XDG_CACHE_HOME/nanocell/aot`
    ///   3. `$HOME/.cache/nanocell/aot` on Unix (fallback: `/tmp/nanocell-<uid>/aot-cache`)
    ///      or `%LOCALAPPDATA%\nanocell\cache\aot` on Windows (fallback: `%USERPROFILE%\.cache\nanocell\aot`,
    ///      then `%TEMP%\nanocell\aot-cache`).
    pub fn default_cache_dir() -> PathBuf {
        Self::resolve_default_cache_dir_with(
            |key| std::env::var(key).ok(),
            cfg!(unix),
            || {
                #[cfg(unix)]
                {
                    // SAFETY: `libc::geteuid` is an infallible POSIX syscall with no preconditions.
                    let uid = unsafe { libc::geteuid() };
                    let tmp_root = Path::new("/tmp");
                    let base = if tmp_root.is_dir() {
                        tmp_root.to_path_buf()
                    } else {
                        std::env::temp_dir()
                    };
                    base.join(format!("nanocell-{uid}")).join("aot-cache")
                }
                #[cfg(not(unix))]
                {
                    std::env::temp_dir().join("nanocell").join("aot-cache")
                }
            },
        )
    }

    /// Expand leading `~`, `~/`, or `~\` using `HOME` (Unix) or `USERPROFILE` (Windows).
    pub fn expand_tilde_path(path: &Path) -> PathBuf {
        let Some(raw) = path.to_str() else {
            return path.to_path_buf();
        };
        Self::expand_tilde_with(raw, |key| std::env::var(key).ok(), cfg!(unix))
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

    fn resolve_default_cache_dir_with<F, T>(
        get_env: F,
        is_unix: bool,
        fallback_temp: T,
    ) -> PathBuf
    where
        F: Fn(&str) -> Option<String>,
        T: FnOnce() -> PathBuf,
    {
        if let Some(env_dir) = get_env("NANOCELL_CACHE_DIR") {
            let trimmed = env_dir.trim();
            if !trimmed.is_empty() {
                return Self::expand_tilde_with(trimmed, &get_env, is_unix).join("aot");
            }
        }
        if let Some(xdg_cache) = get_env("XDG_CACHE_HOME") {
            let trimmed = xdg_cache.trim();
            if !trimmed.is_empty() {
                return Self::expand_tilde_with(trimmed, &get_env, is_unix)
                    .join("nanocell")
                    .join("aot");
            }
        }
        if is_unix {
            if let Some(home) = get_env("HOME") {
                let trimmed = home.trim();
                if !trimmed.is_empty() {
                    return PathBuf::from(trimmed)
                        .join(".cache")
                        .join("nanocell")
                        .join("aot");
                }
            }
        } else {
            if let Some(local_app_data) = get_env("LOCALAPPDATA") {
                let trimmed = local_app_data.trim();
                if !trimmed.is_empty() {
                    return PathBuf::from(trimmed)
                        .join("nanocell")
                        .join("cache")
                        .join("aot");
                }
            }
            if let Some(user_profile) = get_env("USERPROFILE") {
                let trimmed = user_profile.trim();
                if !trimmed.is_empty() {
                    return PathBuf::from(trimmed)
                        .join(".cache")
                        .join("nanocell")
                        .join("aot");
                }
            }
        }
        fallback_temp()
    }

    pub fn dir(&self) -> Option<&Path> {
        self.dir.as_deref()
    }

    fn verify_owned_dir(path: &Path) -> Result<()> {
        if let Ok(meta) = fs::symlink_metadata(path) {
            if !meta.file_type().is_dir() {
                wasmtime::bail!("AOT cache path {path:?} exists and is not a real directory");
            }
            #[cfg(unix)]
            {
                // SAFETY: `libc::geteuid` is an infallible POSIX syscall with no preconditions.
                let current_uid = unsafe { libc::geteuid() };
                if meta.uid() != current_uid {
                    wasmtime::bail!(
                        "AOT cache dir {path:?} is owned by uid {}, expected {current_uid}",
                        meta.uid()
                    );
                }
            }
        }
        Ok(())
    }

    pub fn new(dir: Option<PathBuf>) -> Result<Self> {
        let verified_dir = if let Some(d) = dir {
            // Guard against symlink / untrusted pre-created directories inside shared `/tmp`.
            if let Some(parent) = d.parent()
                && parent
                    .file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| n.starts_with("nanocell-"))
            {
                Self::verify_owned_dir(parent)?;
                fs::create_dir_all(parent)
                    .with_context(|| format!("create AOT cache parent dir {parent:?}"))?;
                #[cfg(unix)]
                {
                    let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o700));
                }
            }
            Self::verify_owned_dir(&d)?;
            fs::create_dir_all(&d).with_context(|| format!("create AOT cache dir {d:?}"))?;
            #[cfg(unix)]
            {
                let _ = fs::set_permissions(&d, fs::Permissions::from_mode(0o700));
            }
            Some(d)
        } else {
            None
        };
        Ok(Self {
            dir: verified_dir,
            config_tag: ENGINE_CONFIG_TAG.to_string(),
        })
    }

    pub fn disabled() -> Self {
        Self {
            dir: None,
            config_tag: ENGINE_CONFIG_TAG.to_string(),
        }
    }

    fn engine_compat_hex(engine: &Engine) -> String {
        struct Sha256Hasher(Sha256);
        impl std::hash::Hasher for Sha256Hasher {
            fn finish(&self) -> u64 {
                0
            }
            fn write(&mut self, bytes: &[u8]) {
                self.0.update(bytes);
            }
        }
        let mut hasher = Sha256Hasher(Sha256::new());
        std::hash::Hash::hash(&engine.precompile_compatibility_hash(), &mut hasher);
        let digest = hasher.0.finalize();
        let mut hex = String::with_capacity(16);
        for b in &digest[..8] {
            use std::fmt::Write;
            let _ = write!(&mut hex, "{b:02x}");
        }
        hex
    }

    fn effective_config_tag(&self, engine: &Engine) -> String {
        format!("{}|{}", self.config_tag, Self::engine_compat_hex(engine))
    }

    fn finish_hash(mut hasher: Sha256, effective_tag: &str) -> String {
        hasher.update(b"|");
        hasher.update(std::env::consts::ARCH.as_bytes());
        hasher.update(b"-");
        hasher.update(std::env::consts::OS.as_bytes());
        hasher.update(b"|");
        hasher.update(effective_tag.as_bytes());
        let digest = hasher.finalize();
        let mut hex = String::with_capacity(64);
        for b in digest {
            use std::fmt::Write;
            let _ = write!(&mut hex, "{b:02x}");
        }
        hex
    }

    fn cache_key_from_bytes(wasm_bytes: &[u8], effective_tag: &str) -> String {
        let mut hasher = Sha256::new();
        hasher.update(wasm_bytes);
        Self::finish_hash(hasher, effective_tag)
    }

    fn is_trusted_cache_file(path: &Path) -> bool {
        let Ok(meta) = fs::symlink_metadata(path) else {
            return false;
        };
        if !meta.file_type().is_file() {
            return false;
        }
        #[cfg(unix)]
        {
            // SAFETY: `libc::geteuid` is an infallible POSIX syscall with no preconditions.
            let current_uid = unsafe { libc::geteuid() };
            if meta.uid() != current_uid {
                return false;
            }
            if (meta.mode() & 0o077) != 0 {
                return false;
            }
        }
        true
    }

    fn stat_fingerprint(wasm_path: &Path) -> Option<WasmStatFingerprint> {
        let meta = fs::metadata(wasm_path).ok()?;
        let modified = meta.modified().ok()?;
        let (mtime_sec, mtime_nsec) = match modified.duration_since(UNIX_EPOCH) {
            Ok(d) => (d.as_secs() as i64, d.subsec_nanos()),
            Err(e) => {
                let d = e.duration();
                (-(d.as_secs() as i64), d.subsec_nanos())
            }
        };
        #[cfg(unix)]
        let (dev, ino) = (meta.dev(), meta.ino());
        #[cfg(not(unix))]
        let (dev, ino) = (0u64, 0u64);
        Some(WasmStatFingerprint {
            len: meta.len(),
            mtime_sec,
            mtime_nsec,
            dev,
            ino,
        })
    }

    fn stat_index_path(cache_dir: &Path, wasm_path: &Path, effective_tag: &str) -> PathBuf {
        let canon = fs::canonicalize(wasm_path).unwrap_or_else(|_| wasm_path.to_path_buf());
        let mut hasher = Sha256::new();
        hasher.update(canon.to_string_lossy().as_bytes());
        let hex = Self::finish_hash(hasher, effective_tag);
        cache_dir.join(format!("idx-{hex}.meta"))
    }

    fn try_fast_stat_key(
        cache_dir: &Path,
        wasm_path: &Path,
        effective_tag: &str,
    ) -> (Option<WasmStatFingerprint>, Option<(String, usize)>) {
        let Some(fp) = Self::stat_fingerprint(wasm_path) else {
            return (None, None);
        };
        let idx_path = Self::stat_index_path(cache_dir, wasm_path, effective_tag);
        if !Self::is_trusted_cache_file(&idx_path) {
            return (Some(fp), None);
        }
        let Ok(raw) = fs::read_to_string(&idx_path) else {
            return (Some(fp), None);
        };
        let Ok(entry) = serde_json::from_str::<WasmStatIndexEntry>(&raw) else {
            return (Some(fp), None);
        };
        if entry.len == fp.len
            && entry.mtime_sec == fp.mtime_sec
            && entry.mtime_nsec == fp.mtime_nsec
            && entry.dev == fp.dev
            && entry.ino == fp.ino
            && entry.config_tag == effective_tag
        {
            let cwasm_path = cache_dir.join(format!("{}.cwasm", entry.key));
            if Self::is_trusted_cache_file(&cwasm_path) {
                return (Some(fp), Some((entry.key, entry.len as usize)));
            }
        }
        (Some(fp), None)
    }

    fn atomic_write_private(
        dest: &Path,
        tmp_prefix: &str,
        bytes: &[u8],
        allow_existing: bool,
    ) -> std::io::Result<()> {
        static TMP_SEQ: AtomicU64 = AtomicU64::new(0);
        let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let tmp_path = dest.parent().unwrap_or_else(|| Path::new(".")).join(format!(
            "{tmp_prefix}.tmp.{}.{seq}.{nanos}",
            std::process::id()
        ));
        {
            use std::io::Write as _;
            let mut opts = fs::OpenOptions::new();
            opts.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o600);
            }
            let mut f = opts.open(&tmp_path)?;
            f.write_all(bytes)?;
            f.flush()?;
        }
        match fs::rename(&tmp_path, dest) {
            Ok(()) => Ok(()),
            Err(err) => {
                let _ = fs::remove_file(&tmp_path);
                // On Windows, replacing a file that another thread/process already mapped
                // (`Component::deserialize_file`) fails with `PermissionDenied`/`AlreadyExists`.
                // For immutable SHA-256 content-addressed `.cwasm` files, an existing trusted
                // file has identical contents and is safe to reuse.
                if allow_existing && Self::is_trusted_cache_file(dest) {
                    Ok(())
                } else {
                    Err(err)
                }
            }
        }
    }

    fn write_stat_index(
        cache_dir: &Path,
        wasm_path: &Path,
        fp: &WasmStatFingerprint,
        effective_tag: &str,
        key: &str,
    ) {
        let idx_path = Self::stat_index_path(cache_dir, wasm_path, effective_tag);
        let entry = WasmStatIndexEntry {
            len: fp.len,
            mtime_sec: fp.mtime_sec,
            mtime_nsec: fp.mtime_nsec,
            dev: fp.dev,
            ino: fp.ino,
            config_tag: effective_tag.to_string(),
            key: key.to_string(),
        };
        if let Ok(json) = serde_json::to_vec(&entry) {
            let _ = Self::atomic_write_private(&idx_path, "idx", &json, false);
        }
    }

    fn compile_uncached(
        engine: &Engine,
        name: &str,
        wasm_bytes: &[u8],
    ) -> Result<(Component, AotLoadStats)> {
        let t0 = Instant::now();
        let comp = Component::new(engine, wasm_bytes)
            .with_context(|| format!("compile component {name}"))?;
        let ms = t0.elapsed().as_secs_f64() * 1000.0;
        Ok((
            comp,
            AotLoadStats {
                name: name.to_string(),
                wasm_bytes: wasm_bytes.len(),
                cwasm_bytes: 0,
                cache_hit: false,
                compile_ms: Some(ms),
                load_ms: ms,
            },
        ))
    }

    fn load_or_compile_cached<'a>(
        engine: &Engine,
        cache_dir: &Path,
        name: &str,
        key: &str,
        wasm_bytes_len: usize,
        read_wasm: impl FnOnce() -> Result<Cow<'a, [u8]>>,
    ) -> Result<(Component, AotLoadStats)> {
        let cwasm_path = cache_dir.join(format!("{key}.cwasm"));
        let mut replacing_stale = false;

        if Self::is_trusted_cache_file(&cwasm_path) {
            let t_load = Instant::now();
            // SAFETY: `cwasm_path` resides in our 0700 private cache dir owned by the current UID,
            // and is keyed by SHA-256 of wasm bytes + target + Wasmtime engine compatibility hash.
            if let Ok(component) = unsafe { Component::deserialize_file(engine, &cwasm_path) } {
                let load_ms = t_load.elapsed().as_secs_f64() * 1000.0;
                let cwasm_bytes = fs::metadata(&cwasm_path)
                    .map(|m| m.len() as usize)
                    .unwrap_or(0);
                return Ok((
                    component,
                    AotLoadStats {
                        name: name.to_string(),
                        wasm_bytes: wasm_bytes_len,
                        cwasm_bytes,
                        cache_hit: true,
                        compile_ms: None,
                        load_ms,
                    },
                ));
            }
            // Stale, corrupted, or engine-incompatible `.cwasm` on disk: remove and recompile.
            replacing_stale = true;
            let _ = fs::remove_file(&cwasm_path);
        }

        let wasm_bytes = read_wasm()?;
        let t0 = Instant::now();
        let compiled = engine
            .precompile_component(&wasm_bytes)
            .with_context(|| format!("precompile component {name}"))?;
        let compile_ms = t0.elapsed().as_secs_f64() * 1000.0;

        let t_load = Instant::now();
        let (component, cwasm_bytes) = match Self::atomic_write_private(
            &cwasm_path,
            &format!("{key}.cwasm"),
            &compiled,
            !replacing_stale,
        ) {
                Ok(()) => {
                    let size = fs::metadata(&cwasm_path)
                        .map(|m| m.len() as usize)
                        .unwrap_or(compiled.len());
                    // SAFETY: `cwasm_path` was just written atomically inside our 0700 private
                    // cache dir from `engine.precompile_component` output (or an identical
                    // content-addressed `.cwasm` written concurrently by another process).
                    let comp = unsafe { Component::deserialize_file(engine, &cwasm_path) }
                        .or_else(|_| {
                            // SAFETY: `compiled` was just produced in-memory by `engine.precompile_component`.
                            unsafe { Component::deserialize(engine, &compiled) }
                        })
                        .with_context(|| format!("deserialize_file {cwasm_path:?}"))?;
                    (comp, size)
                }
                Err(_) => {
                    // SAFETY: `compiled` was just produced in-memory by `engine.precompile_component`.
                    let comp = unsafe { Component::deserialize(engine, &compiled) }
                        .with_context(|| format!("deserialize precompiled {name}"))?;
                    (comp, compiled.len())
                }
            };
        let load_ms = t_load.elapsed().as_secs_f64() * 1000.0;

        Ok((
            component,
            AotLoadStats {
                name: name.to_string(),
                wasm_bytes: wasm_bytes_len,
                cwasm_bytes,
                cache_hit: false,
                compile_ms: Some(compile_ms),
                load_ms,
            },
        ))
    }

    pub fn load_from_file(
        &self,
        engine: &Engine,
        name: &str,
        wasm_path: &Path,
    ) -> Result<(Component, AotLoadStats)> {
        let Some(cache_dir) = &self.dir else {
            let bytes = fs::read(wasm_path).with_context(|| format!("read wasm {wasm_path:?}"))?;
            return Self::compile_uncached(engine, name, &bytes);
        };

        let effective_tag = self.effective_config_tag(engine);

        // Fast path: 1 stat syscall against our 0700 UID-trusted stat index (zero .wasm file reads!).
        let (fp_opt, fast_hit) = Self::try_fast_stat_key(cache_dir, wasm_path, &effective_tag);
        let (key, wasm_bytes_len, used_fast_path, preloaded_bytes) = if let Some((k, len)) = fast_hit
        {
            (k, len, true, None)
        } else {
            let bytes = fs::read(wasm_path).with_context(|| format!("read wasm {wasm_path:?}"))?;
            let k = Self::cache_key_from_bytes(&bytes, &effective_tag);
            let len = bytes.len();
            (k, len, false, Some(bytes))
        };

        let res = Self::load_or_compile_cached(
            engine,
            cache_dir,
            name,
            &key,
            wasm_bytes_len,
            || match preloaded_bytes {
                Some(bytes) => Ok(Cow::Owned(bytes)),
                None => fs::read(wasm_path)
                    .with_context(|| format!("read wasm {wasm_path:?}"))
                    .map(Cow::Owned),
            },
        )?;

        if !used_fast_path
            && let Some(fp) = fp_opt.or_else(|| Self::stat_fingerprint(wasm_path))
        {
            Self::write_stat_index(cache_dir, wasm_path, &fp, &effective_tag, &key);
        }

        Ok(res)
    }

    pub fn load_from_bytes(
        &self,
        engine: &Engine,
        name: &str,
        wasm_bytes: &[u8],
    ) -> Result<(Component, AotLoadStats)> {
        let Some(cache_dir) = &self.dir else {
            return Self::compile_uncached(engine, name, wasm_bytes);
        };

        let effective_tag = self.effective_config_tag(engine);
        let key = Self::cache_key_from_bytes(wasm_bytes, &effective_tag);
        Self::load_or_compile_cached(engine, cache_dir, name, &key, wasm_bytes.len(), || {
            Ok(Cow::Borrowed(wasm_bytes))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_cache_dir_resolves_consistently_on_unix_and_windows() {
        let lookup = |entries: &[(&'static str, &'static str)]| {
            let map: std::collections::HashMap<&'static str, &'static str> =
                entries.iter().copied().collect();
            move |key: &str| map.get(key).map(|v| (*v).to_string())
        };

        // 1. NANOCELL_CACHE_DIR always appends `aot` and wins over XDG_CACHE_HOME & LOCALAPPDATA
        let win_override = AotCache::resolve_default_cache_dir_with(
            lookup(&[
                ("NANOCELL_CACHE_DIR", "  D:\\nanocell-cache  "),
                ("XDG_CACHE_HOME", "C:\\xdg"),
                ("LOCALAPPDATA", "C:\\Users\\alice\\AppData\\Local"),
            ]),
            false,
            || PathBuf::from("C:\\Temp\\fallback"),
        );
        assert_eq!(win_override, PathBuf::from("D:\\nanocell-cache").join("aot"));

        let unix_override = AotCache::resolve_default_cache_dir_with(
            lookup(&[
                ("NANOCELL_CACHE_DIR", "/custom/cache"),
                ("XDG_CACHE_HOME", "/xdg/cache"),
                ("HOME", "/home/alice"),
            ]),
            true,
            || PathBuf::from("/tmp/fallback"),
        );
        assert_eq!(unix_override, PathBuf::from("/custom/cache").join("aot"));

        // 2. Whitespace-only NANOCELL_CACHE_DIR falls through to XDG_CACHE_HOME
        let xdg_fallback = AotCache::resolve_default_cache_dir_with(
            lookup(&[
                ("NANOCELL_CACHE_DIR", "   "),
                ("XDG_CACHE_HOME", "/xdg/cache"),
                ("LOCALAPPDATA", "C:\\Users\\alice\\AppData\\Local"),
            ]),
            false,
            || PathBuf::from("C:\\Temp\\fallback"),
        );
        assert_eq!(
            xdg_fallback,
            PathBuf::from("/xdg/cache").join("nanocell").join("aot")
        );

        // 3. Windows default uses LOCALAPPDATA -> USERPROFILE -> temp fallback
        let win_local = AotCache::resolve_default_cache_dir_with(
            lookup(&[
                ("LOCALAPPDATA", "C:\\Users\\alice\\AppData\\Local"),
                ("USERPROFILE", "C:\\Users\\alice"),
            ]),
            false,
            || PathBuf::from("C:\\Temp\\fallback"),
        );
        assert_eq!(
            win_local,
            PathBuf::from("C:\\Users\\alice\\AppData\\Local")
                .join("nanocell")
                .join("cache")
                .join("aot")
        );

        let win_profile = AotCache::resolve_default_cache_dir_with(
            lookup(&[("USERPROFILE", "C:\\Users\\alice")]),
            false,
            || PathBuf::from("C:\\Temp\\fallback"),
        );
        assert_eq!(
            win_profile,
            PathBuf::from("C:\\Users\\alice")
                .join(".cache")
                .join("nanocell")
                .join("aot")
        );

        let win_temp = AotCache::resolve_default_cache_dir_with(
            lookup(&[]),
            false,
            || PathBuf::from("C:\\Temp\\fallback"),
        );
        assert_eq!(win_temp, PathBuf::from("C:\\Temp\\fallback"));

        // 4. Unix default uses HOME -> temp fallback
        let unix_home = AotCache::resolve_default_cache_dir_with(
            lookup(&[("HOME", "/home/alice")]),
            true,
            || PathBuf::from("/tmp/fallback"),
        );
        assert_eq!(
            unix_home,
            PathBuf::from("/home/alice")
                .join(".cache")
                .join("nanocell")
                .join("aot")
        );

        // 5. Leading tilde (`~`, `~/`, `~\`) expands across Unix (HOME) and Windows (USERPROFILE)
        let unix_tilde = AotCache::resolve_default_cache_dir_with(
            lookup(&[
                ("NANOCELL_CACHE_DIR", "~/my-cache"),
                ("HOME", "/home/alice"),
            ]),
            true,
            || PathBuf::from("/tmp/fallback"),
        );
        assert_eq!(
            unix_tilde,
            PathBuf::from("/home/alice").join("my-cache").join("aot")
        );

        let win_tilde = AotCache::resolve_default_cache_dir_with(
            lookup(&[
                ("NANOCELL_CACHE_DIR", "~\\my-cache"),
                ("USERPROFILE", "C:\\Users\\alice"),
            ]),
            false,
            || PathBuf::from("C:\\Temp\\fallback"),
        );
        assert_eq!(
            win_tilde,
            PathBuf::from("C:\\Users\\alice").join("my-cache").join("aot")
        );
    }

    #[test]
    fn aot_stat_index_fast_path_hits_and_invalidates_on_change() {
        let wasm_src = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../packages/toolbox/wasm/strings.wasm");
        if !wasm_src.exists() {
            return;
        }
        let tmp = tempfile::tempdir().unwrap();
        let cache_dir = tmp.path().join("aot-cache");
        let wasm_copy = tmp.path().join("strings.wasm");
        fs::copy(&wasm_src, &wasm_copy).unwrap();

        let mut cfg = wasmtime::Config::new();
        cfg.wasm_component_model(true);
        cfg.wasm_component_model_async(true);
        let engine = Engine::new(&cfg).unwrap();
        let cache = AotCache::new(Some(cache_dir.clone())).unwrap();
        let effective_tag = cache.effective_config_tag(&engine);

        // 1. Cold load compiles .cwasm and populates stat-index .meta
        let (_, s1) = cache.load_from_file(&engine, "strings", &wasm_copy).unwrap();
        assert!(!s1.cache_hit);
        assert!(s1.compile_ms.is_some());
        let idx_path = AotCache::stat_index_path(&cache_dir, &wasm_copy, &effective_tag);
        assert!(idx_path.exists(), "stat index .meta must be written");

        // 2. Warm load hits stat-index fast path (zero .wasm read)
        let (_, fast_key) = AotCache::try_fast_stat_key(&cache_dir, &wasm_copy, &effective_tag);
        assert!(fast_key.is_some(), "expected fast stat-index hit");
        let (_, s2) = cache.load_from_file(&engine, "strings", &wasm_copy).unwrap();
        assert!(s2.cache_hit);
        assert!(s2.compile_ms.is_none());

        // 3. Modifying file contents/size invalidates the fast stat-index lookup
        let mut altered = fs::read(&wasm_copy).unwrap();
        // Append a valid empty custom section (id=0, len=1, name_len=0) so it stays a valid component
        altered.extend_from_slice(&[0x00, 0x01, 0x00]);
        fs::write(&wasm_copy, &altered).unwrap();
        let (_, fast_after_edit) =
            AotCache::try_fast_stat_key(&cache_dir, &wasm_copy, &effective_tag);
        assert!(
            fast_after_edit.is_none(),
            "modified .wasm must miss fast stat-index and re-hash"
        );
        let (_, s3) = cache.load_from_file(&engine, "strings", &wasm_copy).unwrap();
        assert!(!s3.cache_hit);
        let (_, fast_after_recompile) =
            AotCache::try_fast_stat_key(&cache_dir, &wasm_copy, &effective_tag);
        assert!(fast_after_recompile.is_some());

        // 4. Corrupted `.cwasm` on disk self-heals via recompile instead of failing deserialize_file
        let (key_after_edit, _) = fast_after_recompile.unwrap();
        let cwasm_path = cache_dir.join(format!("{key_after_edit}.cwasm"));
        fs::write(&cwasm_path, b"corrupted-cwasm-payload").unwrap();
        let (_, s4) = cache.load_from_file(&engine, "strings", &wasm_copy).unwrap();
        assert!(!s4.cache_hit, "corrupted cache file must trigger recompile");
        assert!(s4.compile_ms.is_some());
        let (_, s5) = cache.load_from_file(&engine, "strings", &wasm_copy).unwrap();
        assert!(s5.cache_hit, "repaired cache file must hit on next load");

        // 5. Engines with different compilation settings produce distinct cache keys and never collide
        let mut cfg_alt = wasmtime::Config::new();
        cfg_alt.wasm_component_model(true);
        cfg_alt.wasm_component_model_async(true);
        cfg_alt.wasm_threads(false);
        let engine_alt = Engine::new(&cfg_alt).unwrap();
        assert_ne!(
            cache.effective_config_tag(&engine),
            cache.effective_config_tag(&engine_alt),
            "different Wasmtime engine features must yield distinct AOT config tags"
        );
        let (_, s_alt) = cache
            .load_from_file(&engine_alt, "strings", &wasm_copy)
            .unwrap();
        assert!(!s_alt.cache_hit);
    }

    #[test]
    fn aot_cache_isolates_engine_configs_and_self_heals_corrupted_cwasm() {
        // Minimal valid empty WebAssembly component binary (magic + component version 0x0001000d).
        const EMPTY_COMPONENT: &[u8] = &[0x00, 0x61, 0x73, 0x6d, 0x0d, 0x00, 0x01, 0x00];

        let tmp = tempfile::tempdir().unwrap();
        let cache_dir = tmp.path().join("aot-cache");
        let wasm_path = tmp.path().join("empty.wasm");
        fs::write(&wasm_path, EMPTY_COMPONENT).unwrap();

        let mut cfg_threads_on = wasmtime::Config::new();
        cfg_threads_on.wasm_component_model(true);
        cfg_threads_on.wasm_component_model_async(true);
        cfg_threads_on.wasm_threads(true);
        let engine_on = Engine::new(&cfg_threads_on).unwrap();

        let mut cfg_threads_off = wasmtime::Config::new();
        cfg_threads_off.wasm_component_model(true);
        cfg_threads_off.wasm_component_model_async(true);
        cfg_threads_off.wasm_threads(false);
        let engine_off = Engine::new(&cfg_threads_off).unwrap();

        let cache = AotCache::new(Some(cache_dir.clone())).unwrap();
        let tag_on = cache.effective_config_tag(&engine_on);
        let tag_off = cache.effective_config_tag(&engine_off);
        assert_ne!(
            tag_on, tag_off,
            "different Wasmtime engine features must produce distinct AOT config tags"
        );

        // 1. Cold load with engine_on populates cache + stat index, then warm load hits.
        let (_, s1) = cache.load_from_file(&engine_on, "empty", &wasm_path).unwrap();
        assert!(!s1.cache_hit);
        assert!(s1.compile_ms.is_some());
        let (_, s2) = cache.load_from_file(&engine_on, "empty", &wasm_path).unwrap();
        assert!(s2.cache_hit);
        assert!(s2.compile_ms.is_none());

        // 2. Corrupting the cached `.cwasm` on disk self-heals instead of failing deserialize_file.
        let key_on = AotCache::cache_key_from_bytes(EMPTY_COMPONENT, &tag_on);
        let cwasm_on = cache_dir.join(format!("{key_on}.cwasm"));
        fs::write(&cwasm_on, b"corrupted-cwasm-payload").unwrap();
        let (_, healed) = cache.load_from_file(&engine_on, "empty", &wasm_path).unwrap();
        assert!(!healed.cache_hit, "corrupted .cwasm must trigger recompile");
        assert!(healed.compile_ms.is_some());
        let (_, after_heal) = cache.load_from_file(&engine_on, "empty", &wasm_path).unwrap();
        assert!(after_heal.cache_hit, "repaired .cwasm must hit cache");

        // 3. engine_off in the same cache directory compiles into its own key without colliding.
        let (_, s_off_cold) = cache.load_from_file(&engine_off, "empty", &wasm_path).unwrap();
        assert!(!s_off_cold.cache_hit);
        let (_, s_off_warm) = cache.load_from_file(&engine_off, "empty", &wasm_path).unwrap();
        assert!(s_off_warm.cache_hit);
        let (_, s_on_still_warm) = cache.load_from_file(&engine_on, "empty", &wasm_path).unwrap();
        assert!(s_on_still_warm.cache_hit);
    }
}
