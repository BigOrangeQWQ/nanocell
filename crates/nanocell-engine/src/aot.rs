use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use wasmtime::component::Component;
use wasmtime::error::Context;
use wasmtime::{Engine, Result};

#[cfg(unix)]
use std::os::unix::fs::{MetadataExt, PermissionsExt};

pub const ENGINE_CONFIG_TAG: &str = "wasmtime-51.0.1-p3-cow-epoch-size-nogc-v2";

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
    /// Resolve default cache dir following the XDG Base Directory Specification:
    ///   1. `$NANOCELL_CACHE_DIR`
    ///   2. `$XDG_CACHE_HOME/nanocell/aot`
    ///   3. `$HOME/.cache/nanocell/aot` on Unix (fallback: `/tmp/nanocell-<uid>/aot-cache`)
    ///      or `%LOCALAPPDATA%\nanocell\cache\aot` on Windows (fallback: `%TEMP%\nanocell\aot-cache`).
    pub fn default_cache_dir() -> PathBuf {
        if let Ok(env_dir) = std::env::var("NANOCELL_CACHE_DIR") {
            let trimmed = env_dir.trim();
            if !trimmed.is_empty() {
                return PathBuf::from(trimmed);
            }
        }
        if let Ok(xdg_cache) = std::env::var("XDG_CACHE_HOME") {
            let trimmed = xdg_cache.trim();
            if !trimmed.is_empty() {
                return PathBuf::from(trimmed).join("nanocell").join("aot");
            }
        }
        #[cfg(unix)]
        {
            if let Ok(home) = std::env::var("HOME") {
                let trimmed = home.trim();
                if !trimmed.is_empty() {
                    return PathBuf::from(trimmed)
                        .join(".cache")
                        .join("nanocell")
                        .join("aot");
                }
            }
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
            if let Ok(local_app_data) = std::env::var("LOCALAPPDATA") {
                let trimmed = local_app_data.trim();
                if !trimmed.is_empty() {
                    return PathBuf::from(trimmed)
                        .join("nanocell")
                        .join("cache")
                        .join("aot");
                }
            }
            std::env::temp_dir().join("nanocell").join("aot-cache")
        }
    }

    fn verify_owned_dir(path: &Path) -> Result<()> {
        if let Ok(meta) = fs::symlink_metadata(path) {
            if !meta.file_type().is_dir() {
                wasmtime::bail!("AOT cache path {path:?} exists and is not a real directory");
            }
            #[cfg(unix)]
            {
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

    fn finish_hash(&self, mut hasher: Sha256) -> String {
        hasher.update(b"|");
        hasher.update(std::env::consts::ARCH.as_bytes());
        hasher.update(b"-");
        hasher.update(std::env::consts::OS.as_bytes());
        hasher.update(b"|");
        hasher.update(self.config_tag.as_bytes());
        let digest = hasher.finalize();
        let mut hex = String::with_capacity(64);
        for b in digest {
            use std::fmt::Write;
            let _ = write!(&mut hex, "{b:02x}");
        }
        hex
    }

    fn cache_key_from_file(&self, wasm_path: &Path) -> Result<(String, usize)> {
        let mut f = File::open(wasm_path).with_context(|| format!("open wasm {wasm_path:?}"))?;
        let mut hasher = Sha256::new();
        let mut buf = [0u8; 64 * 1024];
        let mut total = 0usize;
        loop {
            let n = f.read(&mut buf)?;
            if n == 0 {
                break;
            }
            hasher.update(&buf[..n]);
            total += n;
        }
        Ok((self.finish_hash(hasher), total))
    }

    fn cache_key_from_bytes(&self, wasm_bytes: &[u8]) -> String {
        let mut hasher = Sha256::new();
        hasher.update(wasm_bytes);
        self.finish_hash(hasher)
    }

    fn is_trusted_cache_file(path: &Path) -> bool {
        let Ok(meta) = fs::metadata(path) else {
            return false;
        };
        if !meta.is_file() {
            return false;
        }
        #[cfg(unix)]
        {
            let current_uid = unsafe { libc::geteuid() };
            if meta.uid() != current_uid {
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

    fn stat_index_path(&self, cache_dir: &Path, wasm_path: &Path) -> PathBuf {
        let canon = fs::canonicalize(wasm_path).unwrap_or_else(|_| wasm_path.to_path_buf());
        let mut hasher = Sha256::new();
        hasher.update(canon.to_string_lossy().as_bytes());
        let hex = self.finish_hash(hasher);
        cache_dir.join(format!("idx-{hex}.meta"))
    }

    fn try_fast_stat_key(
        &self,
        cache_dir: &Path,
        wasm_path: &Path,
    ) -> (Option<WasmStatFingerprint>, Option<(String, usize)>) {
        let Some(fp) = Self::stat_fingerprint(wasm_path) else {
            return (None, None);
        };
        let idx_path = self.stat_index_path(cache_dir, wasm_path);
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
            && entry.config_tag == self.config_tag
        {
            let cwasm_path = cache_dir.join(format!("{}.cwasm", entry.key));
            if Self::is_trusted_cache_file(&cwasm_path) {
                return (Some(fp), Some((entry.key, entry.len as usize)));
            }
        }
        (Some(fp), None)
    }

    fn write_stat_index(
        &self,
        cache_dir: &Path,
        wasm_path: &Path,
        fp: &WasmStatFingerprint,
        key: &str,
    ) {
        let idx_path = self.stat_index_path(cache_dir, wasm_path);
        let entry = WasmStatIndexEntry {
            len: fp.len,
            mtime_sec: fp.mtime_sec,
            mtime_nsec: fp.mtime_nsec,
            dev: fp.dev,
            ino: fp.ino,
            config_tag: self.config_tag.clone(),
            key: key.to_string(),
        };
        let Ok(json) = serde_json::to_vec(&entry) else {
            return;
        };
        let tmp_path = cache_dir.join(format!(
            "idx-{}.tmp.{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos())
        ));
        if fs::write(&tmp_path, &json).is_ok() {
            #[cfg(unix)]
            {
                let _ = fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o600));
            }
            let _ = fs::rename(&tmp_path, &idx_path);
        }
    }

    pub fn load_from_file(
        &self,
        engine: &Engine,
        name: &str,
        wasm_path: &Path,
    ) -> Result<(Component, AotLoadStats)> {
        let Some(cache_dir) = &self.dir else {
            let t0 = Instant::now();
            let bytes = fs::read(wasm_path).with_context(|| format!("read wasm {wasm_path:?}"))?;
            let comp = Component::new(engine, &bytes)
                .with_context(|| format!("compile component {name}"))?;
            let ms = t0.elapsed().as_secs_f64() * 1000.0;
            return Ok((
                comp,
                AotLoadStats {
                    name: name.to_string(),
                    wasm_bytes: bytes.len(),
                    cwasm_bytes: 0,
                    cache_hit: false,
                    compile_ms: Some(ms),
                    load_ms: ms,
                },
            ));
        };

        // Fast path: 1 stat syscall against our 0700 UID-trusted stat index (zero .wasm file reads!).
        let (fp_opt, fast_hit) = self.try_fast_stat_key(cache_dir, wasm_path);
        let (key, wasm_bytes_len, used_fast_path) = if let Some((k, len)) = fast_hit {
            (k, len, true)
        } else {
            let (k, len) = self.cache_key_from_file(wasm_path)?;
            (k, len, false)
        };
        let cwasm_path = cache_dir.join(format!("{key}.cwasm"));

        let (cache_hit, compile_ms) = if Self::is_trusted_cache_file(&cwasm_path) {
            (true, None)
        } else {
            let wasm_bytes =
                fs::read(wasm_path).with_context(|| format!("read wasm {wasm_path:?}"))?;
            let t0 = Instant::now();
            let compiled = engine
                .precompile_component(&wasm_bytes)
                .with_context(|| format!("precompile component {name}"))?;
            let tmp_path = cache_dir.join(format!(
                "{key}.cwasm.tmp.{}.{}",
                std::process::id(),
                t0.elapsed().as_nanos()
            ));
            fs::write(&tmp_path, &compiled)?;
            #[cfg(unix)]
            {
                let _ = fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o600));
            }
            fs::rename(&tmp_path, &cwasm_path)?;
            (false, Some(t0.elapsed().as_secs_f64() * 1000.0))
        };

        if !used_fast_path
            && let Some(fp) = fp_opt.or_else(|| Self::stat_fingerprint(wasm_path))
        {
            self.write_stat_index(cache_dir, wasm_path, &fp, &key);
        }

        let cwasm_bytes = fs::metadata(&cwasm_path)?.len() as usize;
        let t_load = Instant::now();
        // Safety: cwasm_path is inside our 0700 private cache dir, owned by current uid,
        // and keyed by SHA-256 of wasm bytes + wasmtime version + target + config_tag.
        let component = unsafe { Component::deserialize_file(engine, &cwasm_path) }
            .with_context(|| format!("deserialize_file {cwasm_path:?}"))?;
        let load_ms = t_load.elapsed().as_secs_f64() * 1000.0;

        Ok((
            component,
            AotLoadStats {
                name: name.to_string(),
                wasm_bytes: wasm_bytes_len,
                cwasm_bytes,
                cache_hit,
                compile_ms,
                load_ms,
            },
        ))
    }

    pub fn load_from_bytes(
        &self,
        engine: &Engine,
        name: &str,
        wasm_bytes: &[u8],
    ) -> Result<(Component, AotLoadStats)> {
        let Some(cache_dir) = &self.dir else {
            let t0 = Instant::now();
            let comp = Component::new(engine, wasm_bytes)
                .with_context(|| format!("compile component {name}"))?;
            let ms = t0.elapsed().as_secs_f64() * 1000.0;
            return Ok((
                comp,
                AotLoadStats {
                    name: name.to_string(),
                    wasm_bytes: wasm_bytes.len(),
                    cwasm_bytes: 0,
                    cache_hit: false,
                    compile_ms: Some(ms),
                    load_ms: ms,
                },
            ));
        };

        let key = self.cache_key_from_bytes(wasm_bytes);
        let cwasm_path = cache_dir.join(format!("{key}.cwasm"));

        let (cache_hit, compile_ms) = if Self::is_trusted_cache_file(&cwasm_path) {
            (true, None)
        } else {
            let t0 = Instant::now();
            let compiled = engine
                .precompile_component(wasm_bytes)
                .with_context(|| format!("precompile component {name}"))?;
            let tmp_path = cache_dir.join(format!(
                "{key}.cwasm.tmp.{}.{}",
                std::process::id(),
                t0.elapsed().as_nanos()
            ));
            fs::write(&tmp_path, &compiled)?;
            #[cfg(unix)]
            {
                let _ = fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o600));
            }
            fs::rename(&tmp_path, &cwasm_path)?;
            (false, Some(t0.elapsed().as_secs_f64() * 1000.0))
        };

        let cwasm_bytes = fs::metadata(&cwasm_path)?.len() as usize;
        let t_load = Instant::now();
        let component = unsafe { Component::deserialize_file(engine, &cwasm_path) }
            .with_context(|| format!("deserialize_file {cwasm_path:?}"))?;
        let load_ms = t_load.elapsed().as_secs_f64() * 1000.0;

        Ok((
            component,
            AotLoadStats {
                name: name.to_string(),
                wasm_bytes: wasm_bytes.len(),
                cwasm_bytes,
                cache_hit,
                compile_ms,
                load_ms,
            },
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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

        // 1. Cold load compiles .cwasm and populates stat-index .meta
        let (_, s1) = cache.load_from_file(&engine, "strings", &wasm_copy).unwrap();
        assert!(!s1.cache_hit);
        assert!(s1.compile_ms.is_some());
        let idx_path = cache.stat_index_path(&cache_dir, &wasm_copy);
        assert!(idx_path.exists(), "stat index .meta must be written");

        // 2. Warm load hits stat-index fast path (zero .wasm read)
        let (_, fast_key) = cache.try_fast_stat_key(&cache_dir, &wasm_copy);
        assert!(fast_key.is_some(), "expected fast stat-index hit");
        let (_, s2) = cache.load_from_file(&engine, "strings", &wasm_copy).unwrap();
        assert!(s2.cache_hit);
        assert!(s2.compile_ms.is_none());

        // 3. Modifying file contents/size invalidates the fast stat-index lookup
        let mut altered = fs::read(&wasm_copy).unwrap();
        // Append a valid empty custom section (id=0, len=1, name_len=0) so it stays a valid component
        altered.extend_from_slice(&[0x00, 0x01, 0x00]);
        fs::write(&wasm_copy, &altered).unwrap();
        let (_, fast_after_edit) = cache.try_fast_stat_key(&cache_dir, &wasm_copy);
        assert!(
            fast_after_edit.is_none(),
            "modified .wasm must miss fast stat-index and re-hash"
        );
        let (_, s3) = cache.load_from_file(&engine, "strings", &wasm_copy).unwrap();
        assert!(!s3.cache_hit);
        let (_, fast_after_recompile) = cache.try_fast_stat_key(&cache_dir, &wasm_copy);
        assert!(fast_after_recompile.is_some());
    }
}
