use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::Instant;

use sha2::{Digest, Sha256};
use wasmtime::component::Component;
use wasmtime::error::Context;
use wasmtime::{Engine, Result};

#[cfg(unix)]
use std::os::unix::fs::{MetadataExt, PermissionsExt};

pub const ENGINE_CONFIG_TAG: &str = "wasmtime-51.0.1-p3-cow-epoch-size-nogc-v2";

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
    /// Resolve default cache dir (`$NANOCELL_CACHE_DIR` or `$HOME/.cache/nanocell/aot`).
    pub fn default_cache_dir() -> PathBuf {
        if let Ok(env_dir) = std::env::var("NANOCELL_CACHE_DIR") {
            if !env_dir.is_empty() {
                return PathBuf::from(env_dir);
            }
        }
        if let Ok(home) = std::env::var("HOME") {
            return PathBuf::from(home).join(".cache").join("nanocell").join("aot");
        }
        std::env::temp_dir().join("nanocell-aot-cache")
    }

    pub fn new(dir: Option<PathBuf>) -> Result<Self> {
        if let Some(d) = &dir {
            fs::create_dir_all(d).with_context(|| format!("create AOT cache dir {d:?}"))?;
            #[cfg(unix)]
            {
                let _ = fs::set_permissions(d, fs::Permissions::from_mode(0o700));
            }
        }
        Ok(Self {
            dir,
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

        let (key, wasm_bytes_len) = self.cache_key_from_file(wasm_path)?;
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
