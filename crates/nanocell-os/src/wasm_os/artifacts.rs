//! Artifact resolution, SHA-256 verified HTTPS downloads (`hyper` + `tokio-rustls`),
//! native `kwpatch` SMP unpacking, and Wasmtime 51 `.cwasm` AOT caching for `wasm-os`.

use std::collections::VecDeque;
use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::{Arc, Mutex, OnceLock};
use std::task::{Context, Poll};
use std::time::{Duration, UNIX_EPOCH};

use bytes::Bytes;
use http::{Request, StatusCode};
use http_body_util::{BodyExt, Empty};
use nanocell_engine::{
    ParsedHttpProxy, build_tls_connector, establish_http_connect_tunnel, parse_http_proxy,
    tls_server_name_from_host,
};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;
use wasmtime::{Engine, Module, Result, bail, format_err};

use crate::paths::expand_tilde;
use crate::wasm_os::disk::DiskLockGuard;
use crate::wasm_os::kernel_wait::interruptible_kernel;
use crate::wasm_os::kwpatch::{BundleParts, ensure_mutable_globals_exported};
use crate::wasm_os::sync_util::{fill_random, lock_or_recover};

/// Pinned upstream `unkernel` release verified with Nanocell's pure-Rust host ABI.
pub const DEFAULT_UNKERNEL_VERSION: &str = "0.3.0-261211-8c60aa6";

/// Verified SHA-256 digest of `unkernel.wasm` for [`DEFAULT_UNKERNEL_VERSION`].
pub const DEFAULT_BUNDLE_SHA256: &str =
    "462be42ae29e3b0797dbb49fd55bf1a092d8b7f31c4dcd781c42038edd52d61b";

const RELEASE_REPO: &str = "pithings/unkernel";
const MAX_BUNDLE_BYTES: u64 = 256 << 20;
const MAX_DISTRO_BYTES: u64 = 4 << 30;
const MAX_INDEX_BYTES: usize = 2 << 20;
const MAX_REDIRECTS: usize = 8;
const MAX_MEM_CACHE_ENTRIES: usize = 8;
const ARTIFACT_LOCK_WAIT: Duration = Duration::from_secs(180);
const HTTP_TIMEOUT: Duration = Duration::from_secs(120);
const CWASM_MAGIC: &[u8; 8] = b"NCW51\0\0\x01";

#[derive(Debug, Clone, Deserialize)]
struct DistroIndex {
    distros: Vec<DistroEntry>,
}

#[derive(Debug, Clone, Deserialize)]
struct DistroEntry {
    name: String,
    file: String,
    size: u64,
    sha256: String,
}

/// Resolved kernel module and boot payloads ready to instantiate a Linux micro-VM.
#[derive(Clone)]
pub(crate) struct ResolvedArtifacts {
    pub module: Module,
    pub initrd: Arc<Vec<u8>>,
    pub datadisk_template: Arc<Vec<u8>>,
    pub cmdline: String,
    pub distro_file_path: Option<PathBuf>,
    pub distro_name: Option<String>,
}

pub(crate) struct ArtifactRequest<'a> {
    pub engine: &'a Engine,
    pub runtime_handle: &'a tokio::runtime::Handle,
    pub cache_root: &'a Path,
    pub distro: &'a str,
    pub bundle_path: Option<&'a Path>,
    pub distro_path: Option<&'a Path>,
    pub artifact_base_url: Option<&'a str>,
    pub offline: bool,
    pub cpus: u32,
}

#[derive(Clone, Hash, PartialEq, Eq)]
struct FileFingerprint {
    len: u64,
    mtime_nanos: u128,
}

#[derive(Clone, Hash, PartialEq, Eq)]
struct MemCacheKey {
    cache_root: PathBuf,
    bundle_path: Option<PathBuf>,
    bundle_fp: Option<FileFingerprint>,
    distro: String,
    distro_path: Option<PathBuf>,
    distro_fp: Option<FileFingerprint>,
    artifact_base_url: Option<String>,
}

fn file_fingerprint(path: &Path) -> Option<FileFingerprint> {
    let meta = fs::metadata(path).ok()?;
    let mtime_nanos = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    Some(FileFingerprint {
        len: meta.len(),
        mtime_nanos,
    })
}

fn memory_cache() -> &'static Mutex<VecDeque<(MemCacheKey, ResolvedArtifacts)>> {
    static CACHE: OnceLock<Mutex<VecDeque<(MemCacheKey, ResolvedArtifacts)>>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(VecDeque::new()))
}

fn ensure_private_cache_dir(dir: &Path) -> Result<()> {
    if let Ok(meta) = fs::symlink_metadata(dir) {
        if meta.file_type().is_symlink() {
            bail!(
                "refusing to use symlinked OS artifact cache directory {}",
                dir.display()
            );
        }
        if !meta.is_dir() {
            bail!(
                "OS artifact cache path {} is not a directory",
                dir.display()
            );
        }
    } else {
        fs::create_dir_all(dir)?;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let meta = fs::symlink_metadata(dir)?;
        if meta.file_type().is_symlink() {
            bail!(
                "refusing to use symlinked OS artifact cache directory {}",
                dir.display()
            );
        }
        // SAFETY: `libc::geteuid` is an infallible POSIX syscall with no preconditions.
        let euid = unsafe { libc::geteuid() };
        if meta.uid() != euid {
            bail!(
                "OS artifact cache directory {} is owned by uid {}, expected {}",
                dir.display(),
                meta.uid(),
                euid
            );
        }
        let _ = fs::set_permissions(dir, fs::Permissions::from_mode(0o700));
    }
    Ok(())
}

fn verify_private_regular_file(path: &Path) -> Result<bool> {
    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(e) => return Err(e.into()),
    };
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Ok(false);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        // SAFETY: `libc::geteuid` is an infallible POSIX syscall with no preconditions.
        let euid = unsafe { libc::geteuid() };
        if meta.uid() != euid || (meta.permissions().mode() & 0o022) != 0 {
            return Ok(false);
        }
    }
    Ok(true)
}

pub(crate) fn sha256_hex(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

pub(crate) fn sha256_file(path: &Path) -> Result<String> {
    let mut f = File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hasher
        .finalize()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect())
}

fn is_loopback_url(url: &url::Url) -> bool {
    match url.host() {
        Some(url::Host::Ipv4(ip)) => ip.is_loopback(),
        Some(url::Host::Ipv6(ip)) => ip.is_loopback(),
        Some(url::Host::Domain(host)) => host.eq_ignore_ascii_case("localhost"),
        None => false,
    }
}

fn validate_remote_url(raw: &str) -> Result<url::Url> {
    let parsed = url::Url::parse(raw).map_err(|e| format_err!("invalid URL {raw:?}: {e}"))?;
    match parsed.scheme() {
        "https" => Ok(parsed),
        "http" if is_loopback_url(&parsed) => Ok(parsed),
        scheme => bail!("refusing non-HTTPS remote artifact URL scheme {scheme:?} ({raw})"),
    }
}

fn validate_redirect_url(initial_was_https: bool, raw: &str) -> Result<url::Url> {
    let parsed = validate_remote_url(raw)?;
    if initial_was_https && (parsed.scheme() != "https" || is_loopback_url(&parsed)) {
        bail!(
            "refusing insecure or loopback redirect from HTTPS artifact URL to {parsed}"
        );
    }
    Ok(parsed)
}

fn resolve_artifact_base(explicit: Option<&str>) -> Result<Option<String>> {
    let raw = explicit
        .map(str::to_string)
        .or_else(|| std::env::var("NANOCELL_OS_ARTIFACT_BASE_URL").ok())
        .or_else(|| std::env::var("UNKERNEL_RS_ARTIFACT_BASE_URL").ok());
    let Some(raw) = raw else {
        return Ok(None);
    };
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    let _ = validate_remote_url(trimmed)?;
    Ok(Some(trimmed.trim_end_matches('/').to_string()))
}

fn bundle_urls(version: &str, base_override: Option<&str>) -> Vec<String> {
    if let Some(base) = base_override {
        return vec![format!("{base}/v{version}/unkernel.wasm")];
    }
    vec![
        format!("https://cdn.jsdelivr.net/npm/unkernel@{version}/dist/unkernel.wasm"),
        format!("https://unpkg.com/unkernel@{version}/dist/unkernel.wasm"),
    ]
}

fn distro_base_url(version: &str, base_override: Option<&str>) -> String {
    if let Some(base) = base_override {
        return format!("{base}/v{version}/");
    }
    format!("https://github.com/{RELEASE_REPO}/releases/download/v{version}/")
}

fn upstream_unkernel_cache_dirs() -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    if let Ok(d) = std::env::var("UNKERNEL_CACHE_DIR")
        && !d.trim().is_empty()
    {
        dirs.push(PathBuf::from(d.trim()));
    }
    if let Ok(xdg) = std::env::var("XDG_CACHE_HOME")
        && Path::new(xdg.trim()).is_absolute()
    {
        dirs.push(PathBuf::from(xdg.trim()).join("unkernel"));
    }
    if let Ok(lad) = std::env::var("LOCALAPPDATA")
        && !lad.trim().is_empty()
    {
        dirs.push(PathBuf::from(lad.trim()).join("unkernel").join("cache"));
    }
    if let Ok(home) = std::env::var("HOME").or_else(|_| std::env::var("USERPROFILE"))
        && !home.trim().is_empty()
    {
        dirs.push(PathBuf::from(home.trim()).join(".cache").join("unkernel"));
    }
    dirs
}

/// Prepare (resolve/download/verify/compile/cache) the kernel module and optional distro disk.
pub(crate) fn prepare_artifacts(req: &ArtifactRequest<'_>) -> Result<ResolvedArtifacts> {
    let expanded_bundle = req.bundle_path.map(expand_tilde);
    let expanded_distro = req.distro_path.map(expand_tilde);
    let key = MemCacheKey {
        cache_root: req.cache_root.to_path_buf(),
        bundle_fp: expanded_bundle.as_deref().and_then(file_fingerprint),
        bundle_path: expanded_bundle.clone(),
        distro: req.distro.to_string(),
        distro_fp: expanded_distro.as_deref().and_then(file_fingerprint),
        distro_path: expanded_distro.clone(),
        artifact_base_url: req.artifact_base_url.map(str::to_string),
    };
    if let Some(hit) = lock_or_recover(memory_cache())
        .iter()
        .find(|(k, _)| k == &key)
        .map(|(_, v)| v.clone())
    {
        if req.cpus > 1 && hit.module.get_export("kw_secondary_entry").is_none() {
            bail!("multiple vCPUs require an SMP kernel exporting kw_secondary_entry");
        }
        return Ok(hit);
    }

    let version = DEFAULT_UNKERNEL_VERSION;
    let ver_dir = req.cache_root.join(format!("v{version}"));
    ensure_private_cache_dir(req.cache_root)?;
    ensure_private_cache_dir(&ver_dir)?;
    let base_override = resolve_artifact_base(req.artifact_base_url)?;

    let (bundle_file, expected_bundle_sha) = resolve_bundle_file(
        expanded_bundle.as_deref(),
        &ver_dir,
        version,
        base_override.as_deref(),
        req.offline,
        req.runtime_handle,
    )?;

    let (distro_file_path, distro_name) = resolve_distro_file(
        req.distro,
        expanded_distro.as_deref(),
        &ver_dir,
        version,
        base_override.as_deref(),
        req.offline,
        req.runtime_handle,
    )?;

    let mut bundle_bytes = Vec::new();
    File::open(&bundle_file)?
        .take(MAX_BUNDLE_BYTES + 1)
        .read_to_end(&mut bundle_bytes)?;
    if bundle_bytes.len() as u64 > MAX_BUNDLE_BYTES {
        bail!("unkernel.wasm exceeds maximum size ({MAX_BUNDLE_BYTES} bytes)");
    }
    let bundle_sha = sha256_hex(&bundle_bytes);
    if let Some(pin) = expected_bundle_sha.as_deref()
        && bundle_sha != pin
    {
        bail!("unkernel.wasm SHA-256 mismatch (got {bundle_sha}, expected {pin})");
    }

    let parts = BundleParts::parse(&bundle_bytes)?;
    let short_sha = &bundle_sha[..bundle_sha.len().min(16)];
    let cwasm_path = ver_dir.join(format!(
        "unkernel-smp-{short_sha}-wt51-mg1-wait2-{}.cwasm",
        std::env::consts::ARCH
    ));

    let module = load_or_compile_cwasm(req.engine, &cwasm_path, || {
        let smp = parts.smp_kernel()?;
        let with_globals = ensure_mutable_globals_exported(&smp)?;
        let interruptible = interruptible_kernel(&with_globals)?;
        let compiler_engine = crate::wasm_os::vm::cold_compile_engine()?;
        let compiled = Module::new(&compiler_engine, interruptible)?;
        compiled.serialize()
    })?;

    if req.cpus > 1 && module.get_export("kw_secondary_entry").is_none() {
        bail!("multiple vCPUs require an SMP kernel exporting kw_secondary_entry");
    }

    let resolved = ResolvedArtifacts {
        module,
        initrd: Arc::new(parts.initrd.to_vec()),
        datadisk_template: Arc::new(parts.datadisk.to_vec()),
        cmdline: parts.cmdline.to_owned(),
        distro_file_path,
        distro_name,
    };

    {
        let mut cache = lock_or_recover(memory_cache());
        cache.retain(|(k, _)| k != &key);
        while cache.len() >= MAX_MEM_CACHE_ENTRIES {
            cache.pop_front();
        }
        cache.push_back((key, resolved.clone()));
    }
    Ok(resolved)
}

fn resolve_bundle_file(
    explicit: Option<&Path>,
    ver_dir: &Path,
    version: &str,
    base_override: Option<&str>,
    offline: bool,
    rt: &tokio::runtime::Handle,
) -> Result<(PathBuf, Option<String>)> {
    if let Some(p) = explicit {
        if !p.is_file() {
            bail!("unkernel bundle not found at {}", p.display());
        }
        return Ok((p.to_path_buf(), None));
    }
    for env_key in ["NANOCELL_OS_BUNDLE_PATH", "UNKERNEL_BUNDLE_PATH"] {
        if let Ok(val) = std::env::var(env_key) {
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                let p = expand_tilde(Path::new(trimmed));
                if p.is_file() {
                    return Ok((p, None));
                }
            }
        }
    }

    let cached = ver_dir.join("unkernel.wasm");
    if fs::metadata(&cached).is_ok_and(|m| m.is_file() && m.len() <= MAX_BUNDLE_BYTES)
        && sha256_file(&cached).is_ok_and(|sha| sha == DEFAULT_BUNDLE_SHA256)
    {
        return Ok((cached, Some(DEFAULT_BUNDLE_SHA256.to_string())));
    }

    if offline {
        bail!(
            "unkernel.wasm is not cached at {} and offline mode is enabled (provide wasmOs.bundlePath or disable offline)",
            cached.display()
        );
    }

    let _lock = DiskLockGuard::acquire_wait(&cached, ARTIFACT_LOCK_WAIT)?;
    if fs::metadata(&cached).is_ok_and(|m| m.is_file() && m.len() <= MAX_BUNDLE_BYTES)
        && sha256_file(&cached).is_ok_and(|sha| sha == DEFAULT_BUNDLE_SHA256)
    {
        return Ok((cached, Some(DEFAULT_BUNDLE_SHA256.to_string())));
    }

    let urls = bundle_urls(version, base_override);
    let mut last_err = None;
    for url in &urls {
        match rt.block_on(download_file_verified(
            url,
            &cached,
            DEFAULT_BUNDLE_SHA256,
            None,
            MAX_BUNDLE_BYTES,
        )) {
            Ok(()) => return Ok((cached, Some(DEFAULT_BUNDLE_SHA256.to_string()))),
            Err(e) => last_err = Some(format!("{url}: {e}")),
        }
    }
    bail!(
        "failed to download unkernel.wasm: {}",
        last_err.unwrap_or_else(|| "no download URLs configured".to_string())
    )
}

fn resolve_distro_file(
    distro: &str,
    explicit_path: Option<&Path>,
    ver_dir: &Path,
    version: &str,
    base_override: Option<&str>,
    offline: bool,
    rt: &tokio::runtime::Handle,
) -> Result<(Option<PathBuf>, Option<String>)> {
    if let Some(p) = explicit_path {
        if !p.is_file() {
            bail!("distro image not found at {}", p.display());
        }
        return Ok((Some(p.to_path_buf()), Some(distro.to_string())));
    }

    let trimmed = distro.trim();
    if trimmed.is_empty()
        || trimmed.eq_ignore_ascii_case("busybox")
        || trimmed.eq_ignore_ascii_case("none")
    {
        return Ok((None, None));
    }

    // Allow passing a direct `.erofs`/`.ext4` file path in `distro`.
    if trimmed.contains('/')
        || trimmed.contains('\\')
        || trimmed.ends_with(".erofs")
        || trimmed.ends_with(".ext4")
    {
        let p = expand_tilde(Path::new(trimmed));
        if !p.is_file() {
            bail!("distro image not found at {}", p.display());
        }
        return Ok((Some(p), Some(trimmed.to_string())));
    }

    let name = trimmed.to_ascii_lowercase();
    if !name
        .bytes()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
    {
        bail!("invalid distro name {distro:?} (expected 'debian', 'alpine', 'busybox', or image path)");
    }

    let index_path = ver_dir.join("distros.json");
    let base = distro_base_url(version, base_override);

    let index = load_or_fetch_distro_index(&index_path, &base, offline, rt)?;
    let entry = index
        .distros
        .into_iter()
        .find(|d| d.name == name)
        .ok_or_else(|| format_err!("distro {name:?} not found in {base}distros.json"))?;
    validate_distro_entry(&entry)?;

    let local_path = ver_dir.join(&entry.file);
    let mut candidates = vec![local_path.clone()];
    for up_root in upstream_unkernel_cache_dirs() {
        candidates.push(up_root.join(format!("v{version}")).join(&entry.file));
    }

    for cand in &candidates {
        if distro_file_matches(cand, &entry) {
            return Ok((Some(cand.clone()), Some(name)));
        }
    }

    if offline {
        bail!(
            "distro image {name:?} is not cached at {} and offline mode is enabled (provide wasmOs.distroPath or use distro: 'busybox')",
            local_path.display()
        );
    }

    let _lock = DiskLockGuard::acquire_wait(&local_path, ARTIFACT_LOCK_WAIT)?;
    if distro_file_matches(&local_path, &entry) {
        return Ok((Some(local_path), Some(name)));
    }

    let url = format!("{base}{}", entry.file);
    rt.block_on(download_file_verified(
        &url,
        &local_path,
        &entry.sha256,
        Some(entry.size),
        MAX_DISTRO_BYTES,
    ))?;
    Ok((Some(local_path), Some(name)))
}

fn validate_distro_entry(entry: &DistroEntry) -> Result<()> {
    if entry.size == 0
        || entry.size > MAX_DISTRO_BYTES
        || entry.sha256.len() != 64
        || !entry.sha256.bytes().all(|b| b.is_ascii_hexdigit())
    {
        bail!("invalid distro metadata in distros.json for {:?}", entry.name);
    }
    if !entry
        .file
        .as_bytes()
        .first()
        .is_some_and(u8::is_ascii_alphanumeric)
        || !entry
            .file
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
        || entry.file.contains("..")
    {
        bail!("unsafe distro filename {:?} in distros.json", entry.file);
    }
    Ok(())
}

fn distro_file_matches(path: &Path, entry: &DistroEntry) -> bool {
    fs::metadata(path).is_ok_and(|m| m.is_file() && m.len() == entry.size)
        && sha256_file(path).is_ok_and(|sha| sha.eq_ignore_ascii_case(&entry.sha256))
}

fn load_or_fetch_distro_index(
    index_path: &Path,
    base: &str,
    offline: bool,
    rt: &tokio::runtime::Handle,
) -> Result<DistroIndex> {
    if let Ok(text) = fs::read_to_string(index_path)
        && let Ok(parsed) = serde_json::from_str::<DistroIndex>(&text)
    {
        return Ok(parsed);
    }
    if offline {
        bail!(
            "distro index not cached at {} and offline mode is enabled",
            index_path.display()
        );
    }
    let _lock = DiskLockGuard::acquire_wait(index_path, ARTIFACT_LOCK_WAIT)?;
    if let Ok(text) = fs::read_to_string(index_path)
        && let Ok(parsed) = serde_json::from_str::<DistroIndex>(&text)
    {
        return Ok(parsed);
    }
    let url = format!("{base}distros.json");
    let text = rt.block_on(fetch_text(&url))?;
    let parsed: DistroIndex =
        serde_json::from_str(&text).map_err(|e| format_err!("parse {url}: {e}"))?;
    let _ = write_atomic(index_path, text.as_bytes(), false);
    Ok(parsed)
}

// ==================== Wasmtime 51 .cwasm Disk Cache ====================

fn load_or_compile_cwasm(
    engine: &Engine,
    cache_path: &Path,
    compile_serialized: impl FnOnce() -> Result<Vec<u8>>,
) -> Result<Module> {
    if let Some(module) = try_load_cwasm(engine, cache_path) {
        return Ok(module);
    }
    let _lock = DiskLockGuard::acquire_wait(cache_path, ARTIFACT_LOCK_WAIT)?;
    if let Some(module) = try_load_cwasm(engine, cache_path) {
        return Ok(module);
    }
    let serialized = compile_serialized()?;
    let _ = store_cwasm(cache_path, &serialized);
    // SAFETY: `serialized` was just produced by `cold_compile_engine()` with compatible
    // Wasmtime 51 tunables and target flags for `engine`.
    unsafe { Module::deserialize(engine, &serialized) }
}

fn try_load_cwasm(engine: &Engine, cache_path: &Path) -> Option<Module> {
    if !verify_private_regular_file(cache_path).unwrap_or(false) {
        return None;
    }
    let raw = fs::read(cache_path).ok()?;
    if raw.len() <= CWASM_MAGIC.len() + 32 || &raw[..CWASM_MAGIC.len()] != CWASM_MAGIC {
        return None;
    }
    let stored_digest = &raw[CWASM_MAGIC.len()..CWASM_MAGIC.len() + 32];
    let payload = &raw[CWASM_MAGIC.len() + 32..];
    if Sha256::digest(payload).as_slice() != stored_digest {
        return None;
    }
    // SAFETY: `payload` was produced by `Module::serialize` for this exact Wasmtime 51 engine
    // configuration and architecture (encoded in `cache_path` and `CWASM_MAGIC`), verified to
    // reside in a non-symlink user-private regular file, and its SHA-256 integrity header
    // matched before deserialization.
    unsafe { Module::deserialize(engine, payload).ok() }
}

fn store_cwasm(cache_path: &Path, payload: &[u8]) -> Result<()> {
    let digest = Sha256::digest(payload);
    let mut framed = Vec::with_capacity(CWASM_MAGIC.len() + 32 + payload.len());
    framed.extend_from_slice(CWASM_MAGIC);
    framed.extend_from_slice(digest.as_slice());
    framed.extend_from_slice(payload);
    write_atomic(cache_path, &framed, true)
}

fn write_atomic(dest: &Path, data: &[u8], private_mode: bool) -> Result<()> {
    if let Some(parent) = dest.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    let mut rand = [0u8; 6];
    fill_random(&mut rand);
    let hex: String = rand.iter().map(|b| format!("{b:02x}")).collect();
    let mut tmp_os = dest.as_os_str().to_os_string();
    tmp_os.push(format!(".tmp-{}-{hex}", std::process::id()));
    let tmp_path = PathBuf::from(tmp_os);

    let write_res = (|| -> Result<()> {
        let mut f = File::create(&tmp_path)?;
        #[cfg(unix)]
        if private_mode {
            use std::os::unix::fs::PermissionsExt;
            let _ = f.set_permissions(fs::Permissions::from_mode(0o600));
        }
        #[cfg(not(unix))]
        let _ = private_mode;
        f.write_all(data)?;
        f.sync_all()?;
        drop(f);
        fs::rename(&tmp_path, dest)?;
        Ok(())
    })();
    if write_res.is_err() {
        let _ = fs::remove_file(&tmp_path);
    }
    write_res
}

// ==================== Async HTTPS Downloader (hyper + tokio-rustls) ====================

trait AsyncStream: AsyncRead + AsyncWrite + Send + Sync + Unpin + 'static {}
impl<T> AsyncStream for T where T: AsyncRead + AsyncWrite + Send + Sync + Unpin + 'static {}

/// Minimal adapter bridging Tokio `AsyncRead`/`AsyncWrite` to Hyper 1's `hyper::rt` traits.
struct TokioIo<T>(T);

impl<T: AsyncRead + Unpin> hyper::rt::Read for TokioIo<T> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        mut buf: hyper::rt::ReadBufCursor<'_>,
    ) -> Poll<std::io::Result<()>> {
        // SAFETY: `ReadBuf::uninit` only writes initialized bytes and advances `filled` via `buf.advance`.
        let filled = unsafe {
            let mut tbuf = ReadBuf::uninit(buf.as_mut());
            match Pin::new(&mut self.0).poll_read(cx, &mut tbuf) {
                Poll::Ready(Ok(())) => tbuf.filled().len(),
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        };
        // SAFETY: `poll_read` initialized `filled` bytes in `buf.as_mut()`.
        unsafe {
            buf.advance(filled);
        }
        Poll::Ready(Ok(()))
    }
}

impl<T: AsyncWrite + Unpin> hyper::rt::Write for TokioIo<T> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.0).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.0).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.0).poll_shutdown(cx)
    }
}

fn should_bypass_proxy(host: &str) -> bool {
    let raw = std::env::var("NO_PROXY")
        .or_else(|_| std::env::var("no_proxy"))
        .unwrap_or_default();
    if raw.trim().is_empty() {
        return false;
    }
    let h = host.trim().to_ascii_lowercase();
    for item in raw.split(',') {
        let token = item.trim().to_ascii_lowercase();
        if token.is_empty() {
            continue;
        }
        if token == "*" {
            return true;
        }
        let stripped = token.trim_start_matches('.');
        if h == stripped || h.ends_with(&format!(".{stripped}")) {
            return true;
        }
    }
    false
}

fn resolve_proxy_for(url: &url::Url) -> Option<ParsedHttpProxy> {
    let host = url.host_str()?;
    if should_bypass_proxy(host) {
        return None;
    }
    let raw = if url.scheme() == "https" {
        std::env::var("HTTPS_PROXY")
            .or_else(|_| std::env::var("https_proxy"))
            .or_else(|_| std::env::var("HTTP_PROXY"))
            .or_else(|_| std::env::var("http_proxy"))
            .ok()
    } else {
        std::env::var("HTTP_PROXY")
            .or_else(|_| std::env::var("http_proxy"))
            .ok()
    }?;
    parse_http_proxy(raw.trim()).ok()
}

async fn open_http_get(raw_url: &str) -> Result<http::Response<hyper::body::Incoming>> {
    let mut current = validate_remote_url(raw_url)?;
    let initial_was_https = current.scheme() == "https";
    for _redirect in 0..=MAX_REDIRECTS {
        let use_tls = current.scheme() == "https";
        let host = current
            .host_str()
            .ok_or_else(|| format_err!("URL missing host: {current}"))?
            .to_string();
        let port = current.port_or_known_default().unwrap_or(if use_tls {
            443
        } else {
            80
        });
        let authority = format!("{host}:{port}");
        let proxy = resolve_proxy_for(&current);

        let connect_fut = async {
            let stream: Box<dyn AsyncStream> = match (&proxy, use_tls) {
                (Some(p), true) => {
                    let tcp = establish_http_connect_tunnel(p, &authority)
                        .await
                        .map_err(|e| format_err!("HTTP proxy CONNECT to {authority} failed: {e}"))?;
                    let connector = build_tls_connector()
                        .map_err(|e| format_err!("TLS connector init failed: {e}"))?;
                    let server_name = tls_server_name_from_host(&host)
                        .map_err(|e| format_err!("invalid TLS server name {host:?}: {e}"))?;
                    Box::new(connector.connect(server_name, tcp).await?)
                }
                (Some(p), false) => Box::new(TcpStream::connect((p.host.as_str(), p.port)).await?),
                (None, true) => {
                    let tcp = TcpStream::connect((host.as_str(), port)).await?;
                    let connector = build_tls_connector()
                        .map_err(|e| format_err!("TLS connector init failed: {e}"))?;
                    let server_name = tls_server_name_from_host(&host)
                        .map_err(|e| format_err!("invalid TLS server name {host:?}: {e}"))?;
                    Box::new(connector.connect(server_name, tcp).await?)
                }
                (None, false) => Box::new(TcpStream::connect((host.as_str(), port)).await?),
            };

            let (sender, conn) = hyper::client::conn::http1::Builder::new()
                .handshake(TokioIo(stream))
                .await?;
            Ok::<_, wasmtime::Error>((sender, conn))
        };

        let (mut sender, conn) = tokio::time::timeout(HTTP_TIMEOUT, connect_fut)
            .await
            .map_err(|_| format_err!("timed out connecting to {current}"))??;
        tokio::spawn(async move {
            let _ = conn.await;
        });

        let target_uri = if proxy.is_some() && !use_tls {
            current.as_str().to_string()
        } else {
            match current.query() {
                Some(q) => format!("{}?{q}", current.path()),
                None => current.path().to_string(),
            }
        };
        let host_header = match current.port() {
            Some(p) => format!("{host}:{p}"),
            None => host.clone(),
        };
        let mut req_builder = Request::builder()
            .method("GET")
            .uri(target_uri)
            .header("Host", host_header)
            .header("User-Agent", "nanocell-os/0.3")
            .header("Connection", "close");
        if let Some(auth) = proxy.as_ref().filter(|_| !use_tls).and_then(|p| p.basic_auth.as_deref()) {
            req_builder = req_builder.header("Proxy-Authorization", auth);
        }
        let req = req_builder.body(Empty::<Bytes>::new())?;
        let resp = tokio::time::timeout(HTTP_TIMEOUT, sender.send_request(req))
            .await
            .map_err(|_| format_err!("HTTP request to {current} timed out"))??;

        let status = resp.status();
        if status.is_redirection()
            && let Some(loc) = resp
                .headers()
                .get(http::header::LOCATION)
                .and_then(|v| v.to_str().ok())
        {
            let next = current
                .join(loc)
                .map_err(|e| format_err!("invalid redirect location {loc:?}: {e}"))?;
            current = validate_redirect_url(initial_was_https, next.as_str())?;
            continue;
        }
        if status != StatusCode::OK {
            bail!("GET {current} failed with HTTP {status}");
        }
        return Ok(resp);
    }
    bail!("too many redirects downloading {raw_url}")
}

async fn fetch_text(url: &str) -> Result<String> {
    let mut resp = open_http_get(url).await?;
    let mut buf = Vec::new();
    while let Some(frame) = tokio::time::timeout(HTTP_TIMEOUT, resp.body_mut().frame())
        .await
        .map_err(|_| format_err!("timed out reading {url}"))?
    {
        let frame = frame?;
        if let Some(chunk) = frame.data_ref() {
            if buf.len().saturating_add(chunk.len()) > MAX_INDEX_BYTES {
                bail!("response from {url} exceeded {MAX_INDEX_BYTES} bytes");
            }
            buf.extend_from_slice(chunk);
        }
    }
    String::from_utf8(buf).map_err(|e| format_err!("invalid UTF-8 response from {url}: {e}"))
}

async fn download_file_verified(
    url: &str,
    dest: &Path,
    expected_sha256: &str,
    expected_size: Option<u64>,
    max_bytes: u64,
) -> Result<()> {
    if let Some(parent) = dest.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    let mut rand = [0u8; 6];
    fill_random(&mut rand);
    let hex: String = rand.iter().map(|b| format!("{b:02x}")).collect();
    let mut tmp_os = dest.as_os_str().to_os_string();
    tmp_os.push(format!(".part-{}-{hex}", std::process::id()));
    let tmp_path = PathBuf::from(tmp_os);

    let limit = expected_size.unwrap_or(max_bytes).min(max_bytes);
    let res = async {
        let mut resp = open_http_get(url).await?;
        let mut out = File::create(&tmp_path)?;
        let mut hasher = Sha256::new();
        let mut written = 0u64;

        while let Some(frame) = tokio::time::timeout(HTTP_TIMEOUT, resp.body_mut().frame())
            .await
            .map_err(|_| format_err!("timed out downloading {url}"))?
        {
            let frame = frame?;
            if let Some(chunk) = frame.data_ref() {
                written = written.saturating_add(chunk.len() as u64);
                if written > limit {
                    bail!("{url}: download exceeded size limit ({limit} bytes)");
                }
                out.write_all(chunk)?;
                hasher.update(chunk);
            }
        }
        out.sync_all()?;
        drop(out);

        if let Some(exp) = expected_size
            && written != exp
        {
            bail!("{url}: downloaded {written} bytes, expected {exp}");
        }
        let got: String = hasher
            .finalize()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        if !got.eq_ignore_ascii_case(expected_sha256) {
            bail!("{url}: SHA-256 mismatch (got {got}, expected {expected_sha256})");
        }
        fs::rename(&tmp_path, dest)?;
        Ok(())
    }
    .await;

    if res.is_err() {
        let _ = fs::remove_file(&tmp_path);
    }
    res
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_artifact_urls() {
        assert!(validate_remote_url("https://cdn.example.com/unkernel.wasm").is_ok());
        assert!(validate_remote_url("http://127.0.0.1:8080/unkernel.wasm").is_ok());
        assert!(validate_remote_url("http://remote.example.com/unkernel.wasm").is_err());
        assert!(validate_remote_url("file:///etc/passwd").is_err());

        // HTTPS must never downgrade to HTTP or redirect to loopback.
        assert!(validate_redirect_url(true, "https://mirror.example.com/a.wasm").is_ok());
        assert!(validate_redirect_url(true, "http://127.0.0.1:8080/a.wasm").is_err());
        assert!(validate_redirect_url(true, "https://127.0.0.1/a.wasm").is_err());
        assert!(validate_redirect_url(true, "https://localhost/a.wasm").is_err());
        assert!(validate_redirect_url(false, "http://127.0.0.1:9000/a.wasm").is_ok());
    }
}
