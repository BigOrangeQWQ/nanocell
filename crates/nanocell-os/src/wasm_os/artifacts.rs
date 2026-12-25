//! Artifact resolution, SHA-256 verified HTTPS downloads (`hyper` + `tokio-rustls`),
//! native `kwpatch` SMP unpacking, and Wasmtime 51 `.cwasm` AOT caching for `wasm-os`.

use std::collections::VecDeque;
use std::fs::{self, File};
use std::hash::{Hash, Hasher};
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
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;
use wasmtime::{Engine, Module, Result, bail, format_err};

use crate::paths::expand_tilde;
use crate::wasm_os::disk::DiskLockGuard;
use crate::wasm_os::kernel_wait::interruptible_kernel;
use crate::wasm_os::kwpatch::{BundleParts, ensure_mutable_globals_exported};
use crate::wasm_os::sync_util::{fill_random_best_effort, lock_or_recover};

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
const BUNDLE_META_MAGIC: &[u8; 8] = b"NCBM\0\0\x01\0";

const KWBOX_9P_MOUNT_OPTS_ORIG: &[u8] =
    b"trans=fd,rfdno=%d,wfdno=%d,version=9p2000.L,aname=%s,cache=readahead,metatimeout=1000,noxattr,access=client,msize=131072\0";

/// Permanent guest 9P mount options override raising `msize` from 128 KiB to 512 KiB (exact 120 bytes).
const KWBOX_9P_MOUNT_OPTS_512K: &str = "trans=fd,rfdno=%d,wfdno=%d,version=9p2000.L,aname=%s,cache=readahead,metatimeout=1000,noxattr,access=client,msize=524288";

pub(crate) fn patch_initrd_kwbox_9p_opts(initrd: &[u8], replacement: &str) -> Option<Vec<u8>> {
    let orig_str_len = KWBOX_9P_MOUNT_OPTS_ORIG.len() - 1; // 120 bytes
    let rep_bytes = replacement.as_bytes();
    if rep_bytes.len() > orig_str_len || rep_bytes.contains(&0) {
        return None;
    }
    let pos = initrd
        .windows(KWBOX_9P_MOUNT_OPTS_ORIG.len())
        .position(|w| w == KWBOX_9P_MOUNT_OPTS_ORIG)?;
    // Ensure uniqueness so we never accidentally patch an unexpected location.
    if initrd[pos + 1..]
        .windows(KWBOX_9P_MOUNT_OPTS_ORIG.len())
        .any(|w| w == KWBOX_9P_MOUNT_OPTS_ORIG)
    {
        return None;
    }
    let mut patched = initrd.to_vec();
    patched[pos..pos + rep_bytes.len()].copy_from_slice(rep_bytes);
    patched[pos + rep_bytes.len()..pos + KWBOX_9P_MOUNT_OPTS_ORIG.len()].fill(0);
    Some(patched)
}

struct Sha256StdHasher<'a>(&'a mut Sha256);

impl Hasher for Sha256StdHasher<'_> {
    fn finish(&self) -> u64 {
        0
    }

    fn write(&mut self, bytes: &[u8]) {
        self.0.update(bytes);
    }
}

/// Stable compatibility tag incorporating host arch/OS and Wasmtime's exact
/// `Engine::precompile_compatibility_hash()` (CPU features, Cranelift settings, Wasmtime version).
pub(crate) fn engine_compat_tag(engine: &Engine) -> String {
    let mut hasher = Sha256::new();
    hasher.update(std::env::consts::ARCH.as_bytes());
    hasher.update(b"-");
    hasher.update(std::env::consts::OS.as_bytes());
    hasher.update(b"|");
    engine
        .precompile_compatibility_hash()
        .hash(&mut Sha256StdHasher(&mut hasher));
    let digest = hasher.finalize();
    let mut hex = String::with_capacity(16);
    for b in &digest[..8] {
        use std::fmt::Write as _;
        let _ = write!(&mut hex, "{b:02x}");
    }
    hex
}

#[derive(Debug, Clone, Hash, PartialEq, Eq, Serialize, Deserialize)]
struct DiskFileFingerprint {
    len: u64,
    mtime_sec: i64,
    mtime_nsec: u32,
    dev: u64,
    ino: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct VerifiedStatIndex {
    fp: DiskFileFingerprint,
    sha256: String,
}

fn disk_file_fingerprint(path: &Path) -> Option<DiskFileFingerprint> {
    let meta = fs::metadata(path).ok()?;
    let modified = meta.modified().ok()?;
    let (mtime_sec, mtime_nsec) = match modified.duration_since(UNIX_EPOCH) {
        Ok(d) => (d.as_secs() as i64, d.subsec_nanos()),
        Err(e) => {
            let d = e.duration();
            (-(d.as_secs() as i64), d.subsec_nanos())
        }
    };
    #[cfg(unix)]
    let (dev, ino) = {
        use std::os::unix::fs::MetadataExt;
        (meta.dev(), meta.ino())
    };
    #[cfg(not(unix))]
    let (dev, ino) = (0u64, 0u64);
    Some(DiskFileFingerprint {
        len: meta.len(),
        mtime_sec,
        mtime_nsec,
        dev,
        ino,
    })
}

fn stat_index_path(ver_dir: &Path, target: &Path) -> PathBuf {
    let canonical = fs::canonicalize(target).unwrap_or_else(|_| target.to_path_buf());
    let key = sha256_hex(canonical.to_string_lossy().as_bytes());
    ver_dir.join(format!("stat-{}.idx.json", &key[..16]))
}

fn try_verified_sha256(ver_dir: &Path, target: &Path) -> Option<String> {
    let idx_path = stat_index_path(ver_dir, target);
    if !verify_private_regular_file(&idx_path).unwrap_or(false) {
        return None;
    }
    let current_fp = disk_file_fingerprint(target)?;
    let raw = fs::read(&idx_path).ok()?;
    let parsed: VerifiedStatIndex = serde_json::from_slice(&raw).ok()?;
    (parsed.fp == current_fp && parsed.sha256.len() == 64).then_some(parsed.sha256)
}

fn write_verified_sha256(ver_dir: &Path, target: &Path, sha256: &str) {
    let Some(fp) = disk_file_fingerprint(target) else {
        return;
    };
    let idx_path = stat_index_path(ver_dir, target);
    let entry = VerifiedStatIndex {
        fp,
        sha256: sha256.to_string(),
    };
    if let Ok(bytes) = serde_json::to_vec(&entry) {
        let _ = write_atomic(&idx_path, &bytes, true);
    }
}

struct BundleMetaPayload {
    cmdline: String,
    initrd: Arc<Vec<u8>>,
    datadisk: Arc<Vec<u8>>,
}

struct CompiledBundleArtifacts {
    module: Module,
    initrd: Arc<Vec<u8>>,
    datadisk: Arc<Vec<u8>>,
    cmdline: String,
    kernel_sha256: String,
}

fn try_load_bundle_meta(path: &Path) -> Option<BundleMetaPayload> {
    if !verify_private_regular_file(path).unwrap_or(false) {
        return None;
    }
    let raw = fs::read(path).ok()?;
    if raw.len() < BUNDLE_META_MAGIC.len() + 12 || &raw[..8] != BUNDLE_META_MAGIC {
        return None;
    }
    let mut p = 8usize;
    let take_slice = |p: &mut usize| -> Option<&[u8]> {
        let len_end = p.checked_add(4)?;
        let len_bytes: [u8; 4] = raw.get(*p..len_end)?.try_into().ok()?;
        let len = u32::from_le_bytes(len_bytes) as usize;
        *p = len_end;
        let data_end = p.checked_add(len)?;
        let slice = raw.get(*p..data_end)?;
        *p = data_end;
        Some(slice)
    };
    let cmdline_bytes = take_slice(&mut p)?;
    let initrd_bytes = take_slice(&mut p)?;
    let datadisk_bytes = take_slice(&mut p)?;
    if p != raw.len() {
        return None;
    }
    let cmdline = std::str::from_utf8(cmdline_bytes).ok()?.to_owned();
    Some(BundleMetaPayload {
        cmdline,
        initrd: Arc::new(initrd_bytes.to_vec()),
        datadisk: Arc::new(datadisk_bytes.to_vec()),
    })
}

fn store_bundle_meta(path: &Path, cmdline: &str, initrd: &[u8], datadisk: &[u8]) -> Result<()> {
    let cmd_b = cmdline.as_bytes();
    let total = BUNDLE_META_MAGIC.len() + 12 + cmd_b.len() + initrd.len() + datadisk.len();
    let mut buf = Vec::with_capacity(total);
    buf.extend_from_slice(BUNDLE_META_MAGIC);
    buf.extend_from_slice(&u32::try_from(cmd_b.len())?.to_le_bytes());
    buf.extend_from_slice(cmd_b);
    buf.extend_from_slice(&u32::try_from(initrd.len())?.to_le_bytes());
    buf.extend_from_slice(initrd);
    buf.extend_from_slice(&u32::try_from(datadisk.len())?.to_le_bytes());
    buf.extend_from_slice(datadisk);
    write_atomic(path, &buf, true)
}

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
    pub kernel_sha256: String,
    pub distro_file_path: Option<PathBuf>,
    pub distro_name: Option<String>,
    pub distro_sha256: Option<String>,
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
struct MemCacheKey {
    cache_root: PathBuf,
    effective_bundle_path: Option<PathBuf>,
    bundle_fp: Option<DiskFileFingerprint>,
    distro: String,
    effective_distro_path: Option<PathBuf>,
    distro_fp: Option<DiskFileFingerprint>,
    effective_base_url: Option<String>,
}

fn memory_cache() -> &'static Mutex<VecDeque<(MemCacheKey, ResolvedArtifacts)>> {
    static CACHE: OnceLock<Mutex<VecDeque<(MemCacheKey, ResolvedArtifacts)>>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(VecDeque::new()))
}

fn memory_cache_lookup(key: &MemCacheKey, engine: &Engine) -> Option<ResolvedArtifacts> {
    lock_or_recover(memory_cache())
        .iter()
        .find(|(k, v)| {
            k == key
                && Engine::same(engine, v.module.engine())
                && v.distro_file_path.as_deref().is_none_or(Path::is_file)
        })
        .map(|(_, v)| v.clone())
}

fn memory_cache_insert(key: MemCacheKey, engine: &Engine, resolved: ResolvedArtifacts) {
    let mut cache = lock_or_recover(memory_cache());
    cache.retain(|(k, v)| !(k == &key && Engine::same(engine, v.module.engine())));
    while cache.len() >= MAX_MEM_CACHE_ENTRIES {
        cache.pop_front();
    }
    cache.push_back((key, resolved));
}

fn resolve_effective_bundle_override(explicit: Option<&Path>) -> Option<PathBuf> {
    if let Some(p) = explicit {
        return Some(expand_tilde(p));
    }
    for env_key in ["NANOCELL_OS_BUNDLE_PATH", "UNKERNEL_BUNDLE_PATH"] {
        if let Ok(val) = std::env::var(env_key) {
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                let p = expand_tilde(Path::new(trimmed));
                if p.is_file() {
                    return Some(p);
                }
            }
        }
    }
    None
}

fn is_direct_distro_file_arg(trimmed: &str) -> bool {
    trimmed.contains('/')
        || trimmed.contains('\\')
        || trimmed.ends_with(".erofs")
        || trimmed.ends_with(".ext4")
}

fn resolve_effective_distro_override(distro: &str, explicit: Option<&Path>) -> Option<PathBuf> {
    if let Some(p) = explicit {
        return Some(expand_tilde(p));
    }
    let trimmed = distro.trim();
    if !trimmed.is_empty()
        && !trimmed.eq_ignore_ascii_case("busybox")
        && !trimmed.eq_ignore_ascii_case("none")
        && is_direct_distro_file_arg(trimmed)
    {
        return Some(expand_tilde(Path::new(trimmed)));
    }
    None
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
        if meta.uid() != euid || (meta.permissions().mode() & 0o077) != 0 {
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
    let base_override = resolve_artifact_base(req.artifact_base_url)?;
    let effective_bundle_path = resolve_effective_bundle_override(req.bundle_path);
    let effective_distro_path = resolve_effective_distro_override(req.distro, req.distro_path);
    let key = MemCacheKey {
        cache_root: req.cache_root.to_path_buf(),
        bundle_fp: effective_bundle_path
            .as_deref()
            .and_then(disk_file_fingerprint),
        effective_bundle_path: effective_bundle_path.clone(),
        distro: req.distro.to_string(),
        distro_fp: effective_distro_path
            .as_deref()
            .and_then(disk_file_fingerprint),
        effective_distro_path: effective_distro_path.clone(),
        effective_base_url: base_override.clone(),
    };
    if let Some(hit) = memory_cache_lookup(&key, req.engine) {
        if req.cpus > 1 && hit.module.get_export("kw_secondary_entry").is_none() {
            bail!("multiple vCPUs require an SMP kernel exporting kw_secondary_entry");
        }
        return Ok(hit);
    }

    let version = DEFAULT_UNKERNEL_VERSION;
    let ver_dir = req.cache_root.join(format!("v{version}"));
    ensure_private_cache_dir(req.cache_root)?;
    ensure_private_cache_dir(&ver_dir)?;

    let (bundle_file, expected_bundle_sha) = resolve_bundle_file(
        effective_bundle_path.as_deref(),
        &ver_dir,
        version,
        base_override.as_deref(),
        req.offline,
        req.runtime_handle,
    )?;

    let (distro_file_path, distro_name, distro_sha256) = resolve_distro_file(
        req.distro,
        effective_distro_path.as_deref(),
        &ver_dir,
        version,
        base_override.as_deref(),
        req.offline,
        req.runtime_handle,
    )?;

    let compat_tag = engine_compat_tag(req.engine);

    // Fast path: when the private stat-fingerprint index confirms `bundle_file` has not changed
    // AND both the mmapped `.cwasm` and extracted boot metadata exist, skip reading/hashing the
    // full `unkernel.wasm` bundle completely.
    let compiled = if let Some(cached_sha) = try_verified_sha256(&ver_dir, &bundle_file)
        && expected_bundle_sha
            .as_deref()
            .is_none_or(|pin| cached_sha == pin)
    {
        let short_sha = &cached_sha[..cached_sha.len().min(16)];
        let cwasm_path = ver_dir.join(format!(
            "unkernel-smp-{short_sha}-{compat_tag}-mg1-wait2.cwasm"
        ));
        let meta_path = ver_dir.join(format!("unkernel-meta-{short_sha}.bin"));
        if let (Some(module), Some(meta)) = (
            try_load_cwasm(req.engine, &cwasm_path),
            try_load_bundle_meta(&meta_path),
        ) {
            CompiledBundleArtifacts {
                module,
                initrd: meta.initrd,
                datadisk: meta.datadisk,
                cmdline: meta.cmdline,
                kernel_sha256: cached_sha,
            }
        } else {
            load_bundle_and_compile(
                req.engine,
                &ver_dir,
                &bundle_file,
                expected_bundle_sha.as_deref(),
                &compat_tag,
            )?
        }
    } else {
        load_bundle_and_compile(
            req.engine,
            &ver_dir,
            &bundle_file,
            expected_bundle_sha.as_deref(),
            &compat_tag,
        )?
    };

    if req.cpus > 1 && compiled.module.get_export("kw_secondary_entry").is_none() {
        bail!("multiple vCPUs require an SMP kernel exporting kw_secondary_entry");
    }

    let initrd = match patch_initrd_kwbox_9p_opts(&compiled.initrd, KWBOX_9P_MOUNT_OPTS_512K) {
        Some(patched) => Arc::new(patched),
        None => compiled.initrd,
    };

    let resolved = ResolvedArtifacts {
        module: compiled.module,
        initrd,
        datadisk_template: compiled.datadisk,
        cmdline: compiled.cmdline,
        kernel_sha256: compiled.kernel_sha256,
        distro_file_path,
        distro_name,
        distro_sha256,
    };

    memory_cache_insert(key, req.engine, resolved.clone());
    Ok(resolved)
}

fn load_bundle_and_compile(
    engine: &Engine,
    ver_dir: &Path,
    bundle_file: &Path,
    expected_bundle_sha: Option<&str>,
    compat_tag: &str,
) -> Result<CompiledBundleArtifacts> {
    let mut bundle_bytes = Vec::new();
    File::open(bundle_file)?
        .take(MAX_BUNDLE_BYTES + 1)
        .read_to_end(&mut bundle_bytes)?;
    if bundle_bytes.len() as u64 > MAX_BUNDLE_BYTES {
        bail!("unkernel.wasm exceeds maximum size ({MAX_BUNDLE_BYTES} bytes)");
    }
    let bundle_sha = sha256_hex(&bundle_bytes);
    if let Some(pin) = expected_bundle_sha
        && bundle_sha != pin
    {
        bail!("unkernel.wasm SHA-256 mismatch (got {bundle_sha}, expected {pin})");
    }
    write_verified_sha256(ver_dir, bundle_file, &bundle_sha);

    let parts = BundleParts::parse(&bundle_bytes)?;
    let short_sha = &bundle_sha[..bundle_sha.len().min(16)];
    let cwasm_path = ver_dir.join(format!(
        "unkernel-smp-{short_sha}-{compat_tag}-mg1-wait2.cwasm"
    ));
    let meta_path = ver_dir.join(format!("unkernel-meta-{short_sha}.bin"));
    let _ = store_bundle_meta(&meta_path, parts.cmdline, parts.initrd, parts.datadisk);

    let module = load_or_compile_cwasm(engine, &cwasm_path, || {
        let smp = parts.smp_kernel()?;
        let with_globals = ensure_mutable_globals_exported(&smp)?;
        let interruptible = interruptible_kernel(&with_globals)?;
        let compiler_engine = crate::wasm_os::vm::cold_compile_engine()?;
        compiler_engine.precompile_module(&interruptible)
    })?;

    Ok(CompiledBundleArtifacts {
        module,
        initrd: Arc::new(parts.initrd.to_vec()),
        datadisk: Arc::new(parts.datadisk.to_vec()),
        cmdline: parts.cmdline.to_owned(),
        kernel_sha256: bundle_sha,
    })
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
    if bundle_file_matches(ver_dir, &cached, DEFAULT_BUNDLE_SHA256) {
        return Ok((cached, Some(DEFAULT_BUNDLE_SHA256.to_string())));
    }

    if offline {
        bail!(
            "unkernel.wasm is not cached at {} and offline mode is enabled (provide wasmOs.bundlePath or disable offline)",
            cached.display()
        );
    }

    let _lock = DiskLockGuard::acquire_wait(&cached, ARTIFACT_LOCK_WAIT)?;
    if bundle_file_matches(ver_dir, &cached, DEFAULT_BUNDLE_SHA256) {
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
            Ok(()) => {
                write_verified_sha256(ver_dir, &cached, DEFAULT_BUNDLE_SHA256);
                return Ok((cached, Some(DEFAULT_BUNDLE_SHA256.to_string())));
            }
            Err(e) => last_err = Some(format!("{url}: {e}")),
        }
    }
    bail!(
        "failed to download unkernel.wasm: {}",
        last_err.unwrap_or_else(|| "no download URLs configured".to_string())
    )
}

fn bundle_file_matches(ver_dir: &Path, path: &Path, expected_sha256: &str) -> bool {
    if !fs::metadata(path).is_ok_and(|m| m.is_file() && m.len() <= MAX_BUNDLE_BYTES) {
        return false;
    }
    if try_verified_sha256(ver_dir, path)
        .is_some_and(|sha| sha.eq_ignore_ascii_case(expected_sha256))
    {
        return true;
    }
    if sha256_file(path).is_ok_and(|sha| sha.eq_ignore_ascii_case(expected_sha256)) {
        write_verified_sha256(ver_dir, path, expected_sha256);
        return true;
    }
    false
}

fn resolve_or_compute_verified_sha256(ver_dir: &Path, target: &Path) -> Option<String> {
    if let Some(sha) = try_verified_sha256(ver_dir, target) {
        return Some(sha);
    }
    if let Ok(sha) = sha256_file(target) {
        write_verified_sha256(ver_dir, target, &sha);
        return Some(sha);
    }
    None
}

fn resolve_distro_file(
    distro: &str,
    explicit_path: Option<&Path>,
    ver_dir: &Path,
    version: &str,
    base_override: Option<&str>,
    offline: bool,
    rt: &tokio::runtime::Handle,
) -> Result<(Option<PathBuf>, Option<String>, Option<String>)> {
    if let Some(p) = explicit_path {
        if !p.is_file() {
            bail!("distro image not found at {}", p.display());
        }
        let sha = resolve_or_compute_verified_sha256(ver_dir, p);
        return Ok((Some(p.to_path_buf()), Some(distro.to_string()), sha));
    }

    let trimmed = distro.trim();
    if trimmed.is_empty()
        || trimmed.eq_ignore_ascii_case("busybox")
        || trimmed.eq_ignore_ascii_case("none")
    {
        return Ok((None, None, None));
    }

    // Allow passing a direct `.erofs`/`.ext4` file path in `distro`.
    if is_direct_distro_file_arg(trimmed) {
        let p = expand_tilde(Path::new(trimmed));
        if !p.is_file() {
            bail!("distro image not found at {}", p.display());
        }
        let sha = resolve_or_compute_verified_sha256(ver_dir, &p);
        return Ok((Some(p), Some(trimmed.to_string()), sha));
    }

    let name = trimmed.to_ascii_lowercase();
    if !name
        .bytes()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
    {
        bail!("invalid distro name {distro:?} (expected 'debian', 'alpine', 'busybox', or image path)");
    }

    let base = distro_base_url(version, base_override);

    let index = load_or_fetch_distro_index(ver_dir, &base, base_override, offline, rt)?;
    let entry = index
        .distros
        .into_iter()
        .find(|d| d.name == name)
        .ok_or_else(|| format_err!("distro {name:?} not found in {base}distros.json"))?;
    validate_distro_entry(&entry)?;
    let verified_sha = entry.sha256.to_ascii_lowercase();

    let local_path = ver_dir.join(&entry.file);
    let mut candidates = vec![local_path.clone()];
    for up_root in upstream_unkernel_cache_dirs() {
        candidates.push(up_root.join(format!("v{version}")).join(&entry.file));
    }

    for cand in &candidates {
        if distro_file_matches(ver_dir, cand, &entry) {
            return Ok((Some(cand.clone()), Some(name), Some(verified_sha)));
        }
    }

    if offline {
        bail!(
            "distro image {name:?} is not cached at {} and offline mode is enabled (provide wasmOs.distroPath or use distro: 'busybox')",
            local_path.display()
        );
    }

    let _lock = DiskLockGuard::acquire_wait(&local_path, ARTIFACT_LOCK_WAIT)?;
    if distro_file_matches(ver_dir, &local_path, &entry) {
        return Ok((Some(local_path), Some(name), Some(verified_sha)));
    }

    let url = format!("{base}{}", entry.file);
    rt.block_on(download_file_verified(
        &url,
        &local_path,
        &entry.sha256,
        Some(entry.size),
        MAX_DISTRO_BYTES,
    ))?;
    write_verified_sha256(ver_dir, &local_path, &verified_sha);
    Ok((Some(local_path), Some(name), Some(verified_sha)))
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

fn distro_file_matches(ver_dir: &Path, path: &Path, entry: &DistroEntry) -> bool {
    if !fs::metadata(path).is_ok_and(|m| m.is_file() && m.len() == entry.size) {
        return false;
    }
    if try_verified_sha256(ver_dir, path).is_some_and(|sha| sha.eq_ignore_ascii_case(&entry.sha256))
    {
        return true;
    }
    if sha256_file(path).is_ok_and(|sha| sha.eq_ignore_ascii_case(&entry.sha256)) {
        write_verified_sha256(ver_dir, path, &entry.sha256);
        return true;
    }
    false
}

fn distro_index_cache_path(
    ver_dir: &Path,
    base: &str,
    base_override: Option<&str>,
) -> PathBuf {
    if base_override.is_some() {
        let hash = sha256_hex(base.as_bytes());
        ver_dir.join(format!("distros-{}.json", &hash[..16]))
    } else {
        ver_dir.join("distros.json")
    }
}

fn load_or_fetch_distro_index(
    ver_dir: &Path,
    base: &str,
    base_override: Option<&str>,
    offline: bool,
    rt: &tokio::runtime::Handle,
) -> Result<DistroIndex> {
    let index_path = distro_index_cache_path(ver_dir, base, base_override);
    if let Ok(text) = fs::read_to_string(&index_path)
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
    let _lock = DiskLockGuard::acquire_wait(&index_path, ARTIFACT_LOCK_WAIT)?;
    if let Ok(text) = fs::read_to_string(&index_path)
        && let Ok(parsed) = serde_json::from_str::<DistroIndex>(&text)
    {
        return Ok(parsed);
    }
    let url = format!("{base}distros.json");
    let text = rt.block_on(fetch_text(&url))?;
    let parsed: DistroIndex =
        serde_json::from_str(&text).map_err(|e| format_err!("parse {url}: {e}"))?;
    let _ = write_atomic(&index_path, text.as_bytes(), false);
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
    let write_ok = write_atomic(cache_path, &serialized, true).is_ok();
    if write_ok {
        // Prefer file-backed zero-copy mmap (`deserialize_file`) so pages are demand-paged
        // and shareable across processes.
        // SAFETY: `cache_path` was just atomically written inside our 0700 private cache dir
        // from `cold_compile_engine().precompile_module(...)` with matching Wasmtime 51 settings.
        if let Ok(module) = unsafe { Module::deserialize_file(engine, cache_path) } {
            return Ok(module);
        }
    }
    // SAFETY: `serialized` was just produced by `cold_compile_engine().precompile_module(...)`
    // with compatible Wasmtime 51 tunables and target flags for `engine`.
    unsafe { Module::deserialize(engine, &serialized) }
}

fn try_load_cwasm(engine: &Engine, cache_path: &Path) -> Option<Module> {
    if !verify_private_regular_file(cache_path).unwrap_or(false) {
        return None;
    }
    // SAFETY: `cache_path` resides in our 0700 UID-verified private cache dir, was verified to
    // be a non-symlink regular file with 0600 permissions, and is keyed by bundle SHA-256 +
    // `Engine::precompile_compatibility_hash()`. Wasmtime validates its internal ELF/header
    // compatibility hash during `deserialize_file`.
    match unsafe { Module::deserialize_file(engine, cache_path) } {
        Ok(module) => Some(module),
        Err(_) => {
            // Self-heal corrupted or incompatible `.cwasm` artifacts cleanly.
            let _ = fs::remove_file(cache_path);
            None
        }
    }
}

fn write_atomic(dest: &Path, data: &[u8], private_mode: bool) -> Result<()> {
    if let Some(parent) = dest.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    let mut rand = [0u8; 6];
    fill_random_best_effort(&mut rand);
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

fn strip_ipv6_brackets(host: &str) -> &str {
    host.strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host)
}

fn should_bypass_proxy_with_list(host: &str, raw: &str) -> bool {
    if raw.trim().is_empty() {
        return false;
    }
    let h = strip_ipv6_brackets(host.trim()).to_ascii_lowercase();
    for item in raw.split(',') {
        let token = strip_ipv6_brackets(item.trim()).to_ascii_lowercase();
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

fn should_bypass_proxy(host: &str) -> bool {
    let raw = std::env::var("NO_PROXY")
        .or_else(|_| std::env::var("no_proxy"))
        .unwrap_or_default();
    should_bypass_proxy_with_list(host, &raw)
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
        let connect_host = strip_ipv6_brackets(&host);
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
                (Some(p), false) => Box::new(
                    TcpStream::connect((strip_ipv6_brackets(p.host.as_str()), p.port)).await?,
                ),
                (None, true) => {
                    let tcp = TcpStream::connect((connect_host, port)).await?;
                    let connector = build_tls_connector()
                        .map_err(|e| format_err!("TLS connector init failed: {e}"))?;
                    let server_name = tls_server_name_from_host(&host)
                        .map_err(|e| format_err!("invalid TLS server name {host:?}: {e}"))?;
                    Box::new(connector.connect(server_name, tcp).await?)
                }
                (None, false) => Box::new(TcpStream::connect((connect_host, port)).await?),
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
    fill_random_best_effort(&mut rand);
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

    #[test]
    fn cold_and_shared_engines_match_compat_tag_and_cwasm_cache_self_heals() {
        let shared = crate::wasm_os::vm::shared_engine().unwrap();
        let cold = crate::wasm_os::vm::cold_compile_engine().unwrap();
        assert_eq!(engine_compat_tag(&shared), engine_compat_tag(&cold));

        let dir = tempfile::tempdir().unwrap();
        ensure_private_cache_dir(dir.path()).unwrap();

        // 1. Bundle meta round-trip & stat index validation.
        let meta_path = dir.path().join("meta.bin");
        store_bundle_meta(&meta_path, "console=hvc0", b"initrd-bytes", b"disk-bytes").unwrap();
        let meta = try_load_bundle_meta(&meta_path).unwrap();
        assert_eq!(meta.cmdline, "console=hvc0");
        assert_eq!(meta.initrd.as_slice(), b"initrd-bytes");
        assert_eq!(meta.datadisk.as_slice(), b"disk-bytes");

        let target = dir.path().join("sample.bin");
        fs::write(&target, b"hello-artifact").unwrap();
        let digest = sha256_hex(b"hello-artifact");
        write_verified_sha256(dir.path(), &target, &digest);
        assert_eq!(
            try_verified_sha256(dir.path(), &target).as_deref(),
            Some(digest.as_str())
        );
        // Modifying file invalidates the stat fingerprint.
        fs::write(&target, b"hello-artifact-v2").unwrap();
        assert!(try_verified_sha256(dir.path(), &target).is_none());

        // 2. `.cwasm` deserialize_file cache hit and self-heal on corruption.
        let empty_wasm = b"\0asm\x01\0\0\0";
        let cwasm_path = dir.path().join("tiny.cwasm");
        let mut compiles = 0usize;
        let _m1 = load_or_compile_cwasm(&shared, &cwasm_path, || {
            compiles += 1;
            cold.precompile_module(empty_wasm)
        })
        .unwrap();
        assert_eq!(compiles, 1);

        // Second load hits mmap deserialize_file with zero recompilation.
        let _m2 = load_or_compile_cwasm(&shared, &cwasm_path, || {
            compiles += 1;
            cold.precompile_module(empty_wasm)
        })
        .unwrap();
        assert_eq!(compiles, 1);

        // Corrupt `.cwasm` self-heals cleanly.
        write_atomic(&cwasm_path, b"corrupt-cwasm-payload", true).unwrap();
        let _m3 = load_or_compile_cwasm(&shared, &cwasm_path, || {
            compiles += 1;
            cold.precompile_module(empty_wasm)
        })
        .unwrap();
        assert_eq!(compiles, 2);
    }

    #[test]
    fn ipv6_brackets_stripped_for_connect_and_no_proxy() {
        assert_eq!(strip_ipv6_brackets("[::1]"), "::1");
        assert_eq!(strip_ipv6_brackets("[2001:db8::1]"), "2001:db8::1");
        assert_eq!(strip_ipv6_brackets("example.com"), "example.com");

        assert!(should_bypass_proxy_with_list("[::1]", "::1"));
        assert!(should_bypass_proxy_with_list("[::1]", "[::1]"));
        assert!(should_bypass_proxy_with_list("::1", "[::1]"));
        assert!(should_bypass_proxy_with_list("[2001:DB8::1]", "localhost,2001:db8::1"));
        assert!(!should_bypass_proxy_with_list("[::1]", "127.0.0.1,localhost"));
    }

    #[test]
    fn memory_cache_isolates_engines_and_invalidates_deleted_distro_file() {
        let dir = tempfile::tempdir().unwrap();
        let distro_file = dir.path().join("custom.erofs");
        fs::write(&distro_file, b"fake-erofs").unwrap();

        let eng1 = Engine::default();
        let eng2 = Engine::default();
        let empty_wasm = b"\0asm\x01\0\0\0";
        let mod1 = Module::new(&eng1, empty_wasm).unwrap();
        let mod2 = Module::new(&eng2, empty_wasm).unwrap();

        let key = MemCacheKey {
            cache_root: dir.path().to_path_buf(),
            effective_bundle_path: None,
            bundle_fp: None,
            distro: "custom".to_string(),
            effective_distro_path: Some(distro_file.clone()),
            distro_fp: disk_file_fingerprint(&distro_file),
            effective_base_url: None,
        };
        let art1 = ResolvedArtifacts {
            module: mod1,
            initrd: Arc::new(Vec::new()),
            datadisk_template: Arc::new(Vec::new()),
            cmdline: "e1".to_string(),
            kernel_sha256: "sha1".to_string(),
            distro_file_path: Some(distro_file.clone()),
            distro_name: Some("custom".to_string()),
            distro_sha256: Some("0".repeat(64)),
        };
        let art2 = ResolvedArtifacts {
            module: mod2,
            initrd: Arc::new(Vec::new()),
            datadisk_template: Arc::new(Vec::new()),
            cmdline: "e2".to_string(),
            kernel_sha256: "sha2".to_string(),
            distro_file_path: Some(distro_file.clone()),
            distro_name: Some("custom".to_string()),
            distro_sha256: Some("1".repeat(64)),
        };

        memory_cache_insert(key.clone(), &eng1, art1);
        assert!(memory_cache_lookup(&key, &eng1).is_some());
        // Different Engine must not hit eng1's entry.
        assert!(memory_cache_lookup(&key, &eng2).is_none());

        // Inserting for eng2 must NOT evict eng1's entry.
        memory_cache_insert(key.clone(), &eng2, art2);
        assert_eq!(memory_cache_lookup(&key, &eng1).unwrap().cmdline, "e1");
        assert_eq!(memory_cache_lookup(&key, &eng2).unwrap().cmdline, "e2");

        // Deleting the cached distro file on disk invalidates hits.
        fs::remove_file(&distro_file).unwrap();
        assert!(memory_cache_lookup(&key, &eng1).is_none());
        assert!(memory_cache_lookup(&key, &eng2).is_none());
    }

    #[test]
    fn distro_index_cache_path_keys_mirrors_separately_from_default() {
        let dir = Path::new("/tmp/nc-cache/v0.3.0");
        let default_base = distro_base_url("0.3.0", None);
        assert_eq!(
            distro_index_cache_path(dir, &default_base, None),
            dir.join("distros.json")
        );

        let m1_base = distro_base_url("0.3.0", Some("https://mirror-a.example.com"));
        let m2_base = distro_base_url("0.3.0", Some("https://mirror-b.example.com"));
        let p1 = distro_index_cache_path(dir, &m1_base, Some("https://mirror-a.example.com"));
        let p2 = distro_index_cache_path(dir, &m2_base, Some("https://mirror-b.example.com"));
        assert_ne!(p1, dir.join("distros.json"));
        assert_ne!(p2, dir.join("distros.json"));
        assert_ne!(p1, p2);
        let name1 = p1.file_name().unwrap().to_str().unwrap();
        assert!(name1.starts_with("distros-") && name1.ends_with(".json"));
        assert_eq!(name1.len(), "distros-".len() + 16 + ".json".len());
    }

    #[test]
    fn patch_initrd_kwbox_9p_opts_preserves_length_and_enforces_uniqueness() {
        assert_eq!(KWBOX_9P_MOUNT_OPTS_512K.len(), 120);
        assert_eq!(
            KWBOX_9P_MOUNT_OPTS_512K.len(),
            KWBOX_9P_MOUNT_OPTS_ORIG.len() - 1
        );

        let prefix = b"HEADER\x01\x02";
        let suffix = b"\x03\x04TRAILER";
        let mut initrd = Vec::new();
        initrd.extend_from_slice(prefix);
        initrd.extend_from_slice(KWBOX_9P_MOUNT_OPTS_ORIG);
        initrd.extend_from_slice(suffix);

        // Exact-length 512K replacement preserves total length and surrounding bytes.
        let patched = patch_initrd_kwbox_9p_opts(&initrd, KWBOX_9P_MOUNT_OPTS_512K).unwrap();
        assert_eq!(patched.len(), initrd.len());
        assert_eq!(&patched[..prefix.len()], prefix);
        assert_eq!(
            &patched[prefix.len()..prefix.len() + KWBOX_9P_MOUNT_OPTS_512K.len()],
            KWBOX_9P_MOUNT_OPTS_512K.as_bytes()
        );
        assert_eq!(patched[prefix.len() + KWBOX_9P_MOUNT_OPTS_512K.len()], 0);
        assert_eq!(&patched[patched.len() - suffix.len()..], suffix);

        // Shorter replacement zero-pads remaining bytes while preserving exact length.
        let short = patch_initrd_kwbox_9p_opts(&initrd, "msize=524288").unwrap();
        assert_eq!(short.len(), initrd.len());
        assert_eq!(&short[prefix.len()..prefix.len() + 12], b"msize=524288");
        assert!(
            short[prefix.len() + 12..prefix.len() + KWBOX_9P_MOUNT_OPTS_ORIG.len()]
                .iter()
                .all(|&b| b == 0)
        );

        // Too-long replacement or embedded NUL rejected.
        let too_long = "a".repeat(121);
        assert!(patch_initrd_kwbox_9p_opts(&initrd, &too_long).is_none());
        assert!(patch_initrd_kwbox_9p_opts(&initrd, "abc\0def").is_none());

        // Missing pattern rejected.
        assert!(patch_initrd_kwbox_9p_opts(b"no matching string", KWBOX_9P_MOUNT_OPTS_512K).is_none());

        // Uniqueness guard rejects initrd with two occurrences.
        let mut dup = initrd.clone();
        dup.extend_from_slice(KWBOX_9P_MOUNT_OPTS_ORIG);
        assert!(patch_initrd_kwbox_9p_opts(&dup, KWBOX_9P_MOUNT_OPTS_512K).is_none());
    }

    #[test]
    fn custom_distro_sha256_computes_and_caches_in_stat_index() {
        let dir = tempfile::tempdir().unwrap();
        ensure_private_cache_dir(dir.path()).unwrap();
        let img = dir.path().join("custom.erofs");
        fs::write(&img, b"custom-distro-v1").unwrap();

        let expected_v1 = sha256_hex(b"custom-distro-v1");
        assert_eq!(
            resolve_or_compute_verified_sha256(dir.path(), &img).as_deref(),
            Some(expected_v1.as_str())
        );
        // Cached in stat index on second lookup.
        assert_eq!(
            try_verified_sha256(dir.path(), &img).as_deref(),
            Some(expected_v1.as_str())
        );

        // Replacing file with same length updates SHA-256.
        let tmp = dir.path().join("custom.erofs.new");
        fs::write(&tmp, b"custom-distro-v2").unwrap();
        fs::rename(&tmp, &img).unwrap();
        let expected_v2 = sha256_hex(b"custom-distro-v2");
        assert_ne!(expected_v1, expected_v2);
        assert_eq!(
            resolve_or_compute_verified_sha256(dir.path(), &img).as_deref(),
            Some(expected_v2.as_str())
        );
    }
}
