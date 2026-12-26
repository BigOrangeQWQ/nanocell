//! Artifact resolution, SHA-256 verified HTTPS downloads (`hyper` + `tokio-rustls`),
//! native `kwpatch` SMP unpacking, and Wasmtime 51 `.cwasm` AOT caching for `wasm-os`.

use std::collections::VecDeque;
use std::fs::{self, File};
use std::hash::{Hash, Hasher};
use std::io::{Read, Seek, SeekFrom, Write};
use std::ops::Range;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex, OnceLock};
use std::task::{Context, Poll};
use std::time::{Duration, UNIX_EPOCH};

use bytes::Bytes;
use flate2::read::GzDecoder;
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
use wasmtime::{
    Config, Enabled, Engine, Inlining, InstanceAllocationStrategy, Module, OptLevel,
    PoolingAllocationConfig, Precompiled, RegallocAlgorithm, Result, StackCreator, StackMemory,
    WasmBacktraceDetails, bail, format_err,
};

use crate::paths::expand_tilde;
use crate::wasm_os::disk::DiskLockGuard;
use crate::wasm_os::kernel_wait::interruptible_kernel;
use crate::wasm_os::kwpatch::{BundleParts, ensure_mutable_globals_exported};
use crate::wasm_os::mem_pressure::{
    ContainerMemoryTier, HostMemoryProbe, HostStackTelemetry, HostStackTelemetrySnapshot,
    LimitSource, MemoryProbe, MemoryProbeSnapshot, MemoryShedder, STAGE_HOST_CACHES,
    global_host_stack_telemetry,
};
use crate::wasm_os::sync_util::{fill_random_best_effort, lock_or_recover};

/// Pinned `@nanocell/unkernel` release verified with Nanocell's pure-Rust host ABI.
/// Update `DEFAULT_UNKERNEL_VERSION` and `DEFAULT_BUNDLE_SHA256` after cutting the
/// first `nanocell-labs/unkernel` release tag.
pub const DEFAULT_UNKERNEL_VERSION: &str = "0.3.0-261211-8c60aa6";

/// Verified SHA-256 digest of `unkernel.wasm` for [`DEFAULT_UNKERNEL_VERSION`].
pub const DEFAULT_BUNDLE_SHA256: &str =
    "462be42ae29e3b0797dbb49fd55bf1a092d8b7f31c4dcd781c42038edd52d61b";

const RELEASE_REPO: &str = "nanocell-labs/unkernel";
const NPM_PACKAGE: &str = "@nanocell/unkernel";
const MAX_BUNDLE_BYTES: u64 = 256 << 20;
const MAX_CWASM_BYTES: u64 = 512 << 20;
const MAX_DISTRO_BYTES: u64 = 4 << 30;
const MAX_INDEX_BYTES: usize = 2 << 20;
const MAX_REDIRECTS: usize = 8;
const MAX_MEM_CACHE_ENTRIES: usize = 8;
const ARTIFACT_LOCK_WAIT: Duration = Duration::from_secs(180);
const HTTP_TIMEOUT: Duration = Duration::from_secs(120);
const LOW_MEM_AOT_THRESHOLD_BYTES: u64 = 2 << 30;
const ULTRA_LOW_MEM_AOT_THRESHOLD_BYTES: u64 = 768 << 20;
const MODERATE_RAM_RAYON_CAP_BYTES: u64 = 4 << 30;
const POOLING_MIN_RAM_BYTES: u64 = 384 << 20;
const POOLING_TIGHT_RAM_THRESHOLD_BYTES: u64 = 1 << 30;
const POOLING_LARGE_HOST_RAM_THRESHOLD_BYTES: u64 = 4 << 30;
#[cfg(windows)]
const PRECOMPILE_HELPER_BIN_NAME: &str = "nanocell_cwasm_precompile.exe";
#[cfg(not(windows))]
const PRECOMPILE_HELPER_BIN_NAME: &str = "nanocell_cwasm_precompile";
const BUNDLE_META_MAGIC: &[u8; 8] = b"NCBM\0\0\x01\0";
const ZSTD_FRAME_MAGIC: [u8; 4] = [0x28, 0xB5, 0x2F, 0xFD];
const GZIP_FRAME_MAGIC: [u8; 2] = [0x1F, 0x8B];
const EROFS_SUPER_OFFSET: u64 = 1024;
const EROFS_SUPER_MAGIC_V1: [u8; 4] = 0xE0F5_E1E2u32.to_le_bytes();

const KWBOX_9P_MOUNT_OPTS_ORIG: &[u8] =
    b"trans=fd,rfdno=%d,wfdno=%d,version=9p2000.L,aname=%s,cache=readahead,metatimeout=1000,noxattr,access=client,msize=131072\0";

/// Default guest 9P mount options override for shared RW mounts: raises `msize` from 128 KiB
/// to 512 KiB and `metatimeout` from 1 s to 5 s (exact 120 bytes, matching `KWBOX_9P_MOUNT_OPTS_ORIG`).
const KWBOX_9P_MOUNT_OPTS_512K: &str = "trans=fd,rfdno=%d,wfdno=%d,version=9p2000.L,aname=%s,cache=readahead,metatimeout=5000,noxattr,access=client,msize=524288";

/// Opt-in guest 9P mount options for guest-exclusive or read-only mounts: enables writeback
/// page-cache coalescing (`cache=loose`) and 5 s negative-dentry caching (`negtimeout=5000`)
/// at 512 KiB `msize` (115 bytes <= 120-byte slot; trailing bytes NUL-padded in place).
const KWBOX_9P_MOUNT_OPTS_LOOSE: &str = "trans=fd,rfdno=%d,wfdno=%d,version=9p2000.L,aname=%s,cache=loose,negtimeout=5000,noxattr,access=client,msize=524288";

fn select_9p_mount_opts(cache_mode: Option<&str>) -> &'static str {
    let Some(raw) = cache_mode else {
        return KWBOX_9P_MOUNT_OPTS_512K;
    };
    match raw.trim().to_ascii_lowercase().as_str() {
        "loose" | "exclusive" | "ro" | "1" | "true" => KWBOX_9P_MOUNT_OPTS_LOOSE,
        _ => KWBOX_9P_MOUNT_OPTS_512K,
    }
}

fn resolve_9p_mount_opts_from_env() -> &'static str {
    let raw = std::env::var("NANOCELL_OS_9P_CACHE")
        .ok()
        .or_else(|| std::env::var("UNKERNEL_9P_CACHE").ok());
    select_9p_mount_opts(raw.as_deref())
}

fn prefer_raw_rootfs_with_value(raw: Option<&str>) -> bool {
    let Some(val) = raw else {
        return true;
    };
    !matches!(
        val.trim().to_ascii_lowercase().as_str(),
        "0" | "false" | "off" | "no"
    )
}

fn prefer_raw_rootfs_from_env() -> bool {
    let raw = std::env::var("NANOCELL_OS_RAW_ROOTFS")
        .ok()
        .or_else(|| std::env::var("UNKERNEL_RAW_ROOTFS").ok());
    prefer_raw_rootfs_with_value(raw.as_deref())
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    let first = *needle.first()?;
    if needle.len() > haystack.len() {
        return None;
    }
    let last_start = haystack.len() - needle.len();
    let mut i = 0usize;
    while i <= last_start {
        let rel = haystack[i..=last_start].iter().position(|&b| b == first)?;
        let pos = i + rel;
        if &haystack[pos..pos + needle.len()] == needle {
            return Some(pos);
        }
        i = pos + 1;
    }
    None
}

pub(crate) fn patch_initrd_kwbox_9p_opts(initrd: &[u8], replacement: &str) -> Option<Vec<u8>> {
    let orig_str_len = KWBOX_9P_MOUNT_OPTS_ORIG.len() - 1; // 120 bytes
    let rep_bytes = replacement.as_bytes();
    if rep_bytes.len() > orig_str_len || rep_bytes.contains(&0) {
        return None;
    }
    let pos = find_subslice(initrd, KWBOX_9P_MOUNT_OPTS_ORIG)?;
    // Ensure uniqueness so we never accidentally patch an unexpected location.
    if find_subslice(&initrd[pos + 1..], KWBOX_9P_MOUNT_OPTS_ORIG).is_some() {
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

fn patched_bundle_meta_path(ver_dir: &Path, short_sha: &str, mount_opts: &str) -> PathBuf {
    let opts_tag = sha256_hex(mount_opts.as_bytes());
    ver_dir.join(format!("unkernel-meta-{short_sha}-p9-{}.bin", &opts_tag[..12]))
}

fn load_or_materialize_patched_bundle_meta(
    ver_dir: &Path,
    short_sha: &str,
    mount_opts: &str,
) -> Option<BundleMetaPayload> {
    let patched_path = patched_bundle_meta_path(ver_dir, short_sha, mount_opts);
    if let Some(meta) = try_load_bundle_meta(&patched_path) {
        return Some(meta);
    }
    // Fallback to cached raw bundle metadata: patch once and persist under `patched_path`
    // so subsequent cold starts load the patched initrd directly with zero byte scanning.
    let raw_path = ver_dir.join(format!("unkernel-meta-{short_sha}.bin"));
    let mut raw_meta = try_load_bundle_meta(&raw_path)?;
    if let Some(patched) = patch_initrd_kwbox_9p_opts(&raw_meta.initrd, mount_opts) {
        raw_meta.initrd = Arc::new(patched);
    }
    let _ = store_bundle_meta(
        &patched_path,
        &raw_meta.cmdline,
        &raw_meta.initrd,
        &raw_meta.datadisk,
    );
    Some(raw_meta)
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
    /// Optional uncompressed raw EROFS artifact (or expected unpacked metadata for `raw_zst_file`).
    #[serde(default)]
    raw_file: Option<String>,
    #[serde(default)]
    raw_size: Option<u64>,
    #[serde(default)]
    raw_sha256: Option<String>,
    /// Optional whole-file compressed uncompressed-EROFS wire archive (e.g. `alpine-raw.erofs.zst`).
    #[serde(default)]
    raw_zst_file: Option<String>,
    #[serde(default)]
    raw_zst_size: Option<u64>,
    #[serde(default)]
    raw_zst_sha256: Option<String>,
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
    p9_mount_opts: &'static str,
    prefer_raw_rootfs: bool,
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
        || trimmed.ends_with(".erofs.zst")
        || trimmed.ends_with(".erofs.gz")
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
        format!("https://cdn.jsdelivr.net/npm/{NPM_PACKAGE}@{version}/dist/unkernel.wasm"),
        format!("https://unpkg.com/{NPM_PACKAGE}@{version}/dist/unkernel.wasm"),
        format!("https://github.com/{RELEASE_REPO}/releases/download/v{version}/unkernel.wasm"),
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
    let p9_mount_opts = resolve_9p_mount_opts_from_env();
    let prefer_raw_rootfs = prefer_raw_rootfs_from_env();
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
        p9_mount_opts,
        prefer_raw_rootfs,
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
        prefer_raw_rootfs,
        req.runtime_handle,
    )?;

    let compat_tag = engine_compat_tag(req.engine);

    // Fast path: when the private stat-fingerprint index confirms `bundle_file` has not changed
    // AND both the mmapped `.cwasm` and persisted patched boot metadata exist, skip reading/hashing
    // `unkernel.wasm` and skip scanning/patching the initrd completely.
    let compiled = if let Some(cached_sha) = try_verified_sha256(&ver_dir, &bundle_file)
        && expected_bundle_sha
            .as_deref()
            .is_none_or(|pin| cached_sha == pin)
    {
        let short_sha = &cached_sha[..cached_sha.len().min(16)];
        let cwasm_path = ver_dir.join(format!(
            "unkernel-smp-{short_sha}-{compat_tag}-mg1-wait2.cwasm"
        ));
        if let (Some(module), Some(meta)) = (
            try_load_cwasm(req.engine, &cwasm_path),
            load_or_materialize_patched_bundle_meta(&ver_dir, short_sha, p9_mount_opts),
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
                p9_mount_opts,
            )?
        }
    } else {
        load_bundle_and_compile(
            req.engine,
            &ver_dir,
            &bundle_file,
            expected_bundle_sha.as_deref(),
            &compat_tag,
            p9_mount_opts,
        )?
    };

    if req.cpus > 1 && compiled.module.get_export("kw_secondary_entry").is_none() {
        bail!("multiple vCPUs require an SMP kernel exporting kw_secondary_entry");
    }

    let resolved = ResolvedArtifacts {
        module: compiled.module,
        initrd: compiled.initrd,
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
    p9_mount_opts: &str,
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
    let raw_meta_path = ver_dir.join(format!("unkernel-meta-{short_sha}.bin"));
    if !verify_private_regular_file(&raw_meta_path).unwrap_or(false) {
        let _ = store_bundle_meta(&raw_meta_path, parts.cmdline, parts.initrd, parts.datadisk);
    }
    let patched_initrd = match patch_initrd_kwbox_9p_opts(parts.initrd, p9_mount_opts) {
        Some(patched) => Arc::new(patched),
        None => Arc::new(parts.initrd.to_vec()),
    };
    let patched_meta_path = patched_bundle_meta_path(ver_dir, short_sha, p9_mount_opts);
    let _ = store_bundle_meta(
        &patched_meta_path,
        parts.cmdline,
        &patched_initrd,
        parts.datadisk,
    );

    let bundle_stem = bundle_file.file_stem().and_then(|s| s.to_str());
    let prebuilt_ctx = PrebuiltCwasmContext {
        bundle_dir: bundle_file.parent(),
        cache_dir: Some(ver_dir),
        bundle_stem,
        bundle_sha256: Some(&bundle_sha),
        compat_tag,
        prebuilt_dir_override: None,
        expected_cwasm_sha256: None,
    };
    let datadisk = Arc::new(parts.datadisk.to_vec());
    let cmdline = parts.cmdline.to_owned();
    let module = load_or_compile_cwasm(
        engine,
        &cwasm_path,
        Some(&prebuilt_ctx),
        &CwasmCompileOptions::from_env(),
        || {
            let smp = parts.smp_kernel()?;
            let with_globals = ensure_mutable_globals_exported(&smp)?;
            interruptible_kernel(&with_globals)
        },
    )?;

    Ok(CompiledBundleArtifacts {
        module,
        initrd: patched_initrd,
        datadisk,
        cmdline,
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CompressedErofsFormat {
    Zstd,
    Gzip,
}

fn has_erofs_superblock_magic(path: &Path) -> bool {
    let Ok(mut f) = File::open(path) else {
        return false;
    };
    if f.seek(SeekFrom::Start(EROFS_SUPER_OFFSET)).is_err() {
        return false;
    }
    let mut magic = [0u8; 4];
    f.read_exact(&mut magic).is_ok() && magic == EROFS_SUPER_MAGIC_V1
}

fn detect_compressed_erofs_format(path: &Path) -> Option<CompressedErofsFormat> {
    if let Some(name) = path.file_name().and_then(|n| n.to_str()) {
        let lower = name.to_ascii_lowercase();
        if lower.ends_with(".erofs.zst") {
            return Some(CompressedErofsFormat::Zstd);
        }
        if lower.ends_with(".erofs.gz") {
            return Some(CompressedErofsFormat::Gzip);
        }
    }
    let mut f = File::open(path).ok()?;
    let mut hdr = [0u8; 4];
    if f.read_exact(&mut hdr).is_err() {
        return None;
    }
    if hdr == ZSTD_FRAME_MAGIC {
        return Some(CompressedErofsFormat::Zstd);
    }
    if hdr[..2] == GZIP_FRAME_MAGIC {
        return Some(CompressedErofsFormat::Gzip);
    }
    None
}

fn find_zstd_binary() -> Option<PathBuf> {
    if let Some(paths) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&paths) {
            #[cfg(windows)]
            let cand = dir.join("zstd.exe");
            #[cfg(not(windows))]
            let cand = dir.join("zstd");
            if cand.is_file() {
                return Some(cand);
            }
        }
    }
    #[cfg(unix)]
    for fallback in [
        "/opt/homebrew/bin/zstd",
        "/usr/local/bin/zstd",
        "/usr/bin/zstd",
    ] {
        let cand = Path::new(fallback);
        if cand.is_file() {
            return Some(cand.to_path_buf());
        }
    }
    None
}

fn can_decompress_format(fmt: CompressedErofsFormat) -> bool {
    match fmt {
        CompressedErofsFormat::Gzip => true,
        CompressedErofsFormat::Zstd => find_zstd_binary().is_some(),
    }
}

fn stream_copy_verified_erofs(
    reader: &mut impl Read,
    out: &mut File,
    limit: u64,
    src_display: &Path,
) -> Result<(u64, String, bool)> {
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    let mut written = 0u64;
    let mut sb_magic = [0u8; 4];
    let mut sb_filled = 0usize;

    loop {
        let n = reader.read(&mut buf)?;
        if n == 0 {
            break;
        }
        let chunk = &buf[..n];
        let next_written = written.saturating_add(n as u64);
        if next_written > limit {
            bail!(
                "unpacked EROFS from {} exceeded size limit ({limit} bytes)",
                src_display.display()
            );
        }
        // Capture EROFS superblock magic bytes at [1024..1028] on the fly.
        let sb_end = EROFS_SUPER_OFFSET + 4;
        if written < sb_end && next_written > EROFS_SUPER_OFFSET {
            let start_in_chunk = EROFS_SUPER_OFFSET.saturating_sub(written) as usize;
            let end_in_chunk = (sb_end.min(next_written) - written) as usize;
            let dst_off = written.saturating_sub(EROFS_SUPER_OFFSET) as usize;
            let copy_len = end_in_chunk - start_in_chunk;
            sb_magic[dst_off..dst_off + copy_len]
                .copy_from_slice(&chunk[start_in_chunk..end_in_chunk]);
            sb_filled += copy_len;
        }
        out.write_all(chunk)?;
        hasher.update(chunk);
        written = next_written;
    }
    let sha = hasher
        .finalize()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    let valid_erofs = sb_filled == 4 && sb_magic == EROFS_SUPER_MAGIC_V1;
    Ok((written, sha, valid_erofs))
}

fn cached_raw_erofs_matches(
    ver_dir: &Path,
    dest: &Path,
    expected_size: Option<u64>,
    expected_sha256: Option<&str>,
) -> Option<String> {
    if !verify_private_regular_file(dest).unwrap_or(false) {
        return None;
    }
    if let Some(exp_size) = expected_size
        && !fs::metadata(dest).is_ok_and(|m| m.is_file() && m.len() == exp_size)
    {
        return None;
    }
    let sha = try_verified_sha256(ver_dir, dest).or_else(|| {
        let computed = sha256_file(dest).ok()?;
        write_verified_sha256(ver_dir, dest, &computed);
        Some(computed)
    })?;
    if let Some(exp_sha) = expected_sha256
        && !sha.eq_ignore_ascii_case(exp_sha)
    {
        return None;
    }
    if !has_erofs_superblock_magic(dest) {
        return None;
    }
    Some(sha)
}

/// One-time unpack of a whole-file compressed EROFS archive (`.erofs.zst` or `.erofs.gz`)
/// into a private, verified uncompressed `.erofs` in `ver_dir` so `ReadOnlyMmap` +
/// `KWBLK_F_ANY_CPU` serves rootfs with zero guest CPU decompression tax and shared host page cache.
fn unpack_compressed_erofs_to_cache(
    src: &Path,
    fmt: CompressedErofsFormat,
    ver_dir: &Path,
    dest: &Path,
    expected_raw_size: Option<u64>,
    expected_raw_sha256: Option<&str>,
) -> Result<String> {
    if let Some(sha) = cached_raw_erofs_matches(ver_dir, dest, expected_raw_size, expected_raw_sha256)
    {
        return Ok(sha);
    }

    let _lock = DiskLockGuard::acquire_wait(dest, ARTIFACT_LOCK_WAIT)?;
    if let Some(sha) = cached_raw_erofs_matches(ver_dir, dest, expected_raw_size, expected_raw_sha256)
    {
        return Ok(sha);
    }

    // Verify expected wire magic before spawning a decompressor.
    {
        let mut f = File::open(src)?;
        let mut hdr = [0u8; 4];
        f.read_exact(&mut hdr)?;
        match fmt {
            CompressedErofsFormat::Zstd if hdr != ZSTD_FRAME_MAGIC => {
                bail!("{} does not start with Zstd frame magic", src.display());
            }
            CompressedErofsFormat::Gzip if hdr[..2] != GZIP_FRAME_MAGIC => {
                bail!("{} does not start with Gzip header magic", src.display());
            }
            _ => {}
        }
    }

    if let Some(parent) = dest.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    let mut rand = [0u8; 6];
    fill_random_best_effort(&mut rand);
    let hex: String = rand.iter().map(|b| format!("{b:02x}")).collect();
    let mut tmp_os = dest.as_os_str().to_os_string();
    tmp_os.push(format!(".unpack-{}-{hex}", std::process::id()));
    let tmp_path = PathBuf::from(tmp_os);

    let limit = expected_raw_size.unwrap_or(MAX_DISTRO_BYTES).min(MAX_DISTRO_BYTES);
    let res = (|| -> Result<String> {
        let mut out = File::create(&tmp_path)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = out.set_permissions(fs::Permissions::from_mode(0o600));
        }

        let (written, got_sha, valid_erofs) = match fmt {
            CompressedErofsFormat::Gzip => {
                let mut dec = GzDecoder::new(File::open(src)?);
                stream_copy_verified_erofs(&mut dec, &mut out, limit, src)?
            }
            CompressedErofsFormat::Zstd => {
                let zstd_bin = find_zstd_binary().ok_or_else(|| {
                    format_err!(
                        "cannot unpack {} because `zstd` binary was not found on PATH",
                        src.display()
                    )
                })?;
                let mut child = Command::new(&zstd_bin)
                    .arg("-d")
                    .arg("-q")
                    .arg("-c")
                    .arg("--")
                    .arg(src)
                    .stdin(Stdio::null())
                    .stdout(Stdio::piped())
                    .stderr(Stdio::null())
                    .spawn()
                    .map_err(|e| format_err!("failed to spawn {}: {e}", zstd_bin.display()))?;
                let mut stdout = child
                    .stdout
                    .take()
                    .ok_or_else(|| format_err!("zstd stdout pipe unavailable"))?;
                let written = match stream_copy_verified_erofs(&mut stdout, &mut out, limit, src) {
                    Ok(n) => n,
                    Err(err) => {
                        let _ = child.kill();
                        let _ = child.wait();
                        return Err(err);
                    }
                };
                let status = child.wait()?;
                if !status.success() {
                    bail!("zstd failed to decompress {} (status {status})", src.display());
                }
                written
            }
        };

        out.sync_all()?;
        drop(out);

        if let Some(exp_size) = expected_raw_size
            && written != exp_size
        {
            bail!(
                "unpacked {} has {written} bytes, expected {exp_size}",
                src.display()
            );
        }
        if !valid_erofs {
            bail!(
                "unpacked {} is not a valid EROFS image (missing superblock magic at offset {EROFS_SUPER_OFFSET})",
                src.display()
            );
        }
        if let Some(exp_sha) = expected_raw_sha256
            && !got_sha.eq_ignore_ascii_case(exp_sha)
        {
            bail!(
                "unpacked {} SHA-256 mismatch (got {got_sha}, expected {exp_sha})",
                src.display()
            );
        }

        fs::rename(&tmp_path, dest)?;
        write_verified_sha256(ver_dir, dest, &got_sha);
        Ok(got_sha)
    })();

    if res.is_err() {
        let _ = fs::remove_file(&tmp_path);
    }
    res
}

fn materialize_direct_distro_path(ver_dir: &Path, path: &Path) -> Result<(PathBuf, Option<String>)> {
    if let Some(fmt) = detect_compressed_erofs_format(path) {
        let src_sha = resolve_or_compute_verified_sha256(ver_dir, path)
            .ok_or_else(|| format_err!("failed to hash compressed distro image {}", path.display()))?;
        let raw_dest = ver_dir.join(format!("raw-{}.erofs", &src_sha[..src_sha.len().min(16)]));
        let raw_sha =
            unpack_compressed_erofs_to_cache(path, fmt, ver_dir, &raw_dest, None, None)?;
        return Ok((raw_dest, Some(raw_sha)));
    }
    let sha = resolve_or_compute_verified_sha256(ver_dir, path);
    Ok((path.to_path_buf(), sha))
}

fn try_resolve_raw_named_distro(
    name: &str,
    entry: &DistroEntry,
    ver_dir: &Path,
    version: &str,
    base: &str,
    offline: bool,
    rt: &tokio::runtime::Handle,
) -> Option<(PathBuf, String)> {
    // 1. Index-declared raw EROFS or whole-file compressed raw EROFS (e.g. `alpine-raw.erofs.zst`).
    if entry.raw_file.is_some() || entry.raw_zst_file.is_some() {
        let raw_filename = entry
            .raw_file
            .clone()
            .unwrap_or_else(|| format!("{name}-raw.erofs"));
        let raw_local = ver_dir.join(&raw_filename);

        // Reuse existing locally cached or upstream-cached uncompressed raw `.erofs`.
        if let (Some(exp_size), Some(exp_sha)) = (entry.raw_size, entry.raw_sha256.as_deref()) {
            let mut raw_cands = vec![raw_local.clone()];
            for up_root in upstream_unkernel_cache_dirs() {
                raw_cands.push(up_root.join(format!("v{version}")).join(&raw_filename));
            }
            for cand in &raw_cands {
                if file_matches_size_and_sha(ver_dir, cand, exp_size, exp_sha)
                    && has_erofs_superblock_magic(cand)
                {
                    return Some((cand.clone(), exp_sha.to_ascii_lowercase()));
                }
            }
        } else if let Some(sha) = cached_raw_erofs_matches(ver_dir, &raw_local, None, None) {
            return Some((raw_local, sha));
        }

        // If `raw_zst_file` (+ verified size & sha256) is declared, unpack from local cache or download.
        if let (Some(zst_file), Some(zst_size), Some(zst_sha)) = (
            entry.raw_zst_file.as_deref(),
            entry.raw_zst_size,
            entry.raw_zst_sha256.as_deref(),
        ) {
            let fmt = if zst_file.to_ascii_lowercase().ends_with(".gz") {
                CompressedErofsFormat::Gzip
            } else {
                CompressedErofsFormat::Zstd
            };
            if can_decompress_format(fmt) {
                let mut zst_cands = vec![ver_dir.join(zst_file)];
                for up_root in upstream_unkernel_cache_dirs() {
                    zst_cands.push(up_root.join(format!("v{version}")).join(zst_file));
                }
                for cand in &zst_cands {
                    if file_matches_size_and_sha(ver_dir, cand, zst_size, zst_sha)
                        && let Ok(raw_sha) = unpack_compressed_erofs_to_cache(
                            cand,
                            fmt,
                            ver_dir,
                            &raw_local,
                            entry.raw_size,
                            entry.raw_sha256.as_deref(),
                        )
                    {
                        return Some((raw_local, raw_sha));
                    }
                }
                if !offline {
                    let mut rand = [0u8; 6];
                    fill_random_best_effort(&mut rand);
                    let hex: String = rand.iter().map(|b| format!("{b:02x}")).collect();
                    let wire_tmp = ver_dir.join(format!(
                        ".{zst_file}.wire-{}-{hex}",
                        std::process::id()
                    ));
                    let url = format!("{base}{zst_file}");
                    let dl_ok = rt
                        .block_on(download_file_verified(
                            &url,
                            &wire_tmp,
                            zst_sha,
                            Some(zst_size),
                            MAX_DISTRO_BYTES,
                        ))
                        .is_ok();
                    if dl_ok {
                        let unpacked = unpack_compressed_erofs_to_cache(
                            &wire_tmp,
                            fmt,
                            ver_dir,
                            &raw_local,
                            entry.raw_size,
                            entry.raw_sha256.as_deref(),
                        );
                        let _ = fs::remove_file(&wire_tmp);
                        if let Ok(raw_sha) = unpacked {
                            return Some((raw_local, raw_sha));
                        }
                    } else {
                        let _ = fs::remove_file(&wire_tmp);
                    }
                }
            }
        }

        // Direct uncompressed `raw_file` download fallback when no `raw_zst_file` was used.
        if !offline
            && let (Some(rf), Some(exp_size), Some(exp_sha)) = (
                entry.raw_file.as_deref(),
                entry.raw_size,
                entry.raw_sha256.as_deref(),
            )
            && let Ok(_lock) = DiskLockGuard::acquire_wait(&raw_local, ARTIFACT_LOCK_WAIT)
        {
            if file_matches_size_and_sha(ver_dir, &raw_local, exp_size, exp_sha)
                && has_erofs_superblock_magic(&raw_local)
            {
                return Some((raw_local, exp_sha.to_ascii_lowercase()));
            }
            let url = format!("{base}{rf}");
            if rt
                .block_on(download_file_verified(
                    &url,
                    &raw_local,
                    exp_sha,
                    Some(exp_size),
                    MAX_DISTRO_BYTES,
                ))
                .is_ok()
                && has_erofs_superblock_magic(&raw_local)
            {
                let norm = exp_sha.to_ascii_lowercase();
                write_verified_sha256(ver_dir, &raw_local, &norm);
                return Some((raw_local, norm));
            }
        }
        return None;
    }

    // 2. Backwards-compatible local private cache reuse: if the user pre-staged
    // `<name>-raw.erofs`, `<name>-raw.erofs.zst`, or `<name>-raw.erofs.gz` in the private
    // versioned cache dir, prefer it over cluster-zstd `.erofs`.
    let local_raw = ver_dir.join(format!("{name}-raw.erofs"));
    if let Some(sha) = cached_raw_erofs_matches(ver_dir, &local_raw, None, None) {
        return Some((local_raw, sha));
    }
    for (suffix, fmt) in [
        ("raw.erofs.zst", CompressedErofsFormat::Zstd),
        ("raw.erofs.gz", CompressedErofsFormat::Gzip),
    ] {
        let wire = ver_dir.join(format!("{name}-{suffix}"));
        if verify_private_regular_file(&wire).unwrap_or(false)
            && can_decompress_format(fmt)
            && let Some(wire_sha) = resolve_or_compute_verified_sha256(ver_dir, &wire)
        {
            let dest = ver_dir.join(format!(
                "{name}-raw-{}.erofs",
                &wire_sha[..wire_sha.len().min(16)]
            ));
            if let Ok(raw_sha) =
                unpack_compressed_erofs_to_cache(&wire, fmt, ver_dir, &dest, None, None)
            {
                return Some((dest, raw_sha));
            }
        }
    }
    None
}

#[allow(clippy::too_many_arguments)]
fn resolve_distro_file(
    distro: &str,
    explicit_path: Option<&Path>,
    ver_dir: &Path,
    version: &str,
    base_override: Option<&str>,
    offline: bool,
    prefer_raw_rootfs: bool,
    rt: &tokio::runtime::Handle,
) -> Result<(Option<PathBuf>, Option<String>, Option<String>)> {
    if let Some(p) = explicit_path {
        if !p.is_file() {
            bail!("distro image not found at {}", p.display());
        }
        let (resolved_path, sha) = materialize_direct_distro_path(ver_dir, p)?;
        return Ok((Some(resolved_path), Some(distro.to_string()), sha));
    }

    let trimmed = distro.trim();
    if trimmed.is_empty()
        || trimmed.eq_ignore_ascii_case("busybox")
        || trimmed.eq_ignore_ascii_case("none")
    {
        return Ok((None, None, None));
    }

    // Allow passing a direct `.erofs`/`.erofs.zst`/`.erofs.gz`/`.ext4` file path in `distro`.
    if is_direct_distro_file_arg(trimmed) {
        let p = expand_tilde(Path::new(trimmed));
        if !p.is_file() {
            bail!("distro image not found at {}", p.display());
        }
        let (resolved_path, sha) = materialize_direct_distro_path(ver_dir, &p)?;
        return Ok((Some(resolved_path), Some(trimmed.to_string()), sha));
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

    if prefer_raw_rootfs
        && let Some((raw_path, raw_sha)) =
            try_resolve_raw_named_distro(&name, &entry, ver_dir, version, &base, offline, rt)
    {
        return Ok((Some(raw_path), Some(name), Some(raw_sha)));
    }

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

fn validate_distro_filename(file: &str) -> Result<()> {
    if !file
        .as_bytes()
        .first()
        .is_some_and(u8::is_ascii_alphanumeric)
        || !file
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
        || file.contains("..")
    {
        bail!("unsafe distro filename {file:?} in distros.json");
    }
    Ok(())
}

fn validate_sha256_hex(sha: &str, name: &str) -> Result<()> {
    if sha.len() != 64 || !sha.bytes().all(|b| b.is_ascii_hexdigit()) {
        bail!("invalid distro SHA-256 in distros.json for {name:?}");
    }
    Ok(())
}

fn validate_distro_entry(entry: &DistroEntry) -> Result<()> {
    if entry.size == 0 || entry.size > MAX_DISTRO_BYTES {
        bail!("invalid distro metadata in distros.json for {:?}", entry.name);
    }
    validate_sha256_hex(&entry.sha256, &entry.name)?;
    validate_distro_filename(&entry.file)?;
    if let Some(ref rf) = entry.raw_file {
        validate_distro_filename(rf)?;
    }
    if let Some(rs) = entry.raw_size
        && (rs == 0 || rs > MAX_DISTRO_BYTES)
    {
        bail!("invalid raw_size in distros.json for {:?}", entry.name);
    }
    if let Some(ref rsha) = entry.raw_sha256 {
        validate_sha256_hex(rsha, &entry.name)?;
    }
    if let Some(ref zf) = entry.raw_zst_file {
        validate_distro_filename(zf)?;
    }
    if let Some(zs) = entry.raw_zst_size
        && (zs == 0 || zs > MAX_DISTRO_BYTES)
    {
        bail!("invalid raw_zst_size in distros.json for {:?}", entry.name);
    }
    if let Some(ref zsha) = entry.raw_zst_sha256 {
        validate_sha256_hex(zsha, &entry.name)?;
    }
    Ok(())
}

fn file_matches_size_and_sha(
    ver_dir: &Path,
    path: &Path,
    expected_size: u64,
    expected_sha256: &str,
) -> bool {
    if !fs::metadata(path).is_ok_and(|m| m.is_file() && m.len() == expected_size) {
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

fn distro_file_matches(ver_dir: &Path, path: &Path, entry: &DistroEntry) -> bool {
    file_matches_size_and_sha(ver_dir, path, entry.size, &entry.sha256)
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

// ==================== Wasmtime 52 .cwasm Disk Cache & Subprocess AOT ====================

/// Compilation strategy selected for cold `.cwasm` AOT precompilation based on host/container RAM.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AotCompileMode {
    /// Multi-threaded Rayon parallel compilation (`OptLevel::Speed`, `Backtracking`).
    Parallel,
    /// Single-threaded sequential compilation (`OptLevel::Speed`, `Backtracking`).
    /// Preserves 100% identical codegen and `Engine::precompile_compatibility_hash()` as `shared_engine()`.
    Sequential,
    /// Ultra-low-memory sequential compilation (`OptLevel::SpeedAndSize`, `SinglePass` regalloc).
    /// Accepted cleanly by Wasmtime's `Module::deserialize_file(&shared_engine, ...)`.
    UltraLowMem,
}

#[derive(Debug, Clone)]
struct CwasmCompileOptions {
    mode: AotCompileMode,
    kernel_opt_level: OptLevel,
    helper_bin: Option<PathBuf>,
    avail_mem_bytes: Option<u64>,
    /// Explicitly allow in-process Cranelift fallback even under `Tiny256` / `Tight512` RAM
    /// (disabled by default; opted in only via `NANOCELL_OS_INPROC_PRECOMPILE=1`).
    allow_inproc_under_tight_ram: bool,
}

impl CwasmCompileOptions {
    fn from_env() -> Self {
        let avail_mem_bytes = detect_available_host_memory_bytes();
        let low_mem_env = std::env::var("NANOCELL_OS_LOW_MEM_AOT").ok();
        let opt_level_env = std::env::var("NANOCELL_OS_KERNEL_OPT_LEVEL").ok();
        let mode = select_aot_compile_mode(low_mem_env.as_deref(), avail_mem_bytes);
        let kernel_opt_level =
            select_kernel_opt_level(opt_level_env.as_deref(), mode, avail_mem_bytes);
        let inproc_explicit =
            is_env_truthy(std::env::var("NANOCELL_OS_INPROC_PRECOMPILE").ok().as_deref());
        let helper_bin = if inproc_explicit {
            None
        } else {
            find_cwasm_precompile_binary()
        };
        Self {
            mode,
            kernel_opt_level,
            helper_bin,
            avail_mem_bytes,
            allow_inproc_under_tight_ram: inproc_explicit,
        }
    }

    fn is_tight_ram(&self) -> bool {
        self.avail_mem_bytes
            .is_some_and(|b| ContainerMemoryTier::from_limit_bytes(b).prefer_subprocess_only_aot())
    }
}

struct PrebuiltCwasmContext<'a> {
    bundle_dir: Option<&'a Path>,
    cache_dir: Option<&'a Path>,
    bundle_stem: Option<&'a str>,
    bundle_sha256: Option<&'a str>,
    compat_tag: &'a str,
    prebuilt_dir_override: Option<&'a Path>,
    expected_cwasm_sha256: Option<&'a str>,
}

struct TempFileGuard(PathBuf);

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

fn make_private_temp_path(anchor: &Path, tag: &str) -> PathBuf {
    let mut rand = [0u8; 6];
    fill_random_best_effort(&mut rand);
    let hex: String = rand.iter().map(|b| format!("{b:02x}")).collect();
    let mut tmp_os = anchor.as_os_str().to_os_string();
    tmp_os.push(format!(".{tag}-{}-{hex}", std::process::id()));
    PathBuf::from(tmp_os)
}

#[cfg(test)]
fn parse_cgroup_memory_limit(raw: &str) -> Option<u64> {
    crate::wasm_os::mem_pressure::parse_cgroup_limit_value(raw)
}

#[cfg(test)]
fn parse_proc_meminfo_bytes(raw: &str) -> Option<u64> {
    let info = crate::wasm_os::mem_pressure::parse_proc_meminfo(raw);
    if info.available_bytes > 0 {
        Some(info.available_bytes)
    } else if info.total_bytes > 0 {
        Some(info.total_bytes)
    } else {
        None
    }
}

fn available_memory_bytes_from_probe(snap: MemoryProbeSnapshot) -> Option<u64> {
    match snap.source {
        LimitSource::EnvOverride => (snap.limit_bytes > 0).then_some(snap.limit_bytes),
        LimitSource::CgroupV2Max | LimitSource::CgroupV2High | LimitSource::CgroupV1 => {
            if snap.limit_bytes == 0 {
                return None;
            }
            if snap.host_available_bytes > 0 {
                Some(snap.limit_bytes.min(snap.host_available_bytes))
            } else {
                Some(snap.limit_bytes)
            }
        }
        LimitSource::HostPhysical => {
            if snap.host_available_bytes > 0 {
                Some(snap.host_available_bytes)
            } else if snap.limit_bytes > 0 {
                Some(snap.limit_bytes)
            } else {
                None
            }
        }
        LimitSource::FallbackDefault => None,
    }
}

fn detect_available_host_memory_bytes() -> Option<u64> {
    let snap = HostMemoryProbe::from_env().sample();
    if let Some(bytes) = available_memory_bytes_from_probe(snap) {
        return Some(bytes);
    }
    #[cfg(all(unix, not(target_os = "linux"), not(target_os = "macos")))]
    {
        // SAFETY: `sysconf` is an infallible POSIX query for page count and page size.
        let pages = unsafe { libc::sysconf(libc::_SC_PHYS_PAGES) };
        let page_size = unsafe { libc::sysconf(libc::_SC_PAGE_SIZE) };
        if pages > 0 && page_size > 0 {
            return Some((pages as u64).saturating_mul(page_size as u64));
        }
    }
    None
}

fn select_aot_compile_mode(env_val: Option<&str>, avail_mem_bytes: Option<u64>) -> AotCompileMode {
    if let Some(raw) = env_val {
        let norm = raw.trim().to_ascii_lowercase();
        match norm.as_str() {
            "0" | "false" | "off" | "no" | "parallel" | "fast" => return AotCompileMode::Parallel,
            "1" | "true" | "on" | "yes" | "low" | "seq" | "sequential" => {
                return AotCompileMode::Sequential;
            }
            "ultra" | "min" | "minimal" | "single-pass" | "single_pass" | "256m" | "256mb"
            | "256mib" => return AotCompileMode::UltraLowMem,
            "" | "auto" => {}
            _ => {}
        }
    }
    match avail_mem_bytes {
        Some(bytes) if bytes <= ULTRA_LOW_MEM_AOT_THRESHOLD_BYTES => AotCompileMode::UltraLowMem,
        Some(bytes) if bytes <= LOW_MEM_AOT_THRESHOLD_BYTES => AotCompileMode::Sequential,
        None => AotCompileMode::Sequential,
        Some(_) => AotCompileMode::Parallel,
    }
}

fn select_kernel_opt_level(
    env_val: Option<&str>,
    mode: AotCompileMode,
    avail_mem_bytes: Option<u64>,
) -> OptLevel {
    if let Some(raw) = env_val {
        match raw.trim().to_ascii_lowercase().as_str() {
            "speed-and-size" | "speed_and_size" | "size" | "os" | "s" => {
                return OptLevel::SpeedAndSize;
            }
            "speed" | "fast" | "o2" | "o3" => return OptLevel::Speed,
            "none" | "o0" => return OptLevel::None,
            "" | "auto" => {}
            _ => {}
        }
    }
    if mode == AotCompileMode::UltraLowMem
        || avail_mem_bytes
            .is_some_and(|b| ContainerMemoryTier::from_limit_bytes(b).prefer_kernel_speed_and_size())
    {
        OptLevel::SpeedAndSize
    } else {
        OptLevel::Speed
    }
}

fn opt_level_cli_arg(opt_level: OptLevel) -> &'static str {
    match opt_level {
        OptLevel::Speed => "speed",
        OptLevel::SpeedAndSize => "speed-and-size",
        OptLevel::None => "none",
        _ => "speed",
    }
}

fn is_env_truthy(raw: Option<&str>) -> bool {
    raw.is_some_and(|v| {
        matches!(
            v.trim().to_ascii_lowercase().as_str(),
            "1" | "true" | "yes" | "on"
        )
    })
}

fn find_cwasm_precompile_binary() -> Option<PathBuf> {
    if is_env_truthy(std::env::var("NANOCELL_OS_INPROC_PRECOMPILE").ok().as_deref()) {
        return None;
    }
    if let Ok(explicit) = std::env::var("NANOCELL_OS_PRECOMPILE_BIN") {
        let trimmed = explicit.trim();
        if !trimmed.is_empty() {
            let p = expand_tilde(Path::new(trimmed));
            return p.is_file().then_some(p);
        }
    }
    if let Ok(exe) = std::env::current_exe()
        && let Some(exe_dir) = exe.parent()
    {
        let sibling = exe_dir.join(PRECOMPILE_HELPER_BIN_NAME);
        if sibling.is_file() {
            return Some(sibling);
        }
        // Cargo unit/integration test executables live under `target/<profile>/deps/`.
        if exe_dir.file_name().and_then(|n| n.to_str()) == Some("deps")
            && let Some(profile_dir) = exe_dir.parent()
        {
            let parent_bin = profile_dir.join(PRECOMPILE_HELPER_BIN_NAME);
            if parent_bin.is_file() {
                return Some(parent_bin);
            }
        }
    }
    if let Some(paths) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&paths) {
            let cand = dir.join(PRECOMPILE_HELPER_BIN_NAME);
            if cand.is_file() {
                return Some(cand);
            }
        }
    }
    None
}

/// Best-effort host allocator memory trim after an in-process Cranelift AOT compile so transient
/// compiler arenas are released back to the OS instead of staying pinned in `phys_footprint` / RSS.
pub(crate) fn trim_process_memory_after_aot() {
    #[cfg(target_os = "macos")]
    {
        unsafe extern "C" {
            fn malloc_zone_pressure_relief(zone: *mut core::ffi::c_void, goal: usize) -> usize;
        }
        // SAFETY: Passing NULL requests pressure relief across all registered Darwin malloc zones
        // with goal 0 ("release as much free memory as possible"). Thread-safe libmalloc API.
        unsafe {
            let _ = malloc_zone_pressure_relief(core::ptr::null_mut(), 0);
        }
    }
    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    {
        unsafe extern "C" {
            fn malloc_trim(pad: usize) -> core::ffi::c_int;
        }
        // SAFETY: `malloc_trim(0)` is a thread-safe glibc hint releasing free arena pages to Linux.
        unsafe {
            let _ = malloc_trim(0);
        }
    }
}

fn parse_sha256_sidecar_text(raw: &str) -> Option<String> {
    let token = raw.split_whitespace().next()?;
    if token.len() == 64 && token.bytes().all(|b| b.is_ascii_hexdigit()) {
        Some(token.to_ascii_lowercase())
    } else {
        None
    }
}

fn read_optional_sha256_sidecar(path: &Path) -> Result<Option<String>> {
    match fs::read_to_string(path) {
        Ok(raw) => match parse_sha256_sidecar_text(&raw) {
            Some(hex) => Ok(Some(hex)),
            None => bail!("malformed SHA-256 sidecar {}", path.display()),
        },
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e.into()),
    }
}

fn sidecar_path_with_suffix(base: &Path, suffix: &str) -> PathBuf {
    let mut os = base.as_os_str().to_os_string();
    os.push(suffix);
    PathBuf::from(os)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PrebuiltCwasmCompression {
    None,
    Gzip,
    Zstd,
}

fn prebuilt_cwasm_candidates(ctx: &PrebuiltCwasmContext<'_>) -> Vec<(PathBuf, PrebuiltCwasmCompression)> {
    let mut dirs = Vec::new();
    let mut push_unique_dir = |d: PathBuf| {
        if !dirs.iter().any(|existing| existing == &d) {
            dirs.push(d);
        }
    };
    if let Some(dir) = ctx.prebuilt_dir_override {
        push_unique_dir(dir.to_path_buf());
    } else if let Ok(raw) = std::env::var("NANOCELL_OS_PREBUILT_CWASM_DIR") {
        let trimmed = raw.trim();
        if !trimmed.is_empty() {
            push_unique_dir(expand_tilde(Path::new(trimmed)));
        }
    }
    if let Some(bdir) = ctx.bundle_dir {
        push_unique_dir(bdir.to_path_buf());
    }
    if let Some(cdir) = ctx.cache_dir {
        push_unique_dir(cdir.to_path_buf());
        if let Some(parent) = cdir.parent()
            && !parent.as_os_str().is_empty()
        {
            push_unique_dir(parent.to_path_buf());
        }
    }

    let arch = std::env::consts::ARCH;
    let os = std::env::consts::OS;
    let compat = ctx.compat_tag;
    let stem_base = match ctx.bundle_stem.map(str::trim) {
        Some(s) if !s.is_empty() && s.eq_ignore_ascii_case("unkernel-headless") => {
            "unkernel-headless"
        }
        _ => "unkernel",
    };

    let mut stems = Vec::with_capacity(6);
    if let Some(sha) = ctx.bundle_sha256 {
        let short_sha = &sha[..sha.len().min(16)];
        stems.push(format!("{stem_base}-smp-{short_sha}-{compat}-mg1-wait2"));
        stems.push(format!("{stem_base}-{short_sha}-{arch}-{os}-{compat}"));
    }
    stems.push(format!("{stem_base}-{arch}-{os}-{compat}"));
    stems.push(format!("{stem_base}.{arch}-{os}-{compat}"));
    // Pre-shipped shorthand naming (`unkernel.<arch>.cwasm` / `unkernel-headless.<arch>.cwasm`):
    // validated against optional `.compat` / `.bundle.sha256` sidecars and Wasmtime's embedded
    // `Engine::precompile_compatibility_hash()` inside `Module::deserialize_file`.
    stems.push(format!("{stem_base}.{arch}"));

    let mut out = Vec::new();
    for dir in dirs {
        for stem in &stems {
            out.push((dir.join(format!("{stem}.cwasm")), PrebuiltCwasmCompression::None));
            out.push((
                dir.join(format!("{stem}.cwasm.zst")),
                PrebuiltCwasmCompression::Zstd,
            ));
            out.push((
                dir.join(format!("{stem}.cwasm.gz")),
                PrebuiltCwasmCompression::Gzip,
            ));
        }
    }
    out
}

fn stream_copy_capped(reader: &mut impl Read, out: &mut File, limit: u64) -> Result<(u64, String)> {
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    let mut written = 0u64;
    loop {
        let n = reader.read(&mut buf)?;
        if n == 0 {
            break;
        }
        let next = written.saturating_add(n as u64);
        if next > limit {
            bail!("precompiled .cwasm exceeded maximum size ({limit} bytes)");
        }
        out.write_all(&buf[..n])?;
        hasher.update(&buf[..n]);
        written = next;
    }
    let sha: String = hasher
        .finalize()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    Ok((written, sha))
}

fn stage_prebuilt_cwasm_candidate(
    cand: &Path,
    compression: PrebuiltCwasmCompression,
    ctx: &PrebuiltCwasmContext<'_>,
    cache_path: &Path,
) -> Result<()> {
    let meta = fs::symlink_metadata(cand)?;
    if meta.file_type().is_symlink() || !meta.is_file() || meta.len() == 0 || meta.len() > MAX_CWASM_BYTES {
        bail!("invalid prebuilt .cwasm candidate {}", cand.display());
    }

    // Optional engine compatibility sidecar (`<candidate>.compat`) verifies the exact
    // Wasmtime `engine_compat_tag` before staging shorthand `unkernel.<arch>.cwasm` files.
    let compat_sidecar = sidecar_path_with_suffix(cand, ".compat");
    if let Ok(raw_compat) = fs::read_to_string(&compat_sidecar) {
        let token = raw_compat
            .split_whitespace()
            .next()
            .unwrap_or("")
            .trim();
        let tag_matches = token.eq_ignore_ascii_case(ctx.compat_tag)
            || token
                .rsplit('-')
                .next()
                .is_some_and(|tail| tail.eq_ignore_ascii_case(ctx.compat_tag));
        if !tag_matches {
            bail!(
                "prebuilt .cwasm {} compat sidecar {token:?} does not match engine compat tag {}",
                cand.display(),
                ctx.compat_tag
            );
        }
    }

    // Optional bundle-binding sidecar ensures a generic `unkernel-{arch}-{os}-{compat}.cwasm`
    // is never silently reused across different `unkernel.wasm` versions.
    let bundle_sha_sidecar = sidecar_path_with_suffix(cand, ".bundle.sha256");
    if let Some(bound_bundle_sha) = read_optional_sha256_sidecar(&bundle_sha_sidecar)?
        && let Some(expected_bundle_sha) = ctx.bundle_sha256
        && !bound_bundle_sha.eq_ignore_ascii_case(expected_bundle_sha)
    {
        bail!(
            "prebuilt .cwasm {} is bound to bundle {bound_bundle_sha}, expected {expected_bundle_sha}",
            cand.display()
        );
    }

    // Optional `<candidate>.sha256` sidecar verifies wire integrity before staging.
    let wire_sha_sidecar = sidecar_path_with_suffix(cand, ".sha256");
    let expected_wire_sha = read_optional_sha256_sidecar(&wire_sha_sidecar)?;

    let env_expected_sha = if ctx.expected_cwasm_sha256.is_none() {
        std::env::var("NANOCELL_OS_PREBUILT_CWASM_SHA256")
            .ok()
            .and_then(|s| parse_sha256_sidecar_text(&s))
    } else {
        None
    };
    let expected_cwasm_sha = ctx
        .expected_cwasm_sha256
        .map(str::to_ascii_lowercase)
        .or(env_expected_sha);

    if compression == PrebuiltCwasmCompression::None {
        // Fast header check via Wasmtime before copying potentially large files.
        match Engine::detect_precompiled_file(cand) {
            Ok(Some(Precompiled::Module)) => {}
            _ => bail!("{} is not a Wasmtime precompiled module", cand.display()),
        }
    } else if let Some(ref exp_wire) = expected_wire_sha {
        let got_wire = sha256_file(cand)?;
        if !got_wire.eq_ignore_ascii_case(exp_wire) {
            bail!(
                "prebuilt compressed .cwasm {} SHA-256 mismatch (got {got_wire}, expected {exp_wire})",
                cand.display()
            );
        }
    }

    if let Some(parent) = cache_path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    let tmp_guard = TempFileGuard(make_private_temp_path(cache_path, "prebuilt"));
    let mut out = File::create(&tmp_guard.0)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = out.set_permissions(fs::Permissions::from_mode(0o600));
    }

    let (written, got_cwasm_sha) = match compression {
        PrebuiltCwasmCompression::None => {
            let mut src = File::open(cand)?;
            stream_copy_capped(&mut src, &mut out, MAX_CWASM_BYTES)?
        }
        PrebuiltCwasmCompression::Gzip => {
            let mut dec = GzDecoder::new(File::open(cand)?);
            stream_copy_capped(&mut dec, &mut out, MAX_CWASM_BYTES)?
        }
        PrebuiltCwasmCompression::Zstd => {
            let zstd_bin = find_zstd_binary().ok_or_else(|| {
                format_err!("zstd binary unavailable for {}", cand.display())
            })?;
            let mut child = Command::new(&zstd_bin)
                .arg("-d")
                .arg("-q")
                .arg("-c")
                .arg("--")
                .arg(cand)
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::null())
                .spawn()?;
            let mut stdout = child
                .stdout
                .take()
                .ok_or_else(|| format_err!("zstd stdout unavailable"))?;
            let copy_res = match stream_copy_capped(&mut stdout, &mut out, MAX_CWASM_BYTES) {
                Ok(v) => v,
                Err(err) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(err);
                }
            };
            let status = child.wait()?;
            if !status.success() {
                bail!("zstd failed decompressing {}", cand.display());
            }
            copy_res
        }
    };

    out.sync_all()?;
    drop(out);

    if written == 0 {
        bail!("empty prebuilt .cwasm staged from {}", cand.display());
    }
    if compression == PrebuiltCwasmCompression::None
        && let Some(ref exp_wire) = expected_wire_sha
        && !got_cwasm_sha.eq_ignore_ascii_case(exp_wire)
    {
        bail!(
            "prebuilt .cwasm {} SHA-256 mismatch (got {got_cwasm_sha}, expected {exp_wire})",
            cand.display()
        );
    }
    if let Some(ref exp_sha) = expected_cwasm_sha
        && !got_cwasm_sha.eq_ignore_ascii_case(exp_sha)
    {
        bail!(
            "prebuilt .cwasm {} expected SHA-256 mismatch (got {got_cwasm_sha}, expected {exp_sha})",
            cand.display()
        );
    }
    match Engine::detect_precompiled_file(&tmp_guard.0) {
        Ok(Some(Precompiled::Module)) => {}
        _ => bail!(
            "staged prebuilt artifact from {} is not a Wasmtime precompiled module",
            cand.display()
        ),
    }

    rename_immutable_cwasm(&tmp_guard.0, cache_path)?;
    Ok(())
}

fn try_install_prebuilt_cwasm(
    engine: &Engine,
    ctx: &PrebuiltCwasmContext<'_>,
    cache_path: &Path,
) -> Option<Module> {
    for (cand, compression) in prebuilt_cwasm_candidates(ctx) {
        if cand == cache_path || !cand.exists() {
            continue;
        }
        if stage_prebuilt_cwasm_candidate(&cand, compression, ctx, cache_path).is_err() {
            continue;
        }
        // `try_load_cwasm` validates Wasmtime's full ELF/ISA/tunables/inlining compatibility via
        // `Module::deserialize_file` and automatically removes `cache_path` on any mismatch.
        if let Some(module) = try_load_cwasm(engine, cache_path) {
            return Some(module);
        }
    }
    None
}

fn try_precompile_cwasm_in_subprocess(
    engine: &Engine,
    helper_bin: &Path,
    wasm_path: &Path,
    cache_path: &Path,
    opts: &CwasmCompileOptions,
) -> Option<Module> {
    let compat_tag = engine_compat_tag(engine);
    let opt_arg = opt_level_cli_arg(opts.kernel_opt_level);
    let mut cmd = Command::new(helper_bin);
    cmd.arg("--input")
        .arg(wasm_path)
        .arg("--output")
        .arg(cache_path)
        .arg("--expected-compat-tag")
        .arg(&compat_tag);
    match opts.mode {
        AotCompileMode::Parallel => {
            cmd.arg("--parallel")
                .arg("--opt-level")
                .arg(opt_arg)
                .arg("--regalloc")
                .arg("backtracking");
            if std::env::var_os("RAYON_NUM_THREADS").is_none()
                && opts
                    .avail_mem_bytes
                    .is_some_and(|b| b <= MODERATE_RAM_RAYON_CAP_BYTES)
            {
                cmd.env("RAYON_NUM_THREADS", "2");
            }
        }
        AotCompileMode::Sequential => {
            cmd.arg("--sequential")
                .arg("--opt-level")
                .arg(opt_arg)
                .arg("--regalloc")
                .arg("backtracking");
        }
        AotCompileMode::UltraLowMem => {
            cmd.arg("--sequential")
                .arg("--opt-level")
                .arg(opt_arg)
                .arg("--regalloc")
                .arg("single-pass")
                .arg("--inlining")
                .arg("no");
        }
    }
    cmd.stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());

    let status = cmd.status().ok()?;
    if !status.success() {
        return None;
    }
    try_load_cwasm(engine, cache_path)
}

fn build_inproc_compile_engine(
    engine: &Engine,
    mode: AotCompileMode,
    opt_level: OptLevel,
) -> Result<Engine> {
    match mode {
        AotCompileMode::Parallel => {
            if opt_level == OptLevel::Speed {
                crate::wasm_os::vm::cold_compile_engine()
            } else {
                let mut cfg = crate::wasm_os::vm::base_vm_config();
                cfg.parallel_compilation(true);
                cfg.cranelift_opt_level(opt_level);
                Engine::new(&cfg)
            }
        }
        AotCompileMode::Sequential => {
            if opt_level == OptLevel::Speed {
                Ok(engine.clone())
            } else {
                let mut cfg = crate::wasm_os::vm::base_vm_config();
                cfg.parallel_compilation(false);
                cfg.cranelift_opt_level(opt_level);
                Engine::new(&cfg)
            }
        }
        AotCompileMode::UltraLowMem => {
            let mut cfg = crate::wasm_os::vm::base_vm_config();
            cfg.parallel_compilation(false);
            cfg.cranelift_opt_level(opt_level);
            cfg.cranelift_regalloc_algorithm(RegallocAlgorithm::SinglePass);
            cfg.compiler_inlining(Inlining::No);
            Engine::new(&cfg)
        }
    }
}

fn load_or_compile_cwasm(
    engine: &Engine,
    cache_path: &Path,
    prebuilt: Option<&PrebuiltCwasmContext<'_>>,
    opts: &CwasmCompileOptions,
    prepare_wasm: impl FnOnce() -> Result<Vec<u8>>,
) -> Result<Module> {
    if let Some(module) = try_load_cwasm(engine, cache_path) {
        return Ok(module);
    }
    let _lock = DiskLockGuard::acquire_wait(cache_path, ARTIFACT_LOCK_WAIT)?;
    if let Some(module) = try_load_cwasm(engine, cache_path) {
        return Ok(module);
    }
    if let Some(ctx) = prebuilt
        && let Some(module) = try_install_prebuilt_cwasm(engine, ctx, cache_path)
    {
        return Ok(module);
    }

    let tight_ram_subprocess_only = opts.is_tight_ram() && !opts.allow_inproc_under_tight_ram;
    if tight_ram_subprocess_only && opts.helper_bin.is_none() {
        let mib = opts.avail_mem_bytes.unwrap_or(0) >> 20;
        bail!(
            "refusing in-process Cranelift compilation under tight RAM ({mib} MiB container): \
             in-process compilation retains ~350 MiB heap and risks OOM; provide prebuilt \
             `unkernel.{arch}.cwasm`, ensure `{PRECOMPILE_HELPER_BIN_NAME}` is installed, or set \
             NANOCELL_OS_INPROC_PRECOMPILE=1 to override",
            arch = std::env::consts::ARCH
        );
    }

    let wasm_bytes = prepare_wasm()?;

    // Preferred cold-compile path: spawn short-lived `nanocell_cwasm_precompile` so child exit
    // immediately returns 100% of Cranelift's transient arenas to the OS.
    if let Some(ref helper_bin) = opts.helper_bin {
        let input_guard = TempFileGuard(make_private_temp_path(cache_path, "wasm-in"));
        if write_atomic(&input_guard.0, &wasm_bytes, true).is_ok() {
            // Drop in-memory wasm bytes while the child runs; reload only if subprocess fails.
            drop(wasm_bytes);
            if let Some(module) = try_precompile_cwasm_in_subprocess(
                engine,
                helper_bin,
                &input_guard.0,
                cache_path,
                opts,
            ) {
                return Ok(module);
            }
            if tight_ram_subprocess_only {
                let mib = opts.avail_mem_bytes.unwrap_or(0) >> 20;
                bail!(
                    "isolated subprocess precompiler `{}` failed under tight RAM ({mib} MiB container); \
                     refusing unsafe in-process Cranelift fallback (set NANOCELL_OS_INPROC_PRECOMPILE=1 to override)",
                    helper_bin.display()
                );
            }
            let fallback_wasm = fs::read(&input_guard.0)?;
            drop(input_guard);
            return compile_cwasm_in_process(
                engine,
                cache_path,
                opts.mode,
                opts.kernel_opt_level,
                fallback_wasm,
            );
        }
        if tight_ram_subprocess_only {
            let mib = opts.avail_mem_bytes.unwrap_or(0) >> 20;
            bail!(
                "failed to stage wasm input for subprocess precompiler under tight RAM ({mib} MiB container); \
                 refusing unsafe in-process Cranelift fallback"
            );
        }
    }

    compile_cwasm_in_process(
        engine,
        cache_path,
        opts.mode,
        opts.kernel_opt_level,
        wasm_bytes,
    )
}

fn compile_cwasm_in_process(
    engine: &Engine,
    cache_path: &Path,
    mode: AotCompileMode,
    opt_level: OptLevel,
    wasm_bytes: Vec<u8>,
) -> Result<Module> {
    let serialized = {
        let compiler_engine = build_inproc_compile_engine(engine, mode, opt_level)?;
        let out = compiler_engine.precompile_module(&wasm_bytes)?;
        drop(wasm_bytes);
        out
    };
    let write_ok = write_atomic_cwasm(cache_path, &serialized).is_ok();
    if write_ok {
        // Release the serialized buffer and ask the host allocator to return Cranelift's transient
        // arenas to the OS before mmapping the persisted `.cwasm`.
        drop(serialized);
        trim_process_memory_after_aot();
        // SAFETY: `cache_path` was just atomically written inside our 0700 private cache dir
        // from a compatible Wasmtime 52 `Engine::precompile_module(...)`.
        if let Ok(module) = unsafe { Module::deserialize_file(engine, cache_path) } {
            return Ok(module);
        }
        bail!(
            "failed to deserialize freshly compiled .cwasm at {}",
            cache_path.display()
        );
    }
    // SAFETY: `serialized` was just produced by a compatible Wasmtime 52 `Engine::precompile_module(...)`.
    let module = unsafe { Module::deserialize(engine, &serialized) };
    drop(serialized);
    trim_process_memory_after_aot();
    module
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

fn is_trusted_existing_cwasm(path: &Path) -> bool {
    verify_private_regular_file(path).unwrap_or(false)
        && matches!(
            Engine::detect_precompiled_file(path),
            Ok(Some(Precompiled::Module))
        )
}

fn rename_immutable_cwasm(tmp_path: &Path, dest: &Path) -> Result<()> {
    match fs::rename(tmp_path, dest) {
        Ok(()) => Ok(()),
        Err(err) => {
            let _ = fs::remove_file(tmp_path);
            // On Windows, replacing a `.cwasm` file that another thread/process already mapped
            // (`Module::deserialize_file`) fails with `PermissionDenied`/`AlreadyExists`.
            // For immutable SHA-256 + compat-tag content-addressed `.cwasm` files, an existing
            // trusted precompiled module at `dest` has identical contents and is safe to reuse.
            if matches!(
                err.kind(),
                std::io::ErrorKind::PermissionDenied | std::io::ErrorKind::AlreadyExists
            ) && is_trusted_existing_cwasm(dest)
            {
                Ok(())
            } else {
                Err(err.into())
            }
        }
    }
}

fn write_atomic_cwasm(dest: &Path, data: &[u8]) -> Result<()> {
    write_atomic_inner(dest, data, true, true)
}

fn write_atomic(dest: &Path, data: &[u8], private_mode: bool) -> Result<()> {
    write_atomic_inner(dest, data, private_mode, false)
}

fn write_atomic_inner(
    dest: &Path,
    data: &[u8],
    private_mode: bool,
    immutable_cwasm: bool,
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
        if immutable_cwasm {
            rename_immutable_cwasm(&tmp_path, dest)?;
        } else {
            fs::rename(&tmp_path, dest)?;
        }
        Ok(())
    })();
    if write_res.is_err() {
        let _ = fs::remove_file(&tmp_path);
    }
    write_res
}

/// Recommended `Config::async_stack_size` (bytes) paired with [`build_pooling_allocation_config`].
///
/// Matches `base_vm_config()` (`256 KiB` in release builds where Linux keeps its C stack in
/// linear memory; `1 MiB` in debug builds for unoptimized Cranelift host frames).
#[allow(dead_code)]
pub(crate) fn pooling_async_stack_size(host_mem_bytes: Option<u64>) -> usize {
    #[cfg(debug_assertions)]
    {
        let _ = host_mem_bytes;
        1024 * 1024
    }
    #[cfg(not(debug_assertions))]
    {
        match host_mem_bytes {
            Some(bytes) if bytes >= POOLING_LARGE_HOST_RAM_THRESHOLD_BYTES => 256 * 1024,
            _ => 256 * 1024,
        }
    }
}

fn build_pooling_allocation_config_with_env(
    host_mem_bytes: Option<u64>,
    max_concurrent_vms: usize,
    env_override: Option<&str>,
) -> Option<PoolingAllocationConfig> {
    let mut forced_on = false;
    if let Some(raw) = env_override {
        match raw.trim().to_ascii_lowercase().as_str() {
            "0" | "false" | "off" | "no" | "ondemand" | "on-demand" => return None,
            "1" | "true" | "on" | "yes" | "force" | "pooling" => forced_on = true,
            "" | "auto" => {}
            _ => {}
        }
    }

    if max_concurrent_vms == 0 {
        return None;
    }

    // On ultra-tight containers (e.g. 256 MiB RAM, below 384 MiB), fall back cleanly to
    // `InstanceAllocationStrategy::OnDemand` unless explicitly forced via `NANOCELL_OS_POOLING=1`.
    if !forced_on && host_mem_bytes.is_some_and(|b| b < POOLING_MIN_RAM_BYTES) {
        return None;
    }

    let mut cfg = PoolingAllocationConfig::new();
    // `wasm_os` instantiates core Wasm modules (`unkernel.wasm` + JIT blocks), not Components.
    cfg.total_component_instances(0);
    // Use Linux 6.7+ `PAGEMAP_SCAN` when available (harmless no-op on macOS/Windows/older Linux).
    cfg.pagemap_scan(Enabled::Auto);
    // Optional Intel MPK / PKU pooled-memory striping on Linux x86_64 when built with
    // `--features wasm-mpk` (`wasmtime/memory-protection-keys`). `Enabled::Auto` probes CPUID
    // at runtime and falls back cleanly to guard pages when PKU is unavailable.
    #[cfg(all(target_os = "linux", target_arch = "x86_64", feature = "wasm-mpk"))]
    {
        cfg.memory_protection_keys(Enabled::Auto);
    }

    let vms = max_concurrent_vms.clamp(1, 64) as u32;
    let is_tight = host_mem_bytes.is_some_and(|b| b <= POOLING_TIGHT_RAM_THRESHOLD_BYTES);
    let is_large = host_mem_bytes.is_some_and(|b| b >= POOLING_LARGE_HOST_RAM_THRESHOLD_BYTES);

    if is_tight {
        // 256 MiB (forced) / 512 MiB - 1 GiB tight-RAM container profile:
        // keep slot counts and resident retention minimal while still pooling task fibers &
        // core instances. `SharedMemory` (`env.memory` / `env.guest_va`) is allocated outside
        // `total_memories`, so 2..8 pooled unshared memories avoid VA exhaustion.
        let capped_vms = vms.min(4);
        let total_memories = (capped_vms.saturating_mul(2)).clamp(2, 8);
        cfg.total_core_instances((capped_vms.saturating_mul(64)).clamp(64, 256))
            .max_core_instance_size(128 * 1024)
            .total_memories(total_memories)
            .total_gc_heaps(total_memories)
            .max_memories_per_module(2)
            .max_memory_size(256 << 20)
            .total_tables((capped_vms.saturating_mul(16)).clamp(16, 64))
            .max_tables_per_module(2)
            .table_elements(32_768)
            .total_stacks((capped_vms.saturating_mul(32)).clamp(32, 128))
            .async_stack_keep_resident(16 * 1024)
            // Keep 1 host page (16 KiB on Apple Silicon, 4 pages on 4 KiB Linux) resident
            // so small tables/memories reset via fast `memset` instead of per-drop
            // `mmap(MAP_FIXED)` / `madvise` syscalls and TLB shootdowns.
            .linear_memory_keep_resident(16 * 1024)
            .table_keep_resident(16 * 1024)
            .max_unused_warm_slots(16)
            // Keep decommit batch size strictly <= total_memories / 2 so deallocated slots
            // return to the free list without stalling on PoolConcurrencyLimitError flushes.
            .decommit_batch_size((total_memories as usize / 2).clamp(1, 2));
    } else if is_large {
        // 4+ GiB host profile: generous core-instance, table, and async-fiber pools for
        // high-concurrency micro-VM fleets and heavy guest JIT module instantiation.
        let capped_vms = vms.min(64);
        let total_memories = (capped_vms.saturating_mul(2)).clamp(8, 32);
        cfg.total_core_instances((capped_vms.saturating_mul(256)).clamp(256, 4096))
            .max_core_instance_size(256 * 1024)
            .total_memories(total_memories)
            .total_gc_heaps(total_memories)
            .max_memories_per_module(2)
            .max_memory_size(1 << 30)
            .total_tables((capped_vms.saturating_mul(48)).clamp(64, 1024))
            .max_tables_per_module(2)
            .table_elements(65_536)
            .total_stacks((capped_vms.saturating_mul(96)).clamp(128, 2048))
            .async_stack_keep_resident(64 * 1024)
            .linear_memory_keep_resident(256 * 1024)
            .table_keep_resident(128 * 1024)
            .max_unused_warm_slots(128)
            .decommit_batch_size((total_memories as usize / 2).clamp(1, 4));
    } else {
        // Medium host profile (1..4 GiB or unknown host RAM): balanced pool headroom.
        let capped_vms = vms.min(16);
        let total_memories = (capped_vms.saturating_mul(2)).clamp(4, 16);
        cfg.total_core_instances((capped_vms.saturating_mul(128)).clamp(128, 1024))
            .max_core_instance_size(256 * 1024)
            .total_memories(total_memories)
            .total_gc_heaps(total_memories)
            .max_memories_per_module(2)
            .max_memory_size(512 << 20)
            .total_tables((capped_vms.saturating_mul(32)).clamp(32, 256))
            .max_tables_per_module(2)
            .table_elements(65_536)
            .total_stacks((capped_vms.saturating_mul(64)).clamp(64, 512))
            .async_stack_keep_resident(32 * 1024)
            .linear_memory_keep_resident(64 * 1024)
            .table_keep_resident(64 * 1024)
            .max_unused_warm_slots(64)
            .decommit_batch_size((total_memories as usize / 2).clamp(1, 2));
    }

    Some(cfg)
}

/// Build an auto-tuned stock Wasmtime 52 [`PoolingAllocationConfig`] for `wasm-os` micro-VMs.
///
/// - Automatically scales slot budgets for `512 MiB` tight-RAM containers vs `4+ GiB` hosts.
/// - Returns `None` (clean fallback to `InstanceAllocationStrategy::OnDemand`) when RAM is
///   ultra-tight (`< 384 MiB`, e.g. `256 MiB` containers), `max_concurrent_vms == 0`, or
///   `NANOCELL_OS_POOLING=0`.
#[allow(dead_code)]
pub(crate) fn build_pooling_allocation_config(
    host_mem_bytes: Option<u64>,
    max_concurrent_vms: usize,
) -> Option<PoolingAllocationConfig> {
    let env_val = std::env::var("NANOCELL_OS_POOLING").ok();
    build_pooling_allocation_config_with_env(host_mem_bytes, max_concurrent_vms, env_val.as_deref())
}

/// Apply [`build_pooling_allocation_config`] and the paired `async_stack_size` to a Wasmtime
/// [`Config`], returning `true` when `InstanceAllocationStrategy::Pooling` was enabled.
///
/// Also wires Linux `force_memory_init_memfd(true)` (respecting `NANOCELL_OS_MEMFD_INIT=0`),
/// and when falling back to `InstanceAllocationStrategy::OnDemand` under tight RAM
/// (`Tiny256` / `Tight512`), attaches [`ReclaimableHostStackCreator`] via `Config::with_host_stack`.
#[allow(dead_code)]
pub(crate) fn apply_pooling_allocation_config(
    cfg: &mut Config,
    host_mem_bytes: Option<u64>,
    max_concurrent_vms: usize,
) -> bool {
    let _ = apply_linux_memfd_init(cfg);
    let Some(pool) = build_pooling_allocation_config(host_mem_bytes, max_concurrent_vms) else {
        let _ = apply_reclaimable_host_stack(cfg, host_mem_bytes);
        return false;
    };
    cfg.async_stack_size(pooling_async_stack_size(host_mem_bytes));
    cfg.allocation_strategy(InstanceAllocationStrategy::Pooling(pool));
    true
}

// ==================== Wasmtime 52.0.1 OS Superpowers ====================
// 1. Linux `Config::mmu_interruption(true)` (`PreemptionMode`)
// 2. Dedicated Zero-Epoch Guest JIT / Whole-ELF AOT Engine (`guest_jit_aot_engine`)
// 3. Linux `force_memory_init_memfd(true)` + Intel MPK (`wasm-mpk`)
// 4. Custom Reclaimable `StackCreator` (`Config::with_host_stack` + `mem_pressure` telemetry)

/// Environment variable selecting preemption mode on Linux x86_64/aarch64 (`auto|1|0`).
#[allow(dead_code)]
pub const ENV_MMU_INTERRUPTION: &str = "NANOCELL_OS_MMU_INTERRUPTION";

/// Environment variable controlling Linux `Config::force_memory_init_memfd(true)` (`0|false|off|no` opts out).
#[allow(dead_code)]
pub const ENV_MEMFD_INIT: &str = "NANOCELL_OS_MEMFD_INIT";

/// Environment variable controlling [`ReclaimableHostStackCreator`] (`Config::with_host_stack`)
/// on Unix (`auto|1|0`). Defaults to `auto` (enabled for `Tiny256` / `Tight512` tiers).
#[allow(dead_code)]
pub const ENV_RECLAIMABLE_HOST_STACK: &str = "NANOCELL_OS_RECLAIMABLE_HOST_STACK";

const DEFAULT_MAX_CACHED_HOST_STACKS: usize = 4;

/// Guest preemption mechanism configured on a Wasmtime 52.0.1 [`Config`].
#[allow(dead_code)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PreemptionMode {
    /// Portable epoch counter check (`Config::epoch_interruption(true)`).
    Epoch,
    /// Linux x86_64/aarch64 MMU page-protection interruption (`Config::mmu_interruption(true)`),
    /// replacing epoch's prologue/backedge compare+branch with a single dead load.
    MmuInterruption,
}

/// Returns `true` when this target OS/arch and Wasmtime 52.0.1 build support
/// `Config::mmu_interruption(true)` at runtime (Linux x86_64 or aarch64 with native signals + async).
#[allow(dead_code)]
#[inline]
pub fn is_mmu_interruption_supported() -> bool {
    #[cfg(all(target_os = "linux", any(target_arch = "x86_64", target_arch = "aarch64")))]
    {
        Config::is_mmu_interruption_runtime_available()
    }
    #[cfg(not(all(target_os = "linux", any(target_arch = "x86_64", target_arch = "aarch64"))))]
    {
        false
    }
}

/// Returns `true` when compiled for Linux x86_64 with the optional `wasm-mpk` feature enabled.
#[allow(dead_code)]
#[inline]
pub const fn is_mpk_feature_enabled() -> bool {
    cfg!(all(
        target_os = "linux",
        target_arch = "x86_64",
        feature = "wasm-mpk"
    ))
}

/// Deterministic preemption mode selector honoring `NANOCELL_OS_MMU_INTERRUPTION=auto|1|0`.
#[allow(dead_code)]
pub fn select_preemption_mode_with_support(
    mmu_supported: bool,
    env_override: Option<&str>,
) -> PreemptionMode {
    if let Some(raw) = env_override {
        match raw.trim().to_ascii_lowercase().as_str() {
            "0" | "false" | "off" | "no" | "epoch" => return PreemptionMode::Epoch,
            "1" | "true" | "on" | "yes" | "mmu" | "" | "auto" => {}
            _ => return PreemptionMode::Epoch,
        }
    }
    if mmu_supported {
        PreemptionMode::MmuInterruption
    } else {
        PreemptionMode::Epoch
    }
}

/// Select the effective [`PreemptionMode`] for this host from [`ENV_MMU_INTERRUPTION`].
#[allow(dead_code)]
pub fn select_preemption_mode_from_env() -> PreemptionMode {
    let raw = std::env::var(ENV_MMU_INTERRUPTION).ok();
    select_preemption_mode_with_support(is_mmu_interruption_supported(), raw.as_deref())
}

/// Configure `cfg` for the requested [`PreemptionMode`], automatically falling back to
/// `PreemptionMode::Epoch` (`epoch_interruption(true)`) on macOS, Windows, or unsupported builds.
///
/// On Linux x86_64/aarch64 with Wasmtime 52.0.1 runtime support, enabling
/// [`PreemptionMode::MmuInterruption`] configures stock `cfg.mmu_interruption(true)`,
/// `cfg.signals_based_traps(true)`, and `cfg.epoch_interruption(false)`.
/// (Note: stock `wasmtime = "52.0.1"` exposes `Config::mmu_interruption(true)`,
/// `Config::is_mmu_interruption_runtime_available()`, and `Engine::get_mmu_interruption()`;
/// the external `TimingWheelInterrupter` / `Config::with_mmu_interrupter` driver mentioned in
/// Wasmtime 52.0.1's doc comments is staged for a follow-up upstream Wasmtime release.)
#[allow(dead_code)]
pub fn apply_preemption_mode(cfg: &mut Config, requested: PreemptionMode) -> PreemptionMode {
    #[cfg(all(target_os = "linux", any(target_arch = "x86_64", target_arch = "aarch64")))]
    if requested == PreemptionMode::MmuInterruption && Config::is_mmu_interruption_runtime_available()
    {
        cfg.epoch_interruption(false);
        cfg.signals_based_traps(true);
        cfg.mmu_interruption(true);
        return PreemptionMode::MmuInterruption;
    }

    #[cfg(not(all(target_os = "linux", any(target_arch = "x86_64", target_arch = "aarch64"))))]
    let _ = requested;

    cfg.mmu_interruption(false);
    cfg.epoch_interruption(true);
    PreemptionMode::Epoch
}

/// Configure `cfg` using [`select_preemption_mode_from_env`], returning the active [`PreemptionMode`].
#[allow(dead_code)]
pub fn apply_preemption_mode_from_env(cfg: &mut Config) -> PreemptionMode {
    apply_preemption_mode(cfg, select_preemption_mode_from_env())
}

/// Parse [`ENV_MEMFD_INIT`]: returns `true` unless explicitly disabled (`0|false|off|no`).
#[allow(dead_code)]
pub fn parse_memfd_init_env(env_override: Option<&str>) -> bool {
    let Some(raw) = env_override else {
        return true;
    };
    !matches!(
        raw.trim().to_ascii_lowercase().as_str(),
        "0" | "false" | "off" | "no"
    )
}

/// Configure Linux `Config::force_memory_init_memfd(true)` (unless opted out via
/// `NANOCELL_OS_MEMFD_INIT=0`) to keep `memory.init` CoW snapshot images strictly in RAM
/// (`memfd_create`) with zero disk page-fault tail jitter. No-op (`false`) on non-Linux.
#[allow(dead_code)]
pub fn apply_linux_memfd_init_with_env(cfg: &mut Config, env_override: Option<&str>) -> bool {
    #[cfg(target_os = "linux")]
    {
        let enabled = parse_memfd_init_env(env_override);
        cfg.force_memory_init_memfd(enabled);
        enabled
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (cfg, env_override);
        false
    }
}

/// Configure Linux `Config::force_memory_init_memfd` honoring [`ENV_MEMFD_INIT`].
#[allow(dead_code)]
pub fn apply_linux_memfd_init(cfg: &mut Config) -> bool {
    let raw = std::env::var(ENV_MEMFD_INIT).ok();
    apply_linux_memfd_init_with_env(cfg, raw.as_deref())
}

/// Build the stock Wasmtime 52.0.1 [`Config`] for the dedicated zero-epoch guest JIT /
/// Whole-ELF AOT engine.
///
/// Because `kwemu` JIT blocks and Whole-ELF AOT packs already enforce guest instruction
/// budgets and traps in guest code, disabling `epoch_interruption` eliminates all prologue
/// and loop-backedge epoch checks.
#[allow(dead_code)]
pub(crate) fn guest_jit_aot_config(for_whole_elf_aot: bool) -> Config {
    let mut cfg = Config::new();
    // Core Wasm features for guest JIT / Whole-ELF AOT codegen.
    cfg.wasm_threads(true);
    cfg.shared_memory(true);
    cfg.wasm_multi_memory(true);
    cfg.wasm_simd(true);
    cfg.wasm_relaxed_simd(true);
    cfg.relaxed_simd_deterministic(false);
    cfg.wasm_tail_call(true);
    cfg.wasm_wide_arithmetic(true);
    cfg.wasm_function_references(true);
    cfg.wasm_exceptions(true);
    cfg.wasm_branch_hinting(true);
    cfg.wasm_compact_imports(true);
    cfg.wasm_custom_page_sizes(true);

    // Zero-epoch: guest JIT & Whole-ELF AOT enforce budgets/traps in guest code.
    cfg.epoch_interruption(false);
    cfg.mmu_interruption(false);

    // Table, linear-memory, and CoW image optimizations.
    cfg.table_lazy_init(false);
    #[cfg(target_pointer_width = "64")]
    cfg.memory_may_move(false);
    cfg.memory_init_cow(true);
    let _ = apply_linux_memfd_init(&mut cfg);

    // Whole-ELF AOT benefits from cross-function inlining; single-block JIT disables inlining
    // to keep compile latency and CLIF IR memory minimal.
    cfg.parallel_compilation(false);
    cfg.cranelift_opt_level(OptLevel::Speed);
    cfg.compiler_inlining(if for_whole_elf_aot {
        Inlining::Yes
    } else {
        Inlining::No
    });

    // Strip `.eh_frame` registration locks (non-Windows), address maps, and Wasm backtraces.
    #[cfg(not(windows))]
    cfg.native_unwind_info(false);
    cfg.generate_address_map(false);
    cfg.wasm_backtrace_max_frames(None);
    cfg.wasm_backtrace_details(WasmBacktraceDetails::Disable);

    // Compact stack bounds matching `base_vm_config`.
    cfg.max_wasm_stack(64 * 1024);
    #[cfg(not(debug_assertions))]
    cfg.async_stack_size(256 * 1024);
    #[cfg(debug_assertions)]
    cfg.async_stack_size(1024 * 1024);

    // SAFETY: Valid Cranelift throughput flags (remove bounds-check Spectre speculation
    // barriers; skip PACIASP/AUTIASP on aarch64 hot JIT leaves).
    unsafe {
        cfg.cranelift_flag_set("enable_heap_access_spectre_mitigation", "false");
        cfg.cranelift_flag_set("enable_table_access_spectre_mitigation", "false");
        #[cfg(target_arch = "aarch64")]
        cfg.cranelift_flag_set("sign_return_address", "false");
    }

    cfg
}

/// Process-wide cached zero-epoch Wasmtime 52.0.1 [`Engine`] dedicated to `kwemu` guest JIT
/// (`for_whole_elf_aot == false`, `Inlining::No`) and Whole-ELF AOT packs
/// (`for_whole_elf_aot == true`, `Inlining::Yes`).
#[allow(dead_code)]
pub(crate) fn guest_jit_aot_engine(for_whole_elf_aot: bool) -> Result<Engine> {
    static JIT_ENGINE: OnceLock<std::result::Result<Engine, String>> = OnceLock::new();
    static WHOLE_ELF_AOT_ENGINE: OnceLock<std::result::Result<Engine, String>> = OnceLock::new();
    let slot = if for_whole_elf_aot {
        &WHOLE_ELF_AOT_ENGINE
    } else {
        &JIT_ENGINE
    };
    match slot.get_or_init(|| {
        let cfg = guest_jit_aot_config(for_whole_elf_aot);
        Engine::new(&cfg).map_err(|e| e.to_string())
    }) {
        Ok(engine) => Ok(engine.clone()),
        Err(e) => Err(format_err!(
            "failed to initialize guest_jit_aot_engine({for_whole_elf_aot}): {e}"
        )),
    }
}

// ==================== Custom Reclaimable Host StackCreator ====================

#[cfg(unix)]
#[allow(dead_code)]
fn unix_host_page_size() -> usize {
    static PAGE_SIZE: OnceLock<usize> = OnceLock::new();
    *PAGE_SIZE.get_or_init(|| {
        // SAFETY: `sysconf(_SC_PAGESIZE)` is an infallible POSIX query.
        let raw = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
        if raw > 0 { raw as usize } else { 4096 }
    })
}

#[cfg(unix)]
#[allow(dead_code)]
fn round_up_to_page_size(size: usize, page_size: usize) -> Result<usize> {
    if size == 0 {
        return Ok(page_size);
    }
    let with_extra = size
        .checked_add(page_size - 1)
        .ok_or_else(|| format_err!("host stack size overflow ({size})"))?;
    Ok(with_extra & !(page_size - 1))
}

#[cfg(unix)]
#[allow(dead_code)]
unsafe fn advise_stack_reclaim(stack_base: *mut u8, stack_size: usize) {
    if stack_base.is_null() || stack_size == 0 {
        return;
    }
    #[cfg(target_os = "macos")]
    {
        // SAFETY: Caller guarantees `[stack_base .. stack_base + stack_size)` is a valid
        // page-aligned anonymous private `mmap` region with no live references.
        let rc = unsafe {
            libc::madvise(
                stack_base.cast::<libc::c_void>(),
                stack_size,
                libc::MADV_FREE_REUSABLE,
            )
        };
        if rc != 0 {
            let _ = unsafe {
                libc::madvise(
                    stack_base.cast::<libc::c_void>(),
                    stack_size,
                    libc::MADV_FREE,
                )
            };
        }
    }
    #[cfg(not(target_os = "macos"))]
    {
        // SAFETY: On Linux/BSD, `MADV_DONTNEED` immediately drops anonymous private pages from
        // RSS and guarantees fresh zero-filled pages on subsequent demand faults.
        let _ = unsafe {
            libc::madvise(
                stack_base.cast::<libc::c_void>(),
                stack_size,
                libc::MADV_DONTNEED,
            )
        };
    }
}

#[cfg(unix)]
#[allow(dead_code)]
struct RawMmapHostStack {
    mapping_base: *mut u8,
    mapping_len: usize,
    guard_size: usize,
    stack_size: usize,
}

// SAFETY: `RawMmapHostStack` owns an exclusive anonymous `mmap` region with no aliasing pointers.
#[cfg(unix)]
unsafe impl Send for RawMmapHostStack {}
// SAFETY: `RawMmapHostStack` is only mutated when uniquely owned (or under `idle_pool` mutex).
#[cfg(unix)]
unsafe impl Sync for RawMmapHostStack {}

#[cfg(unix)]
#[allow(dead_code)]
impl RawMmapHostStack {
    fn allocate(requested_size: usize) -> Result<Self> {
        let page_size = unix_host_page_size();
        let stack_size = round_up_to_page_size(requested_size, page_size)?;
        let guard_size = page_size;
        let mapping_len = stack_size
            .checked_add(guard_size)
            .ok_or_else(|| format_err!("host stack mapping size overflow ({stack_size})"))?;

        // SAFETY: Requesting anonymous private memory with `PROT_NONE` so the bottom guard page
        // remains unmapped/inaccessible; we then `mprotect` only the usable stack region above it.
        let raw = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                mapping_len,
                libc::PROT_NONE,
                libc::MAP_PRIVATE | libc::MAP_ANON,
                -1,
                0,
            )
        };
        if raw == libc::MAP_FAILED {
            return Err(format_err!(
                "mmap({mapping_len}) for reclaimable host stack failed: {}",
                std::io::Error::last_os_error()
            ));
        }

        let mapping_base = raw.cast::<u8>();
        let stack_base = mapping_base.wrapping_byte_add(guard_size);
        // SAFETY: `[stack_base .. stack_base + stack_size)` lies strictly within the fresh
        // `mmap` region and is page-aligned.
        let rc = unsafe {
            libc::mprotect(
                stack_base.cast::<libc::c_void>(),
                stack_size,
                libc::PROT_READ | libc::PROT_WRITE,
            )
        };
        if rc != 0 {
            let err = std::io::Error::last_os_error();
            // SAFETY: Clean rollback of the `mmap` created above.
            unsafe {
                let _ = libc::munmap(raw, mapping_len);
            }
            return Err(format_err!(
                "mprotect({stack_size}) for reclaimable host stack failed: {err}"
            ));
        }

        Ok(Self {
            mapping_base,
            mapping_len,
            guard_size,
            stack_size,
        })
    }

    fn stack_base(&self) -> *mut u8 {
        self.mapping_base.wrapping_byte_add(self.guard_size)
    }

    fn prepare_for_reuse(&self, zeroed: bool) -> Result<()> {
        let stack_base = self.stack_base();
        #[cfg(target_os = "macos")]
        {
            // SAFETY: Mark the advised region reusable again on Darwin Mach VM.
            let _ = unsafe {
                libc::madvise(
                    stack_base.cast::<libc::c_void>(),
                    self.stack_size,
                    libc::MADV_FREE_REUSE,
                )
            };
        }
        // On Linux, `MADV_DONTNEED` on anonymous private mappings already guarantees zero-filled
        // demand pages. On macOS/BSD, `MADV_FREE_REUSABLE` may retain prior bytes if the kernel
        // has not reclaimed the pages yet, so when `zeroed` is requested we atomically replace
        // the usable stack range with fresh zero-on-demand anonymous pages via `MAP_FIXED`.
        #[cfg(not(target_os = "linux"))]
        if zeroed {
            // SAFETY: `[stack_base .. stack_base + stack_size)` is exclusively owned by this
            // idle stack mapping, page-aligned, and strictly above the `PROT_NONE` guard page.
            let remapped = unsafe {
                libc::mmap(
                    stack_base.cast::<libc::c_void>(),
                    self.stack_size,
                    libc::PROT_READ | libc::PROT_WRITE,
                    libc::MAP_PRIVATE | libc::MAP_ANON | libc::MAP_FIXED,
                    -1,
                    0,
                )
            };
            if remapped == libc::MAP_FAILED {
                return Err(format_err!(
                    "MAP_FIXED zero-reset for reused host stack failed: {}",
                    std::io::Error::last_os_error()
                ));
            }
        }
        #[cfg(target_os = "linux")]
        let _ = (zeroed, stack_base);
        Ok(())
    }

    fn unmap(self) {
        // SAFETY: `self` exclusively owns `[mapping_base .. mapping_base + mapping_len)`.
        unsafe {
            let _ = libc::munmap(self.mapping_base.cast::<libc::c_void>(), self.mapping_len);
        }
    }
}

enum StackTelemetrySink {
    Global(&'static HostStackTelemetry),
    Local(Arc<HostStackTelemetry>),
}

impl StackTelemetrySink {
    #[inline]
    fn get(&self) -> &HostStackTelemetry {
        match self {
            Self::Global(t) => t,
            Self::Local(t) => t,
        }
    }
}

#[cfg(unix)]
#[allow(dead_code)]
struct ReclaimableHostStackInner {
    max_cached_stacks: usize,
    idle_pool: Mutex<Vec<RawMmapHostStack>>,
    telemetry: StackTelemetrySink,
}

#[cfg(unix)]
impl Drop for ReclaimableHostStackInner {
    fn drop(&mut self) {
        let mut pool = lock_or_recover(&self.idle_pool);
        for raw in pool.drain(..) {
            self.telemetry.get().record_idle_unmap();
            raw.unmap();
        }
    }
}

#[cfg(unix)]
#[allow(dead_code)]
struct ReclaimableHostStackMemory {
    raw: Option<RawMmapHostStack>,
    inner: Arc<ReclaimableHostStackInner>,
}

// SAFETY: `ReclaimableHostStackMemory` satisfies Wasmtime's `StackMemory` contract:
// - `range()` is page-aligned on both ends and excludes the `PROT_NONE` bottom guard page.
// - `top()` equals `range().end as *mut u8` (page-aligned top of usable stack).
// - `guard_range()` covers the bottom `PROT_NONE` guard page `[mapping_base .. stack_base)`.
// - Exclusively owned by Wasmtime until dropped.
#[cfg(unix)]
unsafe impl StackMemory for ReclaimableHostStackMemory {
    fn top(&self) -> *mut u8 {
        let raw = self.raw.as_ref().expect("active stack mapping present");
        raw.mapping_base.wrapping_byte_add(raw.mapping_len)
    }

    fn range(&self) -> Range<usize> {
        let raw = self.raw.as_ref().expect("active stack mapping present");
        let start = raw.stack_base() as usize;
        let end = raw.mapping_base.wrapping_byte_add(raw.mapping_len) as usize;
        start..end
    }

    fn guard_range(&self) -> Range<*mut u8> {
        let raw = self.raw.as_ref().expect("active stack mapping present");
        raw.mapping_base..raw.stack_base()
    }
}

#[cfg(unix)]
impl Drop for ReclaimableHostStackMemory {
    fn drop(&mut self) {
        let Some(raw) = self.raw.take() else {
            return;
        };
        let stack_size = raw.stack_size;
        // SAFETY: Wasmtime has finished executing on this stack and is dropping it; advising
        // the usable pages immediately returns dirty RSS to the OS (`MADV_FREE_REUSABLE` on
        // macOS, `MADV_DONTNEED` on Linux).
        unsafe {
            advise_stack_reclaim(raw.stack_base(), stack_size);
        }

        let parked = {
            let mut pool = lock_or_recover(&self.inner.idle_pool);
            if pool.len() < self.inner.max_cached_stacks {
                pool.push(raw);
                true
            } else {
                drop(pool);
                raw.unmap();
                false
            }
        };
        self.inner
            .telemetry
            .get()
            .record_drop_reclaimed(stack_size, parked);
    }
}

/// Custom Wasmtime 52.0.1 [`StackCreator`] wired via `Config::with_host_stack` for tight-RAM
/// (`Tiny256` / `Tight512`) containers and opted-in on-demand engines.
///
/// - **Unix (macOS + Linux)**: allocates page-aligned anonymous `mmap` stacks with a `PROT_NONE`
///   bottom guard page, advises pages back to the OS (`MADV_FREE_REUSABLE` on macOS,
///   `MADV_DONTNEED` on Linux) immediately on drop, optionally retains a bounded warm-VA idle
///   pool (0 resident bytes), implements [`MemoryShedder`] to `munmap` idle stacks under
///   pressure, and exports lock-free atomic telemetry into [`crate::wasm_os::mem_pressure`].
/// - **Windows**: Wasmtime 52.0.1's Windows fiber backend does not support custom stack memories
///   (`FiberStack::from_custom` returns `ERROR_NOT_SUPPORTED`), so [`apply_reclaimable_host_stack`]
///   cleanly skips `Config::with_host_stack` on Windows while keeping this type cross-platform.
#[allow(dead_code)]
pub struct ReclaimableHostStackCreator {
    #[cfg(unix)]
    inner: Arc<ReclaimableHostStackInner>,
    #[cfg(not(unix))]
    telemetry: StackTelemetrySink,
}

#[allow(dead_code)]
impl ReclaimableHostStackCreator {
    /// Construct a creator backed by the process-wide [`global_host_stack_telemetry`].
    pub fn new(max_cached_stacks: usize) -> Self {
        Self::new_with_sink(
            max_cached_stacks,
            StackTelemetrySink::Global(global_host_stack_telemetry()),
        )
    }

    /// Construct a creator backed by an isolated [`HostStackTelemetry`] instance (for tests).
    pub fn with_telemetry(max_cached_stacks: usize, telemetry: Arc<HostStackTelemetry>) -> Self {
        Self::new_with_sink(max_cached_stacks, StackTelemetrySink::Local(telemetry))
    }

    fn new_with_sink(max_cached_stacks: usize, telemetry: StackTelemetrySink) -> Self {
        #[cfg(unix)]
        {
            Self {
                inner: Arc::new(ReclaimableHostStackInner {
                    max_cached_stacks,
                    idle_pool: Mutex::new(Vec::with_capacity(max_cached_stacks.min(16))),
                    telemetry,
                }),
            }
        }
        #[cfg(not(unix))]
        {
            let _ = max_cached_stacks;
            Self { telemetry }
        }
    }

    /// Lock-free telemetry snapshot for stacks managed by this creator.
    pub fn telemetry_snapshot(&self) -> HostStackTelemetrySnapshot {
        #[cfg(unix)]
        {
            self.inner.telemetry.get().snapshot()
        }
        #[cfg(not(unix))]
        {
            self.telemetry.get().snapshot()
        }
    }

    /// Unmap parked idle host-stack VA mappings up to at least `target_bytes` (or all if
    /// `target_bytes == usize::MAX`), returning total stack bytes unmapped.
    pub fn reclaim_idle_stacks(&self, target_bytes: usize) -> usize {
        #[cfg(unix)]
        {
            if target_bytes == 0 {
                return 0;
            }
            let mut to_unmap = Vec::new();
            let mut reclaimed = 0usize;
            {
                let mut pool = lock_or_recover(&self.inner.idle_pool);
                while reclaimed < target_bytes {
                    let Some(raw) = pool.pop() else {
                        break;
                    };
                    reclaimed = reclaimed.saturating_add(raw.stack_size);
                    to_unmap.push(raw);
                }
            }
            for raw in to_unmap {
                self.inner.telemetry.get().record_idle_unmap();
                raw.unmap();
            }
            reclaimed
        }
        #[cfg(not(unix))]
        {
            let _ = target_bytes;
            0
        }
    }
}

// SAFETY: On Unix, `new_stack` returns a `ReclaimableHostStackMemory` backed by a fresh or
// zero-reset anonymous `mmap` with a `PROT_NONE` bottom guard page and page-aligned bounds.
// On non-Unix (Windows), returns an explicit `Err` because Wasmtime's Windows fiber backend
// rejects custom stack memories.
unsafe impl StackCreator for ReclaimableHostStackCreator {
    fn new_stack(&self, size: usize, zeroed: bool) -> Result<Box<dyn StackMemory>> {
        #[cfg(unix)]
        {
            let page_size = unix_host_page_size();
            let aligned_size = round_up_to_page_size(size, page_size)?;
            let reused = {
                let mut pool = lock_or_recover(&self.inner.idle_pool);
                pool.iter()
                    .position(|s| s.stack_size == aligned_size)
                    .map(|idx| pool.swap_remove(idx))
            };
            if let Some(raw) = reused {
                if let Err(err) = raw.prepare_for_reuse(zeroed) {
                    self.inner.telemetry.get().record_idle_unmap();
                    raw.unmap();
                    return Err(err);
                }
                self.inner.telemetry.get().record_reuse(raw.stack_size);
                return Ok(Box::new(ReclaimableHostStackMemory {
                    raw: Some(raw),
                    inner: Arc::clone(&self.inner),
                }));
            }

            let raw = RawMmapHostStack::allocate(aligned_size)?;
            self.inner.telemetry.get().record_alloc(raw.stack_size);
            Ok(Box::new(ReclaimableHostStackMemory {
                raw: Some(raw),
                inner: Arc::clone(&self.inner),
            }))
        }
        #[cfg(not(unix))]
        {
            let _ = (size, zeroed);
            bail!("custom Wasmtime host stacks are only supported on Unix targets")
        }
    }
}

impl MemoryShedder for ReclaimableHostStackCreator {
    #[inline]
    fn stage(&self) -> u8 {
        STAGE_HOST_CACHES
    }

    #[inline]
    fn name(&self) -> &'static str {
        "reclaimable_host_stacks"
    }

    #[inline]
    fn reclaim(&self, target_bytes: usize) -> usize {
        self.reclaim_idle_stacks(target_bytes)
    }
}

/// Decide whether to attach [`ReclaimableHostStackCreator`] (`Config::with_host_stack`) for
/// `host_mem_bytes` and optional [`ENV_RECLAIMABLE_HOST_STACK`] override (`auto|1|0`).
///
/// Always returns `false` on Windows (where Wasmtime uses native Windows fibers).
#[allow(dead_code)]
pub fn should_use_reclaimable_host_stack(
    host_mem_bytes: Option<u64>,
    env_override: Option<&str>,
) -> bool {
    #[cfg(not(unix))]
    {
        let _ = (host_mem_bytes, env_override);
        false
    }
    #[cfg(unix)]
    {
        if let Some(raw) = env_override {
            match raw.trim().to_ascii_lowercase().as_str() {
                "0" | "false" | "off" | "no" => return false,
                "1" | "true" | "on" | "yes" | "force" => return true,
                "" | "auto" => {}
                _ => {}
            }
        }
        host_mem_bytes
            .is_some_and(|b| ContainerMemoryTier::from_limit_bytes(b).prefer_reclaimable_host_stack())
    }
}

/// Attach a [`ReclaimableHostStackCreator`] to `cfg` via `Config::with_host_stack` when
/// [`should_use_reclaimable_host_stack`] returns `true`, returning the attached creator.
#[allow(dead_code)]
pub fn apply_reclaimable_host_stack_with_env(
    cfg: &mut Config,
    host_mem_bytes: Option<u64>,
    env_override: Option<&str>,
) -> Option<Arc<ReclaimableHostStackCreator>> {
    if !should_use_reclaimable_host_stack(host_mem_bytes, env_override) {
        return None;
    }
    let max_cached = if host_mem_bytes
        .is_some_and(|b| ContainerMemoryTier::from_limit_bytes(b) == ContainerMemoryTier::Tiny256)
    {
        2
    } else {
        DEFAULT_MAX_CACHED_HOST_STACKS
    };
    let creator = Arc::new(ReclaimableHostStackCreator::new(max_cached));
    cfg.with_host_stack(Arc::clone(&creator) as Arc<dyn StackCreator>);
    Some(creator)
}

/// Attach [`ReclaimableHostStackCreator`] to `cfg` honoring [`ENV_RECLAIMABLE_HOST_STACK`].
#[allow(dead_code)]
pub fn apply_reclaimable_host_stack(
    cfg: &mut Config,
    host_mem_bytes: Option<u64>,
) -> Option<Arc<ReclaimableHostStackCreator>> {
    let raw = std::env::var(ENV_RECLAIMABLE_HOST_STACK).ok();
    apply_reclaimable_host_stack_with_env(cfg, host_mem_bytes, raw.as_deref())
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

        // 2. `.cwasm` deserialize_file cache hit and self-heal on corruption (in-process fallback).
        let empty_wasm = b"\0asm\x01\0\0\0";
        let cwasm_path = dir.path().join("tiny.cwasm");
        let inproc_opts = CwasmCompileOptions {
            mode: AotCompileMode::Sequential,
            kernel_opt_level: OptLevel::Speed,
            helper_bin: None,
            avail_mem_bytes: None,
            allow_inproc_under_tight_ram: false,
        };
        let mut compiles = 0usize;
        let _m1 = load_or_compile_cwasm(&shared, &cwasm_path, None, &inproc_opts, || {
            compiles += 1;
            Ok(empty_wasm.to_vec())
        })
        .unwrap();
        assert_eq!(compiles, 1);

        // Second load hits mmap deserialize_file with zero recompilation.
        let _m2 = load_or_compile_cwasm(&shared, &cwasm_path, None, &inproc_opts, || {
            compiles += 1;
            Ok(empty_wasm.to_vec())
        })
        .unwrap();
        assert_eq!(compiles, 1);

        // Corrupt `.cwasm` self-heals cleanly.
        write_atomic(&cwasm_path, b"corrupt-cwasm-payload", true).unwrap();
        let _m3 = load_or_compile_cwasm(&shared, &cwasm_path, None, &inproc_opts, || {
            compiles += 1;
            Ok(empty_wasm.to_vec())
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
            p9_mount_opts: KWBOX_9P_MOUNT_OPTS_512K,
            prefer_raw_rootfs: true,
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
            default_base,
            "https://github.com/nanocell-labs/unkernel/releases/download/v0.3.0/"
        );
        let urls = bundle_urls("0.3.0", None);
        assert_eq!(
            urls,
            vec![
                "https://cdn.jsdelivr.net/npm/@nanocell/unkernel@0.3.0/dist/unkernel.wasm",
                "https://unpkg.com/@nanocell/unkernel@0.3.0/dist/unkernel.wasm",
                "https://github.com/nanocell-labs/unkernel/releases/download/v0.3.0/unkernel.wasm",
            ]
        );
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
        assert!(KWBOX_9P_MOUNT_OPTS_512K.contains("metatimeout=5000"));
        assert!(KWBOX_9P_MOUNT_OPTS_512K.contains("msize=524288"));

        assert_eq!(KWBOX_9P_MOUNT_OPTS_LOOSE.len(), 115);
        assert!(KWBOX_9P_MOUNT_OPTS_LOOSE.len() < KWBOX_9P_MOUNT_OPTS_ORIG.len());
        assert!(KWBOX_9P_MOUNT_OPTS_LOOSE.contains("cache=loose,negtimeout=5000"));
        assert!(KWBOX_9P_MOUNT_OPTS_LOOSE.contains("msize=524288"));
        assert!(!KWBOX_9P_MOUNT_OPTS_LOOSE.contains("metatimeout="));

        // Option selector routes shared RW vs guest-exclusive/RO modes cleanly.
        assert_eq!(select_9p_mount_opts(None), KWBOX_9P_MOUNT_OPTS_512K);
        assert_eq!(select_9p_mount_opts(Some("readahead")), KWBOX_9P_MOUNT_OPTS_512K);
        assert_eq!(select_9p_mount_opts(Some("shared")), KWBOX_9P_MOUNT_OPTS_512K);
        assert_eq!(select_9p_mount_opts(Some("loose")), KWBOX_9P_MOUNT_OPTS_LOOSE);
        assert_eq!(select_9p_mount_opts(Some("RO")), KWBOX_9P_MOUNT_OPTS_LOOSE);
        assert_eq!(select_9p_mount_opts(Some("exclusive")), KWBOX_9P_MOUNT_OPTS_LOOSE);

        let prefix = b"HEADER\x01\x02";
        let suffix = b"\x03\x04TRAILER";
        let mut initrd = Vec::new();
        initrd.extend_from_slice(prefix);
        initrd.extend_from_slice(KWBOX_9P_MOUNT_OPTS_ORIG);
        initrd.extend_from_slice(suffix);

        // Exact-length 512K + metatimeout=5000 replacement preserves total length and surrounding bytes.
        let patched = patch_initrd_kwbox_9p_opts(&initrd, KWBOX_9P_MOUNT_OPTS_512K).unwrap();
        assert_eq!(patched.len(), initrd.len());
        assert_eq!(&patched[..prefix.len()], prefix);
        assert_eq!(
            &patched[prefix.len()..prefix.len() + KWBOX_9P_MOUNT_OPTS_512K.len()],
            KWBOX_9P_MOUNT_OPTS_512K.as_bytes()
        );
        assert_eq!(patched[prefix.len() + KWBOX_9P_MOUNT_OPTS_512K.len()], 0);
        assert_eq!(&patched[patched.len() - suffix.len()..], suffix);

        // `cache=loose,negtimeout=5000` replacement NUL-pads trailing bytes and preserves length.
        let loose = patch_initrd_kwbox_9p_opts(&initrd, KWBOX_9P_MOUNT_OPTS_LOOSE).unwrap();
        assert_eq!(loose.len(), initrd.len());
        assert_eq!(
            &loose[prefix.len()..prefix.len() + KWBOX_9P_MOUNT_OPTS_LOOSE.len()],
            KWBOX_9P_MOUNT_OPTS_LOOSE.as_bytes()
        );
        assert!(
            loose[prefix.len() + KWBOX_9P_MOUNT_OPTS_LOOSE.len()
                ..prefix.len() + KWBOX_9P_MOUNT_OPTS_ORIG.len()]
                .iter()
                .all(|&b| b == 0)
        );
        assert_eq!(&loose[loose.len() - suffix.len()..], suffix);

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
    fn persisted_patched_initrd_caches_per_mount_opts_without_rescan() {
        let dir = tempfile::tempdir().unwrap();
        ensure_private_cache_dir(dir.path()).unwrap();

        let mut raw_initrd = Vec::new();
        raw_initrd.extend_from_slice(b"CPIO-PRE");
        raw_initrd.extend_from_slice(KWBOX_9P_MOUNT_OPTS_ORIG);
        raw_initrd.extend_from_slice(b"CPIO-POST");

        let short_sha = "0123456789abcdef";
        let raw_meta_path = dir.path().join(format!("unkernel-meta-{short_sha}.bin"));
        store_bundle_meta(&raw_meta_path, "console=hvc0", &raw_initrd, b"dd").unwrap();

        // First call materializes and persists the 512K/metatimeout=5000 patched initrd.
        let m1 = load_or_materialize_patched_bundle_meta(
            dir.path(),
            short_sha,
            KWBOX_9P_MOUNT_OPTS_512K,
        )
        .unwrap();
        assert!(find_subslice(&m1.initrd, KWBOX_9P_MOUNT_OPTS_512K.as_bytes()).is_some());
        let p512 = patched_bundle_meta_path(dir.path(), short_sha, KWBOX_9P_MOUNT_OPTS_512K);
        assert!(p512.is_file());

        // Switching to `cache=loose` creates a distinct persisted meta sidecar.
        let m_loose = load_or_materialize_patched_bundle_meta(
            dir.path(),
            short_sha,
            KWBOX_9P_MOUNT_OPTS_LOOSE,
        )
        .unwrap();
        assert!(find_subslice(&m_loose.initrd, KWBOX_9P_MOUNT_OPTS_LOOSE.as_bytes()).is_some());
        let ploose = patched_bundle_meta_path(dir.path(), short_sha, KWBOX_9P_MOUNT_OPTS_LOOSE);
        assert_ne!(p512, ploose);
        assert!(ploose.is_file());

        // Removing the raw meta proves subsequent cold starts load directly from the persisted
        // patched meta without needing the raw initrd or re-patching.
        fs::remove_file(&raw_meta_path).unwrap();
        let m2 = load_or_materialize_patched_bundle_meta(
            dir.path(),
            short_sha,
            KWBOX_9P_MOUNT_OPTS_512K,
        )
        .unwrap();
        assert_eq!(m2.initrd.as_slice(), m1.initrd.as_slice());
    }

    fn make_synthetic_erofs_bytes(size: usize) -> Vec<u8> {
        let mut buf = vec![0u8; size.max(4096)];
        buf[..8].copy_from_slice(b"KWDISTRO");
        buf[EROFS_SUPER_OFFSET as usize..EROFS_SUPER_OFFSET as usize + 4]
            .copy_from_slice(&EROFS_SUPER_MAGIC_V1);
        buf[2048..2060].copy_from_slice(b"ROOTFS-DATA!");
        buf
    }

    #[test]
    fn zero_decompression_rootfs_unpacks_gz_and_zst_and_reuses_raw_cache() {
        use flate2::Compression;
        use flate2::write::GzEncoder;

        let dir = tempfile::tempdir().unwrap();
        ensure_private_cache_dir(dir.path()).unwrap();

        let raw_bytes = make_synthetic_erofs_bytes(8192);
        let expected_raw_sha = sha256_hex(&raw_bytes);

        // 1. Pure-Rust `.erofs.gz` unpack -> cached raw `.erofs` + instant reuse.
        let gz_path = dir.path().join("alpine-raw.erofs.gz");
        {
            let mut enc = GzEncoder::new(File::create(&gz_path).unwrap(), Compression::fast());
            enc.write_all(&raw_bytes).unwrap();
            enc.finish().unwrap();
        }
        assert!(is_direct_distro_file_arg("alpine-raw.erofs.gz"));
        assert!(is_direct_distro_file_arg("alpine-raw.erofs.zst"));

        let (unpacked_gz, sha_gz) = materialize_direct_distro_path(dir.path(), &gz_path).unwrap();
        assert_eq!(sha_gz.as_deref(), Some(expected_raw_sha.as_str()));
        assert_eq!(fs::read(&unpacked_gz).unwrap(), raw_bytes);
        assert!(has_erofs_superblock_magic(&unpacked_gz));

        // Second call reuses the already-unpacked raw `.erofs` on disk.
        let (unpacked_gz2, sha_gz2) = materialize_direct_distro_path(dir.path(), &gz_path).unwrap();
        assert_eq!(unpacked_gz2, unpacked_gz);
        assert_eq!(sha_gz2, sha_gz);

        // 2. Host `zstd` `.erofs.zst` unpack (when `zstd` CLI is installed on the host).
        if let Some(zstd_bin) = find_zstd_binary() {
            let raw_src = dir.path().join("src.erofs");
            fs::write(&raw_src, &raw_bytes).unwrap();
            let zst_path = dir.path().join("debian-raw.erofs.zst");
            let status = Command::new(&zstd_bin)
                .args(["-3", "-q", "-f", "-o"])
                .arg(&zst_path)
                .arg(&raw_src)
                .status()
                .unwrap();
            assert!(status.success());

            let (unpacked_zst, sha_zst) =
                materialize_direct_distro_path(dir.path(), &zst_path).unwrap();
            assert_eq!(sha_zst.as_deref(), Some(expected_raw_sha.as_str()));
            assert_eq!(fs::read(&unpacked_zst).unwrap(), raw_bytes);
            assert!(has_erofs_superblock_magic(&unpacked_zst));
        }

        // 3. Rejects non-EROFS payload even if validly compressed.
        let bad_gz = dir.path().join("bad-raw.erofs.gz");
        {
            let mut enc = GzEncoder::new(File::create(&bad_gz).unwrap(), Compression::fast());
            enc.write_all(&vec![0xAAu8; 4096]).unwrap();
            enc.finish().unwrap();
        }
        assert!(materialize_direct_distro_path(dir.path(), &bad_gz).is_err());

        // 4. Backwards-compatible `DistroEntry` deserialization (old & new schemas).
        let legacy: DistroIndex = serde_json::from_str(
            r#"{"distros":[{"name":"alpine","file":"alpine.erofs","size":4096,"sha256":"0000000000000000000000000000000000000000000000000000000000000000"}]}"#,
        )
        .unwrap();
        assert!(validate_distro_entry(&legacy.distros[0]).is_ok());
        assert!(legacy.distros[0].raw_zst_file.is_none());

        let with_raw: DistroIndex = serde_json::from_str(&format!(
            r#"{{"distros":[{{"name":"alpine","file":"alpine.erofs","size":4096,"sha256":"{}","raw_file":"alpine-raw.erofs","raw_size":8192,"raw_sha256":"{}","raw_zst_file":"alpine-raw.erofs.zst","raw_zst_size":1024,"raw_zst_sha256":"{}"}}]}}"#,
            "a".repeat(64),
            expected_raw_sha,
            "b".repeat(64)
        ))
        .unwrap();
        assert!(validate_distro_entry(&with_raw.distros[0]).is_ok());

        // 5. Env toggle for preferring raw rootfs defaults to true and respects opt-out.
        assert!(prefer_raw_rootfs_with_value(None));
        assert!(prefer_raw_rootfs_with_value(Some("1")));
        assert!(!prefer_raw_rootfs_with_value(Some("0")));
        assert!(!prefer_raw_rootfs_with_value(Some("false")));
    }

    #[test]
    fn named_distro_resolves_prestaged_raw_or_falls_back_to_cluster_erofs() {
        use flate2::Compression;
        use flate2::write::GzEncoder;

        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let dir = tempfile::tempdir().unwrap();
        ensure_private_cache_dir(dir.path()).unwrap();

        let cluster_bytes = make_synthetic_erofs_bytes(4096);
        let cluster_sha = sha256_hex(&cluster_bytes);
        let cluster_path = dir.path().join("alpine.erofs");
        write_atomic(&cluster_path, &cluster_bytes, true).unwrap();

        let raw_bytes = make_synthetic_erofs_bytes(8192);
        let raw_sha = sha256_hex(&raw_bytes);

        // Write a legacy distros.json (no `raw_*` fields) for offline resolution.
        let index_json = format!(
            r#"{{"distros":[{{"name":"alpine","file":"alpine.erofs","size":{},"sha256":"{}"}}]}}"#,
            cluster_bytes.len(),
            cluster_sha
        );
        fs::write(dir.path().join("distros.json"), index_json).unwrap();

        // 1. With no raw image present, resolves standard cluster-zstd `alpine.erofs`.
        let (p_std, name_std, sha_std) = resolve_distro_file(
            "alpine",
            None,
            dir.path(),
            "0.3.0-test",
            None,
            true,
            true,
            rt.handle(),
        )
        .unwrap();
        assert_eq!(p_std.as_deref(), Some(cluster_path.as_path()));
        assert_eq!(name_std.as_deref(), Some("alpine"));
        assert_eq!(sha_std.as_deref(), Some(cluster_sha.as_str()));

        // 2. Pre-staging private `alpine-raw.erofs.gz` unpacks once & serves raw `.erofs`.
        let gz_wire = dir.path().join("alpine-raw.erofs.gz");
        {
            let f = File::create(&gz_wire).unwrap();
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = f.set_permissions(fs::Permissions::from_mode(0o600));
            }
            let mut enc = GzEncoder::new(f, Compression::fast());
            enc.write_all(&raw_bytes).unwrap();
            enc.finish().unwrap();
        }
        let (p_raw, name_raw, sha_raw) = resolve_distro_file(
            "alpine",
            None,
            dir.path(),
            "0.3.0-test",
            None,
            true,
            true,
            rt.handle(),
        )
        .unwrap();
        assert_eq!(name_raw.as_deref(), Some("alpine"));
        assert_eq!(sha_raw.as_deref(), Some(raw_sha.as_str()));
        let unpacked = p_raw.unwrap();
        assert_ne!(unpacked, cluster_path);
        assert_eq!(fs::read(&unpacked).unwrap(), raw_bytes);

        // 3. Disabling raw rootfs preference (`prefer_raw_rootfs = false`) selects cluster `.erofs`.
        let (p_optout, _, sha_optout) = resolve_distro_file(
            "alpine",
            None,
            dir.path(),
            "0.3.0-test",
            None,
            true,
            false,
            rt.handle(),
        )
        .unwrap();
        assert_eq!(p_optout.as_deref(), Some(cluster_path.as_path()));
        assert_eq!(sha_optout.as_deref(), Some(cluster_sha.as_str()));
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

    fn build_test_adder_wasm(extra_funcs: u32) -> Vec<u8> {
        use wasm_encoder::{
            CodeSection, ExportKind, ExportSection, Function, FunctionSection, Instruction,
            Module as WasmModule, TypeSection, ValType,
        };

        let mut types = TypeSection::new();
        types
            .ty()
            .function([ValType::I32, ValType::I32], [ValType::I32]);

        let mut funcs = FunctionSection::new();
        let mut codes = CodeSection::new();
        let total = 1 + extra_funcs;
        for i in 0..total {
            funcs.function(0);
            let mut f = Function::new([]);
            f.instruction(&Instruction::LocalGet(0));
            f.instruction(&Instruction::LocalGet(1));
            f.instruction(&Instruction::I32Add);
            if i > 0 {
                f.instruction(&Instruction::I32Const(i as i32));
                f.instruction(&Instruction::I32Xor);
            }
            f.instruction(&Instruction::End);
            codes.function(&f);
        }

        let mut exports = ExportSection::new();
        exports.export("add", ExportKind::Func, 0);

        let mut m = WasmModule::new();
        m.section(&types);
        m.section(&funcs);
        m.section(&exports);
        m.section(&codes);
        m.finish()
    }

    fn run_test_adder(engine: &Engine, module: &Module, a: i32, b: i32) -> i32 {
        let mut store = wasmtime::Store::new(engine, ());
        store.set_epoch_deadline(1);
        let inst = wasmtime::Instance::new(&mut store, module, &[]).unwrap();
        let func = inst
            .get_typed_func::<(i32, i32), i32>(&mut store, "add")
            .unwrap();
        func.call(&mut store, (a, b)).unwrap()
    }

    fn current_process_rss_bytes() -> Option<u64> {
        #[cfg(target_os = "macos")]
        {
            #[repr(C)]
            struct RusageInfoV2 {
                ri_uuid: [u8; 16],
                ri_user_time: u64,
                ri_system_time: u64,
                ri_pkg_idle_wkups: u64,
                ri_interrupt_wkups: u64,
                ri_pageins: u64,
                ri_wired_size: u64,
                ri_resident_size: u64,
                ri_phys_footprint: u64,
                ri_proc_start_abstime: u64,
                ri_proc_exit_abstime: u64,
                ri_child_user_time: u64,
                ri_child_system_time: u64,
                ri_child_pkg_idle_wkups: u64,
                ri_child_interrupt_wkups: u64,
                ri_child_pageins: u64,
                ri_child_elapsed_abstime: u64,
                ri_diskio_bytesread: u64,
                ri_diskio_byteswritten: u64,
            }
            unsafe extern "C" {
                fn proc_pid_rusage(pid: i32, flavor: i32, buffer: *mut core::ffi::c_void) -> i32;
            }
            const RUSAGE_INFO_V2: i32 = 2;
            let mut info = std::mem::MaybeUninit::<RusageInfoV2>::zeroed();
            // SAFETY: `proc_pid_rusage` populates `RusageInfoV2` for the current PID.
            let rc = unsafe {
                proc_pid_rusage(
                    std::process::id() as i32,
                    RUSAGE_INFO_V2,
                    info.as_mut_ptr().cast::<core::ffi::c_void>(),
                )
            };
            if rc == 0 {
                // SAFETY: `proc_pid_rusage` returned 0, initializing `info`.
                let info = unsafe { info.assume_init() };
                return Some(info.ri_phys_footprint.max(info.ri_resident_size));
            }
            None
        }
        #[cfg(target_os = "linux")]
        {
            let statm = fs::read_to_string("/proc/self/statm").ok()?;
            let resident_pages: u64 = statm.split_whitespace().nth(1)?.parse().ok()?;
            // SAFETY: `sysconf(_SC_PAGESIZE)` is infallible on Linux.
            let page_size = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
            (page_size > 0).then(|| resident_pages.saturating_mul(page_size as u64))
        }
        #[cfg(not(any(target_os = "macos", target_os = "linux")))]
        {
            None
        }
    }

    #[test]
    fn aot_compile_mode_auto_detects_container_and_host_ram() {
        assert_eq!(parse_cgroup_memory_limit("max\n"), None);
        assert_eq!(parse_cgroup_memory_limit("9223372036854771712\n"), None);
        assert_eq!(parse_cgroup_memory_limit("268435456\n"), Some(256 << 20));
        assert_eq!(parse_cgroup_memory_limit("536870912"), Some(512 << 20));

        let meminfo = "MemTotal:       16384000 kB\nMemFree:         1024000 kB\nMemAvailable:    2048000 kB\n";
        assert_eq!(parse_proc_meminfo_bytes(meminfo), Some(2048000 * 1024));
        let meminfo_total_only = "MemTotal:        524288 kB\n";
        assert_eq!(
            parse_proc_meminfo_bytes(meminfo_total_only),
            Some(524288 * 1024)
        );

        // Explicit overrides take precedence.
        assert_eq!(
            select_aot_compile_mode(Some("0"), Some(256 << 20)),
            AotCompileMode::Parallel
        );
        assert_eq!(
            select_aot_compile_mode(Some("1"), Some(16 << 30)),
            AotCompileMode::Sequential
        );
        assert_eq!(
            select_aot_compile_mode(Some("ultra"), Some(16 << 30)),
            AotCompileMode::UltraLowMem
        );

        // Auto-selection based on host/container RAM.
        assert_eq!(
            select_aot_compile_mode(None, Some(256 << 20)),
            AotCompileMode::UltraLowMem
        );
        assert_eq!(
            select_aot_compile_mode(None, Some(512 << 20)),
            AotCompileMode::UltraLowMem
        );
        assert_eq!(
            select_aot_compile_mode(None, Some(1 << 30)),
            AotCompileMode::Sequential
        );
        assert_eq!(
            select_aot_compile_mode(None, Some(2 << 30)),
            AotCompileMode::Sequential
        );
        assert_eq!(
            select_aot_compile_mode(None, None),
            AotCompileMode::Sequential
        );
        assert_eq!(
            select_aot_compile_mode(Some("auto"), Some(8 << 30)),
            AotCompileMode::Parallel
        );

        #[cfg(any(unix, windows))]
        assert!(
            detect_available_host_memory_bytes().is_some_and(|b| b > 0),
            "cross-OS HostMemoryProbe host memory detection should succeed"
        );
    }

    #[test]
    fn inproc_memory_trim_fallback_and_ultra_low_mem_deserialize_into_shared_engine() {
        let shared = crate::wasm_os::vm::shared_engine().unwrap();
        let wasm = build_test_adder_wasm(64);
        let dir = tempfile::tempdir().unwrap();
        ensure_private_cache_dir(dir.path()).unwrap();

        // 1. Sequential in-process fallback + memory trim.
        let seq_path = dir.path().join("inproc-seq.cwasm");
        let seq_opts = CwasmCompileOptions {
            mode: AotCompileMode::Sequential,
            kernel_opt_level: OptLevel::Speed,
            helper_bin: None,
            avail_mem_bytes: Some(1 << 30),
            allow_inproc_under_tight_ram: false,
        };
        let m_seq = load_or_compile_cwasm(&shared, &seq_path, None, &seq_opts, || Ok(wasm.clone()))
            .unwrap();
        assert_eq!(run_test_adder(&shared, &m_seq, 19, 23), 42);
        assert_eq!(
            Engine::detect_precompiled_file(&seq_path).unwrap(),
            Some(Precompiled::Module)
        );

        // 2. UltraLowMem (`OptLevel::SpeedAndSize` + `SinglePass`) deserializes cleanly into `shared_engine()`
        // when explicit in-process override is enabled.
        let ultra_path = dir.path().join("inproc-ultra.cwasm");
        let ultra_opts = CwasmCompileOptions {
            mode: AotCompileMode::UltraLowMem,
            kernel_opt_level: OptLevel::SpeedAndSize,
            helper_bin: None,
            avail_mem_bytes: Some(256 << 20),
            allow_inproc_under_tight_ram: true,
        };
        let m_ultra =
            load_or_compile_cwasm(&shared, &ultra_path, None, &ultra_opts, || Ok(wasm.clone()))
                .unwrap();
        assert_eq!(run_test_adder(&shared, &m_ultra, 10, 32), 42);

        // Direct smoke call of platform memory-trim hook.
        trim_process_memory_after_aot();
    }

    #[test]
    fn tight_ram_refuses_inproc_compile_and_selects_speed_and_size_opt_level() {
        // 1. `NANOCELL_OS_KERNEL_OPT_LEVEL` auto-defaults to `SpeedAndSize` on Tiny256/Tight512
        //    and honors explicit overrides (`speed`, `speed-and-size`, `none`).
        assert_eq!(
            select_kernel_opt_level(None, AotCompileMode::UltraLowMem, Some(256 << 20)),
            OptLevel::SpeedAndSize
        );
        assert_eq!(
            select_kernel_opt_level(None, AotCompileMode::Sequential, Some(512 << 20)),
            OptLevel::SpeedAndSize
        );
        assert_eq!(
            select_kernel_opt_level(None, AotCompileMode::Sequential, Some(768 << 20)),
            OptLevel::SpeedAndSize
        );
        assert_eq!(
            select_kernel_opt_level(None, AotCompileMode::Sequential, Some(1 << 30)),
            OptLevel::Speed
        );
        assert_eq!(
            select_kernel_opt_level(None, AotCompileMode::Parallel, Some(8 << 30)),
            OptLevel::Speed
        );
        assert_eq!(
            select_kernel_opt_level(Some("speed-and-size"), AotCompileMode::Parallel, Some(8 << 30)),
            OptLevel::SpeedAndSize
        );
        assert_eq!(
            select_kernel_opt_level(Some("speed"), AotCompileMode::UltraLowMem, Some(256 << 20)),
            OptLevel::Speed
        );
        assert_eq!(opt_level_cli_arg(OptLevel::Speed), "speed");
        assert_eq!(opt_level_cli_arg(OptLevel::SpeedAndSize), "speed-and-size");

        // 2. Under Tiny256 (256 MiB) and Tight512 (512 MiB), `load_or_compile_cwasm` MUST refuse
        //    in-process compilation when no prebuilt `.cwasm` exists and no helper binary works.
        let shared = crate::wasm_os::vm::shared_engine().unwrap();
        let wasm = build_test_adder_wasm(4);
        let dir = tempfile::tempdir().unwrap();
        ensure_private_cache_dir(dir.path()).unwrap();

        for ram_bytes in [256u64 << 20, 512u64 << 20, 768u64 << 20] {
            let no_helper = CwasmCompileOptions {
                mode: AotCompileMode::UltraLowMem,
                kernel_opt_level: OptLevel::SpeedAndSize,
                helper_bin: None,
                avail_mem_bytes: Some(ram_bytes),
                allow_inproc_under_tight_ram: false,
            };
            let dest = dir.path().join(format!("tight-nohelper-{ram_bytes}.cwasm"));
            let mut prepared = false;
            let err = load_or_compile_cwasm(&shared, &dest, None, &no_helper, || {
                prepared = true;
                Ok(wasm.clone())
            })
            .unwrap_err();
            assert!(
                !prepared,
                "must fail fast before allocating wasm_bytes when helper is absent under tight RAM"
            );
            assert!(
                err.to_string().contains("refusing in-process"),
                "unexpected error: {err:#}"
            );

            // Failing helper binary under tight RAM also refuses unsafe in-process fallback.
            let bad_helper = CwasmCompileOptions {
                mode: AotCompileMode::UltraLowMem,
                kernel_opt_level: OptLevel::SpeedAndSize,
                helper_bin: Some(dir.path().join("missing-helper")),
                avail_mem_bytes: Some(ram_bytes),
                allow_inproc_under_tight_ram: false,
            };
            let dest2 = dir.path().join(format!("tight-badhelper-{ram_bytes}.cwasm"));
            let err2 = load_or_compile_cwasm(&shared, &dest2, None, &bad_helper, || {
                Ok(wasm.clone())
            })
            .unwrap_err();
            assert!(
                err2.to_string().contains("refusing unsafe in-process"),
                "unexpected error: {err2:#}"
            );
        }
    }

    #[test]
    fn prebuilt_shorthand_arch_and_headless_cwasm_discovery_loads_zero_copy_from_bundle_and_cache_dir()
    {
        let shared = crate::wasm_os::vm::shared_engine().unwrap();
        let compat_tag = engine_compat_tag(&shared);
        let arch = std::env::consts::ARCH;
        let wasm = build_test_adder_wasm(8);
        let valid_cwasm = shared.precompile_module(&wasm).unwrap();

        let cache_dir = tempfile::tempdir().unwrap();
        ensure_private_cache_dir(cache_dir.path()).unwrap();
        let bundle_dir = tempfile::tempdir().unwrap();

        // Tight-RAM options with NO helper binary: proves prebuilt discovery succeeds with ZERO
        // compilation even in a 256 MiB container without `nanocell_cwasm_precompile`.
        let tight_opts = CwasmCompileOptions {
            mode: AotCompileMode::UltraLowMem,
            kernel_opt_level: OptLevel::SpeedAndSize,
            helper_bin: None,
            avail_mem_bytes: Some(256 << 20),
            allow_inproc_under_tight_ram: false,
        };

        // 1. Pre-shipped `unkernel.<arch>.cwasm` in `bundle_dir` with matching `.compat` sidecar.
        let full_prebuilt = bundle_dir.path().join(format!("unkernel.{arch}.cwasm"));
        fs::write(&full_prebuilt, &valid_cwasm).unwrap();
        fs::write(
            sidecar_path_with_suffix(&full_prebuilt, ".compat"),
            format!("{arch}-{}-{compat_tag}\n", std::env::consts::OS),
        )
        .unwrap();

        let ctx_full = PrebuiltCwasmContext {
            bundle_dir: Some(bundle_dir.path()),
            cache_dir: Some(cache_dir.path()),
            bundle_stem: Some("unkernel"),
            bundle_sha256: None,
            compat_tag: &compat_tag,
            prebuilt_dir_override: None,
            expected_cwasm_sha256: None,
        };
        let dest_full = cache_dir.path().join("loaded-full.cwasm");
        let m_full = load_or_compile_cwasm(&shared, &dest_full, Some(&ctx_full), &tight_opts, || {
            panic!("prebuilt unkernel.<arch>.cwasm must not trigger compilation")
        })
        .unwrap();
        assert_eq!(run_test_adder(&shared, &m_full, 20, 22), 42);

        // 2. `unkernel-headless` stem MUST NOT accidentally pick up `unkernel.<arch>.cwasm`;
        //    it discovers `unkernel-headless.<arch>.cwasm` from `cache_dir` instead.
        let ctx_headless = PrebuiltCwasmContext {
            bundle_dir: Some(bundle_dir.path()),
            cache_dir: Some(cache_dir.path()),
            bundle_stem: Some("unkernel-headless"),
            bundle_sha256: None,
            compat_tag: &compat_tag,
            prebuilt_dir_override: None,
            expected_cwasm_sha256: None,
        };
        let dest_hl_miss = cache_dir.path().join("loaded-hl-miss.cwasm");
        assert!(
            load_or_compile_cwasm(&shared, &dest_hl_miss, Some(&ctx_headless), &tight_opts, || {
                Ok(wasm.clone())
            })
            .is_err(),
            "unkernel-headless must not load full unkernel.<arch>.cwasm"
        );

        let headless_prebuilt = cache_dir
            .path()
            .join(format!("unkernel-headless.{arch}.cwasm"));
        fs::write(&headless_prebuilt, &valid_cwasm).unwrap();
        let dest_hl_hit = cache_dir.path().join("loaded-hl-hit.cwasm");
        let m_hl = load_or_compile_cwasm(&shared, &dest_hl_hit, Some(&ctx_headless), &tight_opts, || {
            panic!("prebuilt unkernel-headless.<arch>.cwasm must not trigger compilation")
        })
        .unwrap();
        assert_eq!(run_test_adder(&shared, &m_hl, 13, 29), 42);

        // 3. Mismatched `.compat` sidecar rejects `unkernel-headless.<arch>.cwasm`.
        fs::write(
            sidecar_path_with_suffix(&headless_prebuilt, ".compat"),
            "deadbeefdeadbeef\n",
        )
        .unwrap();
        let dest_hl_bad = cache_dir.path().join("loaded-hl-bad-compat.cwasm");
        assert!(
            load_or_compile_cwasm(&shared, &dest_hl_bad, Some(&ctx_headless), &tight_opts, || {
                Ok(wasm.clone())
            })
            .is_err(),
            "mismatched .compat sidecar must reject prebuilt .cwasm"
        );
    }

    #[test]
    fn prebuilt_cwasm_discovery_validates_and_self_heals_on_corruption_or_mismatch() {
        use flate2::Compression;
        use flate2::write::GzEncoder;

        let shared = crate::wasm_os::vm::shared_engine().unwrap();
        let compat_tag = engine_compat_tag(&shared);
        let arch = std::env::consts::ARCH;
        let os = std::env::consts::OS;
        let wasm = build_test_adder_wasm(16);
        let valid_cwasm = shared.precompile_module(&wasm).unwrap();
        let valid_cwasm_sha = sha256_hex(&valid_cwasm);
        let bundle_sha = "a".repeat(64);

        let cache_dir = tempfile::tempdir().unwrap();
        ensure_private_cache_dir(cache_dir.path()).unwrap();
        let prebuilt_dir = tempfile::tempdir().unwrap();

        let inproc_opts = CwasmCompileOptions {
            mode: AotCompileMode::Sequential,
            kernel_opt_level: OptLevel::Speed,
            helper_bin: None,
            avail_mem_bytes: None,
            allow_inproc_under_tight_ram: false,
        };

        // 1. Valid pre-distributed `unkernel-{arch}-{os}-{compat_tag}.cwasm` + `.sha256` + `.bundle.sha256`:
        // loads with ZERO compilation (`prepare_wasm` is never called).
        let prebuilt_path = prebuilt_dir
            .path()
            .join(format!("unkernel-{arch}-{os}-{compat_tag}.cwasm"));
        fs::write(&prebuilt_path, &valid_cwasm).unwrap();
        fs::write(
            sidecar_path_with_suffix(&prebuilt_path, ".sha256"),
            format!("{valid_cwasm_sha}  unkernel.cwasm\n"),
        )
        .unwrap();
        fs::write(
            sidecar_path_with_suffix(&prebuilt_path, ".bundle.sha256"),
            format!("{bundle_sha}\n"),
        )
        .unwrap();

        let ctx = PrebuiltCwasmContext {
            bundle_dir: None,
            cache_dir: None,
            bundle_stem: None,
            bundle_sha256: Some(&bundle_sha),
            compat_tag: &compat_tag,
            prebuilt_dir_override: Some(prebuilt_dir.path()),
            expected_cwasm_sha256: Some(&valid_cwasm_sha),
        };
        let cache_1 = cache_dir.path().join("hit-raw.cwasm");
        let mut compiles = 0usize;
        let m1 = load_or_compile_cwasm(&shared, &cache_1, Some(&ctx), &inproc_opts, || {
            compiles += 1;
            Ok(wasm.clone())
        })
        .unwrap();
        assert_eq!(compiles, 0, "valid prebuilt .cwasm must skip compilation");
        assert_eq!(run_test_adder(&shared, &m1, 7, 35), 42);

        // 2. Compressed `.cwasm.gz` sidecar unpacks, verifies, and skips compilation.
        fs::remove_file(&prebuilt_path).unwrap();
        let _ = fs::remove_file(sidecar_path_with_suffix(&prebuilt_path, ".sha256"));
        let _ = fs::remove_file(sidecar_path_with_suffix(&prebuilt_path, ".bundle.sha256"));
        let gz_path = prebuilt_dir
            .path()
            .join(format!("unkernel-{arch}-{os}-{compat_tag}.cwasm.gz"));
        {
            let mut enc = GzEncoder::new(File::create(&gz_path).unwrap(), Compression::fast());
            enc.write_all(&valid_cwasm).unwrap();
            enc.finish().unwrap();
        }
        let cache_2 = cache_dir.path().join("hit-gz.cwasm");
        let m2 = load_or_compile_cwasm(&shared, &cache_2, Some(&ctx), &inproc_opts, || {
            compiles += 1;
            Ok(wasm.clone())
        })
        .unwrap();
        assert_eq!(compiles, 0, "valid prebuilt .cwasm.gz must skip compilation");
        assert_eq!(run_test_adder(&shared, &m2, 11, 31), 42);
        fs::remove_file(&gz_path).unwrap();

        // 3. Corrupt prebuilt `.cwasm` self-heals to fresh compile (without deleting user source).
        fs::write(&prebuilt_path, b"not-a-valid-cwasm-elf").unwrap();
        let ctx_no_pin = PrebuiltCwasmContext {
            bundle_dir: None,
            cache_dir: None,
            bundle_stem: None,
            bundle_sha256: Some(&bundle_sha),
            compat_tag: &compat_tag,
            prebuilt_dir_override: Some(prebuilt_dir.path()),
            expected_cwasm_sha256: None,
        };
        let cache_3 = cache_dir.path().join("heal-corrupt.cwasm");
        let m3 = load_or_compile_cwasm(&shared, &cache_3, Some(&ctx_no_pin), &inproc_opts, || {
            compiles += 1;
            Ok(wasm.clone())
        })
        .unwrap();
        assert_eq!(compiles, 1, "corrupt prebuilt must self-heal via compile");
        assert_eq!(run_test_adder(&shared, &m3, 20, 22), 42);
        assert!(
            prebuilt_path.is_file(),
            "self-healing must never delete user's prebuilt source file"
        );

        // 4. SHA-256 sidecar mismatch rejected & self-heals.
        fs::write(&prebuilt_path, &valid_cwasm).unwrap();
        fs::write(
            sidecar_path_with_suffix(&prebuilt_path, ".sha256"),
            format!("{}\n", "0".repeat(64)),
        )
        .unwrap();
        let cache_4 = cache_dir.path().join("heal-sha.cwasm");
        let m4 = load_or_compile_cwasm(&shared, &cache_4, Some(&ctx_no_pin), &inproc_opts, || {
            compiles += 1;
            Ok(wasm.clone())
        })
        .unwrap();
        assert_eq!(compiles, 2, "SHA-256 mismatch must self-heal via compile");
        assert_eq!(run_test_adder(&shared, &m4, 1, 41), 42);
        let _ = fs::remove_file(sidecar_path_with_suffix(&prebuilt_path, ".sha256"));

        // 5. Bundle SHA-256 binding mismatch rejected & self-heals.
        fs::write(
            sidecar_path_with_suffix(&prebuilt_path, ".bundle.sha256"),
            format!("{}\n", "b".repeat(64)),
        )
        .unwrap();
        let cache_5 = cache_dir.path().join("heal-bundle-sha.cwasm");
        let m5 = load_or_compile_cwasm(&shared, &cache_5, Some(&ctx_no_pin), &inproc_opts, || {
            compiles += 1;
            Ok(wasm.clone())
        })
        .unwrap();
        assert_eq!(compiles, 3, "bundle SHA mismatch must self-heal via compile");
        assert_eq!(run_test_adder(&shared, &m5, 2, 40), 42);
        let _ = fs::remove_file(sidecar_path_with_suffix(&prebuilt_path, ".bundle.sha256"));

        // 6. Valid Wasmtime ELF compiled with INCOMPATIBLE tunables (`epoch_interruption(false)`):
        // passes `detect_precompiled_file`, rejected by `Module::deserialize_file`, self-heals!
        let mut incompat_cfg = crate::wasm_os::vm::base_vm_config();
        incompat_cfg.epoch_interruption(false);
        let incompat_engine = Engine::new(&incompat_cfg).unwrap();
        let incompat_cwasm = incompat_engine.precompile_module(&wasm).unwrap();
        fs::write(&prebuilt_path, &incompat_cwasm).unwrap();
        assert_eq!(
            Engine::detect_precompiled_file(&prebuilt_path).unwrap(),
            Some(Precompiled::Module)
        );
        let cache_6 = cache_dir.path().join("heal-incompat.cwasm");
        let m6 = load_or_compile_cwasm(&shared, &cache_6, Some(&ctx_no_pin), &inproc_opts, || {
            compiles += 1;
            Ok(wasm.clone())
        })
        .unwrap();
        assert_eq!(
            compiles, 4,
            "incompatible prebuilt .cwasm must self-heal via compile"
        );
        assert_eq!(run_test_adder(&shared, &m6, 3, 39), 42);
    }

    #[test]
    fn subprocess_precompile_produces_loadable_cwasm_and_keeps_parent_rss_tiny() {
        let shared = crate::wasm_os::vm::shared_engine().unwrap();
        let dir = tempfile::tempdir().unwrap();
        ensure_private_cache_dir(dir.path()).unwrap();

        // Locate the compiled `nanocell_cwasm_precompile` binary alongside the test executable
        // (or in `target/{debug,release}` via `CARGO_MANIFEST_DIR`).
        let helper_bin = find_cwasm_precompile_binary().or_else(|| {
            let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
            let workspace_root = manifest_dir.parent()?.parent()?;
            let profile = if cfg!(debug_assertions) {
                "debug"
            } else {
                "release"
            };
            let cand = workspace_root
                .join("target")
                .join(profile)
                .join(PRECOMPILE_HELPER_BIN_NAME);
            cand.is_file().then_some(cand)
        });

        let wasm = build_test_adder_wasm(256);

        // Test graceful fallback when a helper path is invalid/non-zero exit (on 1 GiB medium RAM).
        let bad_helper_opts = CwasmCompileOptions {
            mode: AotCompileMode::Sequential,
            kernel_opt_level: OptLevel::Speed,
            helper_bin: Some(dir.path().join("nonexistent-helper-bin")),
            avail_mem_bytes: Some(1 << 30),
            allow_inproc_under_tight_ram: false,
        };
        let fallback_path = dir.path().join("fallback.cwasm");
        let m_fb =
            load_or_compile_cwasm(&shared, &fallback_path, None, &bad_helper_opts, || {
                Ok(wasm.clone())
            })
            .unwrap();
        assert_eq!(run_test_adder(&shared, &m_fb, 12, 30), 42);

        let Some(helper_bin) = helper_bin else {
            // When `cargo test --lib` runs without having built `--bin nanocell_cwasm_precompile`
            // yet, skip the live child spawn assertion cleanly while still testing fallback above.
            return;
        };

        // 1. Live isolated subprocess compile (Sequential) + parent RSS delta check.
        let rss_before = current_process_rss_bytes();
        let sub_path = dir.path().join("subproc-seq.cwasm");
        let sub_opts = CwasmCompileOptions {
            mode: AotCompileMode::Sequential,
            kernel_opt_level: OptLevel::Speed,
            helper_bin: Some(helper_bin.clone()),
            avail_mem_bytes: Some(1 << 30),
            allow_inproc_under_tight_ram: false,
        };
        let wasm_input = dir.path().join("subproc-in.wasm");
        write_atomic(&wasm_input, &wasm, true).unwrap();
        let m_direct =
            try_precompile_cwasm_in_subprocess(&shared, &helper_bin, &wasm_input, &sub_path, &sub_opts)
                .expect("subprocess precompiler should produce a valid .cwasm");
        assert_eq!(
            Engine::detect_precompiled_file(&sub_path).unwrap(),
            Some(Precompiled::Module)
        );
        assert_eq!(run_test_adder(&shared, &m_direct, 19, 23), 42);

        // Verify through `load_or_compile_cwasm` end-to-end (fresh miss -> subprocess -> mmap).
        let sub_e2e_path = dir.path().join("subproc-e2e.cwasm");
        let m_e2e =
            load_or_compile_cwasm(&shared, &sub_e2e_path, None, &sub_opts, || Ok(wasm.clone()))
                .unwrap();
        assert_eq!(run_test_adder(&shared, &m_e2e, 5, 37), 42);

        // 2. Live isolated subprocess compile in UltraLowMem mode (`SpeedAndSize` + `SinglePass`)
        // deserializing into `shared_engine()` with strict tight-RAM subprocess-only guard active.
        let sub_ultra_path = dir.path().join("subproc-ultra.cwasm");
        let sub_ultra_opts = CwasmCompileOptions {
            mode: AotCompileMode::UltraLowMem,
            kernel_opt_level: OptLevel::SpeedAndSize,
            helper_bin: Some(helper_bin),
            avail_mem_bytes: Some(256 << 20),
            allow_inproc_under_tight_ram: false,
        };
        let m_ultra = load_or_compile_cwasm(
            &shared,
            &sub_ultra_path,
            None,
            &sub_ultra_opts,
            || Ok(wasm.clone()),
        )
        .unwrap();
        assert_eq!(run_test_adder(&shared, &m_ultra, 15, 27), 42);

        if let (Some(before), Some(after)) = (rss_before, current_process_rss_bytes()) {
            let delta = after.saturating_sub(before);
            // Subprocess exit reclaims Cranelift's transient arenas; parent delta must stay tiny.
            assert!(
                delta < 64 << 20,
                "parent RSS grew by {} MiB across subprocess precompile (before={before}, after={after})",
                delta >> 20
            );
        }
    }

    #[test]
    fn host_memory_probe_detects_available_bytes_and_maps_windows_and_tight_ram_profiles() {
        // Live HostMemoryProbe delegation returns a positive byte count on macOS, Linux & Windows.
        let detected = detect_available_host_memory_bytes();
        assert!(
            detected.is_some_and(|b| b > 0),
            "detect_available_host_memory_bytes() must return Some(> 0) via HostMemoryProbe, got {detected:?}"
        );

        // Windows host with 16 GiB physical / 8 GiB available must select Parallel AOT mode
        // (fixing the old `#[cfg(not(unix))] None` stub that forced Sequential on Windows).
        let win_16g = MemoryProbeSnapshot {
            limit_bytes: 16 << 30,
            usage_bytes: 128 << 20,
            resident_bytes: 128 << 20,
            phys_footprint_bytes: 128 << 20,
            host_total_bytes: 16 << 30,
            host_available_bytes: 8 << 30,
            source: LimitSource::HostPhysical,
        };
        let win_avail = available_memory_bytes_from_probe(win_16g);
        assert_eq!(win_avail, Some(8 << 30));
        assert_eq!(select_aot_compile_mode(None, win_avail), AotCompileMode::Parallel);

        // Tight-RAM 256 MiB / 512 MiB containers on any OS (cgroup v2 or EnvOverride) select UltraLowMem.
        let cg_256m = MemoryProbeSnapshot {
            limit_bytes: 256 << 20,
            usage_bytes: 64 << 20,
            resident_bytes: 64 << 20,
            phys_footprint_bytes: 64 << 20,
            host_total_bytes: 32 << 30,
            host_available_bytes: 16 << 30,
            source: LimitSource::CgroupV2Max,
        };
        let cg_avail = available_memory_bytes_from_probe(cg_256m);
        assert_eq!(cg_avail, Some(256 << 20));
        assert_eq!(
            select_aot_compile_mode(None, cg_avail),
            AotCompileMode::UltraLowMem
        );

        let env_512m = MemoryProbeSnapshot {
            limit_bytes: 512 << 20,
            usage_bytes: 100 << 20,
            resident_bytes: 100 << 20,
            phys_footprint_bytes: 100 << 20,
            host_total_bytes: 32 << 30,
            host_available_bytes: 16 << 30,
            source: LimitSource::EnvOverride,
        };
        let env_avail = available_memory_bytes_from_probe(env_512m);
        assert_eq!(env_avail, Some(512 << 20));
        assert_eq!(
            select_aot_compile_mode(None, env_avail),
            AotCompileMode::UltraLowMem
        );

        // FallbackDefault returns None -> conservative Sequential fallback.
        let fallback = MemoryProbeSnapshot {
            limit_bytes: 512 << 20,
            usage_bytes: 0,
            resident_bytes: 0,
            phys_footprint_bytes: 0,
            host_total_bytes: 0,
            host_available_bytes: 0,
            source: LimitSource::FallbackDefault,
        };
        assert_eq!(available_memory_bytes_from_probe(fallback), None);
        assert_eq!(
            select_aot_compile_mode(None, None),
            AotCompileMode::Sequential
        );
    }

    #[test]
    fn write_atomic_cwasm_writes_trusted_precompiled_module_and_rejects_corrupt_target() {
        let shared = crate::wasm_os::vm::shared_engine().unwrap();
        let wasm = build_test_adder_wasm(4);
        let cwasm_bytes = shared.precompile_module(&wasm).unwrap();

        let dir = tempfile::tempdir().unwrap();
        ensure_private_cache_dir(dir.path()).unwrap();

        let dest = dir.path().join("trusted-test.cwasm");
        write_atomic_cwasm(&dest, &cwasm_bytes).unwrap();
        assert!(is_trusted_existing_cwasm(&dest));

        // Second atomic write to the same immutable `.cwasm` succeeds cleanly.
        write_atomic_cwasm(&dest, &cwasm_bytes).unwrap();
        let loaded = try_load_cwasm(&shared, &dest).expect("load trusted .cwasm");
        assert_eq!(run_test_adder(&shared, &loaded, 17, 25), 42);

        // Corrupt non-cwasm file must NOT be treated as a trusted existing `.cwasm`.
        let corrupt = dir.path().join("corrupt-test.cwasm");
        write_atomic(&corrupt, b"not-a-cwasm-elf", true).unwrap();
        assert!(!is_trusted_existing_cwasm(&corrupt));
    }

    #[test]
    fn pooling_allocation_config_auto_tunes_across_ram_tiers_and_env_override() {
        // Ultra-tight 256 MiB container falls back cleanly to OnDemand (`None`) by default.
        assert!(build_pooling_allocation_config_with_env(Some(256 << 20), 2, None).is_none());
        // Explicit `NANOCELL_OS_POOLING=0` disables pooling even on large hosts.
        assert!(build_pooling_allocation_config_with_env(Some(16 << 30), 8, Some("0")).is_none());
        assert!(
            build_pooling_allocation_config_with_env(Some(16 << 30), 8, Some("false")).is_none()
        );
        // Zero concurrency disables pooling.
        assert!(build_pooling_allocation_config_with_env(Some(16 << 30), 0, None).is_none());

        // Forced pooling on 256 MiB or auto on 512 MiB selects tight-RAM compact profile.
        let tight_256 =
            build_pooling_allocation_config_with_env(Some(256 << 20), 2, Some("1")).unwrap();
        let tight_512 =
            build_pooling_allocation_config_with_env(Some(512 << 20), 2, None).unwrap();
        assert_eq!(tight_256.get_total_core_instances(), 128);
        assert_eq!(tight_512.get_total_core_instances(), 128);
        assert_eq!(tight_512.get_total_memories(), 4);
        assert_eq!(tight_512.get_max_memory_size(), 256 << 20);
        assert_eq!(tight_512.get_total_tables(), 32);
        assert_eq!(tight_512.get_table_elements(), 32_768);
        assert_eq!(tight_512.get_total_stacks(), 64);
        assert_eq!(tight_512.get_memory_keep_resident(), 16 * 1024);
        assert_eq!(tight_512.get_table_keep_resident(), 16 * 1024);
        assert_eq!(tight_512.get_total_component_instances(), 0);

        // Medium (2 GiB) profile scales cleanly above tight-RAM.
        let med = build_pooling_allocation_config_with_env(Some(2 << 30), 4, None).unwrap();
        assert_eq!(med.get_total_core_instances(), 512);
        assert_eq!(med.get_total_memories(), 8);
        assert_eq!(med.get_max_memory_size(), 512 << 20);
        assert_eq!(med.get_total_tables(), 128);
        assert_eq!(med.get_table_elements(), 65_536);
        assert_eq!(med.get_total_stacks(), 256);

        // Large (8+ GiB) host profile provides generous concurrent VM + fiber slots.
        let large = build_pooling_allocation_config_with_env(Some(8 << 30), 4, None).unwrap();
        assert_eq!(large.get_total_core_instances(), 1024);
        assert_eq!(large.get_total_memories(), 8);
        assert_eq!(large.get_max_memory_size(), 1 << 30);
        assert_eq!(large.get_total_tables(), 192);
        assert_eq!(large.get_table_elements(), 65_536);
        assert_eq!(large.get_total_stacks(), 384);
        assert!(large.get_async_stack_keep_resident() >= 64 * 1024);
        assert!(large.get_max_unused_warm_slots() >= 64);
    }

    fn build_pooling_shared_async_probe_wasm() -> Vec<u8> {
        use wasm_encoder::{
            CodeSection, EntityType, ExportKind, ExportSection, Function, FunctionSection,
            ImportSection, Instruction, MemArg, MemArgTarget, MemorySection,
            MemoryType as EncMemoryType, Module as EncModule, RefType, TableSection, TableType,
            TypeSection, ValType,
        };

        let mut types = TypeSection::new();
        // type 0: (i32) -> i32
        types.ty().function([ValType::I32], [ValType::I32]);

        let mut imports = ImportSection::new();
        // memory 0: imported SharedMemory shared across concurrent instances.
        imports.import(
            "env",
            "memory",
            EntityType::Memory(EncMemoryType {
                minimum: 4,
                maximum: Some(4),
                memory64: false,
                shared: true,
                page_size_log2: None,
            }),
        );
        imports.import("env", "async_bump", EntityType::Function(0));

        let mut funcs = FunctionSection::new();
        funcs.function(0); // func 1: work(offset: i32) -> i32

        let mut tables = TableSection::new();
        tables.table(TableType {
            element_type: RefType::FUNCREF,
            minimum: 64,
            maximum: Some(128),
            table64: false,
            shared: false,
        });

        // memory 1: defined unshared scratch memory allocated from the pooling memory pool
        // (exercises `total_memories` + `max_memories_per_module(2)` alongside `SharedMemory`).
        let mut memories = MemorySection::new();
        memories.memory(EncMemoryType {
            minimum: 1,
            maximum: Some(4),
            memory64: false,
            shared: false,
            page_size_log2: None,
        });

        let mut exports = ExportSection::new();
        exports.export("work", ExportKind::Func, 1);

        let mut codes = CodeSection::new();
        let mut f = Function::new([(1, ValType::I32)]);
        // Read i32 from SharedMemory (mem 0), call async host import (exercises pooled fiber
        // stack), mirror through private scratch memory (mem 1), write back to SharedMemory.
        f.instruction(&Instruction::LocalGet(0));
        f.instruction(&Instruction::I32Load(MemArg {
            offset: 0,
            align: 2,
            target: MemArgTarget::Memory(0),
            ordering: None,
        }));
        f.instruction(&Instruction::Call(0));
        f.instruction(&Instruction::LocalSet(1));
        f.instruction(&Instruction::I32Const(0));
        f.instruction(&Instruction::LocalGet(1));
        f.instruction(&Instruction::I32Store(MemArg {
            offset: 0,
            align: 2,
            target: MemArgTarget::Memory(1),
            ordering: None,
        }));
        f.instruction(&Instruction::LocalGet(0));
        f.instruction(&Instruction::I32Const(0));
        f.instruction(&Instruction::I32Load(MemArg {
            offset: 0,
            align: 2,
            target: MemArgTarget::Memory(1),
            ordering: None,
        }));
        f.instruction(&Instruction::I32Store(MemArg {
            offset: 0,
            align: 2,
            target: MemArgTarget::Memory(0),
            ordering: None,
        }));
        f.instruction(&Instruction::LocalGet(1));
        f.instruction(&Instruction::End);
        codes.function(&f);

        let mut m = EncModule::new();
        m.section(&types);
        m.section(&imports);
        m.section(&funcs);
        m.section(&tables);
        m.section(&memories);
        m.section(&exports);
        m.section(&codes);
        m.finish()
    }

    #[test]
    fn pooling_engine_instantiates_core_modules_shared_memory_and_async_fibers_faster_than_ondemand()
    {
        use std::time::Instant;
        use wasmtime::{Linker, MemoryType, SharedMemory, Store};

        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();

        let wasm = build_pooling_shared_async_probe_wasm();

        // Engine A: stock Wasmtime 52 `PoolingAllocationConfig` via our factory (8 GiB host
        // tier with `max_concurrent_vms = 8` -> `total_memories = 16`, so 8 concurrent
        // instances + decommit headroom stay 100% resident in warm slots with 0 flushes).
        let pool_cfg =
            build_pooling_allocation_config_with_env(Some(8 << 30), 8, Some("1")).unwrap();
        let mut cfg_pool = crate::wasm_os::vm::base_vm_config();
        cfg_pool.parallel_compilation(false);
        cfg_pool.async_stack_size(pooling_async_stack_size(Some(8 << 30)));
        cfg_pool.allocation_strategy(InstanceAllocationStrategy::Pooling(pool_cfg));
        let pool_engine = Engine::new(&cfg_pool).unwrap();
        let pool_mod = Module::new(&pool_engine, &wasm).unwrap();

        // Engine B: stock Wasmtime 52 `OnDemand` strategy.
        let mut cfg_ondemand = crate::wasm_os::vm::base_vm_config();
        cfg_ondemand.parallel_compilation(false);
        cfg_ondemand.async_stack_size(pooling_async_stack_size(Some(8 << 30)));
        cfg_ondemand.allocation_strategy(InstanceAllocationStrategy::OnDemand);
        let ondemand_engine = Engine::new(&cfg_ondemand).unwrap();
        let ondemand_mod = Module::new(&ondemand_engine, &wasm).unwrap();

        let make_pre = |engine: &Engine, module: &Module| {
            let shared_mem =
                SharedMemory::new(engine, MemoryType::shared(4, 4).unwrap()).unwrap();
            let def_store = Store::new(engine, ());
            let mut linker = Linker::<()>::new(engine);
            linker
                .define(&def_store, "env", "memory", shared_mem.clone())
                .unwrap();
            linker
                .func_wrap_async("env", "async_bump", |_caller, (x,): (i32,)| {
                    Box::new(async move {
                        tokio::task::yield_now().await;
                        x.wrapping_add(1)
                    })
                })
                .unwrap();
            linker.instantiate_pre(module).unwrap()
        };

        let pool_pre = make_pre(&pool_engine, &pool_mod);
        let ondemand_pre = make_pre(&ondemand_engine, &ondemand_mod);

        let run_one_round = |engine: &Engine,
                             inst_pre: &wasmtime::InstancePre<()>,
                             concurrent: usize,
                             expected_val: i32| {
            rt.block_on(async {
                let t0 = Instant::now();
                let mut handles = Vec::with_capacity(concurrent);
                for slot in 0..concurrent {
                    let off = (slot * 4) as i32;
                    let mut store = Store::new(engine, ());
                    store.set_epoch_deadline(1);
                    let inst = inst_pre.instantiate_async(&mut store).await.unwrap();
                    let work = inst
                        .get_typed_func::<i32, i32>(&mut store, "work")
                        .unwrap();
                    handles.push((store, work, off));
                }
                for (mut store, work, off) in handles {
                    let out = work.call_async(&mut store, off).await.unwrap();
                    assert_eq!(out, expected_val);
                    drop(store);
                }
                t0.elapsed()
            })
        };

        let concurrent = 8usize;
        let warmup = 3usize;
        let rounds = 25usize;
        for r in 1..=warmup {
            let _ = run_one_round(&ondemand_engine, &ondemand_pre, concurrent, r as i32);
            let _ = run_one_round(&pool_engine, &pool_pre, concurrent, r as i32);
        }

        // Interleave Pooling and OnDemand rounds so transient host load hits both fairly,
        // then compare median per-round latency.
        let mut pool_samples = Vec::with_capacity(rounds);
        let mut ondemand_samples = Vec::with_capacity(rounds);
        for i in 0..rounds {
            let expected = (warmup + i + 1) as i32;
            if i % 2 == 0 {
                ondemand_samples.push(run_one_round(
                    &ondemand_engine,
                    &ondemand_pre,
                    concurrent,
                    expected,
                ));
                pool_samples.push(run_one_round(&pool_engine, &pool_pre, concurrent, expected));
            } else {
                pool_samples.push(run_one_round(&pool_engine, &pool_pre, concurrent, expected));
                ondemand_samples.push(run_one_round(
                    &ondemand_engine,
                    &ondemand_pre,
                    concurrent,
                    expected,
                ));
            }
        }
        pool_samples.sort_unstable();
        ondemand_samples.sort_unstable();
        let pool_med = pool_samples[rounds / 2];
        let ondemand_med = ondemand_samples[rounds / 2];
        let pool_us = pool_med.as_secs_f64() * 1e6 / concurrent as f64;
        let ondemand_us = ondemand_med.as_secs_f64() * 1e6 / concurrent as f64;
        eprintln!(
            "Pooling vs OnDemand (median of {rounds} interleaved rounds x {concurrent} concurrent core+SharedMemory+mem+table+async fibers): Pooling={pool_us:.2} us/op ({pool_med:?}/round), OnDemand={ondemand_us:.2} us/op ({ondemand_med:?}/round), speedup={:.2}x",
            ondemand_us / pool_us.max(0.001)
        );
        assert!(
            pool_med < ondemand_med,
            "expected Pooling median ({pool_med:?}, {pool_us:.2} us/op) to beat OnDemand median ({ondemand_med:?}, {ondemand_us:.2} us/op)"
        );
    }

    #[cfg(target_arch = "aarch64")]
    fn extract_cwasm_func_code_aarch64<'a>(cwasm: &'a [u8], name_substring: &str) -> Option<&'a [u8]> {
        if cwasm.len() < 64 || &cwasm[..4] != b"\x7fELF" || cwasm[4] != 2 || cwasm[5] != 1 {
            return None;
        }
        let u16_le = |off: usize| -> Option<u16> {
            Some(u16::from_le_bytes(cwasm.get(off..off + 2)?.try_into().ok()?))
        };
        let u32_le = |off: usize| -> Option<u32> {
            Some(u32::from_le_bytes(cwasm.get(off..off + 4)?.try_into().ok()?))
        };
        let u64_le = |off: usize| -> Option<u64> {
            Some(u64::from_le_bytes(cwasm.get(off..off + 8)?.try_into().ok()?))
        };
        let shoff = u64_le(40)? as usize;
        let shentsize = u16_le(58)? as usize;
        let shnum = u16_le(60)? as usize;
        if shentsize < 64 {
            return None;
        }
        let mut symtab_hdr = None;
        for i in 0..shnum {
            let off = shoff + i * shentsize;
            if u32_le(off + 4)? == 2 {
                symtab_hdr = Some((
                    u64_le(off + 24)? as usize,
                    u64_le(off + 32)? as usize,
                    u32_le(off + 40)? as usize,
                    u64_le(off + 56)? as usize,
                ));
                break;
            }
        }
        let (sym_off, sym_size, str_idx, sym_entsize) = symtab_hdr?;
        if sym_entsize < 24 || str_idx >= shnum {
            return None;
        }
        let str_hdr = shoff + str_idx * shentsize;
        let str_off = u64_le(str_hdr + 24)? as usize;
        let str_size = u64_le(str_hdr + 32)? as usize;
        let strtab = cwasm.get(str_off..str_off + str_size)?;
        for i in 0..(sym_size / sym_entsize) {
            let e = sym_off + i * sym_entsize;
            let st_name = u32_le(e)? as usize;
            let st_shndx = u16_le(e + 6)? as usize;
            let st_value = u64_le(e + 8)? as usize;
            let st_size = u64_le(e + 16)? as usize;
            if st_name >= strtab.len() || st_shndx == 0 || st_shndx >= shnum || st_size == 0 {
                continue;
            }
            let nul = strtab[st_name..].iter().position(|&b| b == 0)?;
            let sym_name = std::str::from_utf8(&strtab[st_name..st_name + nul]).ok()?;
            if sym_name.contains(name_substring) {
                let sec_hdr = shoff + st_shndx * shentsize;
                let sec_off = u64_le(sec_hdr + 24)? as usize;
                let sec_addr = u64_le(sec_hdr + 16)? as usize;
                let rel = st_value.checked_sub(sec_addr)?;
                return cwasm.get(sec_off + rel..sec_off + rel + st_size);
            }
        }
        None
    }

    #[cfg(target_arch = "aarch64")]
    fn count_aarch64_bounds_insns(code: &[u8]) -> (usize, usize, usize, usize) {
        let mut cmp_subs = 0usize;
        let mut b_cond = 0usize;
        let mut csel = 0usize;
        let mut udf = 0usize;
        for chunk in code.as_chunks::<4>().0 {
            let insn = u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
            if (insn & 0xFFFF_0000) == 0x0000_0000 {
                udf += 1;
            }
            if (insn & 0xFF00_0010) == 0x5400_0000 {
                b_cond += 1;
            }
            if (insn & 0x7F80_0000) == 0x7100_0000 || (insn & 0x7F20_0000) == 0x6B00_0000 {
                cmp_subs += 1;
            }
            if (insn & 0x7FE0_0C00) == 0x1A80_0000 {
                csel += 1;
            }
        }
        (cmp_subs, b_cond, csel, udf)
    }

    #[test]
    fn shared_memory_mem1_4gib_fixed_elides_all_bounds_checks_on_base_vm_config() {
        use wasm_encoder::{
            CodeSection, EntityType, ExportKind, ExportSection, Function, FunctionSection,
            ImportSection, Instruction, MemArg, MemArgTarget, MemoryType as EncMemoryType,
            Module as EncModule, TypeSection, ValType,
        };

        let mut types = TypeSection::new();
        types.ty().function([ValType::I32], [ValType::I64]);
        types.ty().function([ValType::I32, ValType::I64], []);

        let mut imports = ImportSection::new();
        imports.import(
            "env",
            "memory",
            EntityType::Memory(EncMemoryType {
                minimum: 256,
                maximum: Some(256),
                memory64: false,
                shared: true,
                page_size_log2: None,
            }),
        );
        imports.import(
            "env",
            "guest_va",
            EntityType::Memory(EncMemoryType {
                minimum: 65_536,
                maximum: Some(65_536),
                memory64: false,
                shared: true,
                page_size_log2: None,
            }),
        );

        let mut funcs = FunctionSection::new();
        funcs.function(0); // 0: load_shared_mem1_off0
        funcs.function(0); // 1: load_shared_mem1_off8
        funcs.function(0); // 2: load_shared_mem1_off4096
        funcs.function(1); // 3: store_shared_mem1_off16
        funcs.function(0); // 4: load_shared_mem1_off_32m (positive control)
        funcs.function(0); // 5: noop_baseline(i32) -> i64 (measures epoch+stack prologue only)

        let mut exports = ExportSection::new();
        exports.export("load_off0", ExportKind::Func, 0);
        exports.export("load_off8", ExportKind::Func, 1);
        exports.export("load_off4096", ExportKind::Func, 2);
        exports.export("store_off16", ExportKind::Func, 3);
        exports.export("load_off32m", ExportKind::Func, 4);
        exports.export("noop", ExportKind::Func, 5);

        let mem1 = |offset: u64| MemArg {
            offset,
            align: 3,
            target: MemArgTarget::Memory(1),
            ordering: None,
        };
        let mut codes = CodeSection::new();
        for off in [0u64, 8, 4096] {
            let mut f = Function::new([]);
            f.instruction(&Instruction::LocalGet(0));
            f.instruction(&Instruction::I64Load(mem1(off)));
            f.instruction(&Instruction::End);
            codes.function(&f);
        }
        {
            let mut f = Function::new([]);
            f.instruction(&Instruction::LocalGet(0));
            f.instruction(&Instruction::LocalGet(1));
            f.instruction(&Instruction::I64Store(mem1(16)));
            f.instruction(&Instruction::End);
            codes.function(&f);
        }
        {
            let mut f = Function::new([]);
            f.instruction(&Instruction::LocalGet(0));
            f.instruction(&Instruction::I64Load(mem1(32 * 1024 * 1024)));
            f.instruction(&Instruction::End);
            codes.function(&f);
        }
        {
            let mut f = Function::new([]);
            f.instruction(&Instruction::I64Const(0));
            f.instruction(&Instruction::End);
            codes.function(&f);
        }

        let mut m = EncModule::new();
        m.section(&types);
        m.section(&imports);
        m.section(&funcs);
        m.section(&exports);
        m.section(&codes);
        let wasm = m.finish();

        // 1. Exact production `shared_engine()` (`base_vm_config()` with `epoch_interruption(true)`):
        // every `SharedMemory` `memory 1` load/store adds ZERO `cmp`/`b.cond`/`csel`/`udf`
        // instructions above `noop`'s epoch+stack-check prologue, whereas the 32 MiB positive
        // control adds an explicit bounds check (`+1 cmp`, `+1 b.hi`, `+1 udf`).
        let shared_engine = crate::wasm_os::vm::shared_engine().unwrap();
        let cwasm_prod = shared_engine.precompile_module(&wasm).unwrap();
        assert!(!cwasm_prod.is_empty());

        // 2. Identical `base_vm_config()` with `epoch_interruption(false)` (no prologue checks):
        // asserts literally `(0, 0, 0, 0)` across all 4 `SharedMemory` `memory 1` functions!
        let mut no_epoch_cfg = crate::wasm_os::vm::base_vm_config();
        no_epoch_cfg.parallel_compilation(false);
        no_epoch_cfg.cranelift_opt_level(OptLevel::Speed);
        no_epoch_cfg.epoch_interruption(false);
        let no_epoch_engine = Engine::new(&no_epoch_cfg).unwrap();
        let cwasm_no_epoch = no_epoch_engine.precompile_module(&wasm).unwrap();
        assert!(!cwasm_no_epoch.is_empty());

        #[cfg(target_arch = "aarch64")]
        {
            if std::env::var_os("NANOCELL_DUMP_OBJDUMP").is_some() {
                let tmp = std::env::temp_dir().join("nanocell_shared_mem1_audit.cwasm");
                fs::write(&tmp, &cwasm_prod).unwrap();
                if let Ok(out) = Command::new("objdump")
                    .args(["-d", tmp.to_str().unwrap()])
                    .output()
                {
                    eprintln!(
                        "=== objdump -d (SharedMemory memory 1 on production base_vm_config) ===\n{}",
                        String::from_utf8_lossy(&out.stdout)
                    );
                }
                let _ = fs::remove_file(&tmp);
            }

            // Production `shared_engine()`: delta vs `noop` baseline must be (0, 0, 0, 0).
            let noop_code = extract_cwasm_func_code_aarch64(&cwasm_prod, "wasm[0]::function[5]")
                .expect("missing noop baseline");
            let base_counts = count_aarch64_bounds_insns(noop_code);
            for name in [
                "wasm[0]::function[0]",
                "wasm[0]::function[1]",
                "wasm[0]::function[2]",
                "wasm[0]::function[3]",
            ] {
                let code = extract_cwasm_func_code_aarch64(&cwasm_prod, name)
                    .unwrap_or_else(|| panic!("missing symbol {name} in shared-mem1 .cwasm"));
                let counts = count_aarch64_bounds_insns(code);
                assert_eq!(
                    counts, base_counts,
                    "expected ZERO bounds-check instructions above epoch prologue on SharedMemory memory 1 in {name}, got {counts:?} vs noop {base_counts:?}"
                );
            }
            let ctrl_prod = extract_cwasm_func_code_aarch64(&cwasm_prod, "wasm[0]::function[4]")
                .expect("missing positive control symbol");
            let ctrl_counts = count_aarch64_bounds_insns(ctrl_prod);
            assert!(
                ctrl_counts.0 > base_counts.0
                    && ctrl_counts.1 > base_counts.1
                    && ctrl_counts.3 > base_counts.3,
                "positive control (offset=32MiB) should emit explicit bounds check above epoch prologue, got {ctrl_counts:?} vs noop {base_counts:?}"
            );

            // `epoch_interruption(false)`: literally (0, 0, 0, 0) on all 4 functions!
            for name in [
                "wasm[0]::function[0]",
                "wasm[0]::function[1]",
                "wasm[0]::function[2]",
                "wasm[0]::function[3]",
            ] {
                let code = extract_cwasm_func_code_aarch64(&cwasm_no_epoch, name)
                    .unwrap_or_else(|| panic!("missing symbol {name} in no-epoch shared-mem1 .cwasm"));
                let counts = count_aarch64_bounds_insns(code);
                assert_eq!(
                    counts,
                    (0, 0, 0, 0),
                    "expected literally ZERO cmp/b.cond/csel/udf on SharedMemory memory 1 in {name}, got {counts:?}"
                );
            }
            let ctrl_no_epoch =
                extract_cwasm_func_code_aarch64(&cwasm_no_epoch, "wasm[0]::function[4]")
                    .expect("missing positive control symbol");
            let ctrl_ne = count_aarch64_bounds_insns(ctrl_no_epoch);
            assert!(
                ctrl_ne.0 > 0 && ctrl_ne.1 > 0 && ctrl_ne.3 > 0,
                "positive control (offset=32MiB) must emit explicit bounds check, got {ctrl_ne:?}"
            );
        }
    }

    #[test]
    fn preemption_mode_selection_and_cross_os_fallback() {
        // Pure selector across all `NANOCELL_OS_MMU_INTERRUPTION` values.
        assert_eq!(
            select_preemption_mode_with_support(true, None),
            PreemptionMode::MmuInterruption
        );
        assert_eq!(
            select_preemption_mode_with_support(true, Some("auto")),
            PreemptionMode::MmuInterruption
        );
        assert_eq!(
            select_preemption_mode_with_support(true, Some("1")),
            PreemptionMode::MmuInterruption
        );
        assert_eq!(
            select_preemption_mode_with_support(true, Some("0")),
            PreemptionMode::Epoch
        );
        assert_eq!(
            select_preemption_mode_with_support(true, Some("epoch")),
            PreemptionMode::Epoch
        );
        assert_eq!(
            select_preemption_mode_with_support(false, None),
            PreemptionMode::Epoch
        );
        assert_eq!(
            select_preemption_mode_with_support(false, Some("1")),
            PreemptionMode::Epoch
        );
        assert_eq!(
            select_preemption_mode_with_support(false, Some("auto")),
            PreemptionMode::Epoch
        );

        // Programmatic `apply_preemption_mode` builds a valid Engine on every OS.
        let mut cfg_mmu = crate::wasm_os::vm::base_vm_config();
        cfg_mmu.parallel_compilation(false);
        let active_mmu = apply_preemption_mode(&mut cfg_mmu, PreemptionMode::MmuInterruption);
        let eng_mmu = Engine::new(&cfg_mmu).expect("engine with apply_preemption_mode(Mmu)");
        if is_mmu_interruption_supported() {
            assert_eq!(active_mmu, PreemptionMode::MmuInterruption);
            assert!(eng_mmu.get_mmu_interruption());
            assert!(!eng_mmu.get_epoch_interruption());
        } else {
            assert_eq!(active_mmu, PreemptionMode::Epoch);
            assert!(!eng_mmu.get_mmu_interruption());
            assert!(eng_mmu.get_epoch_interruption());
        }

        let mut cfg_epoch = crate::wasm_os::vm::base_vm_config();
        cfg_epoch.parallel_compilation(false);
        let active_epoch = apply_preemption_mode(&mut cfg_epoch, PreemptionMode::Epoch);
        assert_eq!(active_epoch, PreemptionMode::Epoch);
        let eng_epoch = Engine::new(&cfg_epoch).expect("engine with apply_preemption_mode(Epoch)");
        assert!(!eng_epoch.get_mmu_interruption());
        assert!(eng_epoch.get_epoch_interruption());
    }

    fn build_zero_epoch_loop_and_callee_wasm() -> Vec<u8> {
        use wasm_encoder::{
            BlockType, CodeSection, ExportKind, ExportSection, Function, FunctionSection,
            Instruction, Module as EncModule, TypeSection, ValType,
        };

        let mut types = TypeSection::new();
        // type 0: (i32, i32) -> i32
        types
            .ty()
            .function([ValType::I32, ValType::I32], [ValType::I32]);
        // type 1: (i32) -> i32
        types.ty().function([ValType::I32], [ValType::I32]);

        let mut funcs = FunctionSection::new();
        funcs.function(0); // func 0: leaf_add(a, b) -> a + b
        funcs.function(1); // func 1: sum_loop(n) -> sum(1..=n) calling leaf_add

        let mut exports = ExportSection::new();
        exports.export("leaf_add", ExportKind::Func, 0);
        exports.export("sum_loop", ExportKind::Func, 1);

        let mut codes = CodeSection::new();
        // func 0: leaf_add(a, b) = a + b
        let mut f0 = Function::new([]);
        f0.instruction(&Instruction::LocalGet(0));
        f0.instruction(&Instruction::LocalGet(1));
        f0.instruction(&Instruction::I32Add);
        f0.instruction(&Instruction::End);
        codes.function(&f0);

        // func 1: sum_loop(n): local 0 = n, local 1 = acc, local 2 = i
        let mut f1 = Function::new([(2, ValType::I32)]);
        f1.instruction(&Instruction::Block(BlockType::Empty));
        f1.instruction(&Instruction::Loop(BlockType::Empty));
        // if i > n { break }
        f1.instruction(&Instruction::LocalGet(2));
        f1.instruction(&Instruction::LocalGet(0));
        f1.instruction(&Instruction::I32GtS);
        f1.instruction(&Instruction::BrIf(1));
        // acc = leaf_add(acc, i)
        f1.instruction(&Instruction::LocalGet(1));
        f1.instruction(&Instruction::LocalGet(2));
        f1.instruction(&Instruction::Call(0));
        f1.instruction(&Instruction::LocalSet(1));
        // i += 1
        f1.instruction(&Instruction::LocalGet(2));
        f1.instruction(&Instruction::I32Const(1));
        f1.instruction(&Instruction::I32Add);
        f1.instruction(&Instruction::LocalSet(2));
        f1.instruction(&Instruction::Br(0));
        f1.instruction(&Instruction::End); // end loop
        f1.instruction(&Instruction::End); // end block
        f1.instruction(&Instruction::LocalGet(1));
        f1.instruction(&Instruction::End);
        codes.function(&f1);

        let mut m = EncModule::new();
        m.section(&types);
        m.section(&funcs);
        m.section(&exports);
        m.section(&codes);
        m.finish()
    }

    fn build_custom_page_size_probe_wasm() -> Vec<u8> {
        use wasm_encoder::{
            CodeSection, ExportKind, ExportSection, Function, FunctionSection, Instruction, MemArg,
            MemArgTarget, MemorySection, MemoryType as EncMemoryType, Module as EncModule,
            TypeSection, ValType,
        };

        let mut types = TypeSection::new();
        types.ty().function([ValType::I32], [ValType::I32]);

        let mut funcs = FunctionSection::new();
        funcs.function(0);

        let mut memories = MemorySection::new();
        // Custom 1-byte page size (page_size_log2 = 0): 256 bytes total.
        memories.memory(EncMemoryType {
            minimum: 256,
            maximum: Some(256),
            memory64: false,
            shared: false,
            page_size_log2: Some(0),
        });

        let mut exports = ExportSection::new();
        exports.export("roundtrip", ExportKind::Func, 0);

        let mut codes = CodeSection::new();
        let mut f = Function::new([]);
        f.instruction(&Instruction::I32Const(16));
        f.instruction(&Instruction::LocalGet(0));
        f.instruction(&Instruction::I32Store(MemArg {
            offset: 0,
            align: 2,
            target: MemArgTarget::Memory(0),
            ordering: None,
        }));
        f.instruction(&Instruction::I32Const(16));
        f.instruction(&Instruction::I32Load(MemArg {
            offset: 0,
            align: 2,
            target: MemArgTarget::Memory(0),
            ordering: None,
        }));
        f.instruction(&Instruction::End);
        codes.function(&f);

        let mut m = EncModule::new();
        m.section(&types);
        m.section(&funcs);
        m.section(&memories);
        m.section(&exports);
        m.section(&codes);
        m.finish()
    }

    #[test]
    fn guest_jit_aot_engine_elides_epoch_checks_inlines_for_aot_and_executes() {
        use wasmtime::{Instance, Store};

        let jit_eng = guest_jit_aot_engine(false).expect("guest_jit_aot_engine(false)");
        let jit_eng_2 = guest_jit_aot_engine(false).expect("cached guest_jit_aot_engine(false)");
        let aot_eng = guest_jit_aot_engine(true).expect("guest_jit_aot_engine(true)");
        assert!(Engine::same(&jit_eng, &jit_eng_2));
        assert!(!Engine::same(&jit_eng, &aot_eng));

        assert!(!jit_eng.get_epoch_interruption());
        assert!(!jit_eng.get_mmu_interruption());
        assert!(!aot_eng.get_epoch_interruption());
        assert!(!aot_eng.get_mmu_interruption());

        let mut base_cfg = crate::wasm_os::vm::base_vm_config();
        base_cfg.parallel_compilation(false);
        base_cfg.cranelift_opt_level(OptLevel::Speed);
        let base_eng = Engine::new(&base_cfg).expect("base_vm_config engine");
        assert!(base_eng.get_epoch_interruption());

        let wasm = build_zero_epoch_loop_and_callee_wasm();
        let cwasm_base = base_eng.precompile_module(&wasm).unwrap();
        let cwasm_jit = jit_eng.precompile_module(&wasm).unwrap();
        let cwasm_aot = aot_eng.precompile_module(&wasm).unwrap();

        eprintln!(
            "guest_jit_aot_engine .cwasm sizes: base_vm_config(epoch=1)={}B, guest_jit(epoch=0,inline=no)={}B, whole_elf_aot(epoch=0,inline=yes)={}B",
            cwasm_base.len(),
            cwasm_jit.len(),
            cwasm_aot.len()
        );

        #[cfg(target_arch = "aarch64")]
        {
            let base_leaf = extract_cwasm_func_code_aarch64(&cwasm_base, "wasm[0]::function[0]")
                .expect("base leaf_add");
            let jit_leaf = extract_cwasm_func_code_aarch64(&cwasm_jit, "wasm[0]::function[0]")
                .expect("jit leaf_add");
            let aot_leaf = extract_cwasm_func_code_aarch64(&cwasm_aot, "wasm[0]::function[0]")
                .expect("aot leaf_add");

            let base_leaf_counts = count_aarch64_bounds_insns(base_leaf);
            let jit_leaf_counts = count_aarch64_bounds_insns(jit_leaf);
            let aot_leaf_counts = count_aarch64_bounds_insns(aot_leaf);

            // `base_vm_config` emits prologue epoch compare + branch on `leaf_add`;
            // `guest_jit_aot_engine` emits literally ZERO `cmp`/`b.cond`/`csel`/`udf`!
            assert!(
                base_leaf_counts.0 > 0 && base_leaf_counts.1 > 0,
                "base_vm_config leaf_add should contain epoch check cmp+b.cond, got {base_leaf_counts:?}"
            );
            assert_eq!(
                jit_leaf_counts,
                (0, 0, 0, 0),
                "guest_jit_aot_engine(false) leaf_add must emit 0 epoch checks, got {jit_leaf_counts:?}"
            );
            assert_eq!(
                aot_leaf_counts,
                (0, 0, 0, 0),
                "guest_jit_aot_engine(true) leaf_add must emit 0 epoch checks, got {aot_leaf_counts:?}"
            );
            assert!(
                jit_leaf.len() < base_leaf.len(),
                "zero-epoch leaf_add ({}B) must be smaller than epoch-checked leaf_add ({}B)",
                jit_leaf.len(),
                base_leaf.len()
            );

            // Loop function: epoch checks in both prologue and loop backedge are eliminated.
            let base_loop = extract_cwasm_func_code_aarch64(&cwasm_base, "wasm[0]::function[1]")
                .expect("base sum_loop");
            let jit_loop = extract_cwasm_func_code_aarch64(&cwasm_jit, "wasm[0]::function[1]")
                .expect("jit sum_loop");
            let aot_loop = extract_cwasm_func_code_aarch64(&cwasm_aot, "wasm[0]::function[1]")
                .expect("aot sum_loop");

            let count_aarch64_bl = |code: &[u8]| -> usize {
                code.as_chunks::<4>()
                    .0
                    .iter()
                    .filter(|c| (u32::from_le_bytes([c[0], c[1], c[2], c[3]]) & 0xFC00_0000) == 0x9400_0000)
                    .count()
            };
            let base_loop_counts = count_aarch64_bounds_insns(base_loop);
            let jit_loop_counts = count_aarch64_bounds_insns(jit_loop);
            let aot_loop_bl = count_aarch64_bl(aot_loop);
            let jit_loop_bl = count_aarch64_bl(jit_loop);

            eprintln!(
                "aarch64 codegen proof: leaf_add base={}B(cmp={},b.cond={}) vs jit={}B(cmp={},b.cond={}) | sum_loop base={}B(cmp={},b.cond={}) vs jit={}B(cmp={},b.cond={},bl={}) vs aot={}B(bl={})",
                base_leaf.len(),
                base_leaf_counts.0,
                base_leaf_counts.1,
                jit_leaf.len(),
                jit_leaf_counts.0,
                jit_leaf_counts.1,
                base_loop.len(),
                base_loop_counts.0,
                base_loop_counts.1,
                jit_loop.len(),
                jit_loop_counts.0,
                jit_loop_counts.1,
                jit_loop_bl,
                aot_loop.len(),
                aot_loop_bl
            );

            assert!(
                jit_loop.len() < base_loop.len(),
                "zero-epoch sum_loop ({}B) must be smaller than epoch-checked sum_loop ({}B)",
                jit_loop.len(),
                base_loop.len()
            );
            assert!(
                jit_loop_counts.1 < base_loop_counts.1,
                "zero-epoch sum_loop should have fewer conditional branches ({}) than epoch-checked ({})",
                jit_loop_counts.1,
                base_loop_counts.1
            );
            assert!(
                jit_loop_bl >= 1 && aot_loop_bl == 0,
                "expected Inlining::No (jit bl={jit_loop_bl}) to call leaf_add and Inlining::Yes (aot bl={aot_loop_bl}) to inline leaf_add"
            );
        }

        // Verify valid execution from deserialized `.cwasm` on both zero-epoch engines.
        for (eng, cwasm) in [(&jit_eng, &cwasm_jit), (&aot_eng, &cwasm_aot)] {
            // SAFETY: `cwasm` was just produced by `eng.precompile_module`.
            let module = unsafe { Module::deserialize(eng, cwasm) }.unwrap();
            let mut store = Store::new(eng, ());
            let inst = Instance::new(&mut store, &module, &[]).unwrap();
            let leaf = inst
                .get_typed_func::<(i32, i32), i32>(&mut store, "leaf_add")
                .unwrap();
            let sum = inst
                .get_typed_func::<i32, i32>(&mut store, "sum_loop")
                .unwrap();
            assert_eq!(leaf.call(&mut store, (17, 25)).unwrap(), 42);
            assert_eq!(sum.call(&mut store, 100).unwrap(), 5050);
        }

        // Verify `wasm_custom_page_sizes(true)` compiles & executes cleanly on `guest_jit_aot_engine`.
        let custom_page_wasm = build_custom_page_size_probe_wasm();
        let cp_mod = Module::new(&jit_eng, &custom_page_wasm).expect("custom-page-sizes module");
        let mut cp_store = Store::new(&jit_eng, ());
        let cp_inst = Instance::new(&mut cp_store, &cp_mod, &[]).unwrap();
        let roundtrip = cp_inst
            .get_typed_func::<i32, i32>(&mut cp_store, "roundtrip")
            .unwrap();
        assert_eq!(roundtrip.call(&mut cp_store, 0x1234_5678).unwrap(), 0x1234_5678);
    }

    #[test]
    fn linux_memfd_init_env_and_mpk_feature_gate_are_cross_os_clean() {
        assert!(parse_memfd_init_env(None));
        assert!(parse_memfd_init_env(Some("1")));
        assert!(parse_memfd_init_env(Some("true")));
        assert!(!parse_memfd_init_env(Some("0")));
        assert!(!parse_memfd_init_env(Some("false")));
        assert!(!parse_memfd_init_env(Some("off")));
        assert!(!parse_memfd_init_env(Some("no")));

        let mut cfg_on = Config::new();
        let applied_on = apply_linux_memfd_init_with_env(&mut cfg_on, None);
        assert_eq!(applied_on, cfg!(target_os = "linux"));
        let _eng_on = Engine::new(&cfg_on).expect("Engine::new with memfd init applied");

        let mut cfg_off = Config::new();
        assert!(!apply_linux_memfd_init_with_env(&mut cfg_off, Some("0")));
        let _eng_off = Engine::new(&cfg_off).expect("Engine::new with memfd init opted out");

        assert_eq!(
            is_mpk_feature_enabled(),
            cfg!(all(
                target_os = "linux",
                target_arch = "x86_64",
                feature = "wasm-mpk"
            ))
        );

        let pool = build_pooling_allocation_config_with_env(Some(1 << 30), 2, Some("1")).unwrap();
        let mut pool_cfg = crate::wasm_os::vm::base_vm_config();
        pool_cfg.parallel_compilation(false);
        pool_cfg.allocation_strategy(InstanceAllocationStrategy::Pooling(pool));
        let _pool_eng = Engine::new(&pool_cfg).expect("pooled engine with MPK/GC cfg");
    }

    #[test]
    fn reclaimable_host_stack_creator_executes_async_wasm_and_tracks_reclaim_telemetry() {
        // Tier + env selection matrix.
        #[cfg(unix)]
        {
            assert!(should_use_reclaimable_host_stack(Some(256 << 20), None));
            assert!(should_use_reclaimable_host_stack(Some(512 << 20), None));
            assert!(!should_use_reclaimable_host_stack(Some(2 << 30), None));
            assert!(!should_use_reclaimable_host_stack(Some(8 << 30), None));
            assert!(should_use_reclaimable_host_stack(Some(8 << 30), Some("1")));
            assert!(!should_use_reclaimable_host_stack(Some(256 << 20), Some("0")));
        }
        #[cfg(not(unix))]
        {
            assert!(!should_use_reclaimable_host_stack(Some(256 << 20), Some("1")));
        }

        // Cross-OS `apply_reclaimable_host_stack_with_env` builds a valid engine cleanly.
        let mut cfg_tiny = crate::wasm_os::vm::base_vm_config();
        cfg_tiny.parallel_compilation(false);
        let attached_tiny =
            apply_reclaimable_host_stack_with_env(&mut cfg_tiny, Some(256 << 20), None);
        assert_eq!(attached_tiny.is_some(), cfg!(unix));
        let _eng_tiny = Engine::new(&cfg_tiny).expect("Tiny256 engine with host stack policy");

        #[cfg(unix)]
        {
            use wasmtime::{Linker, Store};

            let telemetry = Arc::new(HostStackTelemetry::new());
            let creator = Arc::new(ReclaimableHostStackCreator::with_telemetry(
                2,
                Arc::clone(&telemetry),
            ));

            // 1. Direct `StackCreator` + `StackMemory` invariant checks (guard page + alignment).
            let page_size = unix_host_page_size();
            let s1 = creator.new_stack(64 * 1024, true).expect("new_stack");
            let range = s1.range();
            let guard = s1.guard_range();
            assert_eq!(range.start % page_size, 0);
            assert_eq!(range.end % page_size, 0);
            assert_eq!(s1.top() as usize, range.end);
            assert_eq!(guard.end as usize, range.start);
            assert_eq!(guard.end as usize - guard.start as usize, page_size);
            assert!(range.len() >= 64 * 1024);
            assert_eq!(telemetry.snapshot().active_stacks, 1);
            assert_eq!(telemetry.snapshot().resident_bytes, range.len() as u64);
            drop(s1);
            let after_drop = telemetry.snapshot();
            assert_eq!(after_drop.active_stacks, 0);
            assert_eq!(after_drop.resident_bytes, 0);
            assert_eq!(after_drop.cached_idle_stacks, 1);
            assert_eq!(after_drop.reclaim_ops_total, 1);
            assert_eq!(after_drop.reclaimed_bytes_total, range.len() as u64);

            // Reusing cached stack increments `reuses_total` and preserves zeroed memory.
            let s2 = creator.new_stack(64 * 1024, true).expect("reused stack");
            assert_eq!(telemetry.snapshot().reuses_total, 1);
            assert_eq!(telemetry.snapshot().cached_idle_stacks, 0);
            drop(s2);
            assert_eq!(creator.reclaim_idle_stacks(usize::MAX), range.len());
            assert_eq!(telemetry.snapshot().cached_idle_stacks, 0);
            assert_eq!(telemetry.snapshot().unmaps_total, 1);

            // 2. End-to-end stock Wasmtime 52 `Config::with_host_stack` async fiber execution.
            let mut cfg = crate::wasm_os::vm::base_vm_config();
            cfg.parallel_compilation(false);
            cfg.allocation_strategy(InstanceAllocationStrategy::OnDemand);
            cfg.with_host_stack(Arc::clone(&creator) as Arc<dyn StackCreator>);
            let engine = Engine::new(&cfg).expect("Engine::new with ReclaimableHostStackCreator");

            let wasm = build_pooling_shared_async_probe_wasm();
            let module = Module::new(&engine, &wasm).unwrap();
            let shared_mem =
                wasmtime::SharedMemory::new(&engine, wasmtime::MemoryType::shared(4, 4).unwrap())
                    .unwrap();
            let def_store = Store::new(&engine, ());
            let mut linker = Linker::<()>::new(&engine);
            linker
                .define(&def_store, "env", "memory", shared_mem)
                .unwrap();
            linker
                .func_wrap_async("env", "async_bump", |_caller, (x,): (i32,)| {
                    Box::new(async move {
                        tokio::task::yield_now().await;
                        x.wrapping_add(1)
                    })
                })
                .unwrap();
            let inst_pre = linker.instantiate_pre(&module).unwrap();

            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();

            let before_async = telemetry.snapshot();
            rt.block_on(async {
                // Run 3 concurrent async calls (exceeding `max_cached_stacks = 2`) followed by
                // a 2nd wave that reuses the `madvise`-reclaimed idle stacks.
                for round in 1..=2 {
                    let mut futs = Vec::new();
                    for slot in 0..3 {
                        let off = slot * 4;
                        let eng = engine.clone();
                        let pre = inst_pre.clone();
                        futs.push(async move {
                            let mut store = Store::new(&eng, ());
                            store.set_epoch_deadline(1);
                            let inst = pre.instantiate_async(&mut store).await.unwrap();
                            let work = inst
                                .get_typed_func::<i32, i32>(&mut store, "work")
                                .unwrap();
                            let out = work.call_async(&mut store, off).await.unwrap();
                            assert_eq!(out, round);
                        });
                    }
                    let (a, b, c) = (futs.remove(0), futs.remove(0), futs.remove(0));
                    tokio::join!(a, b, c);
                }
            });

            let after_async = telemetry.snapshot();
            assert_eq!(after_async.active_stacks, 0);
            assert_eq!(after_async.resident_bytes, 0);
            assert!(after_async.peak_resident_bytes > 0);
            assert!(after_async.allocations_total > before_async.allocations_total);
            assert!(after_async.reclaim_ops_total >= before_async.reclaim_ops_total + 3);
            assert!(after_async.reclaimed_bytes_total > before_async.reclaimed_bytes_total);

            // Shedder interface (`MemoryShedder`) drains any remaining parked idle stacks.
            assert_eq!(creator.stage(), STAGE_HOST_CACHES);
            let _ = creator.reclaim(usize::MAX);
            assert_eq!(telemetry.snapshot().cached_idle_stacks, 0);
        }
    }
}
