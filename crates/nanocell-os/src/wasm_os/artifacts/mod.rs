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

/// Pinned upstream `unkernel` release verified with Nanocell's pure-Rust host ABI.
pub const DEFAULT_UNKERNEL_VERSION: &str = "0.3.0-261211-8c60aa6";

/// Verified SHA-256 digest of `unkernel.wasm` for [`DEFAULT_UNKERNEL_VERSION`].
pub const DEFAULT_BUNDLE_SHA256: &str =
    "462be42ae29e3b0797dbb49fd55bf1a092d8b7f31c4dcd781c42038edd52d61b";

const RELEASE_REPO: &str = "pithings/unkernel";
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

fn can_decompress_format(_fmt: CompressedErofsFormat) -> bool {
    // Both Gzip (`flate2`) and Zstd (`zstd`) are linked in-process.
    true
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
                let mut dec = zstd::stream::read::Decoder::new(File::open(src)?)
                    .map_err(|e| format_err!("failed to open zstd stream {}: {e}", src.display()))?;
                stream_copy_verified_erofs(&mut dec, &mut out, limit, src)?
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


mod cwasm_cache;
mod downloader;
mod stack_creator;

#[allow(unused_imports)]
pub use cwasm_cache::{
    PreemptionMode, apply_linux_memfd_init, apply_linux_memfd_init_with_env,
    apply_preemption_mode, apply_preemption_mode_from_env, is_mmu_interruption_supported,
    parse_memfd_init_env, select_preemption_mode_from_env, select_preemption_mode_with_support,
};
#[allow(unused_imports)]
pub use stack_creator::{
    ReclaimableHostStackCreator, apply_reclaimable_host_stack,
    apply_reclaimable_host_stack_with_env, should_use_reclaimable_host_stack,
};
#[allow(unused_imports)]
pub(crate) use cwasm_cache::{
    apply_pooling_allocation_config, build_pooling_allocation_config, guest_jit_aot_config,
    guest_jit_aot_engine, pooling_async_stack_size, trim_process_memory_after_aot,
};
#[allow(unused_imports)]
use cwasm_cache::*;
#[allow(unused_imports)]
use downloader::*;
#[allow(unused_imports)]
use stack_creator::*;

#[cfg(test)]
mod tests;
