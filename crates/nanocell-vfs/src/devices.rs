use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex};

use serde::{Deserialize, Serialize};

use crate::error::{VfsError, VfsErrorCode, VfsResult};
use crate::path::{normalize_path, normalize_path_cow};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum VirtualDeviceType {
    CharacterDevice,
    Fifo,
    RegularFile,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum VirtualDirEntryType {
    Directory,
    CharacterDevice,
    Fifo,
    RegularFile,
}

impl From<VirtualDeviceType> for VirtualDirEntryType {
    fn from(v: VirtualDeviceType) -> Self {
        match v {
            VirtualDeviceType::CharacterDevice => Self::CharacterDevice,
            VirtualDeviceType::Fifo => Self::Fifo,
            VirtualDeviceType::RegularFile => Self::RegularFile,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VirtualDirEntry {
    pub name: String,
    pub entry_type: VirtualDirEntryType,
}

#[derive(Debug, Clone, Copy, Default)]
pub struct VirtualDeviceOpenFlags {
    pub read: bool,
    pub write: bool,
    pub truncate: bool,
}

#[derive(Debug, Clone, Copy, Default)]
pub struct DefaultDevicesOptions {
    /// Optional deterministic SplitMix64 PRNG seed for `/dev/urandom` & `/dev/random`.
    /// When `None`, uses OS CSPRNG (`getrandom`).
    pub random_seed: Option<u64>,
}

/// Exact SplitMix64 byte filler matching `packages/wasi-host/src/devices.ts` bit-for-bit.
pub struct SplitMix64 {
    state: u64,
}

impl SplitMix64 {
    pub fn new(seed: u64) -> Self {
        Self { state: seed }
    }

    #[inline]
    fn next_u64(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.state;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    pub fn fill_bytes(&mut self, buf: &mut [u8]) {
        let mut i = 0;
        while i + 8 <= buf.len() {
            let z = self.next_u64();
            buf[i..i + 8].copy_from_slice(&z.to_le_bytes());
            i += 8;
        }
        if i < buf.len() {
            let bytes = self.next_u64().to_le_bytes();
            let rem = buf.len() - i;
            buf[i..].copy_from_slice(&bytes[..rem]);
        }
    }
}

/// Runtime-opened virtual device instance.
pub trait VirtualDeviceInstance: Send {
    fn device_type(&self) -> VirtualDeviceType;
    fn size(&self) -> u64 {
        0
    }
    /// Optional hook run before pulling bytes in `write_via_stream` (e.g. `/dev/full` fails immediately).
    fn on_write_start(&mut self) -> VfsResult<()> {
        Ok(())
    }
    /// Read up to `max_bytes` from this device. Returning an empty `Vec` signals EOF.
    fn read_chunk(&mut self, offset: u64, max_bytes: usize) -> VfsResult<Vec<u8>>;
    /// Consume a chunk written by the guest.
    fn write_chunk(&mut self, chunk: &[u8]) -> VfsResult<()>;
    /// Called when the guest closes/drops this descriptor.
    fn close(&mut self) {}
}

/// Factory/specification for a registered virtual device path.
pub trait VirtualDeviceSpec: Send + Sync {
    fn device_type(&self) -> VirtualDeviceType {
        VirtualDeviceType::CharacterDevice
    }
    fn stat_size(&self) -> u64 {
        0
    }
    fn open(&self, flags: VirtualDeviceOpenFlags) -> VfsResult<Box<dyn VirtualDeviceInstance>>;
}

/// Pluggable userspace `devfs` registry supporting parent chaining (`create_child_overlay`)
/// so per-child `/dev/fd/<n>` virtual pipes overlay the shared host device table with zero leakage.
#[derive(Clone)]
pub struct VirtualDeviceRegistry {
    parent: Option<Arc<VirtualDeviceRegistry>>,
    specs: BTreeMap<String, Arc<dyn VirtualDeviceSpec>>,
    /// Fast-path flag: `false` while every registered device (including parents) lives under `/dev`.
    has_non_dev_paths: bool,
}

impl Default for VirtualDeviceRegistry {
    fn default() -> Self {
        Self::new()
    }
}

impl VirtualDeviceRegistry {
    pub fn new() -> Self {
        Self {
            parent: None,
            specs: BTreeMap::new(),
            has_non_dev_paths: false,
        }
    }

    pub fn with_parent(parent: Arc<VirtualDeviceRegistry>) -> Self {
        let has_non_dev_paths = parent.has_non_dev_paths;
        Self {
            parent: Some(parent),
            specs: BTreeMap::new(),
            has_non_dev_paths,
        }
    }

    #[inline]
    pub fn has_non_dev_paths(&self) -> bool {
        self.has_non_dev_paths
    }

    #[inline]
    fn is_under_dev(norm: &str) -> bool {
        norm == "/dev" || norm.starts_with("/dev/")
    }

    pub fn register(
        &mut self,
        device_path: &str,
        spec: Arc<dyn VirtualDeviceSpec>,
    ) -> VfsResult<&mut Self> {
        let norm = normalize_path(device_path)?;
        if norm == "/" {
            return Err(VfsError::new(
                VfsErrorCode::Einval,
                "Cannot register a virtual device at root \"/\"",
            ));
        }
        if !Self::is_under_dev(&norm) {
            self.has_non_dev_paths = true;
        }
        self.specs.insert(norm, spec);
        Ok(self)
    }

    pub fn unregister(&mut self, device_path: &str) -> VfsResult<bool> {
        let norm = normalize_path_cow(device_path)?;
        let removed = self.specs.remove(norm.as_ref()).is_some();
        if removed && self.has_non_dev_paths {
            self.has_non_dev_paths = self
                .parent
                .as_ref()
                .is_some_and(|p| p.has_non_dev_paths)
                || self.specs.keys().any(|k| !Self::is_under_dev(k));
        }
        Ok(removed)
    }

    fn get_normalized(&self, norm: &str) -> Option<Arc<dyn VirtualDeviceSpec>> {
        if let Some(spec) = self.specs.get(norm) {
            return Some(spec.clone());
        }
        self.parent.as_ref().and_then(|p| p.get_normalized(norm))
    }

    pub fn get(&self, device_path: &str) -> Option<Arc<dyn VirtualDeviceSpec>> {
        if !self.has_non_dev_paths
            && device_path.starts_with('/')
            && !device_path.starts_with("/dev/")
            && device_path != "/dev"
            && !device_path.contains("..")
            && !device_path.contains("//")
        {
            return None;
        }
        let norm = normalize_path_cow(device_path).ok()?;
        if !self.has_non_dev_paths && !Self::is_under_dev(&norm) {
            return None;
        }
        self.get_normalized(&norm)
    }

    pub fn has(&self, device_path: &str) -> bool {
        self.get(device_path).is_some()
    }

    fn is_directory_prefix(&self, prefix: &str) -> bool {
        use std::ops::Bound;
        if let Some((k, _)) = self
            .specs
            .range::<str, _>((Bound::Included(prefix), Bound::Unbounded))
            .next()
        {
            if k.starts_with(prefix) {
                return true;
            }
        }
        self.parent
            .as_ref()
            .is_some_and(|p| p.is_directory_prefix(prefix))
    }

    /// True if `dir_path` is a virtual ancestor directory of at least one registered device (e.g. `/dev`, `/dev/fd`).
    pub fn is_directory(&self, dir_path: &str) -> bool {
        if !self.has_non_dev_paths
            && dir_path.starts_with('/')
            && !dir_path.starts_with("/dev/")
            && dir_path != "/dev"
            && !dir_path.contains("..")
            && !dir_path.contains("//")
        {
            return false;
        }
        let Ok(norm) = normalize_path_cow(dir_path) else {
            return false;
        };
        if norm == "/" || (!self.has_non_dev_paths && !Self::is_under_dev(&norm)) {
            return false;
        }
        let prefix = format!("{norm}/");
        self.is_directory_prefix(&prefix)
    }

    fn collect_directory_children(
        &self,
        prefix: &str,
        children: &mut BTreeMap<String, VirtualDirEntryType>,
    ) {
        use std::ops::Bound;
        if let Some(parent) = &self.parent {
            parent.collect_directory_children(prefix, children);
        }
        // Seek past discovered subdirectories in O(log N) instead of scanning every descendant
        // (e.g. skipping all `/dev/fd/*` entries in one jump when listing `/dev`).
        let mut cursor = Bound::Included(prefix.to_string());
        loop {
            let next_entry = {
                let mut range = self
                    .specs
                    .range::<str, _>((cursor.as_ref().map(String::as_str), Bound::Unbounded));
                range.next()
            };
            let Some((p, spec)) = next_entry else {
                break;
            };
            let Some(rest) = p.strip_prefix(prefix) else {
                break;
            };
            if rest.is_empty() {
                cursor = Bound::Excluded(p.clone());
                continue;
            }
            if let Some(slash_idx) = rest.find('/') {
                let sub_dir = &rest[..slash_idx];
                children.insert(sub_dir.to_string(), VirtualDirEntryType::Directory);
                // Jump past all keys under `{prefix}{sub_dir}/` since `'/'` (0x2F) < `'0'` (0x30).
                cursor = Bound::Included(format!("{prefix}{sub_dir}0"));
            } else {
                children.insert(rest.to_string(), spec.device_type().into());
                cursor = Bound::Excluded(p.clone());
            }
        }
    }

    fn collect_top_level_dirs(&self, tops: &mut BTreeSet<String>) {
        use std::ops::Bound;
        if let Some(parent) = &self.parent {
            parent.collect_top_level_dirs(tops);
        }
        let mut cursor: Bound<String> = Bound::Unbounded;
        loop {
            let next_key = self
                .specs
                .range::<str, _>((cursor.as_ref().map(String::as_str), Bound::Unbounded))
                .next()
                .map(|(k, _)| k.as_str());
            let Some(p) = next_key else {
                break;
            };
            let trimmed = p.trim_start_matches('/');
            if let Some(seg) = trimmed.split('/').next()
                && !seg.is_empty()
            {
                tops.insert(format!("/{seg}"));
                cursor = Bound::Included(format!("/{seg}0"));
            } else {
                cursor = Bound::Excluded(p.to_string());
            }
        }
    }

    /// List direct children (virtual subdirectories + devices) under `dir_path`.
    /// Fast-exits with zero allocations when no registered device lies under `dir_path`.
    pub fn list_directory(&self, dir_path: &str) -> Vec<VirtualDirEntry> {
        if !self.has_non_dev_paths
            && dir_path != "/"
            && dir_path != "/dev"
            && !dir_path.starts_with("/dev/")
            && dir_path.starts_with('/')
            && !dir_path.contains("..")
            && !dir_path.contains("//")
        {
            return Vec::new();
        }
        let Ok(norm) = normalize_path_cow(dir_path) else {
            return Vec::new();
        };
        if !self.has_non_dev_paths && norm != "/" && !Self::is_under_dev(&norm) {
            return Vec::new();
        }
        let prefix = if norm == "/" {
            "/".to_string()
        } else {
            format!("{norm}/")
        };
        if !self.is_directory_prefix(&prefix) {
            return Vec::new();
        }
        let mut children: BTreeMap<String, VirtualDirEntryType> = BTreeMap::new();
        self.collect_directory_children(&prefix, &mut children);
        children
            .into_iter()
            .map(|(name, entry_type)| VirtualDirEntry { name, entry_type })
            .collect()
    }

    /// Top-level virtual directories (e.g. `["/dev"]`) for preopen exposure when `cwd != "/"`.
    pub fn top_level_dirs(&self) -> Vec<String> {
        let mut tops = BTreeSet::new();
        self.collect_top_level_dirs(&mut tops);
        tops.into_iter().collect()
    }

    /// Create a lightweight child overlay inheriting all devices from `self`.
    pub fn create_child_overlay(self: &Arc<Self>) -> Self {
        Self::with_parent(Arc::clone(self))
    }
}

// ==================== Built-in POSIX Standard Devices ====================

struct NullDevice;
impl VirtualDeviceInstance for NullDevice {
    fn device_type(&self) -> VirtualDeviceType {
        VirtualDeviceType::CharacterDevice
    }
    fn read_chunk(&mut self, _offset: u64, _max_bytes: usize) -> VfsResult<Vec<u8>> {
        Ok(Vec::new())
    }
    fn write_chunk(&mut self, _chunk: &[u8]) -> VfsResult<()> {
        Ok(())
    }
}

struct NullSpec;
impl VirtualDeviceSpec for NullSpec {
    fn open(&self, _flags: VirtualDeviceOpenFlags) -> VfsResult<Box<dyn VirtualDeviceInstance>> {
        Ok(Box::new(NullDevice))
    }
}

struct ZeroDevice;
impl VirtualDeviceInstance for ZeroDevice {
    fn device_type(&self) -> VirtualDeviceType {
        VirtualDeviceType::CharacterDevice
    }
    fn read_chunk(&mut self, _offset: u64, max_bytes: usize) -> VfsResult<Vec<u8>> {
        Ok(vec![0u8; max_bytes.min(64 * 1024)])
    }
    fn write_chunk(&mut self, _chunk: &[u8]) -> VfsResult<()> {
        Ok(())
    }
}

struct ZeroSpec;
impl VirtualDeviceSpec for ZeroSpec {
    fn open(&self, _flags: VirtualDeviceOpenFlags) -> VfsResult<Box<dyn VirtualDeviceInstance>> {
        Ok(Box::new(ZeroDevice))
    }
}

struct FullDevice;
impl VirtualDeviceInstance for FullDevice {
    fn device_type(&self) -> VirtualDeviceType {
        VirtualDeviceType::CharacterDevice
    }
    fn on_write_start(&mut self) -> VfsResult<()> {
        Err(VfsError::new(
            VfsErrorCode::Enospc,
            "no space left on device",
        ))
    }
    fn read_chunk(&mut self, _offset: u64, max_bytes: usize) -> VfsResult<Vec<u8>> {
        Ok(vec![0u8; max_bytes.min(64 * 1024)])
    }
    fn write_chunk(&mut self, _chunk: &[u8]) -> VfsResult<()> {
        Err(VfsError::new(
            VfsErrorCode::Enospc,
            "no space left on device",
        ))
    }
}

struct FullSpec;
impl VirtualDeviceSpec for FullSpec {
    fn open(&self, _flags: VirtualDeviceOpenFlags) -> VfsResult<Box<dyn VirtualDeviceInstance>> {
        Ok(Box::new(FullDevice))
    }
}

enum RandomSource {
    Seeded(Arc<Mutex<SplitMix64>>),
    OsRandom,
}

impl Clone for RandomSource {
    fn clone(&self) -> Self {
        match self {
            Self::Seeded(s) => Self::Seeded(Arc::clone(s)),
            Self::OsRandom => Self::OsRandom,
        }
    }
}

struct RandomDevice {
    src: RandomSource,
}

impl VirtualDeviceInstance for RandomDevice {
    fn device_type(&self) -> VirtualDeviceType {
        VirtualDeviceType::CharacterDevice
    }
    fn read_chunk(&mut self, _offset: u64, max_bytes: usize) -> VfsResult<Vec<u8>> {
        let mut buf = vec![0u8; max_bytes.min(64 * 1024)];
        match &self.src {
            RandomSource::Seeded(prng) => prng
                .lock()
                .map_err(|_| VfsError::new(VfsErrorCode::Eio, "PRNG lock poisoned"))?
                .fill_bytes(&mut buf),
            RandomSource::OsRandom => {
                getrandom::fill(&mut buf)
                    .map_err(|e| VfsError::new(VfsErrorCode::Eio, format!("getrandom: {e}")))?;
            }
        }
        Ok(buf)
    }
    fn write_chunk(&mut self, _chunk: &[u8]) -> VfsResult<()> {
        Ok(())
    }
}

struct RandomSpec {
    src: RandomSource,
}

impl VirtualDeviceSpec for RandomSpec {
    fn open(&self, _flags: VirtualDeviceOpenFlags) -> VfsResult<Box<dyn VirtualDeviceInstance>> {
        Ok(Box::new(RandomDevice {
            src: self.src.clone(),
        }))
    }
}

struct TtySpec;
impl VirtualDeviceSpec for TtySpec {
    fn open(&self, _flags: VirtualDeviceOpenFlags) -> VfsResult<Box<dyn VirtualDeviceInstance>> {
        Err(VfsError::new(
            VfsErrorCode::Enxio,
            "no controlling terminal",
        ))
    }
}

#[derive(Clone, Copy)]
pub enum StdioAliasKind {
    Stdin,
    Stdout,
    Stderr,
}

/// Placeholder stdio alias device (overridden per-process by `nanocell-engine` when wiring real pipes).
struct StdioPlaceholderDevice(StdioAliasKind);
impl VirtualDeviceInstance for StdioPlaceholderDevice {
    fn device_type(&self) -> VirtualDeviceType {
        VirtualDeviceType::CharacterDevice
    }
    fn read_chunk(&mut self, _offset: u64, _max_bytes: usize) -> VfsResult<Vec<u8>> {
        Ok(Vec::new())
    }
    fn write_chunk(&mut self, _chunk: &[u8]) -> VfsResult<()> {
        match self.0 {
            StdioAliasKind::Stdin => Err(VfsError::new(
                VfsErrorCode::Ebadf,
                "/dev/stdin is not writable",
            )),
            StdioAliasKind::Stdout | StdioAliasKind::Stderr => Ok(()),
        }
    }
}

struct StdioAliasSpec(StdioAliasKind);
impl VirtualDeviceSpec for StdioAliasSpec {
    fn open(&self, _flags: VirtualDeviceOpenFlags) -> VfsResult<Box<dyn VirtualDeviceInstance>> {
        Ok(Box::new(StdioPlaceholderDevice(self.0)))
    }
}

/// Register the standard POSIX/Linux virtual devices on a `VirtualDeviceRegistry`:
/// `/dev/null`, `/dev/zero`, `/dev/full`, `/dev/urandom`, `/dev/random`, `/dev/tty`,
/// `/dev/stdin` (`/dev/fd/0`), `/dev/stdout` (`/dev/fd/1`), `/dev/stderr` (`/dev/fd/2`).
pub fn register_default_devices(
    registry: &mut VirtualDeviceRegistry,
    opts: DefaultDevicesOptions,
) -> VfsResult<()> {
    let random_src = match opts.random_seed {
        Some(seed) => RandomSource::Seeded(Arc::new(Mutex::new(SplitMix64::new(seed)))),
        None => RandomSource::OsRandom,
    };
    let random_spec: Arc<dyn VirtualDeviceSpec> = Arc::new(RandomSpec { src: random_src });
    let stdin_spec: Arc<dyn VirtualDeviceSpec> = Arc::new(StdioAliasSpec(StdioAliasKind::Stdin));
    let stdout_spec: Arc<dyn VirtualDeviceSpec> = Arc::new(StdioAliasSpec(StdioAliasKind::Stdout));
    let stderr_spec: Arc<dyn VirtualDeviceSpec> = Arc::new(StdioAliasSpec(StdioAliasKind::Stderr));

    registry.register("/dev/null", Arc::new(NullSpec))?;
    registry.register("/dev/zero", Arc::new(ZeroSpec))?;
    registry.register("/dev/full", Arc::new(FullSpec))?;
    registry.register("/dev/urandom", Arc::clone(&random_spec))?;
    registry.register("/dev/random", random_spec)?;
    registry.register("/dev/tty", Arc::new(TtySpec))?;
    registry.register("/dev/stdin", Arc::clone(&stdin_spec))?;
    registry.register("/dev/fd/0", stdin_spec)?;
    registry.register("/dev/stdout", Arc::clone(&stdout_spec))?;
    registry.register("/dev/fd/1", stdout_spec)?;
    registry.register("/dev/stderr", Arc::clone(&stderr_spec))?;
    registry.register("/dev/fd/2", stderr_spec)?;
    Ok(())
}

pub fn create_default_device_registry(opts: DefaultDevicesOptions) -> VirtualDeviceRegistry {
    let mut reg = VirtualDeviceRegistry::new();
    register_default_devices(&mut reg, opts).expect("default device paths are valid");
    reg
}

/// Helper for simple static-content custom devices (useful in tests & host extensions).
pub struct StaticDeviceSpec {
    pub device_type: VirtualDeviceType,
    pub content: Vec<u8>,
}

struct StaticDeviceInstance {
    device_type: VirtualDeviceType,
    content: Vec<u8>,
}

impl VirtualDeviceInstance for StaticDeviceInstance {
    fn device_type(&self) -> VirtualDeviceType {
        self.device_type
    }
    fn size(&self) -> u64 {
        self.content.len() as u64
    }
    fn read_chunk(&mut self, offset: u64, max_bytes: usize) -> VfsResult<Vec<u8>> {
        let Ok(off) = usize::try_from(offset) else {
            return Ok(Vec::new());
        };
        if off >= self.content.len() || max_bytes == 0 {
            return Ok(Vec::new());
        }
        let end = off.saturating_add(max_bytes).min(self.content.len());
        Ok(self.content[off..end].to_vec())
    }
    fn write_chunk(&mut self, _chunk: &[u8]) -> VfsResult<()> {
        Ok(())
    }
}

impl VirtualDeviceSpec for StaticDeviceSpec {
    fn device_type(&self) -> VirtualDeviceType {
        self.device_type
    }
    fn stat_size(&self) -> u64 {
        self.content.len() as u64
    }
    fn open(&self, _flags: VirtualDeviceOpenFlags) -> VfsResult<Box<dyn VirtualDeviceInstance>> {
        Ok(Box::new(StaticDeviceInstance {
            device_type: self.device_type,
            content: self.content.clone(),
        }))
    }
}
