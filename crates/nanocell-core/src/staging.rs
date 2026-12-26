//! Extensible Staged External Tool Bridge.
//!
//! Allows hosts to register heavy external programs (such as `ffmpeg`, headless browsers,
//! ImageMagick, Pandoc, etc.) without exposing host paths or arbitrary shell commands to
//! sandboxed code. Nanocell uniformly handles:
//! 1. Concurrency limiting and execution timeout
//! 2. `PolicyVfs` path validation and path traversal prevention
//! 3. Per-invocation random isolated staging directory (`TempDir`, auto-cleaned on `Drop`)
//! 4. Exporting declared VFS input files into the staging directory within size quotas
//! 5. Rewriting declared argument fields to safe staging paths before calling the host
//! 6. Verifying outputs (rejecting symlinks, enforcing file count & size quotas) and
//!    atomically committing outputs back into VFS via snapshot rollback protection.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::future::Future;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::{Arc, RwLock};
use std::time::Duration;

use nanocell_engine::SharedVfs;
use nanocell_vfs::{WriteFileOptions, normalize_path};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

use crate::in_process::{CancelToken, resolve_vfs_path};
use crate::ptc::{PtcPayload, PtcToolResponse, PtcToolSpec};

const DEFAULT_MAX_INPUT_FILE_BYTES: u64 = 50 * 1024 * 1024;
const DEFAULT_MAX_TOTAL_INPUT_BYTES: u64 = 100 * 1024 * 1024;
const DEFAULT_MAX_OUTPUT_FILE_BYTES: u64 = 50 * 1024 * 1024;
const DEFAULT_MAX_TOTAL_OUTPUT_BYTES: u64 = 100 * 1024 * 1024;
const DEFAULT_MAX_OUTPUT_FILES: usize = 64;
const DEFAULT_STAGING_TIMEOUT_MS: u64 = 120_000;
const DEFAULT_MAX_CONCURRENT: usize = 4;
const MAX_INPUT_FILES: usize = 512;
const MAX_INPUT_DIRS: usize = 512;
const MAX_STAGING_DIR_DEPTH: usize = 32;
pub const STAGING_DIR_PREFIX: &str = "nanocell-stage-";
const TEMP_DIR_RETRY_DELAYS_MS: [u64; 3] = [100, 150, 250];

/// Role of a VFS path parameter inside a staged external tool's JSON arguments.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum StagedPathRole {
    /// Single VFS file exported read-only into staging before execution.
    InputFile,
    /// VFS directory whose files are exported read-only into a staged directory before execution.
    InputDir,
    /// Array of VFS file paths exported read-only into staging before execution.
    InputFileArray,
    /// Single VFS file path whose staged output is written back into VFS after execution.
    OutputFile,
    /// VFS directory path into which all files created inside a staged output directory are written back.
    OutputDir,
}

/// Declaration linking a JSON argument field (supports dot-notation for nested objects) to a VFS path role.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StagedPathField {
    /// Field name or dot-separated path inside the tool's JSON arguments object (e.g. `"input_path"`).
    pub field: String,
    pub role: StagedPathRole,
    #[serde(default)]
    pub required: bool,
}

/// Resource and safety limits enforced around every invocation of a staged external tool.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StagingLimits {
    #[serde(default = "default_max_input_file_bytes")]
    pub max_input_file_bytes: u64,
    #[serde(default = "default_max_total_input_bytes")]
    pub max_total_input_bytes: u64,
    #[serde(default = "default_max_output_file_bytes")]
    pub max_output_file_bytes: u64,
    #[serde(default = "default_max_total_output_bytes")]
    pub max_total_output_bytes: u64,
    #[serde(default = "default_max_output_files")]
    pub max_output_files: usize,
    #[serde(default = "default_staging_timeout_ms")]
    pub timeout_ms: u64,
    #[serde(default = "default_max_concurrent")]
    pub max_concurrent: usize,
}

fn default_max_input_file_bytes() -> u64 {
    DEFAULT_MAX_INPUT_FILE_BYTES
}
fn default_max_total_input_bytes() -> u64 {
    DEFAULT_MAX_TOTAL_INPUT_BYTES
}
fn default_max_output_file_bytes() -> u64 {
    DEFAULT_MAX_OUTPUT_FILE_BYTES
}
fn default_max_total_output_bytes() -> u64 {
    DEFAULT_MAX_TOTAL_OUTPUT_BYTES
}
fn default_max_output_files() -> usize {
    DEFAULT_MAX_OUTPUT_FILES
}
fn default_staging_timeout_ms() -> u64 {
    DEFAULT_STAGING_TIMEOUT_MS
}
fn default_max_concurrent() -> usize {
    DEFAULT_MAX_CONCURRENT
}

impl Default for StagingLimits {
    fn default() -> Self {
        Self {
            max_input_file_bytes: DEFAULT_MAX_INPUT_FILE_BYTES,
            max_total_input_bytes: DEFAULT_MAX_TOTAL_INPUT_BYTES,
            max_output_file_bytes: DEFAULT_MAX_OUTPUT_FILE_BYTES,
            max_total_output_bytes: DEFAULT_MAX_TOTAL_OUTPUT_BYTES,
            max_output_files: DEFAULT_MAX_OUTPUT_FILES,
            timeout_ms: DEFAULT_STAGING_TIMEOUT_MS,
            max_concurrent: DEFAULT_MAX_CONCURRENT,
        }
    }
}

/// Declarative registration contract for a heavy external host tool.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StagedToolSpec {
    pub name: String,
    #[serde(default = "default_staged_namespace", alias = "tag")]
    pub namespace: Option<String>,
    #[serde(default)]
    pub description: String,
    #[serde(default = "default_schema")]
    pub parameters_schema: Value,
    #[serde(default)]
    pub path_fields: Vec<StagedPathField>,
    #[serde(default)]
    pub limits: StagingLimits,
}

fn default_schema() -> Value {
    serde_json::json!({ "type": "object", "properties": {} })
}

fn default_staged_namespace() -> Option<String> {
    None
}

impl StagedToolSpec {
    /// Convert this staged external tool into a [`PtcToolSpec`] for unified stub generation.
    pub fn to_ptc_spec(&self) -> PtcToolSpec {
        PtcToolSpec {
            name: self.name.clone(),
            namespace: self.namespace.clone(),
            namespace_description: None,
            description: self.description.clone(),
            parameters_schema: self.parameters_schema.clone(),
            output_schema: None,
            returns_binary: false,
            max_binary_input_bytes: None,
            preset: false,
        }
    }
}

/// Safe request handed to the host callback after VFS export and path rewriting.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StagedInvocation {
    pub tool: String,
    /// Per-invocation isolated random directory on the host filesystem.
    pub staging_dir: PathBuf,
    /// Arguments JSON with all declared VFS path fields rewritten to safe staging paths.
    pub staged_args: Value,
    /// Mapping of original VFS input path -> staged local path.
    pub input_mappings: BTreeMap<String, PathBuf>,
    /// Mapping of original VFS output path -> staged local target path.
    pub output_mappings: BTreeMap<String, PathBuf>,
    pub timeout_ms: u64,
    /// Cooperative cancellation token triggered on exec abort, per-tool timeout, or session teardown.
    #[serde(skip)]
    pub cancel_token: CancelToken,
}

pub type StagedToolFuture = Pin<Box<dyn Future<Output = PtcToolResponse> + Send>>;
pub type StagedToolHandler = Arc<dyn Fn(StagedInvocation) -> StagedToolFuture + Send + Sync>;

struct RegisteredStagedTool {
    spec: Arc<StagedToolSpec>,
    semaphore: Arc<Semaphore>,
}

/// Manages staged external tools and executes them with full VFS isolation and atomic commit.
pub struct StagedToolRegistry {
    tools: RwLock<BTreeMap<String, RegisteredStagedTool>>,
    handler: RwLock<Option<StagedToolHandler>>,
    staging_root: Option<PathBuf>,
}

impl Default for StagedToolRegistry {
    fn default() -> Self {
        Self::new(None)
    }
}

impl StagedToolRegistry {
    pub fn new(staging_root: Option<PathBuf>) -> Self {
        Self {
            tools: RwLock::new(BTreeMap::new()),
            handler: RwLock::new(None),
            staging_root,
        }
    }

    pub fn upsert_specs(&self, specs: Vec<StagedToolSpec>) {
        if let Ok(mut guard) = self.tools.write() {
            for spec in specs {
                let permits = spec.limits.max_concurrent.max(1);
                let name = spec.name.clone();
                guard.insert(
                    name,
                    RegisteredStagedTool {
                        spec: Arc::new(spec),
                        semaphore: Arc::new(Semaphore::new(permits)),
                    },
                );
            }
        }
    }

    /// Atomically replace the entire staged tool table (pass an empty `Vec` to clear).
    /// Preserves existing concurrency semaphores for tools whose `max_concurrent` did not change.
    pub fn replace_specs(&self, specs: Vec<StagedToolSpec>) {
        if let Ok(mut guard) = self.tools.write() {
            let mut next = BTreeMap::new();
            for spec in specs {
                let permits = spec.limits.max_concurrent.max(1);
                let name = spec.name.clone();
                let semaphore = match guard.get(&name) {
                    Some(prev) if prev.spec.limits.max_concurrent.max(1) == permits => {
                        Arc::clone(&prev.semaphore)
                    }
                    _ => Arc::new(Semaphore::new(permits)),
                };
                next.insert(
                    name,
                    RegisteredStagedTool {
                        spec: Arc::new(spec),
                        semaphore,
                    },
                );
            }
            *guard = next;
        }
    }

    pub fn set_handler(&self, handler: Option<StagedToolHandler>) {
        if let Ok(mut guard) = self.handler.write() {
            *guard = handler;
        }
    }

    /// Remove a staged tool specification by name. Returns `true` if removed.
    pub fn remove_tool(&self, name: &str) -> bool {
        self.tools
            .write()
            .map(|mut g| g.remove(name).is_some())
            .unwrap_or(false)
    }

    /// Remove all staged tool specifications. Returns `true` if any were present.
    pub fn clear(&self) -> bool {
        self.tools
            .write()
            .map(|mut g| {
                let had = !g.is_empty();
                g.clear();
                had
            })
            .unwrap_or(false)
    }

    pub fn has_tool(&self, name: &str) -> bool {
        self.tools
            .read()
            .map(|g| g.contains_key(name))
            .unwrap_or(false)
    }

    pub fn list_ptc_specs(&self) -> Vec<PtcToolSpec> {
        self.tools
            .read()
            .map(|g| g.values().map(|t| t.spec.to_ptc_spec()).collect())
            .unwrap_or_default()
    }

    /// Execute a registered staged external tool safely against `vfs`.
    /// Returns `None` if `tool_name` is not registered as a staged tool.
    pub async fn try_execute(
        &self,
        vfs: &SharedVfs,
        tool_name: &str,
        raw_args: Value,
        cwd: &str,
    ) -> Option<PtcToolResponse> {
        self.try_execute_with_cancel(vfs, tool_name, raw_args, cwd, None)
            .await
    }

    /// Execute a registered staged external tool with an optional cooperative cancellation token
    /// propagated to the host callback and checked before committing outputs back into `vfs`.
    pub async fn try_execute_with_cancel(
        &self,
        vfs: &SharedVfs,
        tool_name: &str,
        raw_args: Value,
        cwd: &str,
        cancel_token: Option<CancelToken>,
    ) -> Option<PtcToolResponse> {
        let (spec, sem) = {
            let guard = self.tools.read().ok()?;
            let entry = guard.get(tool_name)?;
            (Arc::clone(&entry.spec), Arc::clone(&entry.semaphore))
        };
        if cancel_token.as_ref().is_some_and(CancelToken::is_cancelled) {
            return Some(PtcToolResponse::err(format!(
                "staged external tool '{tool_name}' cancelled before dispatch"
            )));
        }
        let handler = match self.handler.read().ok().and_then(|g| g.clone()) {
            Some(h) => h,
            None => {
                return Some(PtcToolResponse::err(format!(
                    "staged external tool handler not configured for '{tool_name}'"
                )));
            }
        };

        let permit = match sem.acquire_owned().await {
            Ok(p) => p,
            Err(_) => {
                return Some(PtcToolResponse::err(format!(
                    "staged tool '{tool_name}' concurrency gate closed"
                )));
            }
        };
        if cancel_token.as_ref().is_some_and(CancelToken::is_cancelled) {
            return Some(PtcToolResponse::err(format!(
                "staged external tool '{tool_name}' cancelled while queued"
            )));
        }

        Some(
            self.run_isolated(vfs, spec, handler, raw_args, cwd.to_string(), permit, cancel_token)
                .await,
        )
    }

    #[allow(clippy::too_many_arguments)]
    async fn run_isolated(
        &self,
        vfs: &SharedVfs,
        spec: Arc<StagedToolSpec>,
        handler: StagedToolHandler,
        raw_args: Value,
        cwd: String,
        permit: OwnedSemaphorePermit,
        cancel_token: Option<CancelToken>,
    ) -> PtcToolResponse {
        let tool_cancel = cancel_token
            .as_ref()
            .map(CancelToken::child)
            .unwrap_or_default();

        // 1 & 2. Export VFS inputs on a blocking worker so Tokio async threads are never stalled.
        let vfs_prep = Arc::clone(vfs);
        let staging_root = self.staging_root.clone();
        let spec_prep = Arc::clone(&spec);
        let prepared = match tokio::task::spawn_blocking(move || {
            prepare_staging(&vfs_prep, &spec_prep, raw_args, &cwd, staging_root.as_deref())
        })
        .await
        {
            Ok(Ok(p)) => p,
            Ok(Err(msg)) => return PtcToolResponse::err(msg),
            Err(e) => {
                return PtcToolResponse::err(format!("staging export worker panicked: {e}"));
            }
        };

        let PreparedStaging {
            temp_dir,
            mut invocation,
            output_specs,
        } = prepared;
        invocation.cancel_token = tool_cancel.clone();

        // 3. Transfer exclusive `temp_dir` ownership into the handler task and return it over
        // the oneshot channel on normal completion. This guarantees:
        // - A timeout never deletes files under a still-running external process or bypasses `permit`.
        // - Normal completions avoid an extra `Arc` + redundant `spawn_blocking` drop.
        let (done_tx, done_rx) =
            tokio::sync::oneshot::channel::<(PtcToolResponse, RetryingTempDir)>();
        tokio::spawn(async move {
            let _permit = permit;
            let resp = handler(invocation).await;
            if let Err((_, td)) = done_tx.send((resp, temp_dir)) {
                let _ = tokio::task::spawn_blocking(move || drop(td)).await;
            }
        });

        let (host_resp, temp_dir) = if spec.limits.timeout_ms > 0 {
            match tokio::time::timeout(Duration::from_millis(spec.limits.timeout_ms), done_rx).await
            {
                Ok(Ok(pair)) => pair,
                Ok(Err(_)) => {
                    tool_cancel.cancel();
                    return PtcToolResponse::err(format!(
                        "staged external tool '{}' handler terminated unexpectedly",
                        spec.name
                    ));
                }
                Err(_) => {
                    // Signal cancellation immediately so the host callback can kill child processes.
                    // The spawned task still owns `temp_dir` and will clean it up on a blocking worker.
                    tool_cancel.cancel();
                    return PtcToolResponse::err(format!(
                        "staged external tool '{}' timed out after {} ms",
                        spec.name, spec.limits.timeout_ms
                    ));
                }
            }
        } else {
            match done_rx.await {
                Ok(pair) => pair,
                Err(_) => {
                    tool_cancel.cancel();
                    return PtcToolResponse::err(format!(
                        "staged external tool '{}' handler terminated unexpectedly",
                        spec.name
                    ));
                }
            }
        };

        if !host_resp.ok {
            let _ = tokio::task::spawn_blocking(move || drop(temp_dir)).await;
            return host_resp;
        }

        if tool_cancel.is_cancelled() {
            let _ = tokio::task::spawn_blocking(move || drop(temp_dir)).await;
            return PtcToolResponse::err(format!(
                "staged external tool '{}' aborted before committing outputs",
                spec.name
            ));
        }

        // 4. Validate outputs, commit atomically inside a VFS transaction, and drop `temp_dir`
        // all on a blocking worker.
        if !output_specs.is_empty() {
            let vfs_commit = Arc::clone(vfs);
            let limits = spec.limits.clone();
            let commit_res = tokio::task::spawn_blocking(move || {
                let res = commit_staged_outputs(&vfs_commit, &output_specs, &limits);
                drop(temp_dir);
                res
            })
            .await;

            match commit_res {
                Ok(Ok(committed)) => {
                    if let PtcPayload::Json(Value::Object(mut map)) = host_resp.payload {
                        map.entry("stagedOutputs".to_string())
                            .or_insert_with(|| serde_json::json!(committed));
                        return PtcToolResponse {
                            ok: true,
                            payload: PtcPayload::Json(Value::Object(map)),
                            error: None,
                        };
                    }
                }
                Ok(Err(msg)) => return PtcToolResponse::err(msg),
                Err(e) => {
                    return PtcToolResponse::err(format!("staging commit worker panicked: {e}"));
                }
            }
        } else {
            let _ = tokio::task::spawn_blocking(move || drop(temp_dir)).await;
        }

        host_resp
    }
}

/// Remove stale `nanocell-stage-*` subdirectories directly under `root` left behind by
/// prior abnormal termination. Never follows symlinks and never deletes non-matching entries.
pub fn clean_stale_staging_dirs(root: &Path) {
    let Ok(entries) = std::fs::read_dir(root) else {
        return;
    };
    for entry in entries.flatten() {
        let Ok(ft) = entry.file_type() else {
            continue;
        };
        if ft.is_symlink() || !ft.is_dir() {
            continue;
        }
        let name = entry.file_name();
        if !name.to_string_lossy().starts_with(STAGING_DIR_PREFIX) {
            continue;
        }
        let path = entry.path();
        if std::fs::remove_dir_all(&path).is_err() {
            for delay_ms in TEMP_DIR_RETRY_DELAYS_MS {
                std::thread::sleep(Duration::from_millis(delay_ms));
                if !path.exists() || std::fs::remove_dir_all(&path).is_ok() {
                    break;
                }
            }
        }
    }
}

/// Wrapper around [`tempfile::TempDir`] that retries directory removal with short backoff
/// when immediate deletion fails (e.g. delayed Windows handle release after killing a child).
struct RetryingTempDir(Option<tempfile::TempDir>);

impl RetryingTempDir {
    fn new(td: tempfile::TempDir) -> Self {
        Self(Some(td))
    }

    fn path(&self) -> &Path {
        self.0
            .as_ref()
            .map_or_else(|| Path::new(""), tempfile::TempDir::path)
    }
}

impl Drop for RetryingTempDir {
    fn drop(&mut self) {
        let Some(td) = self.0.take() else {
            return;
        };
        let path = td.path().to_path_buf();
        if td.close().is_ok() {
            return;
        }
        for delay_ms in TEMP_DIR_RETRY_DELAYS_MS {
            if !path.exists() {
                return;
            }
            std::thread::sleep(Duration::from_millis(delay_ms));
            if std::fs::remove_dir_all(&path).is_ok() {
                return;
            }
        }
    }
}

struct PreparedStaging {
    temp_dir: RetryingTempDir,
    invocation: StagedInvocation,
    output_specs: Vec<(StagedPathRole, String, PathBuf)>,
}

fn prepare_staging(
    vfs: &SharedVfs,
    spec: &StagedToolSpec,
    raw_args: Value,
    cwd: &str,
    staging_root: Option<&Path>,
) -> Result<PreparedStaging, String> {
    let raw_temp_dir = match staging_root {
        Some(root) => {
            std::fs::create_dir_all(root)
                .map_err(|e| format!("failed to prepare staging root: {e}"))?;
            tempfile::Builder::new()
                .prefix(STAGING_DIR_PREFIX)
                .tempdir_in(root)
        }
        None => tempfile::Builder::new()
            .prefix(STAGING_DIR_PREFIX)
            .tempdir(),
    }
    .map_err(|e| format!("failed to create staging directory: {e}"))?;
    let temp_dir = RetryingTempDir::new(raw_temp_dir);
    let staging_path = temp_dir.path().to_path_buf();

    let mut staged_args = raw_args;
    let mut input_mappings = BTreeMap::new();
    let mut output_mappings = BTreeMap::new();
    let mut output_specs: Vec<(StagedPathRole, String, PathBuf)> = Vec::new();
    let mut exported_files: HashMap<String, PathBuf> = HashMap::new();
    let mut exported_dirs: HashMap<String, PathBuf> = HashMap::new();
    let mut total_input_bytes = 0u64;
    let mut counter = 0usize;

    for pf in &spec.path_fields {
        match pf.role {
            StagedPathRole::InputFile => {
                let vfs_path = match get_json_path(&staged_args, &pf.field) {
                    None => {
                        if pf.required {
                            return Err(format!(
                                "missing required path field '{}' for tool '{}'",
                                pf.field, spec.name
                            ));
                        }
                        continue;
                    }
                    Some(Value::Null) => {
                        if pf.required {
                            return Err(format!("required path field '{}' cannot be null", pf.field));
                        }
                        continue;
                    }
                    Some(val) => {
                        let raw_path = val.as_str().ok_or_else(|| {
                            format!("field '{}' must be a VFS file path string", pf.field)
                        })?;
                        validate_user_vfs_path(cwd, raw_path)?
                    }
                };
                let staged_file = if let Some(existing) = exported_files.get(&vfs_path) {
                    existing.clone()
                } else {
                    let f = export_vfs_file(
                        vfs,
                        &vfs_path,
                        &staging_path,
                        counter,
                        spec.limits.max_input_file_bytes,
                        spec.limits.max_total_input_bytes,
                        &mut total_input_bytes,
                    )?;
                    counter += 1;
                    exported_files.insert(vfs_path.clone(), f.clone());
                    input_mappings.insert(vfs_path, f.clone());
                    f
                };
                let _ = set_json_path(
                    &mut staged_args,
                    &pf.field,
                    Value::String(staged_file.to_string_lossy().into_owned()),
                );
            }
            StagedPathRole::InputDir => {
                let vfs_path = match get_json_path(&staged_args, &pf.field) {
                    None => {
                        if pf.required {
                            return Err(format!(
                                "missing required path field '{}' for tool '{}'",
                                pf.field, spec.name
                            ));
                        }
                        continue;
                    }
                    Some(Value::Null) => {
                        if pf.required {
                            return Err(format!("required path field '{}' cannot be null", pf.field));
                        }
                        continue;
                    }
                    Some(val) => {
                        let raw_path = val.as_str().ok_or_else(|| {
                            format!("field '{}' must be a VFS directory path string", pf.field)
                        })?;
                        validate_user_vfs_path(cwd, raw_path)?
                    }
                };
                let staged_dir = if let Some(existing) = exported_dirs.get(&vfs_path) {
                    existing.clone()
                } else {
                    let d = export_vfs_dir(
                        vfs,
                        &vfs_path,
                        &staging_path,
                        counter,
                        spec.limits.max_input_file_bytes,
                        spec.limits.max_total_input_bytes,
                        &mut total_input_bytes,
                    )?;
                    counter += 1;
                    exported_dirs.insert(vfs_path.clone(), d.clone());
                    input_mappings.insert(vfs_path, d.clone());
                    d
                };
                let _ = set_json_path(
                    &mut staged_args,
                    &pf.field,
                    Value::String(staged_dir.to_string_lossy().into_owned()),
                );
            }
            StagedPathRole::InputFileArray => {
                let vfs_paths = match get_json_path(&staged_args, &pf.field) {
                    None => {
                        if pf.required {
                            return Err(format!(
                                "missing required path field '{}' for tool '{}'",
                                pf.field, spec.name
                            ));
                        }
                        continue;
                    }
                    Some(Value::Null) => {
                        if pf.required {
                            return Err(format!("required path field '{}' cannot be null", pf.field));
                        }
                        continue;
                    }
                    Some(val) => {
                        let arr = val.as_array().ok_or_else(|| {
                            format!("field '{}' must be an array of VFS file paths", pf.field)
                        })?;
                        let mut paths = Vec::with_capacity(arr.len());
                        for item in arr {
                            let raw_path = item.as_str().ok_or_else(|| {
                                format!(
                                    "every element of '{}' must be a VFS file path string",
                                    pf.field
                                )
                            })?;
                            paths.push(validate_user_vfs_path(cwd, raw_path)?);
                        }
                        paths
                    }
                };
                let mut rewritten = Vec::with_capacity(vfs_paths.len());
                for vfs_path in vfs_paths {
                    let staged_file = if let Some(existing) = exported_files.get(&vfs_path) {
                        existing.clone()
                    } else {
                        let f = export_vfs_file(
                            vfs,
                            &vfs_path,
                            &staging_path,
                            counter,
                            spec.limits.max_input_file_bytes,
                            spec.limits.max_total_input_bytes,
                            &mut total_input_bytes,
                        )?;
                        counter += 1;
                        exported_files.insert(vfs_path.clone(), f.clone());
                        input_mappings.insert(vfs_path, f.clone());
                        f
                    };
                    rewritten.push(Value::String(staged_file.to_string_lossy().into_owned()));
                }
                let _ = set_json_path(&mut staged_args, &pf.field, Value::Array(rewritten));
            }
            StagedPathRole::OutputFile => {
                let vfs_path = match get_json_path(&staged_args, &pf.field) {
                    None => {
                        if pf.required {
                            return Err(format!(
                                "missing required path field '{}' for tool '{}'",
                                pf.field, spec.name
                            ));
                        }
                        continue;
                    }
                    Some(Value::Null) => {
                        if pf.required {
                            return Err(format!("required path field '{}' cannot be null", pf.field));
                        }
                        continue;
                    }
                    Some(val) => {
                        let raw_path = val.as_str().ok_or_else(|| {
                            format!("field '{}' must be a VFS output path string", pf.field)
                        })?;
                        validate_user_vfs_path(cwd, raw_path)?
                    }
                };
                let safe_name = sanitize_filename(&vfs_path, "output.bin");
                let staged_target = staging_path.join(format!("out_{counter}_{safe_name}"));
                counter += 1;
                output_mappings.insert(vfs_path.clone(), staged_target.clone());
                output_specs.push((StagedPathRole::OutputFile, vfs_path, staged_target.clone()));
                let _ = set_json_path(
                    &mut staged_args,
                    &pf.field,
                    Value::String(staged_target.to_string_lossy().into_owned()),
                );
            }
            StagedPathRole::OutputDir => {
                let vfs_path = match get_json_path(&staged_args, &pf.field) {
                    None => {
                        if pf.required {
                            return Err(format!(
                                "missing required path field '{}' for tool '{}'",
                                pf.field, spec.name
                            ));
                        }
                        continue;
                    }
                    Some(Value::Null) => {
                        if pf.required {
                            return Err(format!("required path field '{}' cannot be null", pf.field));
                        }
                        continue;
                    }
                    Some(val) => {
                        let raw_path = val.as_str().ok_or_else(|| {
                            format!(
                                "field '{}' must be a VFS output directory path string",
                                pf.field
                            )
                        })?;
                        validate_user_vfs_path(cwd, raw_path)?
                    }
                };
                let staged_dir = staging_path.join(format!("outdir_{counter}"));
                std::fs::create_dir_all(&staged_dir)
                    .map_err(|e| format!("failed to create staged output directory: {e}"))?;
                counter += 1;
                output_mappings.insert(vfs_path.clone(), staged_dir.clone());
                output_specs.push((StagedPathRole::OutputDir, vfs_path, staged_dir.clone()));
                let _ = set_json_path(
                    &mut staged_args,
                    &pf.field,
                    Value::String(staged_dir.to_string_lossy().into_owned()),
                );
            }
        }
    }

    let invocation = StagedInvocation {
        tool: spec.name.clone(),
        staging_dir: staging_path,
        staged_args,
        input_mappings,
        output_mappings,
        timeout_ms: spec.limits.timeout_ms,
        cancel_token: CancelToken::new(),
    };

    Ok(PreparedStaging {
        temp_dir,
        invocation,
        output_specs,
    })
}

fn validate_user_vfs_path(cwd: &str, raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("VFS path cannot be empty".to_string());
    }
    if trimmed.contains('\0') {
        return Err("VFS path cannot contain NUL byte".to_string());
    }
    // Reject obvious host-drive / UNC paths before resolving against VFS root.
    if trimmed.starts_with("\\\\")
        || (trimmed.len() >= 2 && trimmed.as_bytes()[1] == b':' && trimmed.as_bytes()[0].is_ascii_alphabetic())
    {
        return Err(format!("host filesystem path '{trimmed}' is not permitted; use VFS paths"));
    }
    let normalized =
        resolve_vfs_path(cwd, trimmed).map_err(|e| format!("invalid VFS path '{raw}': {e}"))?;
    if normalized == "/dev" || normalized.starts_with("/dev/") {
        return Err(format!("virtual device path '{normalized}' cannot be staged"));
    }
    Ok(normalized)
}

#[inline]
fn is_windows_reserved_stem(stem: &str) -> bool {
    let b = stem.as_bytes();
    match b.len() {
        3 => {
            stem.eq_ignore_ascii_case("CON")
                || stem.eq_ignore_ascii_case("PRN")
                || stem.eq_ignore_ascii_case("AUX")
                || stem.eq_ignore_ascii_case("NUL")
        }
        4 => {
            matches!(b[3], b'1'..=b'9')
                && (b[..3].eq_ignore_ascii_case(b"COM") || b[..3].eq_ignore_ascii_case(b"LPT"))
        }
        _ => false,
    }
}

fn sanitize_filename(vfs_path: &str, fallback: &str) -> String {
    let base = vfs_path
        .rsplit('/')
        .next()
        .unwrap_or(fallback)
        .trim();
    let clean_chars = |s: &str, max_len: usize| -> String {
        let mut out = String::with_capacity(max_len.min(s.len()));
        for c in s.chars().take(max_len) {
            if c.is_ascii_alphanumeric() || matches!(c, '-' | '_') {
                out.push(c);
            } else {
                out.push('_');
            }
        }
        out
    };
    let trimmed_dots = base.trim_matches('.');
    if trimmed_dots.is_empty() {
        return fallback.to_string();
    }
    let (raw_stem, raw_ext) = match trimmed_dots.rsplit_once('.') {
        Some((s, e)) if !s.is_empty() && !e.is_empty() && e.len() <= 16 => (s, Some(e)),
        _ => (trimmed_dots, None),
    };
    let mut stem = clean_chars(raw_stem, 48);
    if stem.is_empty() || is_windows_reserved_stem(&stem) {
        stem = format!("_{stem}");
    }
    if let Some(ext) = raw_ext {
        let ext_clean = clean_chars(ext, 16);
        if !ext_clean.is_empty() {
            return format!("{stem}.{ext_clean}");
        }
    }
    if stem == "_" {
        fallback.to_string()
    } else {
        stem
    }
}

fn allocate_unique_name(
    base: String,
    used: &mut HashSet<String>,
    next_suffix: &mut HashMap<String, usize>,
) -> String {
    let base_lower = base.to_ascii_lowercase();
    if used.insert(base_lower.clone()) {
        return base;
    }
    let (stem, ext) = match base.rsplit_once('.') {
        Some((s, e)) if !s.is_empty() => (s, Some(e)),
        _ => (base.as_str(), None),
    };
    let counter = next_suffix.entry(base_lower).or_insert(1);
    loop {
        let idx = *counter;
        *counter += 1;
        let candidate = match ext {
            Some(e) => format!("{stem}_{idx}.{e}"),
            None => format!("{stem}_{idx}"),
        };
        if used.insert(candidate.to_ascii_lowercase()) {
            return candidate;
        }
    }
}

fn export_single_vfs_file_to_path(
    vfs: &SharedVfs,
    vfs_path: &str,
    dest_path: &Path,
    max_file_bytes: u64,
    max_total_bytes: u64,
    running_total: &mut u64,
) -> Result<(), String> {
    let bytes = {
        let mut guard = vfs
            .lock()
            .map_err(|_| "VFS mutex poisoned while staging input".to_string())?;
        let st = guard
            .stat(vfs_path)
            .map_err(|e| format!("cannot access VFS input '{vfs_path}': {e}"))?;
        if st.size > max_file_bytes {
            return Err(format!(
                "VFS input '{vfs_path}' ({} bytes) exceeds max input file limit ({max_file_bytes} bytes)",
                st.size
            ));
        }
        if running_total.saturating_add(st.size) > max_total_bytes {
            return Err(format!(
                "total staged input size exceeds limit ({max_total_bytes} bytes)"
            ));
        }
        guard
            .read_file(vfs_path)
            .map_err(|e| format!("failed to read VFS input '{vfs_path}': {e}"))?
    };

    if (bytes.len() as u64) > max_file_bytes {
        return Err(format!(
            "VFS input '{vfs_path}' exceeds max input file limit ({max_file_bytes} bytes)"
        ));
    }
    *running_total = running_total.saturating_add(bytes.len() as u64);
    if *running_total > max_total_bytes {
        return Err(format!(
            "total staged input size exceeds limit ({max_total_bytes} bytes)"
        ));
    }

    std::fs::write(dest_path, &bytes)
        .map_err(|e| format!("failed to stage input '{vfs_path}': {e}"))
}

fn export_vfs_file(
    vfs: &SharedVfs,
    vfs_path: &str,
    staging_dir: &Path,
    idx: usize,
    max_file_bytes: u64,
    max_total_bytes: u64,
    running_total: &mut u64,
) -> Result<PathBuf, String> {
    let safe_name = sanitize_filename(vfs_path, "input.bin");
    let dest = staging_dir.join(format!("in_{idx}_{safe_name}"));
    export_single_vfs_file_to_path(
        vfs,
        vfs_path,
        &dest,
        max_file_bytes,
        max_total_bytes,
        running_total,
    )?;
    Ok(dest)
}

fn export_vfs_dir(
    vfs: &SharedVfs,
    vfs_dir: &str,
    staging_dir: &Path,
    idx: usize,
    max_file_bytes: u64,
    max_total_bytes: u64,
    running_total: &mut u64,
) -> Result<PathBuf, String> {
    let dest_root = staging_dir.join(format!("indir_{idx}"));
    std::fs::create_dir_all(&dest_root)
        .map_err(|e| format!("failed to create staged input dir: {e}"))?;

    let mut stack: Vec<(String, PathBuf, usize)> = vec![(vfs_dir.to_string(), dest_root.clone(), 0)];
    let mut file_count = 0usize;
    let mut dir_count = 0usize;

    while let Some((cur_vfs, cur_host, depth)) = stack.pop() {
        if depth > MAX_STAGING_DIR_DEPTH {
            return Err(format!(
                "staged input directory '{vfs_dir}' exceeds max depth ({MAX_STAGING_DIR_DEPTH})"
            ));
        }
        let entries = {
            let mut guard = vfs
                .lock()
                .map_err(|_| "VFS mutex poisoned while staging input dir".to_string())?;
            guard
                .readdir(&cur_vfs)
                .map_err(|e| format!("cannot list VFS input directory '{cur_vfs}': {e}"))?
        };
        let mut used_names = HashSet::with_capacity(entries.len());
        let mut next_suffix = HashMap::new();

        for entry in entries {
            let child_vfs = if cur_vfs == "/" {
                format!("/{}", entry.name)
            } else {
                format!("{cur_vfs}/{}", entry.name)
            };
            let safe_name = allocate_unique_name(
                sanitize_filename(&entry.name, "entry"),
                &mut used_names,
                &mut next_suffix,
            );
            let child_host = cur_host.join(&safe_name);
            match entry.file_type {
                nanocell_vfs::FileType::Dir => {
                    dir_count += 1;
                    if dir_count > MAX_INPUT_DIRS {
                        return Err(format!(
                            "staged input directory '{vfs_dir}' exceeds max directory limit ({MAX_INPUT_DIRS})"
                        ));
                    }
                    std::fs::create_dir_all(&child_host)
                        .map_err(|e| format!("failed to create staged input subdir: {e}"))?;
                    stack.push((child_vfs, child_host, depth + 1));
                }
                nanocell_vfs::FileType::File => {
                    file_count += 1;
                    if file_count > MAX_INPUT_FILES {
                        return Err(format!(
                            "staged input directory '{vfs_dir}' exceeds max file limit ({MAX_INPUT_FILES})"
                        ));
                    }
                    export_single_vfs_file_to_path(
                        vfs,
                        &child_vfs,
                        &child_host,
                        max_file_bytes,
                        max_total_bytes,
                        running_total,
                    )?;
                }
                nanocell_vfs::FileType::Symlink => {
                    return Err(format!(
                        "symlink '{child_vfs}' is not allowed inside staged input directory"
                    ));
                }
            }
        }
    }

    Ok(dest_root)
}

fn read_bounded_file(
    path: &Path,
    size_hint: u64,
    max_bytes: u64,
    label: &str,
) -> Result<Vec<u8>, String> {
    let file = std::fs::File::open(path)
        .map_err(|e| format!("failed opening staged output '{label}': {e}"))?;
    let cap = usize::try_from(size_hint.min(max_bytes)).unwrap_or(0);
    let mut out = Vec::with_capacity(cap);
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut out)
        .map_err(|e| format!("failed reading staged output '{label}': {e}"))?;
    if (out.len() as u64) > max_bytes {
        return Err(format!(
            "staged output '{label}' exceeds max file limit ({max_bytes} bytes)"
        ));
    }
    Ok(out)
}

fn commit_staged_outputs(
    vfs: &SharedVfs,
    outputs: &[(StagedPathRole, String, PathBuf)],
    limits: &StagingLimits,
) -> Result<Vec<String>, String> {
    let mut staged_files: Vec<(String, Vec<u8>)> = Vec::new();
    let mut total_bytes = 0u64;

    for (role, vfs_target, host_path) in outputs {
        match role {
            StagedPathRole::OutputFile => {
                // Use `symlink_metadata` directly so broken symlinks are caught and rejected.
                let meta = match std::fs::symlink_metadata(host_path) {
                    Ok(m) => m,
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                    Err(e) => {
                        return Err(format!(
                            "cannot inspect staged output for '{vfs_target}': {e}"
                        ));
                    }
                };
                if !meta.file_type().is_file() {
                    return Err(format!(
                        "staged output for '{vfs_target}' must be a regular file (symlinks/dirs prohibited)"
                    ));
                }
                if meta.len() > limits.max_output_file_bytes {
                    return Err(format!(
                        "staged output '{vfs_target}' ({} bytes) exceeds max file limit ({} bytes)",
                        meta.len(),
                        limits.max_output_file_bytes
                    ));
                }
                if staged_files.len() >= limits.max_output_files {
                    return Err(format!(
                        "staged output file count exceeds limit ({})",
                        limits.max_output_files
                    ));
                }
                let data = read_bounded_file(
                    host_path,
                    meta.len(),
                    limits.max_output_file_bytes,
                    vfs_target,
                )?;
                total_bytes = total_bytes.saturating_add(data.len() as u64);
                if total_bytes > limits.max_total_output_bytes {
                    return Err(format!(
                        "total staged output size exceeds limit ({} bytes)",
                        limits.max_total_output_bytes
                    ));
                }
                staged_files.push((vfs_target.clone(), data));
            }
            StagedPathRole::OutputDir => {
                collect_staged_dir_files(
                    host_path,
                    host_path,
                    vfs_target,
                    limits,
                    0,
                    &mut total_bytes,
                    &mut staged_files,
                )?;
            }
            StagedPathRole::InputFile
            | StagedPathRole::InputDir
            | StagedPathRole::InputFileArray => {}
        }
    }

    if staged_files.is_empty() {
        return Ok(Vec::new());
    }

    // Atomic commit via VFS transaction (preserves open inodes/FDs unlike snapshot rollback).
    let mut guard = vfs
        .lock()
        .map_err(|_| "VFS mutex poisoned while committing staged outputs".to_string())?;
    guard
        .begin_tx()
        .map_err(|e| format!("failed to begin VFS transaction for staged outputs: {e}"))?;

    let mut committed = Vec::with_capacity(staged_files.len());
    for (target_path, data) in &staged_files {
        if let Err(e) = guard.write_file(
            target_path,
            data,
            WriteFileOptions {
                recursive: true,
                mode: None,
            },
        ) {
            let _ = guard.rollback_tx();
            return Err(format!(
                "failed to commit staged output '{target_path}' to VFS: {e}"
            ));
        }
        committed.push(target_path.clone());
    }
    if let Err(e) = guard.commit_tx() {
        let _ = guard.rollback_tx();
        return Err(format!("failed to commit staged outputs transaction: {e}"));
    }
    Ok(committed)
}

fn collect_staged_dir_files(
    root: &Path,
    dir: &Path,
    vfs_dir: &str,
    limits: &StagingLimits,
    depth: usize,
    total_bytes: &mut u64,
    out: &mut Vec<(String, Vec<u8>)>,
) -> Result<(), String> {
    if depth > MAX_STAGING_DIR_DEPTH {
        return Err(format!(
            "staged output directory exceeds max depth ({MAX_STAGING_DIR_DEPTH})"
        ));
    }
    let entries = std::fs::read_dir(dir)
        .map_err(|e| format!("failed reading staged output directory: {e}"))?;
    let mut paths = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|e| format!("failed reading staged output entry: {e}"))?;
        paths.push(entry.path());
    }
    paths.sort();

    for path in paths {
        let meta = std::fs::symlink_metadata(&path)
            .map_err(|e| format!("cannot stat staged output file: {e}"))?;
        if meta.file_type().is_symlink() {
            return Err("symlinks in staged output directory are prohibited".to_string());
        }
        if meta.file_type().is_dir() {
            collect_staged_dir_files(root, &path, vfs_dir, limits, depth + 1, total_bytes, out)?;
        } else if meta.file_type().is_file() {
            if out.len() >= limits.max_output_files {
                return Err(format!(
                    "staged output file count exceeds limit ({})",
                    limits.max_output_files
                ));
            }
            if meta.len() > limits.max_output_file_bytes {
                return Err(format!(
                    "staged output file exceeds max size limit ({} bytes)",
                    limits.max_output_file_bytes
                ));
            }
            let rel = path
                .strip_prefix(root)
                .map_err(|_| "staged file escaped output root".to_string())?;
            let mut rel_posix = String::new();
            for comp in rel.components() {
                if !rel_posix.is_empty() {
                    rel_posix.push('/');
                }
                rel_posix.push_str(&comp.as_os_str().to_string_lossy());
            }
            let vfs_target = if vfs_dir == "/" {
                format!("/{rel_posix}")
            } else {
                format!("{}/{rel_posix}", vfs_dir.trim_end_matches('/'))
            };
            let normalized = normalize_path(&vfs_target)
                .map_err(|e| format!("invalid staged output target path '{vfs_target}': {e}"))?;
            let bytes =
                read_bounded_file(&path, meta.len(), limits.max_output_file_bytes, &rel_posix)?;
            *total_bytes = total_bytes.saturating_add(bytes.len() as u64);
            if *total_bytes > limits.max_total_output_bytes {
                return Err(format!(
                    "total staged output size exceeds limit ({} bytes)",
                    limits.max_total_output_bytes
                ));
            }
            out.push((normalized, bytes));
        }
    }
    Ok(())
}

fn get_json_path<'a>(root: &'a Value, dot_path: &str) -> Option<&'a Value> {
    let mut cur = root;
    for seg in dot_path.split('.') {
        cur = cur.get(seg)?;
    }
    Some(cur)
}

fn set_json_path(root: &mut Value, dot_path: &str, new_val: Value) -> bool {
    if dot_path.is_empty() {
        return false;
    }
    let (parent_path, leaf) = match dot_path.rsplit_once('.') {
        Some((p, l)) => (Some(p), l),
        None => (None, dot_path),
    };
    let mut cur = root;
    if let Some(p) = parent_path {
        for seg in p.split('.') {
            let Some(next) = cur.get_mut(seg) else {
                return false;
            };
            cur = next;
        }
    }
    if let Some(obj) = cur.as_object_mut() {
        if let Some(slot) = obj.get_mut(leaf) {
            *slot = new_val;
        } else {
            obj.insert(leaf.to_string(), new_val);
        }
        true
    } else {
        false
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use nanocell_vfs::{FsAccessLevel, FsPolicyRule, PolicyVfs, PolicyVfsOptions, SqliteVfs, Vfs};

    use super::*;

    fn make_policy_vfs() -> SharedVfs {
        let mut inner = SqliteVfs::in_memory().unwrap();
        inner
            .mkdir(
                "/work",
                nanocell_vfs::MkdirOptions {
                    recursive: true,
                    mode: None,
                },
            )
            .unwrap();
        inner
            .mkdir(
                "/ro",
                nanocell_vfs::MkdirOptions {
                    recursive: true,
                    mode: None,
                },
            )
            .unwrap();
        inner
            .write_file("/work/in.txt", b"hello-stage", WriteFileOptions::default())
            .unwrap();
        inner
            .write_file("/ro/secret.txt", b"readonly", WriteFileOptions::default())
            .unwrap();
        let policy = PolicyVfs::new(
            inner,
            PolicyVfsOptions {
                rules: vec![FsPolicyRule {
                    prefix: "/ro".to_string(),
                    access: FsAccessLevel::Ro,
                }],
                default_access: FsAccessLevel::Rw,
                on_audit: None,
            },
        )
        .unwrap();
        nanocell_engine::new_shared_vfs(Box::new(policy))
    }

    #[tokio::test]
    async fn staged_tool_exports_executes_commits_and_cleans_tempdir() {
        let vfs = make_policy_vfs();
        let registry = StagedToolRegistry::new(None);
        registry.upsert_specs(vec![StagedToolSpec {
            name: "upper_file".to_string(),
            namespace: None,
            description: "Uppercase file via external tool".to_string(),
            parameters_schema: serde_json::json!({ "type": "object" }),
            path_fields: vec![
                StagedPathField {
                    field: "input".to_string(),
                    role: StagedPathRole::InputFile,
                    required: true,
                },
                StagedPathField {
                    field: "output".to_string(),
                    role: StagedPathRole::OutputFile,
                    required: true,
                },
            ],
            limits: StagingLimits::default(),
        }]);

        let observed_dir: Arc<Mutex<Option<PathBuf>>> = Arc::new(Mutex::new(None));
        let observed_clone = Arc::clone(&observed_dir);
        registry.set_handler(Some(Arc::new(move |inv: StagedInvocation| {
            let obs = Arc::clone(&observed_clone);
            Box::pin(async move {
                *obs.lock().unwrap() = Some(inv.staging_dir.clone());
                let in_p = inv.staged_args["input"].as_str().unwrap().to_string();
                let out_p = inv.staged_args["output"].as_str().unwrap().to_string();
                let data = std::fs::read_to_string(&in_p).unwrap();
                std::fs::write(&out_p, data.to_ascii_uppercase()).unwrap();
                PtcToolResponse::ok_json(serde_json::json!({ "bytes": data.len() }))
            })
        })));

        let resp = registry
            .try_execute(
                &vfs,
                "upper_file",
                serde_json::json!({ "input": "/work/in.txt", "output": "/work/out.txt" }),
                "/work",
            )
            .await
            .unwrap();
        assert!(resp.ok, "unexpected error: {:?}", resp.error);

        // Output committed into VFS
        let committed = vfs.lock().unwrap().read_text_file("/work/out.txt").unwrap();
        assert_eq!(committed, "HELLO-STAGE");

        // Staging directory was cleaned up on drop
        let stage_dir = observed_dir.lock().unwrap().clone().unwrap();
        assert!(!stage_dir.exists());

        // Attempting to commit into read-only path is rejected by PolicyVfs
        let ro_resp = registry
            .try_execute(
                &vfs,
                "upper_file",
                serde_json::json!({ "input": "/work/in.txt", "output": "/ro/bad.txt" }),
                "/work",
            )
            .await
            .unwrap();
        assert!(!ro_resp.ok);
    }

    #[tokio::test]
    async fn staged_tool_rejects_host_drive_paths() {
        let vfs = make_policy_vfs();
        let registry = StagedToolRegistry::new(None);
        registry.upsert_specs(vec![StagedToolSpec {
            name: "probe".to_string(),
            namespace: None,
            description: "probe".to_string(),
            parameters_schema: serde_json::json!({ "type": "object" }),
            path_fields: vec![StagedPathField {
                field: "input".to_string(),
                role: StagedPathRole::InputFile,
                required: true,
            }],
            limits: StagingLimits::default(),
        }]);
        registry.set_handler(Some(Arc::new(|_| {
            Box::pin(async { PtcToolResponse::ok_text("ok") })
        })));

        let resp = registry
            .try_execute(
                &vfs,
                "probe",
                serde_json::json!({ "input": "C:\\Windows\\System32\\drivers\\etc\\hosts" }),
                "/work",
            )
            .await
            .unwrap();
        assert!(!resp.ok);
        assert!(resp.error.unwrap_or_default().contains("not permitted"));
    }

    #[tokio::test]
    async fn staged_dir_disambiguates_names_preserves_extensions_and_respects_cancel() {
        let vfs = make_policy_vfs();
        {
            let mut g = vfs.lock().unwrap();
            g.mkdir(
                "/work/indir",
                nanocell_vfs::MkdirOptions {
                    recursive: true,
                    mode: None,
                },
            )
            .unwrap();
            // Two non-ASCII names that collide under ASCII sanitization + Windows reserved name
            g.write_file("/work/indir/报告.txt", b"one", WriteFileOptions::default())
                .unwrap();
            g.write_file("/work/indir/照片.txt", b"two", WriteFileOptions::default())
                .unwrap();
            g.write_file("/work/indir/CON.txt", b"win", WriteFileOptions::default())
                .unwrap();
            let long_name = format!("/work/indir/{}.pdf", "x".repeat(80));
            g.write_file(&long_name, b"pdf-bytes", WriteFileOptions::default())
                .unwrap();
        }

        let registry = StagedToolRegistry::new(None);
        registry.upsert_specs(vec![StagedToolSpec {
            name: "dir_tool".to_string(),
            namespace: None,
            description: "Process input dir into output dir".to_string(),
            parameters_schema: serde_json::json!({ "type": "object" }),
            path_fields: vec![
                StagedPathField {
                    field: "inDir".to_string(),
                    role: StagedPathRole::InputDir,
                    required: true,
                },
                StagedPathField {
                    field: "outDir".to_string(),
                    role: StagedPathRole::OutputDir,
                    required: true,
                },
            ],
            limits: StagingLimits::default(),
        }]);
        registry.set_handler(Some(Arc::new(|inv: StagedInvocation| {
            Box::pin(async move {
                let in_dir = PathBuf::from(inv.staged_args["inDir"].as_str().unwrap());
                let out_dir = PathBuf::from(inv.staged_args["outDir"].as_str().unwrap());
                let names: Vec<String> = std::fs::read_dir(&in_dir)
                    .unwrap()
                    .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
                    .collect();
                assert_eq!(names.len(), 4, "no colliding files should overwrite each other");
                assert!(
                    names.iter().any(|n| n.ends_with(".pdf")),
                    "extension must be preserved on long filenames: {names:?}"
                );
                assert!(
                    !names.iter().any(|n| n.eq_ignore_ascii_case("CON.txt")),
                    "Windows reserved device name must be prefixed: {names:?}"
                );
                std::fs::write(out_dir.join("result.txt"), b"done").unwrap();
                PtcToolResponse::ok_json(serde_json::json!({ "count": names.len() }))
            })
        })));

        let ok = registry
            .try_execute(
                &vfs,
                "dir_tool",
                serde_json::json!({ "inDir": "/work/indir", "outDir": "/work/outdir" }),
                "/work",
            )
            .await
            .unwrap();
        assert!(ok.ok, "unexpected error: {:?}", ok.error);
        assert_eq!(
            vfs.lock().unwrap().read_text_file("/work/outdir/result.txt").unwrap(),
            "done"
        );

        // Cancelled execution must NOT commit staged outputs back to VFS
        let cancel = CancelToken::new();
        cancel.cancel();
        let cancelled = registry
            .try_execute_with_cancel(
                &vfs,
                "dir_tool",
                serde_json::json!({ "inDir": "/work/indir", "outDir": "/work/cancelled_out" }),
                "/work",
                Some(cancel),
            )
            .await
            .unwrap();
        assert!(!cancelled.ok);
        assert!(!vfs.lock().unwrap().exists("/work/cancelled_out/result.txt"));

        // Per-tool timeout must flip `invocation.cancel_token` immediately for the running handler
        let observed_cancel = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let obs_c = Arc::clone(&observed_cancel);
        let timeout_reg = StagedToolRegistry::new(None);
        timeout_reg.upsert_specs(vec![StagedToolSpec {
            name: "slow_staged".to_string(),
            namespace: None,
            description: "Slow tool".to_string(),
            parameters_schema: serde_json::json!({ "type": "object" }),
            path_fields: Vec::new(),
            limits: StagingLimits {
                timeout_ms: 30,
                ..StagingLimits::default()
            },
        }]);
        timeout_reg.set_handler(Some(Arc::new(move |inv: StagedInvocation| {
            let obs = Arc::clone(&obs_c);
            Box::pin(async move {
                for _ in 0..40 {
                    if inv.cancel_token.is_cancelled() {
                        obs.store(true, std::sync::atomic::Ordering::SeqCst);
                        return PtcToolResponse::err("cancelled");
                    }
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
                PtcToolResponse::ok_json(serde_json::json!({}))
            })
        })));
        let timed = timeout_reg
            .try_execute(&vfs, "slow_staged", serde_json::json!({}), "/work")
            .await
            .unwrap();
        assert!(!timed.ok);
        assert!(timed.error.unwrap_or_default().contains("timed out"));
        for _ in 0..30 {
            if observed_cancel.load(std::sync::atomic::Ordering::SeqCst) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(
            observed_cancel.load(std::sync::atomic::Ordering::SeqCst),
            "staged tool timeout must propagate cancellation to running handler"
        );

        // Overlong VFS path must be rejected instead of falling back to `/`
        let overlong = format!("/{}", "a".repeat(300));
        let rejected = registry
            .try_execute(
                &vfs,
                "dir_tool",
                serde_json::json!({ "inDir": overlong, "outDir": "/work/bad_out" }),
                "/work",
            )
            .await
            .unwrap();
        assert!(!rejected.ok);
    }

    #[test]
    fn clean_stale_staging_dirs_only_removes_prefixed_subdirs() {
        let root = tempfile::tempdir().unwrap();
        let stale = root.path().join("nanocell-stage-old123");
        let keep_dir = root.path().join("user-data");
        let keep_file = root.path().join("nanocell-stage-file.txt");
        std::fs::create_dir_all(&stale).unwrap();
        std::fs::write(stale.join("leftover.bin"), b"junk").unwrap();
        std::fs::create_dir_all(&keep_dir).unwrap();
        std::fs::write(keep_dir.join("keep.txt"), b"ok").unwrap();
        std::fs::write(&keep_file, b"not-a-dir").unwrap();

        clean_stale_staging_dirs(root.path());

        assert!(!stale.exists(), "stale nanocell-stage-* subdir must be removed");
        assert!(keep_dir.join("keep.txt").exists(), "unrelated dir must be untouched");
        assert!(keep_file.exists(), "regular file must be untouched");
    }

    #[tokio::test]
    async fn staged_tool_deduplicates_repeated_input_paths_across_fields_and_arrays() {
        let vfs: SharedVfs = nanocell_engine::new_shared_vfs(Box::new(nanocell_vfs::MemoryVfs::new()));
        {
            let mut g = vfs.lock().unwrap();
            g.write_file(
                "/work/shared.bin",
                &[b'A'; 600],
                WriteFileOptions {
                    recursive: true,
                    mode: None,
                },
            )
            .unwrap();
        }
        let registry = StagedToolRegistry::new(None);
        registry.upsert_specs(vec![StagedToolSpec {
            name: "dup_inputs".to_string(),
            namespace: Some("media".to_string()),
            description: "Test input dedup".to_string(),
            parameters_schema: serde_json::json!({ "type": "object" }),
            path_fields: vec![
                StagedPathField {
                    field: "primary".to_string(),
                    role: StagedPathRole::InputFile,
                    required: true,
                },
                StagedPathField {
                    field: "list".to_string(),
                    role: StagedPathRole::InputFileArray,
                    required: true,
                },
            ],
            // Total input limit is 1000 bytes; exporting the 600-byte file twice would exceed it!
            limits: StagingLimits {
                max_input_file_bytes: 1000,
                max_total_input_bytes: 1000,
                ..StagingLimits::default()
            },
        }]);
        registry.set_handler(Some(Arc::new(|inv| {
            Box::pin(async move {
                let p = inv.staged_args["primary"].as_str().unwrap().to_string();
                let arr: Vec<String> = inv.staged_args["list"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|v| v.as_str().unwrap().to_string())
                    .collect();
                PtcToolResponse::ok_json(serde_json::json!({
                    "primary": p,
                    "list": arr,
                    "mapping_count": inv.input_mappings.len(),
                }))
            })
        })));

        let resp = registry
            .try_execute(
                &vfs,
                "dup_inputs",
                serde_json::json!({
                    "primary": "/work/shared.bin",
                    "list": ["/work/shared.bin", "shared.bin"],
                }),
                "/work",
            )
            .await
            .unwrap();
        assert!(resp.ok, "duplicate VFS paths must not double-count quota: {:?}", resp.error);
        let PtcPayload::Json(val) = resp.payload else {
            panic!("expected JSON payload");
        };
        let p = val["primary"].as_str().unwrap();
        let arr = val["list"].as_array().unwrap();
        assert_eq!(arr[0].as_str().unwrap(), p);
        assert_eq!(arr[1].as_str().unwrap(), p);
        assert_eq!(val["mapping_count"], 1);
    }
}
