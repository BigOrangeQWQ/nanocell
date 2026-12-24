use std::borrow::Cow;
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Instant;

use monty_types::{
    ExcType, MontyException, MontyObject, ObjectRef, PrintWriterCallback,
    scan::{EntryInfo, Listing, ScanSource},
    unstable::{self as monty_unstable, MontyNode},
};
use nanocell_vfs::{FileType, VfsError, VfsErrorCode};

use crate::in_process::{InProcessVfsOps, ScriptOutputCapture};
use crate::ptc::{
    PtcPayload, PtcRenderedCatalog, PtcToolResponse, PtcToolSpec, is_valid_python_identifier,
    sanitize_identifier_alias,
};

use super::{
    MAX_JSON_CONVERT_DEPTH, MAX_JSON_CONVERT_NODES, PTC_INVOKE_PREFIX, PTC_MODULE_UUID,
    ptc_namespace_uuid,
};

pub(super) fn push_capture(cap: &Arc<Mutex<ScriptOutputCapture>>, bytes: &[u8]) {
    if let Ok(mut guard) = cap.lock() {
        guard.push(bytes);
    }
}

pub(super) struct CapturePrintWriter {
    pub(super) stdout: Arc<Mutex<ScriptOutputCapture>>,
    pub(super) stderr: Arc<Mutex<ScriptOutputCapture>>,
    pub(super) abort_flag: Arc<AtomicBool>,
    pub(super) aborted_hit: Arc<AtomicBool>,
    pub(super) timed_out_hit: Arc<AtomicBool>,
    pub(super) deadline: Option<Instant>,
}

impl CapturePrintWriter {
    fn check_interrupt(&self) -> Result<(), MontyException> {
        if self.abort_flag.load(Ordering::Relaxed) {
            self.aborted_hit.store(true, Ordering::Relaxed);
            return Err(MontyException::new(
                ExcType::KeyboardInterrupt,
                Some("execution aborted".to_string()),
            ));
        }
        if let Some(dl) = self.deadline
            && Instant::now() >= dl
        {
            self.timed_out_hit.store(true, Ordering::Relaxed);
            return Err(MontyException::new(
                ExcType::TimeoutError,
                Some("time limit exceeded".to_string()),
            ));
        }
        Ok(())
    }
}

impl PrintWriterCallback for CapturePrintWriter {
    fn stdout_write(&mut self, output: Cow<'_, str>) -> Result<(), MontyException> {
        self.check_interrupt()?;
        push_capture(&self.stdout, output.as_bytes());
        Ok(())
    }

    fn stdout_push(&mut self, end: char) -> Result<(), MontyException> {
        self.check_interrupt()?;
        let mut buf = [0u8; 4];
        let s = end.encode_utf8(&mut buf);
        push_capture(&self.stdout, s.as_bytes());
        Ok(())
    }

    fn stderr_write(&mut self, output: Cow<'_, str>) -> Result<(), MontyException> {
        self.check_interrupt()?;
        push_capture(&self.stderr, output.as_bytes());
        Ok(())
    }

    fn stderr_push(&mut self, end: char) -> Result<(), MontyException> {
        self.check_interrupt()?;
        let mut buf = [0u8; 4];
        let s = end.encode_utf8(&mut buf);
        push_capture(&self.stderr, s.as_bytes());
        Ok(())
    }

    fn poll_flush(&mut self) -> Result<(), MontyException> {
        self.check_interrupt()
    }
}

pub(super) fn vfs_err_to_monty_exc(err: &VfsError, path: &str) -> MontyException {
    let exc_type = match err.code {
        VfsErrorCode::Enoent => ExcType::FileNotFoundError,
        VfsErrorCode::Eacces | VfsErrorCode::Erofs => ExcType::PermissionError,
        VfsErrorCode::Eexist => ExcType::FileExistsError,
        VfsErrorCode::Eisdir => ExcType::IsADirectoryError,
        VfsErrorCode::Enotdir => ExcType::NotADirectoryError,
        _ => ExcType::OSError,
    };
    MontyException::new(
        exc_type,
        Some(format!("[Errno {}] {}: '{path}'", err.code.as_str(), err.message)),
    )
}

pub(super) struct VfsScanSource<'a> {
    pub(super) vfs: &'a dyn InProcessVfsOps,
    pub(super) root: String,
    pub(super) visits: usize,
    pub(super) budget_bytes: usize,
    pub(super) deadline: Option<Instant>,
    pub(super) abort_flag: &'a AtomicBool,
    pub(super) aborted_hit: &'a AtomicBool,
    pub(super) timed_out_hit: &'a AtomicBool,
}

impl<'a> VfsScanSource<'a> {
    /// Resolve `rel` strictly beneath `self.root`, returning `None` if `..` would escape `self.root`.
    pub(super) fn full_path(&self, rel: &str) -> Option<String> {
        if rel.is_empty() {
            return Some(self.root.clone());
        }
        let mut parts: Vec<&str> = Vec::new();
        for seg in rel.split('/') {
            match seg {
                "" | "." => continue,
                ".." => {
                    parts.pop()?;
                }
                other => parts.push(other),
            }
        }
        if parts.is_empty() {
            return Some(self.root.clone());
        }
        let joined = parts.join("/");
        if self.root == "/" {
            Some(format!("/{joined}"))
        } else {
            Some(format!("{}/{joined}", self.root))
        }
    }

    fn entry_info_for(&self, full: &str) -> Result<Option<EntryInfo>, MontyException> {
        let lmeta = match self.vfs.lstat(full) {
            Ok(m) => m,
            Err(e) if e.code == VfsErrorCode::Enoent => return Ok(None),
            Err(e) if e.code == VfsErrorCode::Eacces => return Err(vfs_err_to_monty_exc(&e, full)),
            Err(_) => return Ok(None),
        };
        let is_symlink = lmeta.file_type == FileType::Symlink;
        let target_meta = if is_symlink {
            self.vfs.stat(full).ok()
        } else {
            Some(lmeta)
        };
        let (is_dir, is_file) = match target_meta {
            Some(m) => (m.file_type == FileType::Dir, m.file_type == FileType::File),
            None => (false, false),
        };
        Ok(Some(EntryInfo {
            is_dir,
            is_file,
            is_symlink,
        }))
    }
}

impl<'a> ScanSource for VfsScanSource<'a> {
    type Error = MontyException;

    fn list(&mut self, dir: &str) -> Result<Option<Listing>, Self::Error> {
        let Some(full) = self.full_path(dir) else {
            return Ok(None);
        };
        let entries = match self.vfs.readdir(&full) {
            Ok(list) => list,
            Err(e) if e.code == VfsErrorCode::Eacces => return Err(vfs_err_to_monty_exc(&e, &full)),
            Err(_) => return Ok(None),
        };
        let mut items = Vec::with_capacity(entries.len());
        for entry in entries {
            // `readdir` already provides `FileType` and filters denied entries; avoid redundant
            // per-entry `lstat` path walks except for symlinks whose target type must be resolved.
            match entry.file_type {
                FileType::File => items.push((
                    entry.name,
                    EntryInfo {
                        is_dir: false,
                        is_file: true,
                        is_symlink: false,
                    },
                )),
                FileType::Dir => items.push((
                    entry.name,
                    EntryInfo {
                        is_dir: true,
                        is_file: false,
                        is_symlink: false,
                    },
                )),
                FileType::Symlink => {
                    let child_full = if full == "/" {
                        format!("/{}", entry.name)
                    } else {
                        format!("{full}/{}", entry.name)
                    };
                    if let Some(info) = self.entry_info_for(&child_full)? {
                        items.push((entry.name, info));
                    }
                }
            }
        }
        items.sort_by(|a, b| a.0.cmp(&b.0));
        Ok(Some(Arc::from(items)))
    }

    fn lookup(&mut self, path: &str) -> Result<Option<EntryInfo>, Self::Error> {
        let Some(full) = self.full_path(path) else {
            return Ok(None);
        };
        self.entry_info_for(&full)
    }

    fn visit(&mut self) -> Result<(), Self::Error> {
        if self.abort_flag.load(Ordering::Relaxed) {
            self.aborted_hit.store(true, Ordering::Relaxed);
            return Err(MontyException::new(
                ExcType::KeyboardInterrupt,
                Some("execution aborted".to_string()),
            ));
        }
        if let Some(dl) = self.deadline
            && Instant::now() >= dl
        {
            self.timed_out_hit.store(true, Ordering::Relaxed);
            return Err(MontyException::new(
                ExcType::TimeoutError,
                Some("time limit exceeded".to_string()),
            ));
        }
        self.visits += 1;
        if self.visits > 200_000 {
            return Err(MontyException::new(
                ExcType::RuntimeError,
                Some("directory scan exceeded visit limit".to_string()),
            ));
        }
        Ok(())
    }

    fn charge(&mut self, bytes: usize) -> Result<(), Self::Error> {
        self.budget_bytes = self.budget_bytes.saturating_add(bytes);
        if self.budget_bytes > 32 * 1024 * 1024 {
            return Err(MontyException::new(
                ExcType::MemoryError,
                Some("directory scan exceeded memory budget".to_string()),
            ));
        }
        Ok(())
    }
}

pub(super) fn json_to_monty_object(val: &serde_json::Value) -> MontyObject {
    match val {
        serde_json::Value::Null => MontyObject::none(),
        serde_json::Value::Bool(b) => MontyObject::bool(*b),
        serde_json::Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                MontyObject::int(i)
            } else if let Some(f) = n.as_f64() {
                MontyObject::float(f)
            } else {
                MontyObject::none()
            }
        }
        serde_json::Value::String(s) => MontyObject::string(s.clone()),
        serde_json::Value::Array(arr) => MontyObject::list(arr.iter().map(json_to_monty_object)),
        serde_json::Value::Object(map) => MontyObject::dict(
            map.iter()
                .map(|(k, v)| (MontyObject::string(k.clone()), json_to_monty_object(v))),
        ),
    }
}

pub(super) fn monty_ref_to_json(obj: ObjectRef<'_>) -> Result<Option<serde_json::Value>, String> {
    let mut remaining = MAX_JSON_CONVERT_NODES;
    monty_ref_to_json_inner(obj, 0, &mut remaining)
}

fn monty_ref_to_json_inner(
    obj: ObjectRef<'_>,
    depth: usize,
    remaining: &mut usize,
) -> Result<Option<serde_json::Value>, String> {
    if depth > MAX_JSON_CONVERT_DEPTH {
        return Err(format!(
            "Python value exceeded max JSON nesting depth ({MAX_JSON_CONVERT_DEPTH})"
        ));
    }
    if *remaining == 0 {
        return Err(format!(
            "Python value exceeded max JSON conversion node limit ({MAX_JSON_CONVERT_NODES})"
        ));
    }
    *remaining -= 1;

    match obj.type_name() {
        "NoneType" => Ok(None),
        "bool" => Ok(obj.as_bool().map(serde_json::Value::Bool)),
        "int" => {
            if let Some(i) = obj.as_int() {
                Ok(Some(serde_json::Value::Number(i.into())))
            } else {
                Ok(Some(serde_json::Value::String(obj.py_repr())))
            }
        }
        "float" => Ok(obj
            .as_float()
            .and_then(serde_json::Number::from_f64)
            .map(serde_json::Value::Number)),
        "str" => Ok(obj.as_str().map(|s| serde_json::Value::String(s.to_string()))),
        "bytes" => {
            if let MontyNode::Bytes(b) = monty_unstable::node(obj) {
                if b.len() > *remaining {
                    return Err(format!(
                        "Python bytes value ({} bytes) exceeded JSON conversion node limit",
                        b.len()
                    ));
                }
                *remaining -= b.len();
                Ok(Some(serde_json::Value::Array(
                    b.iter().map(|&x| serde_json::Value::Number(x.into())).collect(),
                )))
            } else {
                Ok(Some(serde_json::Value::String(obj.py_repr())))
            }
        }
        "list" | "tuple" | "set" | "frozenset" => {
            let items = obj.items().unwrap_or_default();
            let mut out = Vec::with_capacity(items.len().min(*remaining));
            for x in items {
                out.push(
                    monty_ref_to_json_inner(x, depth + 1, remaining)?
                        .unwrap_or(serde_json::Value::Null),
                );
            }
            Ok(Some(serde_json::Value::Array(out)))
        }
        "dict" => {
            let pairs = obj.pairs().unwrap_or_default();
            let mut map = serde_json::Map::new();
            for (k, v) in pairs {
                let key = k
                    .as_str()
                    .map(str::to_string)
                    .unwrap_or_else(|| k.py_repr());
                map.insert(
                    key,
                    monty_ref_to_json_inner(v, depth + 1, remaining)?
                        .unwrap_or(serde_json::Value::Null),
                );
            }
            Ok(Some(serde_json::Value::Object(map)))
        }
        _ => {
            if let Some(s) = obj.as_str() {
                Ok(Some(serde_json::Value::String(s.to_string())))
            } else {
                Ok(Some(serde_json::Value::String(obj.py_repr())))
            }
        }
    }
}

pub(super) fn monty_arg_to_string(obj: ObjectRef<'_>) -> String {
    obj.as_str()
        .map(str::to_string)
        .unwrap_or_else(|| obj.py_repr())
}

pub(super) fn monty_arg_to_opt_bytes(obj: ObjectRef<'_>) -> Option<Vec<u8>> {
    if obj.type_name() == "NoneType" {
        return None;
    }
    if let MontyNode::Bytes(b) = monty_unstable::node(obj) {
        return Some(b.clone());
    }
    if let Some(s) = obj.as_str() {
        return Some(s.as_bytes().to_vec());
    }
    Some(obj.py_repr().into_bytes())
}

pub(super) fn find_kwarg<'a>(
    kwargs: impl IntoIterator<Item = (ObjectRef<'a>, ObjectRef<'a>)>,
    names: &[&str],
) -> Option<ObjectRef<'a>> {
    for (k, v) in kwargs {
        if let Some(ks) = k.as_str()
            && names.contains(&ks)
        {
            return Some(v);
        }
    }
    None
}

pub(super) fn build_ptc_namespace_submodule(
    ns: &str,
    specs: &[PtcToolSpec],
    catalog: &PtcRenderedCatalog,
) -> MontyObject {
    let indices = catalog.ns_tool_indices(ns);
    let mut ns_attrs: Vec<(MontyObject, MontyObject)> = Vec::with_capacity(indices.len() + 1);
    if let Some(ns_doc) = catalog.py_by_namespace.get(ns) {
        ns_attrs.push((
            MontyObject::string("__doc__"),
            MontyObject::string(ns_doc.clone()),
        ));
    }
    for &idx in indices {
        let spec = &specs[idx];
        if !is_valid_python_identifier(&spec.name) {
            continue;
        }
        let cat_key = spec.catalog_key();
        let cb_name = format!("{PTC_INVOKE_PREFIX}{cat_key}");
        let doc = catalog.py_tool_doc.get(&cat_key).cloned();
        ns_attrs.push((
            MontyObject::string(spec.name.clone()),
            MontyObject::function(cb_name, doc),
        ));
    }
    let mod_name = format!("ptc.{}", sanitize_identifier_alias(ns));
    MontyObject::module(mod_name, ptc_namespace_uuid(ns), ns_attrs)
}

pub(super) fn build_ptc_module(
    specs: &[PtcToolSpec],
    catalog: &PtcRenderedCatalog,
    flat_aliases: &BTreeMap<String, String>,
) -> MontyObject {
    let mut attrs: Vec<(MontyObject, MontyObject)> = vec![
        (
            MontyObject::string("__doc__"),
            MontyObject::string(
                "Nanocell Programmatic Tool Calling (PTC) module.\n\nUse `ptc.all()` for a lightweight directory + hot/preset signatures, `ptc.search(query)` for BM25 tool lookup, and `ptc.list(ns)` for full `.pyi` signatures in a namespace.",
            ),
        ),
        (
            MontyObject::string("all"),
            MontyObject::function(
                "ptc_all",
                Some("Return lightweight progressive-disclosure .pyi directory plus preset/hot tool signatures.".to_string()),
            ),
        ),
        (
            MontyObject::string("list"),
            MontyObject::function(
                "ptc_list",
                Some("Return concrete .pyi declarations & docstrings for all tools in `ns`.".to_string()),
            ),
        ),
        (
            MontyObject::string("search"),
            MontyObject::function(
                "ptc_search",
                Some("Search PTC tools via BM25 (`ptc.search(query, limit=8, namespace=None)`).".to_string()),
            ),
        ),
        (
            MontyObject::string("call"),
            MontyObject::function(
                "ptc_call",
                Some("Invoke any PTC tool by qualified name `(tool, args=None, binary_input=None)`.".to_string()),
            ),
        ),
    ];

    const RESERVED_MOD_ATTRS: &[&str] = &["__doc__", "all", "list", "search", "call"];

    for ns in &catalog.namespaces {
        let submod = build_ptc_namespace_submodule(ns, specs, catalog);
        if !RESERVED_MOD_ATTRS.contains(&ns.as_str()) {
            attrs.push((MontyObject::string(ns.clone()), submod.clone()));
        }
        let alias = sanitize_identifier_alias(ns);
        if alias != *ns
            && !RESERVED_MOD_ATTRS.contains(&alias.as_str())
            && !catalog.has_namespace(&alias)
        {
            attrs.push((MontyObject::string(alias), submod));
        }
    }

    for (flat_name, cat_key) in flat_aliases {
        if RESERVED_MOD_ATTRS.contains(&flat_name.as_str()) || catalog.has_namespace(flat_name) {
            continue;
        }
        let cb_name = format!("{PTC_INVOKE_PREFIX}{cat_key}");
        let doc = catalog.py_tool_doc.get(cat_key).cloned();
        attrs.push((
            MontyObject::string(flat_name.clone()),
            MontyObject::function(cb_name, doc),
        ));
    }

    MontyObject::module("ptc", PTC_MODULE_UUID, attrs)
}

pub(super) fn ptc_response_to_monty(resp: &PtcToolResponse) -> MontyObject {
    let mut pairs: Vec<(MontyObject, MontyObject)> = vec![(
        MontyObject::string("ok".to_string()),
        MontyObject::bool(resp.ok),
    )];
    if let Some(err) = &resp.error {
        pairs.push((
            MontyObject::string("error".to_string()),
            MontyObject::string(err.clone()),
        ));
    }
    match &resp.payload {
        PtcPayload::Json(v) => {
            pairs.push((
                MontyObject::string("data".to_string()),
                json_to_monty_object(v),
            ));
        }
        PtcPayload::Text(s) => {
            pairs.push((
                MontyObject::string("data".to_string()),
                MontyObject::string(s.clone()),
            ));
        }
        PtcPayload::Binary { media_type, data } => {
            pairs.push((
                MontyObject::string("media_type".to_string()),
                MontyObject::string(media_type.clone()),
            ));
            pairs.push((
                MontyObject::string("binary".to_string()),
                MontyObject::bytes(data.clone()),
            ));
        }
    }
    MontyObject::dict(pairs)
}
