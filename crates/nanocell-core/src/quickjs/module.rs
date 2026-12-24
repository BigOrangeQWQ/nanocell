//! VFS-backed JS/TS module resolution, TypeScript stripping, and ESM/CJS analysis for QuickJS.

use std::collections::{BTreeMap, HashSet};

use nanocell_vfs::{FileType, VfsError, VfsErrorCode, dirname, join_path, normalize_path};
use oxc_ast::ast::{AssignmentTarget, Expression, ObjectPropertyKind, PropertyKey, Statement};

use crate::in_process::{InProcessVfsOps, resolve_vfs_path};
use crate::ptc::is_valid_js_property_name;
use crate::stdlib::{
    JS_EXT_STDLIB_DIR, JS_STDLIB_DIR, is_builtin_stdlib_dir, lookup_builtin_stdlib_file,
};

const MAX_PACKAGE_RESOLVE_DEPTH: usize = 16;

const JS_EXTENSIONS: &[&str] = &[".ts", ".mts", ".cts", ".tsx", ".js", ".mjs", ".cjs", ".json"];
const INDEX_FILES: &[&str] = &[
    "index.ts",
    "index.mts",
    "index.cts",
    "index.tsx",
    "index.js",
    "index.mjs",
    "index.cjs",
    "index.json",
];

/// Supported Node/Nanocell built-in aliases mapped to files under `/usr/lib/nanocell/{ext/js,js}/`.
const BUILTIN_JS_ALIASES: &[(&str, &str)] = &[
    ("axios", "axios.js"),
    ("nanocell:axios", "axios.js"),
    ("fs", "fs.js"),
    ("node:fs", "fs.js"),
    ("fs/promises", "fs_promises.js"),
    ("node:fs/promises", "fs_promises.js"),
    ("path", "path.js"),
    ("node:path", "path.js"),
    ("path/posix", "path.js"),
    ("node:path/posix", "path.js"),
    ("url", "url.js"),
    ("node:url", "url.js"),
    ("buffer", "buffer.js"),
    ("node:buffer", "buffer.js"),
    ("process", "process.js"),
    ("node:process", "process.js"),
    ("timers", "timers.js"),
    ("node:timers", "timers.js"),
    ("timers/promises", "timers_promises.js"),
    ("node:timers/promises", "timers_promises.js"),
    ("events", "events.js"),
    ("node:events", "events.js"),
    ("util", "util.js"),
    ("node:util", "util.js"),
    ("querystring", "querystring.js"),
    ("node:querystring", "querystring.js"),
    ("assert", "assert.js"),
    ("node:assert", "assert.js"),
    ("assert/strict", "assert_strict.js"),
    ("node:assert/strict", "assert_strict.js"),
    ("csv", "csv.js"),
    ("csv-parse/sync", "csv_parse_sync.js"),
    ("csv-stringify/sync", "csv_stringify_sync.js"),
    ("papaparse", "papaparse.js"),
    ("yaml", "yaml.js"),
    ("js-yaml", "yaml.js"),
    ("toml", "toml.js"),
    ("smol-toml", "toml.js"),
    ("@iarna/toml", "toml.js"),
    ("dotenv", "dotenv.js"),
    ("uuid", "uuid.js"),
    ("nanoid", "nanoid.js"),
    ("zod", "zod.js"),
    ("dayjs", "dayjs.js"),
];

pub const VIRTUAL_PTC_MODULE: &str = "nanocell:ptc";

#[derive(Debug)]
pub enum ModuleResolveError {
    NotFound(String),
    PermissionDenied(VfsError),
}

impl ModuleResolveError {
    pub fn message(&self) -> String {
        match self {
            Self::NotFound(spec) => format!("Cannot find module '{spec}'"),
            Self::PermissionDenied(err) => err.message.clone(),
        }
    }
}

#[derive(Debug, Clone)]
pub enum ResolvedJsModule {
    VirtualPtc,
    File { path: String, source: String },
}

enum VfsReadProbe {
    Found(String),
    NotFound,
    PermissionDenied(VfsError),
}

fn probe_read_file(
    vfs: &dyn InProcessVfsOps,
    abs_path: &str,
    allow_static_fallback: bool,
) -> VfsReadProbe {
    match vfs.read_text_file(abs_path) {
        Ok(src) => VfsReadProbe::Found(src),
        Err(e) if e.code == VfsErrorCode::Eacces => VfsReadProbe::PermissionDenied(e),
        Err(e) if e.code == VfsErrorCode::Enoent => {
            if allow_static_fallback
                && let Some(src) = lookup_builtin_stdlib_file(abs_path)
            {
                return VfsReadProbe::Found(src.to_string());
            }
            VfsReadProbe::NotFound
        }
        Err(_) => VfsReadProbe::NotFound,
    }
}

fn probe_is_dir(
    vfs: &dyn InProcessVfsOps,
    abs_path: &str,
    allow_static_fallback: bool,
) -> Result<bool, VfsError> {
    match vfs.stat(abs_path) {
        Ok(st) => Ok(st.file_type == FileType::Dir),
        Err(e) if e.code == VfsErrorCode::Eacces => Err(e),
        Err(e) if e.code == VfsErrorCode::Enoent => {
            Ok(allow_static_fallback && is_builtin_stdlib_dir(abs_path))
        }
        Err(_) => Ok(false),
    }
}

fn extract_export_target(val: &serde_json::Value, is_esm: bool) -> Option<String> {
    match val {
        serde_json::Value::String(s) => Some(s.clone()),
        serde_json::Value::Object(map) => {
            let order: &[&str] = if is_esm {
                &["import", "module", "default", "require"]
            } else {
                &["require", "default", "import", "module"]
            };
            for key in order {
                if let Some(sub) = map.get(*key)
                    && let Some(resolved) = extract_export_target(sub, is_esm)
                {
                    return Some(resolved);
                }
            }
            None
        }
        serde_json::Value::Array(arr) => {
            for item in arr {
                if let Some(resolved) = extract_export_target(item, is_esm) {
                    return Some(resolved);
                }
            }
            None
        }
        _ => None,
    }
}

fn resolve_package_json_entry(
    pkg_json_str: &str,
    subpath: Option<&str>,
    is_esm: bool,
) -> Option<String> {
    let val: serde_json::Value = serde_json::from_str(pkg_json_str).ok()?;
    let obj = val.as_object()?;

    // 1. Check `exports`
    if let Some(exports) = obj.get("exports") {
        let export_key = match subpath {
            None | Some("") => ".".to_string(),
            Some(s) => format!("./{}", s.trim_start_matches("./")),
        };
        if let Some(exp_obj) = exports.as_object() {
            if let Some(entry) = exp_obj.get(&export_key)
                && let Some(target) = extract_export_target(entry, is_esm)
            {
                return Some(target);
            }
            // Root conditional exports (no `.` key, directly `{ "import": ..., "default": ... }`)
            if export_key == "."
                && !exp_obj.keys().any(|k| k.starts_with('.'))
                && let Some(target) = extract_export_target(exports, is_esm)
            {
                return Some(target);
            }
        } else if export_key == "."
            && let Some(target) = extract_export_target(exports, is_esm)
        {
            return Some(target);
        }
    }

    // 2. Root fallback: `module` (ESM) -> `main`
    if subpath.is_none() || subpath == Some("") {
        if is_esm
            && let Some(m) = obj.get("module").and_then(|v| v.as_str())
            && !m.trim().is_empty()
        {
            return Some(m.to_string());
        }
        if let Some(m) = obj.get("main").and_then(|v| v.as_str())
            && !m.trim().is_empty()
        {
            return Some(m.to_string());
        }
    }
    None
}

fn resolve_file_or_dir(
    vfs: &dyn InProcessVfsOps,
    abs_base: &str,
    is_esm: bool,
    allow_static_fallback: bool,
) -> Result<Option<(String, String)>, VfsError> {
    let mut visited = HashSet::new();
    resolve_file_or_dir_inner(
        vfs,
        abs_base,
        is_esm,
        allow_static_fallback,
        0,
        &mut visited,
    )
}

fn resolve_file_or_dir_inner(
    vfs: &dyn InProcessVfsOps,
    abs_base: &str,
    is_esm: bool,
    allow_static_fallback: bool,
    depth: usize,
    visited: &mut HashSet<String>,
) -> Result<Option<(String, String)>, VfsError> {
    if depth > MAX_PACKAGE_RESOLVE_DEPTH || !visited.insert(abs_base.to_string()) {
        return Err(VfsError::new(
            VfsErrorCode::Eloop,
            format!("circular package.json resolution detected at '{abs_base}'"),
        )
        .with_path(abs_base));
    }

    // 1. Exact file match
    match probe_read_file(vfs, abs_base, allow_static_fallback) {
        VfsReadProbe::Found(src) => return Ok(Some((abs_base.to_string(), src))),
        VfsReadProbe::PermissionDenied(e) => return Err(e),
        VfsReadProbe::NotFound => {}
    }

    // 2. TypeScript extension remapping (`./foo.js` -> `./foo.ts` / `./foo.tsx`, `.mjs` -> `.mts`, `.cjs` -> `.cts`)
    let ts_remaps: &[(&str, &[&str])] = &[
        (".js", &[".ts", ".tsx"]),
        (".mjs", &[".mts"]),
        (".cjs", &[".cts"]),
    ];
    for (from_ext, to_exts) in ts_remaps {
        if let Some(stem) = abs_base.strip_suffix(from_ext) {
            for to_ext in *to_exts {
                let cand = format!("{stem}{to_ext}");
                match probe_read_file(vfs, &cand, allow_static_fallback) {
                    VfsReadProbe::Found(src) => return Ok(Some((cand, src))),
                    VfsReadProbe::PermissionDenied(e) => return Err(e),
                    VfsReadProbe::NotFound => {}
                }
            }
        }
    }

    // 3. Append known JS/TS/JSON extensions
    for ext in JS_EXTENSIONS {
        let cand = format!("{abs_base}{ext}");
        match probe_read_file(vfs, &cand, allow_static_fallback) {
            VfsReadProbe::Found(src) => return Ok(Some((cand, src))),
            VfsReadProbe::PermissionDenied(e) => return Err(e),
            VfsReadProbe::NotFound => {}
        }
    }

    // 4. Directory resolution (`package.json` then `index.*`)
    if probe_is_dir(vfs, abs_base, allow_static_fallback)? {
        if let Ok(pkg_path) = join_path(&[abs_base, "package.json"]) {
            match probe_read_file(vfs, &pkg_path, allow_static_fallback) {
                VfsReadProbe::Found(pkg_src) => {
                    if let Some(entry_rel) = resolve_package_json_entry(&pkg_src, None, is_esm)
                        && let Ok(entry_abs) = join_path(&[abs_base, &entry_rel])
                        && entry_abs != abs_base
                        && let Some(found) = resolve_file_or_dir_inner(
                            vfs,
                            &entry_abs,
                            is_esm,
                            allow_static_fallback,
                            depth + 1,
                            visited,
                        )?
                    {
                        return Ok(Some(found));
                    }
                }
                VfsReadProbe::PermissionDenied(e) => return Err(e),
                VfsReadProbe::NotFound => {}
            }
        }

        for idx_name in INDEX_FILES {
            if let Ok(cand) = join_path(&[abs_base, idx_name]) {
                match probe_read_file(vfs, &cand, allow_static_fallback) {
                    VfsReadProbe::Found(src) => return Ok(Some((cand, src))),
                    VfsReadProbe::PermissionDenied(e) => return Err(e),
                    VfsReadProbe::NotFound => {}
                }
            }
        }
    }

    Ok(None)
}

fn split_bare_package(specifier: &str) -> (&str, Option<&str>) {
    if specifier.starts_with('@') {
        let mut parts = specifier.splitn(3, '/');
        if let (Some(scope), Some(name)) = (parts.next(), parts.next()) {
            let pkg_len = scope.len() + 1 + name.len();
            let pkg = &specifier[..pkg_len];
            let sub = parts.next().filter(|s| !s.is_empty());
            return (pkg, sub);
        }
        return (specifier, None);
    }
    match specifier.split_once('/') {
        Some((pkg, sub)) if !sub.is_empty() => (pkg, Some(sub)),
        _ => (specifier, None),
    }
}

fn parent_dir_for_base(base: &str, cwd: &str) -> String {
    if base.starts_with('/') {
        dirname(base).unwrap_or_else(|_| "/".to_string())
    } else if base.contains('/') {
        resolve_vfs_path(cwd, base)
            .ok()
            .and_then(|p| dirname(&p).ok())
            .unwrap_or_else(|| cwd.to_string())
    } else {
        cwd.to_string()
    }
}

fn lookup_builtin_alias_file(
    vfs: &dyn InProcessVfsOps,
    filename: &str,
) -> Result<Option<(String, String)>, VfsError> {
    // 1. Check Option B external override (`/usr/lib/nanocell/ext/js/<filename>`)
    let ext_path = format!("{JS_EXT_STDLIB_DIR}/{filename}");
    match probe_read_file(vfs, &ext_path, false) {
        VfsReadProbe::Found(src) => return Ok(Some((ext_path, src))),
        VfsReadProbe::PermissionDenied(e) => return Err(e),
        VfsReadProbe::NotFound => {}
    }

    // 2. Check Option A built-in stdlib (`/usr/lib/nanocell/js/<filename>`) — VFS first, static fallback
    let std_path = format!("{JS_STDLIB_DIR}/{filename}");
    match probe_read_file(vfs, &std_path, true) {
        VfsReadProbe::Found(src) => Ok(Some((std_path, src))),
        VfsReadProbe::PermissionDenied(e) => Err(e),
        VfsReadProbe::NotFound => Ok(None),
    }
}

/// Resolve a JS/TS module specifier against the sandbox VFS and `/usr/lib/nanocell/{ext/js,js}`.
pub fn resolve_js_module(
    vfs: &dyn InProcessVfsOps,
    cwd: &str,
    base: &str,
    specifier: &str,
    env: &BTreeMap<String, String>,
    is_esm: bool,
) -> Result<ResolvedJsModule, ModuleResolveError> {
    let spec = specifier.trim();
    if spec.is_empty() {
        return Err(ModuleResolveError::NotFound(specifier.to_string()));
    }

    // 1. Built-in virtual PTC module
    if spec == "ptc" || spec == VIRTUAL_PTC_MODULE {
        return Ok(ResolvedJsModule::VirtualPtc);
    }

    // 2. Built-in Node / Nanocell stdlib aliases
    for (alias, filename) in BUILTIN_JS_ALIASES {
        if spec == *alias {
            return match lookup_builtin_alias_file(vfs, filename) {
                Ok(Some((path, source))) => Ok(ResolvedJsModule::File { path, source }),
                Ok(None) => Err(ModuleResolveError::NotFound(spec.to_string())),
                Err(e) => Err(ModuleResolveError::PermissionDenied(e)),
            };
        }
    }

    // 3. Unsupported `node:*` built-in -> fail fast so OS Sandbox escalation triggers cleanly
    if spec.starts_with("node:") {
        return Err(ModuleResolveError::NotFound(spec.to_string()));
    }

    let base_dir = parent_dir_for_base(base, cwd);

    // 4. Relative or absolute VFS paths (`./`, `../`, `/`, `.`, `..`)
    if spec.starts_with('/')
        || spec.starts_with("./")
        || spec.starts_with("../")
        || spec == "."
        || spec == ".."
    {
        let abs = resolve_vfs_path(&base_dir, spec)
            .map_err(|_| ModuleResolveError::NotFound(spec.to_string()))?;
        let allow_static = abs.starts_with(&format!("{JS_STDLIB_DIR}/"));
        return match resolve_file_or_dir(vfs, &abs, is_esm, allow_static) {
            Ok(Some((path, source))) => Ok(ResolvedJsModule::File { path, source }),
            Ok(None) => Err(ModuleResolveError::NotFound(spec.to_string())),
            Err(e) => Err(ModuleResolveError::PermissionDenied(e)),
        };
    }

    // 5. Bare package specifier:
    //    (a) upward `node_modules` walk from `base_dir`
    //    (b) `NODE_PATH` entries from `env`
    //    (c) `/usr/lib/nanocell/ext/js` (Option B external JS stdlib)
    //    (d) `/usr/lib/nanocell/js` (Option A built-in JS stdlib)
    let mut search_roots: Vec<(String, bool)> = Vec::new();
    let mut cur = normalize_path(&base_dir).unwrap_or_else(|_| "/".to_string());
    loop {
        let nm = if cur == "/" {
            "/node_modules".to_string()
        } else {
            format!("{cur}/node_modules")
        };
        if !search_roots.iter().any(|(r, _)| r == &nm) {
            search_roots.push((nm, false));
        }
        if cur == "/" {
            break;
        }
        match dirname(&cur) {
            Ok(parent) if parent != cur => cur = parent,
            _ => break,
        }
    }

    if let Some(node_path) = env.get("NODE_PATH") {
        for entry in node_path.split(':') {
            let trimmed = entry.trim();
            if trimmed.is_empty() {
                continue;
            }
            if let Ok(resolved) = resolve_vfs_path(cwd, trimmed)
                && !search_roots.iter().any(|(r, _)| r == &resolved)
            {
                search_roots.push((resolved, false));
            }
        }
    }

    if !search_roots.iter().any(|(r, _)| r == JS_EXT_STDLIB_DIR) {
        search_roots.push((JS_EXT_STDLIB_DIR.to_string(), false));
    }
    if !search_roots.iter().any(|(r, _)| r == JS_STDLIB_DIR) {
        search_roots.push((JS_STDLIB_DIR.to_string(), true));
    }

    let (pkg_name, subpath) = split_bare_package(spec);

    for (root, allow_static) in &search_roots {
        // Check package directory's `package.json` first (handles `exports` subpaths too)
        if let Ok(pkg_dir) = join_path(&[root, pkg_name])
            && let Ok(pkg_json) = join_path(&[&pkg_dir, "package.json"])
        {
            match probe_read_file(vfs, &pkg_json, *allow_static) {
                VfsReadProbe::Found(pkg_src) => {
                    if let Some(target_rel) = resolve_package_json_entry(&pkg_src, subpath, is_esm)
                        && let Ok(target_abs) = join_path(&[&pkg_dir, &target_rel])
                    {
                        match resolve_file_or_dir(vfs, &target_abs, is_esm, *allow_static) {
                            Ok(Some((path, source))) => {
                                return Ok(ResolvedJsModule::File { path, source });
                            }
                            Ok(None) => {}
                            Err(e) => return Err(ModuleResolveError::PermissionDenied(e)),
                        }
                    }
                }
                VfsReadProbe::PermissionDenied(e) => {
                    return Err(ModuleResolveError::PermissionDenied(e));
                }
                VfsReadProbe::NotFound => {}
            }
        }

        // Direct path inside search root (`<root>/<specifier>`)
        if let Ok(direct_abs) = join_path(&[root, spec]) {
            match resolve_file_or_dir(vfs, &direct_abs, is_esm, *allow_static) {
                Ok(Some((path, source))) => return Ok(ResolvedJsModule::File { path, source }),
                Ok(None) => {}
                Err(e) => return Err(ModuleResolveError::PermissionDenied(e)),
            }
        }
    }

    Err(ModuleResolveError::NotFound(spec.to_string()))
}

// ==================== TypeScript Stripping & ESM/CJS Detection ====================

pub fn is_typescript_path(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    lower.ends_with(".ts")
        || lower.ends_with(".mts")
        || lower.ends_with(".cts")
        || lower.ends_with(".tsx")
}

fn transform_parsed_ts<'a>(
    allocator: &'a oxc_allocator::Allocator,
    mut program: oxc_ast::ast::Program<'a>,
    filename: &str,
) -> Result<String, String> {
    let semantic_ret = oxc_semantic::SemanticBuilder::new().build(&program);
    let scoping = semantic_ret.semantic.into_scoping();
    let transform_opts = oxc_transformer::TransformOptions::default();
    let tx_ret = oxc_transformer::Transformer::new(
        allocator,
        std::path::Path::new(filename),
        &transform_opts,
    )
    .build_with_scoping(scoping, &mut program);
    if !tx_ret.diagnostics.is_empty() {
        let msg = tx_ret
            .diagnostics
            .iter()
            .map(|e| e.to_string())
            .collect::<Vec<_>>()
            .join("; ");
        return Err(msg);
    }
    Ok(oxc_codegen::Codegen::new().build(&program).code)
}

fn format_oxc_diagnostics<T: std::fmt::Display>(diags: &[T]) -> String {
    diags
        .iter()
        .map(|e| e.to_string())
        .collect::<Vec<_>>()
        .join("; ")
}

/// Strip TypeScript annotations using Oxc in either script or ES module mode.
pub fn strip_typescript_oxc(
    source: &str,
    filename: &str,
    is_module: bool,
) -> Result<String, String> {
    let allocator = oxc_allocator::Allocator::default();
    let lower = filename.to_ascii_lowercase();
    let mut source_type = if lower.ends_with(".tsx") {
        oxc_span::SourceType::tsx()
    } else {
        oxc_span::SourceType::ts()
    };
    source_type = if is_module {
        source_type.with_module(true)
    } else {
        source_type.with_script(true)
    };

    let parsed = oxc_parser::Parser::new(&allocator, source, source_type).parse();
    if !parsed.diagnostics.is_empty() {
        return Err(format_oxc_diagnostics(&parsed.diagnostics));
    }
    transform_parsed_ts(&allocator, parsed.program, filename)
}

/// Single-pass module preparation result for VFS ESM/CJS loaders.
pub enum PreparedModule {
    Esm(String),
    Cjs { js: String, named_exports: Vec<String> },
}

/// Analyze ESM vs CJS syntax, strip TypeScript annotations (if `.ts`/`.tsx`/`.mts`/`.cts`),
/// and extract CJS named exports in a single Oxc parse pass.
pub fn analyze_and_prepare_module(
    source: &str,
    filename: &str,
    force_esm: bool,
    need_cjs_exports: bool,
) -> Result<PreparedModule, String> {
    let lower = filename.to_ascii_lowercase();
    let is_ts = is_typescript_path(filename);
    let is_esm_ext = force_esm || lower.ends_with(".mjs") || lower.ends_with(".mts");

    if !is_ts {
        if is_esm_ext {
            return Ok(PreparedModule::Esm(source.to_string()));
        }
        let maybe_esm = source.contains("import") || source.contains("export");
        if !maybe_esm {
            let named_exports = if need_cjs_exports {
                extract_cjs_named_exports(source, filename)
            } else {
                Vec::new()
            };
            return Ok(PreparedModule::Cjs {
                js: source.to_string(),
                named_exports,
            });
        }
        let allocator = oxc_allocator::Allocator::default();
        let parsed =
            oxc_parser::Parser::new(&allocator, source, oxc_span::SourceType::mjs()).parse();
        if parsed
            .program
            .body
            .iter()
            .any(|stmt| stmt.is_module_declaration())
        {
            return Ok(PreparedModule::Esm(source.to_string()));
        }
        let named_exports = if need_cjs_exports {
            if parsed.diagnostics.is_empty() {
                collect_cjs_named_exports_from_body(&parsed.program.body)
            } else {
                extract_cjs_named_exports(source, filename)
            }
        } else {
            Vec::new()
        };
        return Ok(PreparedModule::Cjs {
            js: source.to_string(),
            named_exports,
        });
    }

    // TypeScript / TSX: parse ONCE as module (unless we know there's no ESM and script mode is safer).
    let base_st = if lower.ends_with(".tsx") {
        oxc_span::SourceType::tsx()
    } else {
        oxc_span::SourceType::ts()
    };
    let maybe_esm = is_esm_ext || source.contains("import") || source.contains("export");
    let allocator = oxc_allocator::Allocator::default();
    if maybe_esm {
        let parsed =
            oxc_parser::Parser::new(&allocator, source, base_st.with_module(true)).parse();
        let has_esm = is_esm_ext
            || parsed
                .program
                .body
                .iter()
                .any(|stmt| stmt.is_module_declaration());
        if has_esm {
            if !parsed.diagnostics.is_empty() {
                return Err(format_oxc_diagnostics(&parsed.diagnostics));
            }
            let js = transform_parsed_ts(&allocator, parsed.program, filename)?;
            return Ok(PreparedModule::Esm(js));
        }
        if parsed.diagnostics.is_empty() {
            let named_exports = if need_cjs_exports {
                collect_cjs_named_exports_from_body(&parsed.program.body)
            } else {
                Vec::new()
            };
            let js = transform_parsed_ts(&allocator, parsed.program, filename)?;
            return Ok(PreparedModule::Cjs { js, named_exports });
        }
    }

    let script_alloc = oxc_allocator::Allocator::default();
    let parsed =
        oxc_parser::Parser::new(&script_alloc, source, base_st.with_script(true)).parse();
    if !parsed.diagnostics.is_empty() {
        return Err(format_oxc_diagnostics(&parsed.diagnostics));
    }
    let named_exports = if need_cjs_exports {
        collect_cjs_named_exports_from_body(&parsed.program.body)
    } else {
        Vec::new()
    };
    let js = transform_parsed_ts(&script_alloc, parsed.program, filename)?;
    Ok(PreparedModule::Cjs { js, named_exports })
}

/// Detect whether a JS/TS source file uses static ESM `import` or `export` declarations.
pub fn source_uses_esm_syntax(source: &str, filename: &str) -> bool {
    if !source.contains("import") && !source.contains("export") {
        return false;
    }
    let allocator = oxc_allocator::Allocator::default();
    let lower = filename.to_ascii_lowercase();
    let source_type = if lower.ends_with(".tsx") {
        oxc_span::SourceType::tsx().with_module(true)
    } else if is_typescript_path(filename) {
        oxc_span::SourceType::ts().with_module(true)
    } else {
        oxc_span::SourceType::mjs()
    };
    let parsed = oxc_parser::Parser::new(&allocator, source, source_type).parse();
    parsed
        .program
        .body
        .iter()
        .any(|stmt| stmt.is_module_declaration())
}

pub enum PreparedEntry {
    /// Classic script evaluation (optionally wrapped in an async IIFE for top-level `await`/`return`).
    Script(String),
    /// ES module evaluation via `Module::declare` + `module.eval()`.
    /// When `has_return_export` is true, the script body was wrapped into
    /// `export const __nanocell_ret__ = await (async () => { ... })();`.
    Module {
        source: String,
        has_return_export: bool,
    },
}

/// Prepare user entry source for QuickJS: handles both plain script mode (with top-level `return`/`await`)
/// and ESM module mode (with top-level `import`/`export`, `import type`, top-level `await`, and even
/// `import ...; return ...;` in Nanocell agent snippets).
pub fn prepare_entry_source(
    code: &str,
    language: &str,
    filename: &str,
    wrap_async_iife: bool,
) -> Result<PreparedEntry, String> {
    let is_tsx = filename.to_ascii_lowercase().ends_with(".tsx");
    let is_ts = language.eq_ignore_ascii_case("ts") || is_typescript_path(filename);

    // Quick path when there is clearly no static ESM import/export
    let maybe_esm = code.contains("import") || code.contains("export");
    if maybe_esm {
        let allocator = oxc_allocator::Allocator::default();
        let source_type = if is_tsx {
            oxc_span::SourceType::tsx().with_module(true)
        } else if is_ts {
            oxc_span::SourceType::ts().with_module(true)
        } else {
            oxc_span::SourceType::mjs()
        };
        let parsed = oxc_parser::Parser::new(&allocator, code, source_type).parse();

        let mut import_spans: Vec<(usize, usize)> = Vec::new();
        let mut has_export = false;
        for stmt in &parsed.program.body {
            match stmt {
                Statement::ImportDeclaration(decl) => {
                    import_spans.push((decl.span.start as usize, decl.span.end as usize));
                }
                other if other.is_module_declaration() => {
                    has_export = true;
                }
                _ => {}
            }
        }

        if has_export {
            let js = if is_ts {
                if !parsed.diagnostics.is_empty() {
                    return Err(format_oxc_diagnostics(&parsed.diagnostics));
                }
                transform_parsed_ts(&allocator, parsed.program, filename)?
            } else {
                code.to_string()
            };
            return Ok(PreparedEntry::Module {
                source: js,
                has_return_export: false,
            });
        }

        if !import_spans.is_empty() {
            if wrap_async_iife {
                // Hoist top-level `import` declarations above an async IIFE export so
                // `import { add } from './math.ts'; return add(1, 2);` works seamlessly!
                let mut hoisted = String::new();
                let mut body = String::with_capacity(code.len());
                let mut cursor = 0usize;
                for (start, end) in import_spans {
                    if start > cursor {
                        body.push_str(&code[cursor..start]);
                    }
                    let slice = &code[start..end];
                    hoisted.push_str(slice);
                    if !slice.trim_end().ends_with(';') {
                        hoisted.push(';');
                    }
                    hoisted.push('\n');
                    // Preserve line count in body for accurate stack traces
                    for ch in slice.chars() {
                        if ch == '\n' {
                            body.push('\n');
                        } else {
                            body.push(' ');
                        }
                    }
                    cursor = end;
                }
                if cursor < code.len() {
                    body.push_str(&code[cursor..]);
                }

                let combined = format!(
                    "{hoisted}export const __nanocell_ret__ = await (async () => {{\n{body}\n}})();"
                );
                let js = if is_ts {
                    strip_typescript_oxc(&combined, filename, true)?
                } else {
                    combined
                };
                return Ok(PreparedEntry::Module {
                    source: js,
                    has_return_export: true,
                });
            } else {
                let js = if is_ts {
                    if !parsed.diagnostics.is_empty() {
                        return Err(format_oxc_diagnostics(&parsed.diagnostics));
                    }
                    transform_parsed_ts(&allocator, parsed.program, filename)?
                } else {
                    code.to_string()
                };
                return Ok(PreparedEntry::Module {
                    source: js,
                    has_return_export: false,
                });
            }
        }
    }

    // Script mode (no top-level ESM import/export)
    let wrapped = if wrap_async_iife {
        format!("(async () => {{\n{code}\n}})()")
    } else {
        code.to_string()
    };
    let js = if is_ts {
        strip_typescript_oxc(&wrapped, filename, false)?
    } else {
        wrapped
    };
    Ok(PreparedEntry::Script(js))
}

/// Read the source of a previously resolved absolute VFS module path.
pub fn read_resolved_module_source(vfs: &dyn InProcessVfsOps, abs_path: &str) -> Result<String, ModuleResolveError> {
    let allow_static = abs_path.starts_with(&format!("{JS_STDLIB_DIR}/"));
    match probe_read_file(vfs, abs_path, allow_static) {
        VfsReadProbe::Found(src) => Ok(src),
        VfsReadProbe::PermissionDenied(e) => Err(ModuleResolveError::PermissionDenied(e)),
        VfsReadProbe::NotFound => Err(ModuleResolveError::NotFound(abs_path.to_string())),
    }
}

fn collect_cjs_named_exports_from_body(body: &[Statement<'_>]) -> Vec<String> {
    let mut names = std::collections::BTreeSet::new();

    for stmt in body {
        let Statement::ExpressionStatement(expr_stmt) = stmt else {
            continue;
        };
        let Expression::AssignmentExpression(assign) = &expr_stmt.expression else {
            continue;
        };
        if let AssignmentTarget::StaticMemberExpression(member) = &assign.left {
            let prop = member.property.name.as_str();
            match &member.object {
                // `exports.foo = ...`
                Expression::Identifier(id) if id.name.as_str() == "exports" => {
                    if prop != "default" && is_valid_js_property_name(prop) {
                        names.insert(prop.to_string());
                    }
                }
                // `module.exports = { a, b }`
                Expression::Identifier(id) if id.name.as_str() == "module" && prop == "exports" => {
                    if let Expression::ObjectExpression(obj) = &assign.right {
                        for p in &obj.properties {
                            if let ObjectPropertyKind::ObjectProperty(op) = p {
                                let key_name = match &op.key {
                                    PropertyKey::StaticIdentifier(id) => Some(id.name.as_str()),
                                    PropertyKey::StringLiteral(s) => s.value.as_str(),
                                    _ => None,
                                };
                                if let Some(k) = key_name
                                    && k != "default"
                                    && is_valid_js_property_name(k)
                                {
                                    names.insert(k.to_string());
                                }
                            }
                        }
                    }
                }
                // `module.exports.foo = ...`
                Expression::StaticMemberExpression(inner)
                    if matches!(&inner.object, Expression::Identifier(id) if id.name.as_str() == "module")
                        && inner.property.name.as_str() == "exports"
                        && prop != "default"
                        && is_valid_js_property_name(prop) =>
                {
                    names.insert(prop.to_string());
                }
                _ => {}
            }
        }
    }

    names.into_iter().collect()
}

/// Statically detect common CJS named exports (`exports.foo = ...`, `module.exports.foo = ...`,
/// `module.exports = { foo, bar }`) so ESM `import { foo } from './lib.cjs'` works seamlessly.
pub fn extract_cjs_named_exports(js_source: &str, filename: &str) -> Vec<String> {
    let allocator = oxc_allocator::Allocator::default();
    let source_type = if is_typescript_path(filename) {
        oxc_span::SourceType::ts().with_script(true)
    } else {
        oxc_span::SourceType::cjs()
    };
    let parsed = oxc_parser::Parser::new(&allocator, js_source, source_type).parse();
    collect_cjs_named_exports_from_body(&parsed.program.body)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ts_esm_detection_and_stripping() {
        let src = "export function add(a: number, b: number): number { return a + b; }\nexport const PI = 3.14;\n";
        assert!(source_uses_esm_syntax(src, "/work/math.ts"), "should detect ESM");
        let stripped = strip_typescript_oxc(src, "/work/math.ts", true).unwrap();
        assert!(
            stripped.contains("export function add"),
            "unexpected stripped output: {stripped:?}"
        );
    }
}
