use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex, OnceLock, RwLock};

use nanocell_vfs::dirname;
use rquickjs::context::EvalOptions;
use rquickjs::loader::{ImportAttributes, Loader, Resolver};
use rquickjs::module::Declared;
use rquickjs::{Ctx, Error as QjsError, Function, Module, Object, Value, WriteOptions};

use super::module::{
    ModuleResolveError, PreparedModule, ResolvedJsModule, VIRTUAL_PTC_MODULE,
    analyze_and_prepare_module, read_resolved_module_source, resolve_js_module,
};
use crate::in_process::InProcessVfsOps;
use crate::ptc::is_valid_js_property_name;
use crate::stdlib::{JS_STDLIB_DIR, lookup_builtin_stdlib_file};

use super::helpers::{throw_module_not_found, throw_type_error, throw_vfs_error};

// ==================== Native QuickJS ESM VFS Resolver & Loader ====================

pub(super) struct VfsModuleResolver {
    pub(super) vfs: Arc<dyn InProcessVfsOps>,
    pub(super) cwd: Arc<Mutex<String>>,
    pub(super) env: Arc<BTreeMap<String, String>>,
    /// One-shot handoff cache transferring already-read module source directly to `VfsModuleLoader`
    /// so every ESM `import` reads the file from VFS once instead of twice.
    pub(super) resolved_source_handoff: Arc<Mutex<HashMap<String, String>>>,
}

impl Resolver for VfsModuleResolver {
    fn resolve<'js>(
        &mut self,
        ctx: &Ctx<'js>,
        base: &str,
        name: &str,
        _attributes: Option<ImportAttributes<'js>>,
    ) -> rquickjs::Result<String> {
        let cur_cwd = self
            .cwd
            .lock()
            .map(|g| g.clone())
            .unwrap_or_else(|_| "/".to_string());
        match resolve_js_module(self.vfs.as_ref(), &cur_cwd, base, name, &self.env, true) {
            Ok(ResolvedJsModule::VirtualPtc) => Ok(VIRTUAL_PTC_MODULE.to_string()),
            Ok(ResolvedJsModule::File { path, source }) => {
                if let Ok(mut handoff) = self.resolved_source_handoff.lock() {
                    handoff.insert(path.clone(), source);
                }
                Ok(path)
            }
            Err(ModuleResolveError::PermissionDenied(err)) => Err(throw_vfs_error(ctx, err)),
            Err(ModuleResolveError::NotFound(spec)) => Err(QjsError::new_resolving_message(
                base,
                name,
                format!("Cannot find module '{spec}'"),
            )),
        }
    }
}

/// Process-global QuickJS ROM bytecode cache strictly for immutable built-in `/usr/lib/nanocell/js/*`
/// ESM modules. Entries are leaked once as `&'static [u8]` because `rquickjs::Module::load` passes
/// `JS_READ_OBJ_ROM_DATA` (zero-copy direct references into the bytecode slice across every `Runtime`).
/// Keys are strictly bounded to the compiled-in files returned by `lookup_builtin_stdlib_file`.
pub(super) fn stdlib_bytecode_cache() -> &'static RwLock<HashMap<String, &'static [u8]>> {
    static CACHE: OnceLock<RwLock<HashMap<String, &'static [u8]>>> = OnceLock::new();
    CACHE.get_or_init(|| RwLock::new(HashMap::new()))
}

pub(super) fn is_immutable_builtin_js_stdlib(abs_path: &str, source: &str) -> bool {
    abs_path.starts_with(JS_STDLIB_DIR)
        && lookup_builtin_stdlib_file(abs_path).is_some_and(|builtin| builtin == source)
}

pub(super) fn declare_esm_module_cached<'js>(
    ctx: &Ctx<'js>,
    abs_path: &str,
    js: String,
    is_builtin_stdlib: bool,
) -> rquickjs::Result<Module<'js, Declared>> {
    if is_builtin_stdlib {
        // Release the read lock BEFORE calling `Module::load`: QuickJS may invoke
        // `VfsModuleLoader::load` synchronously for static imports during deserialization,
        // which would self-deadlock if a nested uncached import tried to acquire `write()`.
        let cached = stdlib_bytecode_cache()
            .read()
            .ok()
            .and_then(|guard| guard.get(abs_path).copied());
        if let Some(bc) = cached {
            // SAFETY: `bc` was emitted by `Module::write(WriteOptions::default())` inside this
            // exact QuickJS-NG binary and lives for `'static` as required by `JS_READ_OBJ_ROM_DATA`.
            return unsafe { Module::load(ctx.clone(), bc) };
        }
        let module = Module::declare(ctx.clone(), abs_path, js)?;
        if let Ok(bytes) = module.write(WriteOptions::default())
            && let Ok(mut guard) = stdlib_bytecode_cache().write()
        {
            guard
                .entry(abs_path.to_string())
                .or_insert_with(|| Box::leak(bytes.into_boxed_slice()));
        }
        return Ok(module);
    }

    Module::declare(ctx.clone(), abs_path, js)
}

pub(super) struct VfsModuleLoader {
    pub(super) vfs: Arc<dyn InProcessVfsOps>,
    pub(super) ptc_export_names: Arc<Vec<String>>,
    pub(super) resolved_source_handoff: Arc<Mutex<HashMap<String, String>>>,
}

impl Loader for VfsModuleLoader {
    fn load<'js>(
        &mut self,
        ctx: &Ctx<'js>,
        name: &str,
        _attributes: Option<ImportAttributes<'js>>,
    ) -> rquickjs::Result<Module<'js, Declared>> {
        if name == VIRTUAL_PTC_MODULE {
            let mut src = String::from(
                "const _p = globalThis.ptc;\nexport default _p;\nexport const all = _p.all;\nexport const list = _p.list;\nexport const search = _p.search;\nexport const call = _p.call;\n",
            );
            for ident in self.ptc_export_names.iter() {
                if !matches!(ident.as_str(), "default" | "all" | "list" | "search" | "call")
                    && is_valid_js_property_name(ident)
                {
                    src.push_str(&format!("export const {ident} = _p.{ident};\n"));
                }
            }
            return Module::declare(ctx.clone(), name, src);
        }

        let handed_off = self
            .resolved_source_handoff
            .lock()
            .ok()
            .and_then(|mut m| m.remove(name));
        let source = match handed_off {
            Some(s) => s,
            None => match read_resolved_module_source(self.vfs.as_ref(), name) {
                Ok(s) => s,
                Err(ModuleResolveError::PermissionDenied(err)) => {
                    return Err(throw_vfs_error(ctx, err));
                }
                Err(ModuleResolveError::NotFound(spec)) => {
                    return Err(QjsError::new_loading_message(
                        name,
                        format!("Cannot find module '{spec}'"),
                    ));
                }
            },
        };

        // JSON module (`import data from './config.json'`): strictly validate JSON so
        // untrusted `.json` files can never execute arbitrary JS expressions.
        if name.to_ascii_lowercase().ends_with(".json") {
            let parsed: serde_json::Value = serde_json::from_str(&source).map_err(|e| {
                QjsError::new_loading_message(name, format!("Invalid JSON in '{name}': {e}"))
            })?;
            let normalized = serde_json::to_string(&parsed).map_err(|e| {
                QjsError::new_loading_message(name, format!("Failed to serialize JSON '{name}': {e}"))
            })?;
            let escaped = serde_json::to_string(&normalized).map_err(|e| {
                QjsError::new_loading_message(name, format!("Failed to encode JSON '{name}': {e}"))
            })?;
            let wrapped = format!("export default JSON.parse({escaped});\n");
            return Module::declare(ctx.clone(), name, wrapped);
        }

        let is_builtin_stdlib = is_immutable_builtin_js_stdlib(name, &source);
        match analyze_and_prepare_module(&source, name, is_builtin_stdlib, true)
            .map_err(|e| QjsError::new_loading_message(name, e))?
        {
            PreparedModule::Esm(js) => {
                let module = declare_esm_module_cached(ctx, name, js, is_builtin_stdlib)?;
                if let Ok(meta) = module.meta() {
                    let _ = meta.set("url", format!("file://{name}"));
                    let _ = meta.set("filename", name);
                    if let Ok(dir) = dirname(name) {
                        let _ = meta.set("dirname", dir);
                    }
                }
                Ok(module)
            }
            PreparedModule::Cjs { named_exports, .. } => {
                // CommonJS file imported from ESM (`import lib from './helper.cjs'` or named imports)
                let path_json = serde_json::to_string(name).unwrap_or_else(|_| "\"\"".to_string());
                let mut bridge = format!(
                    "const __cjs = globalThis.__nanocell_load_cjs_abs({path_json});\nexport default __cjs;\n"
                );
                for ident in named_exports {
                    bridge.push_str(&format!("export const {ident} = __cjs.{ident};\n"));
                }
                Module::declare(ctx.clone(), name, bridge)
            }
        }
    }
}

// ==================== CommonJS `require()` Engine ====================

#[derive(Clone)]
pub(super) struct CjsRequireState {
    pub(super) vfs: Arc<dyn InProcessVfsOps>,
    pub(super) cwd: Arc<Mutex<String>>,
    pub(super) env: Arc<BTreeMap<String, String>>,
}

fn get_require_cache<'js>(ctx: &Ctx<'js>) -> rquickjs::Result<Object<'js>> {
    ctx.globals().get::<_, Object<'js>>("__nanocell_require_cache")
}

fn esm_namespace_to_cjs_exports<'js>(ctx: &Ctx<'js>, ns: &Object<'js>) -> rquickjs::Result<Value<'js>> {
    let mut named_keys: Vec<String> = Vec::new();
    for key in ns.keys::<String>().flatten() {
        if key != "default" {
            named_keys.push(key);
        }
    }
    let default_val: Option<Value<'js>> = if ns.contains_key("default").unwrap_or(false) {
        ns.get("default").ok()
    } else {
        None
    };

    if let Some(def) = default_val {
        if named_keys.is_empty() || def.is_function() {
            return Ok(def);
        }
        if let Some(def_obj) = def.as_object() {
            // If the default export object already carries all named exports (like stdlib `path`, `fs`, `buffer`, `process`, etc.), return it directly.
            let all_present = named_keys
                .iter()
                .all(|k| def_obj.contains_key(k.as_str()).unwrap_or(false));
            if all_present {
                return Ok(def);
            }
        }
        let out = Object::new(ctx.clone())?;
        let _ = out.set("default", def);
        for k in named_keys {
            if let Ok(v) = ns.get::<_, Value<'js>>(k.as_str()) {
                let _ = out.set(k.as_str(), v);
            }
        }
        return Ok(out.into_value());
    }

    let out = Object::new(ctx.clone())?;
    for k in named_keys {
        if let Ok(v) = ns.get::<_, Value<'js>>(k.as_str()) {
            let _ = out.set(k.as_str(), v);
        }
    }
    Ok(out.into_value())
}

pub(super) fn load_abs_module_for_require<'js>(
    ctx: &Ctx<'js>,
    abs_path: &str,
    source_override: Option<String>,
    state: &CjsRequireState,
) -> rquickjs::Result<Value<'js>> {
    let cache = get_require_cache(ctx)?;
    // 1. Check `require.cache`
    if let Ok(cached) = cache.get::<_, Object<'js>>(abs_path) {
        return cached.get::<_, Value<'js>>("exports");
    }

    let source = match source_override {
        Some(s) => s,
        None => match read_resolved_module_source(state.vfs.as_ref(), abs_path) {
            Ok(s) => s,
            Err(ModuleResolveError::PermissionDenied(err)) => return Err(throw_vfs_error(ctx, err)),
            Err(ModuleResolveError::NotFound(spec)) => {
                return Err(throw_module_not_found(ctx, &spec));
            }
        },
    };

    let mod_obj = Object::new(ctx.clone())?;
    let _ = mod_obj.set("id", abs_path);
    let _ = mod_obj.set("filename", abs_path);
    let _ = mod_obj.set("loaded", false);

    // 2. JSON module
    if abs_path.to_ascii_lowercase().ends_with(".json") {
        let parsed = ctx.json_parse(source)?;
        let _ = mod_obj.set("exports", parsed.clone());
        let _ = mod_obj.set("loaded", true);
        let _ = cache.set(abs_path, mod_obj);
        return Ok(parsed);
    }

    let is_builtin_stdlib = is_immutable_builtin_js_stdlib(abs_path, &source);
    let prepared = analyze_and_prepare_module(&source, abs_path, is_builtin_stdlib, false)
        .map_err(|e| throw_type_error(ctx, &format!("SyntaxError in {abs_path}: {e}")))?;

    // 3. Synchronous `require(esm)` (supports all `/usr/lib/nanocell/js/*.js` stdlib modules & user ESM files!)
    let js = match prepared {
        PreparedModule::Esm(js) => {
            let declared = declare_esm_module_cached(ctx, abs_path, js, is_builtin_stdlib)?;
            if let Ok(meta) = declared.meta() {
                let _ = meta.set("url", format!("file://{abs_path}"));
                let _ = meta.set("filename", abs_path);
                if let Ok(dir) = dirname(abs_path) {
                    let _ = meta.set("dirname", dir);
                }
            }
            let (evaluated, promise) = declared.eval()?;
            if let Err(job_err) = ctx.drain_jobs() {
                let _ = job_err.into_value(ctx);
            }
            match promise.result::<Value<'js>>() {
                Some(Ok(_)) => {}
                Some(Err(e)) => return Err(e),
                None => {
                    return Err(throw_type_error(
                        ctx,
                        &format!(
                            "Cannot require() ES module '{abs_path}' that uses top-level await; use dynamic import() instead"
                        ),
                    ));
                }
            }
            let ns = evaluated.namespace()?;
            let exports_val = esm_namespace_to_cjs_exports(ctx, &ns)?;
            let _ = mod_obj.set("exports", exports_val.clone());
            let _ = mod_obj.set("loaded", true);
            let _ = cache.set(abs_path, mod_obj);
            return Ok(exports_val);
        }
        PreparedModule::Cjs { js, .. } => js,
    };

    // 4. CommonJS execution with circular dependency support

    let initial_exports = Object::new(ctx.clone())?;
    let _ = mod_obj.set("exports", initial_exports.clone());
    // Insert into cache BEFORE execution so circular CJS `require()` sees partial `module.exports`
    let _ = cache.set(abs_path, mod_obj.clone());

    let child_require = make_require_function(ctx, abs_path.to_string(), state.clone())?;
    let dir = dirname(abs_path).unwrap_or_else(|_| "/".to_string());

    let wrapper_src = format!(
        "(function(exports, require, module, __filename, __dirname) {{\n{js}\n}})"
    );
    let mut eval_opts = EvalOptions::default();
    eval_opts.global = true;
    eval_opts.promise = false;
    eval_opts.filename = Some(abs_path.to_string());

    let res: rquickjs::Result<()> = (|| {
        let wrapper: Function<'js> =
            ctx.eval_with_options(wrapper_src.into_bytes(), eval_opts)?;
        wrapper.call::<_, ()>((
            initial_exports,
            child_require,
            mod_obj.clone(),
            abs_path.to_string(),
            dir,
        ))?;
        Ok(())
    })();

    if let Err(err) = res {
        let _ = cache.remove(abs_path);
        return Err(err);
    }

    let _ = mod_obj.set("loaded", true);
    mod_obj.get::<_, Value<'js>>("exports")
}

pub(super) fn make_require_function<'js>(
    ctx: &Ctx<'js>,
    parent_path: String,
    state: CjsRequireState,
) -> rquickjs::Result<Function<'js>> {
    let req_state = state.clone();
    let req_parent = parent_path.clone();
    let req_fn = Function::new(
        ctx.clone(),
        move |ctx: Ctx<'js>, spec: String| -> rquickjs::Result<Value<'js>> {
            let cur_cwd = req_state
                .cwd
                .lock()
                .map(|g| g.clone())
                .unwrap_or_else(|_| "/".to_string());
            match resolve_js_module(
                req_state.vfs.as_ref(),
                &cur_cwd,
                &req_parent,
                &spec,
                &req_state.env,
                false,
            ) {
                Ok(ResolvedJsModule::VirtualPtc) => ctx.globals().get::<_, Value<'js>>("ptc"),
                Ok(ResolvedJsModule::File { path, source }) => {
                    load_abs_module_for_require(&ctx, &path, Some(source), &req_state)
                }
                Err(ModuleResolveError::PermissionDenied(err)) => Err(throw_vfs_error(&ctx, err)),
                Err(ModuleResolveError::NotFound(s)) => Err(throw_module_not_found(&ctx, &s)),
            }
        },
    )?;

    let res_state = state;
    let res_parent = parent_path;
    let resolve_fn = Function::new(
        ctx.clone(),
        move |ctx: Ctx<'js>, spec: String| -> rquickjs::Result<String> {
            let cur_cwd = res_state
                .cwd
                .lock()
                .map(|g| g.clone())
                .unwrap_or_else(|_| "/".to_string());
            match resolve_js_module(
                res_state.vfs.as_ref(),
                &cur_cwd,
                &res_parent,
                &spec,
                &res_state.env,
                false,
            ) {
                Ok(ResolvedJsModule::VirtualPtc) => Ok(VIRTUAL_PTC_MODULE.to_string()),
                Ok(ResolvedJsModule::File { path, .. }) => Ok(path),
                Err(ModuleResolveError::PermissionDenied(err)) => Err(throw_vfs_error(&ctx, err)),
                Err(ModuleResolveError::NotFound(s)) => Err(throw_module_not_found(&ctx, &s)),
            }
        },
    )?;

    let _ = req_fn.set("resolve", resolve_fn);
    if let Ok(cache) = get_require_cache(ctx) {
        let _ = req_fn.set("cache", cache);
    }
    Ok(req_fn)
}
