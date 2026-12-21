//! Built-in Python HTTP native bridge module (`_nanocell_http`) for L1 Monty.
//!
//! The pure-Python `urllib`, `urllib3`, and `requests` packages now live as regular VFS modules
//! under `/usr/lib/nanocell/py/` (`crates/nanocell-core/stdlib/py/`), resolved through the unified
//! VFS stdlib loader in `monty.rs` & `stdlib.rs`.

use monty_types::{ExtFunctionResult, ModuleFile, MontyObject, MontyUuid};

use crate::stdlib::{PY_STDLIB_DIR, lookup_builtin_stdlib_file};

const HTTP_BRIDGE_UUID: MontyUuid = MontyUuid::from_u128(0x4e414e4f_43454c4c_48545450_4d4f4401);

/// Build the native `_nanocell_http` host-bridge module exposing `_nanocell_http.request`.
pub fn build_native_py_http_bridge_module() -> ExtFunctionResult {
    let m = MontyObject::module(
        "_nanocell_http",
        HTTP_BRIDGE_UUID,
        [(
            MontyObject::string("request"),
            MontyObject::function("_nanocell_http_request", None),
        )],
    );
    m.into()
}

/// Resolve a built-in Python HTTP module by fully-qualified dotted name.
///
/// Retained for backwards compatibility; `monty.rs` now resolves pure-Python stdlib modules
/// directly through the VFS search path (`/usr/lib/nanocell/ext/py` -> `/usr/lib/nanocell/py`).
pub fn resolve_builtin_py_http_module(module: &str) -> Option<ExtFunctionResult> {
    if module == "_nanocell_http" {
        return Some(build_native_py_http_bridge_module());
    }
    let rel_mod = module.replace('.', "/");
    let candidates = [
        format!("{PY_STDLIB_DIR}/{rel_mod}.py"),
        format!("{PY_STDLIB_DIR}/{rel_mod}/__init__.py"),
    ];
    for path in candidates {
        if let Some(source) = lookup_builtin_stdlib_file(&path) {
            return Some(ExtFunctionResult::ModuleFile(ModuleFile {
                path,
                source: source.to_string(),
            }));
        }
    }
    None
}
