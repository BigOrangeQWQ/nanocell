//! Built-in Python HTTP libraries for L1 Monty (`urllib`, `urllib3`, `requests`).
//!
//! All three libraries share the single Rust host function `_nanocell_http_request`,
//! which routes every outbound request and redirect hop through `nanocell_engine::NetworkPolicy`.

use monty_types::{ExtFunctionResult, ModuleFile, MontyObject, MontyUuid};

const HTTP_BRIDGE_UUID: MontyUuid = MontyUuid::from_u128(0x4e414e4f_43454c4c_48545450_4d4f4401);

/// Resolve a built-in Python HTTP module by fully-qualified dotted name.
pub fn resolve_builtin_py_http_module(module: &str) -> Option<ExtFunctionResult> {
    if module == "_nanocell_http" {
        let m = MontyObject::module(
            "_nanocell_http",
            HTTP_BRIDGE_UUID,
            [(
                MontyObject::string("request"),
                MontyObject::function("_nanocell_http_request", None),
            )],
        );
        return Some(m.into());
    }
    let (path, source) = match module {
        "urllib" => (
            "/__nanocell_stdlib__/urllib/__init__.py",
            include_str!("py_http/urllib/__init__.py"),
        ),
        "urllib.parse" => (
            "/__nanocell_stdlib__/urllib/parse.py",
            include_str!("py_http/urllib/parse.py"),
        ),
        "urllib.error" => (
            "/__nanocell_stdlib__/urllib/error.py",
            include_str!("py_http/urllib/error.py"),
        ),
        "urllib.request" => (
            "/__nanocell_stdlib__/urllib/request.py",
            include_str!("py_http/urllib/request.py"),
        ),
        "urllib3" => (
            "/__nanocell_stdlib__/urllib3/__init__.py",
            include_str!("py_http/urllib3/__init__.py"),
        ),
        "urllib3.exceptions" => (
            "/__nanocell_stdlib__/urllib3/exceptions.py",
            include_str!("py_http/urllib3/exceptions.py"),
        ),
        "urllib3.response" => (
            "/__nanocell_stdlib__/urllib3/response.py",
            include_str!("py_http/urllib3/response.py"),
        ),
        "urllib3.poolmanager" => (
            "/__nanocell_stdlib__/urllib3/poolmanager.py",
            include_str!("py_http/urllib3/poolmanager.py"),
        ),
        "requests" => (
            "/__nanocell_stdlib__/requests/__init__.py",
            include_str!("py_http/requests/__init__.py"),
        ),
        "requests.exceptions" => (
            "/__nanocell_stdlib__/requests/exceptions.py",
            include_str!("py_http/requests/exceptions.py"),
        ),
        "requests.auth" => (
            "/__nanocell_stdlib__/requests/auth.py",
            include_str!("py_http/requests/auth.py"),
        ),
        "requests.models" => (
            "/__nanocell_stdlib__/requests/models.py",
            include_str!("py_http/requests/models.py"),
        ),
        "requests.sessions" => (
            "/__nanocell_stdlib__/requests/sessions.py",
            include_str!("py_http/requests/sessions.py"),
        ),
        _ => return None,
    };
    Some(ExtFunctionResult::ModuleFile(ModuleFile {
        path: path.to_string(),
        source: source.to_string(),
    }))
}
