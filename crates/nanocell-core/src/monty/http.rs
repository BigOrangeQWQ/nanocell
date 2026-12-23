//! Built-in Python HTTP native bridge module (`_nanocell_http`) for Monty.
//!
//! The pure-Python `urllib`, `urllib3`, and `requests` packages now live as regular VFS modules
//! under `/usr/lib/nanocell/py/` (`crates/nanocell-core/stdlib/py/`), resolved through the unified
//! VFS stdlib loader in `monty.rs` & `stdlib.rs`.

use monty_types::{ExtFunctionResult, MontyObject, MontyUuid};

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
