These WIT files describe the WASI 0.3 interfaces imported by the `curl-wasi`
component (`wasi:http/client`, plus its `wasi:http/types` and `wasi:clock`
dependencies).

They are copied verbatim from Wasmtime 51.0.1 (`crates/wasi-http/src/p3/wit`)
so that `wit-bindgen` can resolve the same package versions the host links:

- Upstream: <https://github.com/bytecodealliance/wasmtime/tree/v51.0.1>
- License: Apache-2.0 WITH LLVM-exception (same as Wasmtime)

Only the interfaces needed to build this guest are vendored; no upstream code
is modified.
