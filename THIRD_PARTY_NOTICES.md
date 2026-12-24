# Third-Party Notices

`nanocell` is licensed under the [MIT License](./LICENSE).

This repository bundles precompiled WebAssembly (WASI 0.3) components under `packages/toolbox/wasm/` and builds upon several open-source Rust and JavaScript projects. Their respective licenses and copyright notices are listed below.

---

## 1. Bundled WebAssembly (WASI 0.3) Components

| Artifact (`packages/toolbox/wasm/`) | Upstream Project | License | Notes |
| --- | --- | --- | --- |
| `brush.wasm` | [reubeno/brush](https://github.com/reubeno/brush) (`brush-core`, `brush-builtins`) | MIT | Built from a modified fork of `brush-core` with WASI 0.3 host-pipe splicing and Bash 5 fixes. Copyright (c) 2024 Reuben Olinsky. |
| `coreutils.wasm` | [uutils/coreutils](https://github.com/uutils/coreutils) | MIT | 78-in-1 Rust GNU coreutils multicall binary. Copyright (c) uutils developers. |
| `rg.wasm` | [BurntSushi/ripgrep](https://github.com/BurntSushi/ripgrep) | Unlicense OR MIT | Fast regex search tool. Copyright (c) Andrew Gallant. |
| `sed.wasm` | [uutils/sed](https://github.com/uutils/sed) | MIT | Rust stream editor. Copyright (c) uutils developers. |
| `diffutils.wasm` | [uutils/diffutils](https://github.com/uutils/diffutils) | MIT OR Apache-2.0 | Rust `diff` and `cmp` utilities. Copyright (c) uutils developers. |
| `awk-rs.wasm` | Rust AWK (`awk-rs` / `uutils/awk`) | MIT OR Apache-2.0 | Rust AWK implementation compiled to WASI 0.3. |
| `jaq.wasm` | [01mf02/jaq](https://github.com/01mf02/jaq) (`jaq-all`) | MIT | JSON query processor (`jq` / `jaq`). Copyright (c) Michael Färber. |
| `find.wasm` | `nanocell-find` (uses [BurntSushi/ripgrep `globset`](https://github.com/BurntSushi/ripgrep) & [BurntSushi/walkdir](https://github.com/BurntSushi/walkdir)) | MIT (deps: Unlicense OR MIT) | Pure-Rust WASI 0.3 `find` utility. |
| `tar.wasm` | `nanocell-tar` (uses [alexcrichton/tar-rs](https://github.com/alexcrichton/tar-rs) & [rust-lang/flate2-rs](https://github.com/rust-lang/flate2-rs)) | MIT (deps: MIT OR Apache-2.0) | Pure-Rust WASI 0.3 `tar` utility. |
| `strings.wasm` | `nanocell-strings` | MIT | Pure-Rust WASI 0.3 `strings` utility. |
| `curl.wasm` | `nanocell-curl` (`curl-wasi`, uses [rust-lang/flate2-rs](https://github.com/rust-lang/flate2-rs), [dropbox/rust-brotli](https://github.com/dropbox/rust-brotli), [KillingSpark/zstd-rs](https://github.com/KillingSpark/zstd-rs)) | MIT (deps: MIT / Apache-2.0 / BSD-3-Clause) | Pure-Rust WASI 0.3 `curl`-compatible HTTP client over `wasi:http/client`. |
| `wget.wasm` | `nanocell-curl` (`wget-wasi` frontend) | MIT (deps: MIT / Apache-2.0 / BSD-3-Clause) | Pure-Rust WASI 0.3 `wget`-compatible HTTP client sharing `nanocell-curl`. |
| `xh.wasm` | `nanocell-xh` (`xh-wasi`) | MIT (deps: MIT / Apache-2.0 / BSD-3-Clause) | Pure-Rust WASI 0.3 HTTPie-style (`xh`/`http`/`https`) HTTP client reusing `nanocell-curl`. |
| `git.wasm` | `nanocell-git` (uses [GitoxideLabs/gitoxide](https://github.com/GitoxideLabs/gitoxide) `gix`) | MIT (deps: MIT OR Apache-2.0) | Pure-Rust WASI 0.3 read-only Git client (`status`, `log`, `diff`, `show`, `blame`, `grep`, etc.). |

---

## 2. Core Native & Runtime Dependencies

| Project | License | Usage in `nanocell` |
| --- | --- | --- |
| [bytecodealliance/wasmtime](https://github.com/bytecodealliance/wasmtime) (`wasmtime`, `wasmtime-wasi`) | Apache-2.0 WITH LLVM-exception | Core Sandbox WASI 0.3 WebAssembly runtime, Cranelift AOT compiler, PoolingAllocator, epoch preemption. |
| [napi-rs/napi-rs](https://github.com/napi-rs/napi-rs) (`napi`, `napi-derive`, `napi-build`) | MIT | Zero-copy Node.js N-API v3 bindings (`crates/nanocell-napi`). |
| [rusqlite/rusqlite](https://github.com/rusqlite/rusqlite) & [SQLite](https://www.sqlite.org/copyright.html) | MIT (SQLite: Public Domain) | Embedded SQLite VFS with CAS deduplication, snapshots, and CoW overlay. |
| [tokio-rs/tokio](https://github.com/tokio-rs/tokio) | MIT | Async runtime driving concurrent WASI 0.3 pipelines and host pipes. |
| [DelSkayn/rquickjs](https://github.com/DelSkayn/rquickjs) & [QuickJS-NG](https://quickjs-ng.github.io/quickjs/) | MIT | Native in-process Core Sandbox JavaScript/TypeScript engine inside `crates/nanocell-core` / `crates/nanocell-napi`. |
| [oxc-project/oxc](https://github.com/oxc-project/oxc) (`oxc_parser`, `oxc_semantic`, `oxc_transformer`, `oxc_codegen`) | MIT | Native Rust TypeScript type stripping and ESM detection inside `crates/nanocell-core`. |
| [pydantic/monty](https://github.com/pydantic/monty) (`monty`, `monty-types`) | MIT AND Python-2.0.1 | Native in-process Core Sandbox Python 3 engine inside `crates/nanocell-core` / `crates/nanocell-napi`. |
| [astral-sh/ruff](https://github.com/astral-sh/ruff) (`ruff_python_parser`, `ruff_python_ast`, `ruff_python_codegen`) | MIT | Direct Python AST parser dependency of `crates/nanocell-core` (and transitive dependency of `monty`). |

### Weak Copyleft / Dual-Licensed Transitive Rust Crates
- `option-ext` (`MPL-2.0`): Used unmodified as a transitive Cargo dependency.
- `ittapi` / `ittapi-sys` (`GPL-2.0-only OR BSD-3-Clause`): Used under the `BSD-3-Clause` option.
- `r-efi` (`MIT OR Apache-2.0 OR LGPL-2.1-or-later`): Used under the `MIT OR Apache-2.0` option.

---

## 3. Optional External Dependencies & Protocol Attribution (Not Bundled)

| Package / Project | License | Notes |
| --- | --- | --- |
| [pithings/unkernel](https://github.com/pithings/unkernel) (`unkernel` guest kernel & distros, optional OS Sandbox) | MIT (host SDK/protocol) AND GPL-2.0-only (Linux kernel image) | **Not bundled** in this repository or in `nanocell_ffi` binaries. Loaded externally by path or downloaded on demand when users opt in to OS Sandbox Wasm-Linux execution. Its Linux kernel image is subject to `GPL-2.0-only`. |
| [NJannasch/unkernel-rs](https://github.com/NJannasch/unkernel-rs) | MIT OR Apache-2.0 | Host-side Wasmtime micro-VM protocol reference (`KWP1` patcher, atomic-wait rewrite, `kw_host_jit_*`, virtio-vsock, `kwtty`, 9P2000.L, SLiRP NAT) informing `crates/nanocell-os/src/wasm_os/`. |

---

## 4. License Texts & References

- **MIT License**: See [LICENSE](./LICENSE) in the root of this repository.
- **Apache License, Version 2.0 (with LLVM-exception where applicable)**: <https://www.apache.org/licenses/LICENSE-2.0> and <https://spdx.org/licenses/LLVM-exception.html>
- **Python Software Foundation License 2.0.1 (`Python-2.0.1`)**: <https://spdx.org/licenses/Python-2.0.1.html>
- **The Unlicense**: <https://unlicense.org/>
- **BSD 3-Clause License**: <https://spdx.org/licenses/BSD-3-Clause.html>
- **Mozilla Public License 2.0 (`MPL-2.0`)**: <https://www.mozilla.org/en-US/MPL/2.0/>
