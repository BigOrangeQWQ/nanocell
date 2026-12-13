# Shell & Command Conformance Report

This report records `nanocell`'s compatibility against two independent external test corpora comparing directly against real **GNU Bash 5** and **GNU coreutils/Unix** semantics:

1. **`vercel-labs/just-bash` Comparison Fixtures** (`comparison-tests/fixtures/*.fixture.json`) — **57 suites / 981 cases** recorded from real GNU Bash + standard Unix tools for AI agent sandboxes (`awk`, `sed`, `jq`, `grep`/`rg`, `find`, `ls`, `cat`, `cut`, `sort`, `uniq`, `tr`, `paste`, `tar`, pipes, redirections, loops, numeric FDs, etc.).
2. **`oils-for-unix/oils/spec`** (`spec/*.test.sh`) — **29 core Bash 5 specification suites / 598 runnable cases** covering shell grammar, quoting, word splitting, arithmetic, `[[ ... ]]`, here-docs, brace expansion, globs, arrays, parameter expansion, pipelines, redirections, and builtins.

All runs executed on **Node.js 24.15.0** with `@nanocell/core` (`auto` L2 ↔ L3 routing for `just-bash`, `l2` Brush for `oils/spec`), backed by `@nanocell/vfs` (`node:sqlite`) + `@nanocell/wasi-host`.

---

## Executive Summary

| Suite | Scope | Passed | Pass Rate | Timeouts / Errors | 100% Suites |
|---|---|---:|---:|---:|---:|
| **`vercel-labs/just-bash`** | 57 fixture files (981 real-Bash cases) | **939 / 981** | **95.7%** | `0` / `0` | **44 / 57** |
| **`oils-for-unix/oils/spec`** | 29 Bash 5 core specs (598 runnable cases) | **520 / 598** | **87.0%** | `1` / `0` | **4 / 29** (+10 suites ≥ 90%) |

---

## Real Bugs Caught & Fixed During Validation

Running these corpora exposed five real host/runtime bugs that unit tests had not triggered:

1. **WASI 0.3 `wasi-libc` preopen `/` vs `.` collision** ([`packages/wasi-host/src/host.ts`](../packages/wasi-host/src/host.ts))
   - **Symptom**: Exposing both `['/', rootFd]` and `['.', cwdFd]` caused `wasi-libc` path matching to resolve relative paths against `/` instead of `cwd` (initial `just-bash` score: **370/981 = 37.7%**).
   - **Fix**: Added `buildPreopenDirectories()` exposing `[cwd, '.']` plus top-level root directories (`'/work'`, `'/tmp'`, ...) when `cwd !== '/'`.
   - **Impact**: `just-bash` jumped from **37.7% → 84.7%** (+461 cases).

2. **Missing WASI 0.3 `setTimes` & `setTimesAt` descriptors** ([`packages/wasi-host/src/handle-table.ts`](../packages/wasi-host/src/handle-table.ts))
   - **Symptom**: `uutils/coreutils`'s `touch -d`/`-t` failed, breaking timestamp sorting and glob tests.
   - **Fix**: Implemented `setTimes` / `setTimesAt` on `ManagedDescriptor`.
   - **Impact**: `ls-sort-by-time` reached **5/5 (100%)** and `oils/spec/glob` reached **26/27 (96%)**.

3. **GNU `grep` parity adapter over `ripgrep 16.0.0`** ([`packages/runtime-brush/src/grep-adapter.ts`](../packages/runtime-brush/src/grep-adapter.ts))
   - **Fix**: Added `WasiBinaryEntry.run` hook in `@nanocell/wasi-host` and a thin `grep` adapter backed 100% by `rg.wasm` handling `-h`, `--include`/`--exclude`, `-c --include-zero`, `<stdin>` → `(standard input)`, repeated `-`, `-L` GNU exit status, `-q` short-circuiting, `-f /dev/null`, and IO error exit code 2.
   - **Impact**: All 4 `grep` suites reached **114 / 114 (100%)** (+47 cases).

4. **`rust-jaq` CLI flags & WASI exit codes** ([`packages/runtime-brush/rust-jaq/src/main.rs`](../packages/runtime-brush/rust-jaq/src/main.rs))
   - **Fix**: Added `--arg`, `--argjson`, `--rawfile`, `--slurpfile`, `--args`, `--jsonargs`, `$ARGS` (`{positional, named}`), `-R`/`--raw-input` (multi-file + `-` stream concatenation), `-j`, `-S`, `-f`, and `std::process::exit(code)` for exact WASI `exit-with-code(2)`.
   - **Impact**: All 4 `jq` suites reached **61 / 61 (100%)** (+33 cases).

5. **L3 `unkernel` 9p cache coherency after VFS rollback/external mutation** ([`packages/runtime-wasm-os/src/wasm-os-runtime.ts`](../packages/runtime-wasm-os/src/wasm-os-runtime.ts))
   - **Symptom**: `unkernel` mounts 9p with `metatimeout=1000,cache=0x3`. Deleting/rolling back a file via `@nanocell/vfs` within 1s left a stale positive dentry in Linux's dcache, causing `tar -cf archive.tar` to send `TLOPEN` instead of `TCREATE` and fail with `ENOENT`.
   - **Fix**: Track `rawVfs.getRev()` across L3 calls; when external L1/L2/host/rollback mutations bump `rev`, flush Linux's 9p dentry/page caches via `echo 3 > /proc/sys/vm/drop_caches` (~1.5 ms, 0 ms when unchanged).
   - **Impact**: `tar` jumped from **2/10 → 10/10 (100%)** (+8 cases).

6. **Userspace `devfs` (`VirtualDeviceRegistry`) & Streaming `/dev/fd/<n>` Process Substitution** ([`packages/wasi-host/src/devices.ts`](../packages/wasi-host/src/devices.ts), [`packages/wasi-host/src/process.ts`](../packages/wasi-host/src/process.ts), [`packages/runtime-brush/rust/src/main.rs`](../packages/runtime-brush/rust/src/main.rs))
   - **Fix**: Built a pluggable userspace `devfs` supporting `/dev/null`, `/dev/zero`, `/dev/full` (`ENOSPC`), `/dev/urandom`/`/dev/random` (with optional `randomSeed`), `/dev/tty` (`ENXIO`), `/dev/stdin`/`stdout`/`stderr`, custom host devices (`cell.registerDevice`), and per-child streaming `/dev/fd/<n>` virtual pipes wired over `nanocell:host/process` (`extra-fds`, `write-fd`, `close-fd`, `try-read-fd`) without touching `brush-core`.
   - **Impact**: `process-substitution` jumped from **10/35 → 29/35 (83%, 100% of runtime cases)** (+19 cases), `oils/spec/pipeline` jumped from **16/19 → 18/19 (95%)**, pushing `just-bash` to **95.7%** with zero L3 dependency for `<(...)` / `>(...)`.

7. **Pure-Rust `find.wasm` (760 KiB), `tar.wasm` (290 KiB) & `strings.wasm` (130 KiB) in L2 WASI Toolbox** ([`packages/runtime-brush/rust-find`](../packages/runtime-brush/rust-find), [`packages/runtime-brush/rust-tar`](../packages/runtime-brush/rust-tar), [`packages/runtime-brush/rust-strings`](../packages/runtime-brush/rust-strings))
   - **Addition**: Compiled pure-Rust `walkdir`+`globset` (`find`), `tar`+`flate2`/`miniz_oxide` (`tar`, full gzip support, zero C deps), and zero-dep GNU-compatible `strings` (`-n`/`-<N>`, `-t o/d/x`, `-o`, `-f`, `-e s/S/b/l/B/L`, `-w`, `-s`, `-a`, stdin/multi-file streaming) to `wasm32-wasip3` and removed `find`/`tar` from L3 static routing.
   - **Impact**: `find` (**25/25 = 100%**), `tar` (**10/10 = 100%**), and `strings` (**11/11 = 100%** in `strings-split`) now run natively on L2 — **minimal L2-only deployment (`l3: false`, zero Linux VM) reaches 939/981 (95.7%) on `just-bash`** with zero L3 escalation.

---

## 1. `vercel-labs/just-bash` Detailed Results (939 / 981 — 95.7%)

### 44 Suites Passing at 100%

- **Unix Text & Data Tools**: `awk` (22/22), `sed` (27/27), `sed-global-gaps` (6/6), `jq` (28/28), `jq-arg` (16/16), `jq-args-positional` (9/9), `jq.raw-input` (8/8), `grep` (32/32), `grep-stdin-operand` (27/27), `grep-files-without-match` (29/29), `grep-patterns-from-file` (26/26), `cat` (9/9), `cat-show` (22/22), `cut` (17/17), `head-tail` (22/22), `paste` (18/18), `tr` (16/16), `uniq` (16/16), `yes` (8/8), `basename-dirname` (15/15), `strings-split` (11/11)
- **Filesystem, Search & Archives (100% Pure L2 WASI — zero L3 needed)**: `find` (**25/25**, pure-Rust `walkdir`+`globset` WASI 0.3), `tar` (**10/10**, pure-Rust `tar`+`flate2` WASI 0.3), `ls` (12/12), `ls-classify` (2/2), `ls-literal-operands` (4/4), `ls-operand-grouping` (6/6), `ls-sort-by-time` (5/5), `glob` (10/10)
- **Shell Pipes, Redirections & Semantics**: `test` (41/41), `pipeline-stdin` (30/30), `group-stdin` (25/25), `pipes-redirections` (23/23), `numeric-fds` (20/20), `loop-redirections` (18/18), `loop-redirections-stdin` (15/15), `echo` (10/10), `array-default-assignment` (10/10), `export` (9/9), `nounset-quoted-default` (9/9), `here-document` (5/5), `positional-default-assignment` (5/5), `substitution-desync` (5/5), `alias` (3/3)

### Remaining Failures (Only 42 / 981)

| Category | Suites | Failures | Root Cause |
|---|---|---:|---|
| **1. Upstream `brush` parser quirks on `<(...)` word-splitting** | `process-substitution-parser` (11), `process-substitution` (6) | **17** | Upstream `brush` lexer splits `a<(true)c` into 3 words instead of 1; all runtime `<(...)` / `>(...)` streaming pipes pass. |
| **2. Missing `column` / `mktemp` nuances** | `column-join` (6), `mktemp` (6) | **12** | `column` not bundled in `uutils/coreutils`; `mktemp` template/`$TMPDIR` differences vs GNU. |
| **3. Misc Shell / Coreutils edge cases** | `bare-fd-variable` (3), `redirection-transactions` (2), `wc` (2), `cd` (1), `loop-break-status` (1), `loop-redirection-order` (1), `rg-grep-tool` (1), `sort` (1), `text-processing` (1) | **13** | Minor `brush-core` / `uutils` / `rg` edge cases. |

---

## 2. `oils-for-unix/oils/spec` Detailed Results (520 / 598 — 87.0%)

Note: 325 cases in these 29 files require Oils-specific Python helper scripts (`$REPO_ROOT`, `argv.py`, `printenv.py`, `$SH`) or are marked `N-I bash` / `BUG bash` without a Bash expectation and were excluded by the harness.

| Spec File | Passed / Run | Rate | Notes |
|---|---:|---:|---|
| `here-doc.test.sh` | 27 / 27 | **100%** | |
| `dbracket.test.sh` | 37 / 37 | **100%** | |
| `for-expr.test.sh` | 9 / 9 | **100%** | |
| `word-split.test.sh` | 9 / 9 | **100%** | |
| `arith.test.sh` | 62 / 64 | **97%** | |
| `quote.test.sh` | 29 / 30 | **97%** | |
| `glob.test.sh` | 26 / 27 | **96%** | Only escaped `-` in char class differs |
| `brace-expansion.test.sh` | 48 / 51 | **94%** | |
| `redirect.test.sh` | 13 / 14 | **93%** | |
| `command-sub.test.sh` | 22 / 24 | **92%** | |
| `builtin-set.test.sh` | 11 / 12 | **92%** | |
| `case_.test.sh` | 10 / 11 | **91%** | |
| `var-op-test.test.sh` | 20 / 22 | **91%** | |
| `var-op-strip.test.sh` | 14 / 16 | 88% | |
| `var-op-slice.test.sh` | 12 / 14 | 86% | |
| `pipeline.test.sh` | 18 / 19 | **95%** | Only `stdout_stderr.py` helper test fails (`/dev/urandom` + `SIGPIPE` now pass!) |
| `builtin-read.test.sh` | 16 / 19 | 84% | |
| `if_.test.sh` | 4 / 5 | 80% | |
| `builtin-echo.test.sh` | 13 / 17 | 76% | |
| `builtin-printf.test.sh` | 37 / 51 | 73% | Upstream `brush` `printf` width/precision parser (`%06s`, `%6.0s`) |
| `loop.test.sh` | 19 / 26 | 73% | 1 timeout on deliberate infinite-loop/subshell `continue` edge case |
| `array-assoc.test.sh` | 24 / 34 | 71% | Exotic Bash assoc-array quirks (`declare -A` indexed coercion, `eval_unsafe_arith`) |
| `assign.test.sh` | 12 / 17 | 71% | |
| `var-op-patsub.test.sh` | 16 / 23 | 70% | |
| `builtin-eval-source.test.sh` | 9 / 13 | 69% | |
| `subshell.test.sh` | 1 / 2 | 50% | |
| `var-op-len.test.sh` | 2 / 4 | 50% | |
| `array-assign.test.sh` | 0 / 1 | 0% | |
| `array-basic.test.sh` | 0 / 0 | — | All cases use `argv.py` |
