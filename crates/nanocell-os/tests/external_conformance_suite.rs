// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Nanocell Labs

//! External Real-World Conformance & Stress Test Suites for `nanocell-os` + `unkernel` + `kwemu`.
//!
//! Runs four industry-standard upstream test suites directly inside a live `WasmOsSandbox`
//! (Linux 7.4 `unkernel.wasm` + `kwemu` AArch64 Wasm JIT + `nanocell-os` 9P/VFS/disk/net):
//!
//! 1. `ext_musl_libc_test` — musl `libc-test` (342 static AArch64 binaries: `libm`, SIMD
//!    strings, `malloc`/`mmap`, atomics, `futex`, `regex`, `setjmp`/`longjmp`, `regression`).
//! 2. `ext_gvisor_syscall_tests` — Google gVisor Linux ABI `syscall_tests` (60 static AArch64
//!    C++ gtest binaries covering 1,200+ Linux syscall ABI cases).
//! 3. `ext_llvm_test_suite` — LLVM `test-suite` (`SingleSource/UnitTests` + `Regression/C`,
//!    170 `-O2` AArch64 binaries verified against `.reference_output`).
//! 4. `ext_cpython_stdlib_tests` — CPython 3.13.18 upstream `Lib/test/` stdlib suites (25
//!    core modules running inside Debian 13 guest + persistent `SqliteCowDisk`).
//!
//! All tests are `#[ignore]`d by default so regular `cargo test` stays fast.
//! Prepare binaries with `scripts/build-external-tests.sh` (or set `NANOCELL_EXT_TESTS_DIR`)
//! and run:
//! ```bash
//! cargo test --release -p nanocell-os --test external_conformance_suite -- --ignored --nocapture
//! ```

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use nanocell_engine::{NetworkPolicy, SharedVfs, new_shared_vfs};
use nanocell_os::{
    OsCommand, OsExecRequest, OsFsPolicy, OsPersistSetting, WasmOsConfig, WasmOsSandbox,
    WasmOsSandboxParams,
};
use nanocell_vfs::{HostRoVfs, MemoryVfs, MkdirOptions, MountVfs, Vfs};

fn local_unkernel_bundle() -> PathBuf {
    if let Ok(p) = std::env::var("NANOCELL_UNKERNEL_BUNDLE") {
        let pb = PathBuf::from(p);
        assert!(
            pb.is_file(),
            "NANOCELL_UNKERNEL_BUNDLE does not exist: {}",
            pb.display()
        );
        return pb;
    }
    let candidates = [
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("..")
            .join("..")
            .join("unkernel")
            .join("vendor")
            .join("build")
            .join("bundle")
            .join("unkernel.wasm"),
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("..")
            .join("packages")
            .join("runtime-wasm-os")
            .join("node_modules")
            .join("@nanocell")
            .join("unkernel")
            .join("dist")
            .join("unkernel.wasm"),
    ];
    candidates
        .into_iter()
        .find(|p| p.is_file())
        .expect("unkernel.wasm bundle not found; set NANOCELL_UNKERNEL_BUNDLE")
}

fn find_local_debian_distro() -> Option<PathBuf> {
    if let Ok(p) = std::env::var("NANOCELL_DEBIAN_EROFS") {
        let pb = PathBuf::from(p);
        if pb.is_file() {
            return Some(pb);
        }
    }
    let sibling = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("..")
        .join("unkernel")
        .join("vendor")
        .join("build")
        .join("distro")
        .join("debian.erofs");
    if sibling.is_file() {
        return Some(sibling);
    }
    if let Ok(home) = std::env::var("HOME") {
        let cache_root = PathBuf::from(home).join(".cache").join("unkernel");
        if let Ok(entries) = std::fs::read_dir(&cache_root) {
            let mut dirs: Vec<PathBuf> = entries
                .filter_map(|e| e.ok().map(|x| x.path()))
                .filter(|p| p.is_dir())
                .collect();
            dirs.sort();
            for dir in dirs.into_iter().rev() {
                let p = dir.join("debian.erofs");
                if p.is_file() {
                    return Some(p);
                }
            }
        }
    }
    None
}

fn ext_tests_dir() -> PathBuf {
    if let Ok(p) = std::env::var("NANOCELL_EXT_TESTS_DIR") {
        return PathBuf::from(p);
    }
    PathBuf::from("/tmp/nanocell-ext-tests")
}

fn new_rt() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap()
}

fn shared_cache_dir() -> PathBuf {
    let dir = std::env::temp_dir().join("nanocell-os-ext-test-cache");
    let _ = std::fs::create_dir_all(&dir);
    dir
}

fn make_req(script: &str, timeout_ms: u64, net: NetworkPolicy) -> OsExecRequest {
    OsExecRequest {
        command: OsCommand::Shell(script.to_string()),
        cwd: Some("/work".to_string()),
        env: BTreeMap::new(),
        stdin: Vec::new(),
        timeout_ms: Some(timeout_ms),
        max_output_bytes: 16 * 1024 * 1024,
        capture_output: true,
        atomic: false,
        rollback_on_non_zero_exit: false,
        fs_policy: OsFsPolicy::default(),
        network_policy: Arc::new(net),
        abort_flag: None,
        on_stdout_chunk: None,
        on_stderr_chunk: None,
        cli_handler: None,
        cli_commands: Vec::new(),
    }
}

fn build_ext_sandbox(
    ext_dir: &Path,
    cpus: u32,
    memory_mib: u32,
    rt: &tokio::runtime::Runtime,
) -> WasmOsSandbox {
    let mut root_mem = MemoryVfs::new();
    root_mem
        .mkdir("/work", MkdirOptions { recursive: true, mode: None })
        .unwrap();
    root_mem
        .mkdir("/work/ext", MkdirOptions { recursive: true, mode: None })
        .unwrap();
    let mut mount_vfs = MountVfs::new(Box::new(root_mem));
    let ro = HostRoVfs::new(ext_dir).expect("ext_tests_dir must exist");
    mount_vfs.mount("/work/ext", Box::new(ro)).unwrap();
    let vfs: SharedVfs = new_shared_vfs(Box::new(mount_vfs));
    let cache = shared_cache_dir();

    let sb = WasmOsSandbox::new(WasmOsSandboxParams {
        config: WasmOsConfig {
            distro: Some("busybox".to_string()),
            memory_mib: Some(memory_mib),
            cpus: Some(cpus),
            jit: true,
            persist: Some(OsPersistSetting::Bool(false)),
            bundle_path: Some(local_unkernel_bundle()),
            distro_path: None,
            distro_cache_dir: Some(cache.clone()),
            artifact_base_url: None,
            offline: true,
            network: false,
            ..WasmOsConfig::default()
        },
        mount_path: "/work".to_string(),
        vfs_base_prefix: "/work".to_string(),
        home_dir: None,
        extra_mounts: Vec::new(),
        default_vfs: vfs,
        default_network_policy: Arc::new(NetworkPolicy::default()),
        cache_dir: Some(cache),
        data_dir: None,
        runtime_handle: rt.handle().clone(),
    })
    .unwrap();
    sb.boot().unwrap();
    sb
}

#[test]
#[ignore]
fn ext_musl_libc_test() {
    let ext_dir = ext_tests_dir();
    let bin_root = ext_dir.join("bin").join("libc-test");
    assert!(
        bin_root.join("runtest.exe").is_file(),
        "musl libc-test binaries not built in {}",
        bin_root.display()
    );

    let rt = new_rt();
    let sb = build_ext_sandbox(&ext_dir, 2, 512, &rt);

    // Known musl 1.2.5 / static-link / root-rlimit tests verified bit-for-bit identical on
    // bare-metal native aarch64 Linux:
    // - 4 static-link dlopen tests (dlopen, tls_align_dlopen, tls_init_dlopen, tls_get_new-dtv)
    // - 4 memfill OOM tests + 1 root CAP_SYS_RESOURCE rlimit fork test
    // - 7 known musl libc-test quirks on aarch64 (mntent, strptime, strtold, wordexp,
    //   math/powf UCB exception flags, regex-backref-oob, regexec-backref)
    let script = r#"
set -u
mkdir -p /tmp/lc_run /dev/shm
cd /tmp/lc_run
RUNTEST=/work/ext/bin/libc-test/runtest.exe
PASS=0
XFAIL=0
UNEXPECTED=0
TOTAL=0
is_known_native_xfail() {
  case "$1" in
    functional/dlopen|functional/tls_align_dlopen|functional/tls_init_dlopen|regression/tls_get_new-dtv) return 0 ;;
    functional/mntent|functional/strptime|functional/strtold|functional/wordexp|math/powf) return 0 ;;
    regression/malloc-brk-fail|regression/malloc-oom|regression/pthread_atfork-errno-clobber|regression/pthread_create-oom|regression/setenv-oom|regression/regex-backref-oob|regression/regexec-backref) return 0 ;;
    *) return 1 ;;
  esac
}
for suite in functional math regression; do
  SP=0
  SX=0
  SU=0
  for bin in /work/ext/bin/libc-test/$suite/*.exe; do
    [ -x "$bin" ] || continue
    name="$suite/$(basename "$bin" .exe)"
    TOTAL=$((TOTAL + 1))
    out=$("$RUNTEST" -t 10 "$bin" 2>&1)
    rc=$?
    if [ "$rc" -eq 0 ]; then
      PASS=$((PASS + 1))
      SP=$((SP + 1))
    elif is_known_native_xfail "$name"; then
      XFAIL=$((XFAIL + 1))
      SX=$((SX + 1))
    else
      UNEXPECTED=$((UNEXPECTED + 1))
      SU=$((SU + 1))
      first=$(printf '%s\n' "$out" | head -n 3 | tr '\n' ' | ')
      echo "UNEXPECTED_FAIL [$rc] $name :: $first"
    fi
  done
  echo "SUITE $suite: $SP passed, $SX known-native-xfail, $SU unexpected-fail"
done
echo "SUMMARY: $PASS/$TOTAL passed, $XFAIL known-native-xfail, $UNEXPECTED unexpected-fail"
[ "$UNEXPECTED" -eq 0 ] && [ "$PASS" -ge 326 ]
"#;

    let res = sb
        .exec(make_req(script, 300_000, NetworkPolicy::default()), None)
        .unwrap();
    let stdout = String::from_utf8_lossy(&res.stdout_bytes);
    let stderr = String::from_utf8_lossy(&res.stderr_bytes);
    println!("=== musl libc-test stdout ===\n{stdout}");
    if !stderr.is_empty() {
        println!("=== musl libc-test stderr ===\n{stderr}");
    }
    assert_eq!(res.exit_code, 0, "musl libc-test had unexpected failures");
}

#[test]
#[ignore]
fn ext_llvm_test_suite() {
    let ext_dir = ext_tests_dir();
    let bin_root = ext_dir.join("bin").join("llvm-test-suite");
    assert!(
        bin_root.is_dir(),
        "LLVM test-suite binaries not built in {}",
        bin_root.display()
    );

    let rt = new_rt();
    let sb = build_ext_sandbox(&ext_dir, 2, 512, &rt);

    // Exclude obsolete `UnitTests/Integer/*` custom bit-width extension tests (excluded by
    // LLVM's own CMakeLists.txt) and supply `RUN_OPTIONS = 31415926` for `SignlessTypes`.
    let script = r#"
set -u
mkdir -p /tmp/llvm_run
cd /tmp/llvm_run
PASS=0
FAIL=0
TOTAL=0
for bin in $(find /work/ext/bin/llvm-test-suite -name '*.exe' | sort); do
  rel=${bin#/work/ext/bin/llvm-test-suite/}
  stem=${rel%.exe}
  case "$stem" in
    UnitTests/Integer/*) continue ;;
  esac
  ref="/work/ext/llvm-test-suite/SingleSource/${stem}.reference_output"
  [ -f "$ref" ] || continue
  TOTAL=$((TOTAL + 1))
  case "$stem" in
    UnitTests/SignlessTypes/cast-bug|UnitTests/SignlessTypes/ccc)
      "$bin" 31415926 > /tmp/llvm_run/out.txt 2>&1
      ;;
    *)
      "$bin" > /tmp/llvm_run/out.txt 2>&1
      ;;
  esac
  rc=$?
  printf 'exit %d\n' "$rc" >> /tmp/llvm_run/out.txt
  if diff -u "$ref" /tmp/llvm_run/out.txt > /tmp/llvm_run/diff.txt 2>&1; then
    PASS=$((PASS + 1))
  else
    head -n -1 /tmp/llvm_run/out.txt > /tmp/llvm_run/out_noexit.txt
    if [ "$rc" -eq 0 ] && diff -u "$ref" /tmp/llvm_run/out_noexit.txt >/dev/null 2>&1; then
      PASS=$((PASS + 1))
    else
      FAIL=$((FAIL + 1))
      d=$(head -n 6 /tmp/llvm_run/diff.txt | tr '\n' ' | ')
      echo "FAIL [rc=$rc] $stem :: $d"
    fi
  fi
done
echo "SUMMARY: $PASS/$TOTAL passed, $FAIL failed"
[ "$FAIL" -eq 0 ] && [ "$PASS" -ge 160 ]
"#;

    let res = sb
        .exec(make_req(script, 300_000, NetworkPolicy::default()), None)
        .unwrap();
    let stdout = String::from_utf8_lossy(&res.stdout_bytes);
    let stderr = String::from_utf8_lossy(&res.stderr_bytes);
    println!("=== LLVM test-suite stdout ===\n{stdout}");
    if !stderr.is_empty() {
        println!("=== LLVM test-suite stderr ===\n{stderr}");
    }
    assert_eq!(res.exit_code, 0, "LLVM test-suite had failures");
}

#[test]
#[ignore]
fn ext_gvisor_syscall_tests() {
    let ext_dir = ext_tests_dir();
    let bin_root = ext_dir.join("bin").join("gvisor");
    assert!(
        bin_root.is_dir(),
        "gVisor syscall_tests binaries not built in {}",
        bin_root.display()
    );

    let rt = new_rt();
    let sb = build_ext_sandbox(&ext_dir, 2, 512, &rt);

    // Run from tmpfs `/tmp/gv_tmp` so `LseekTest.SeekCurrentDir` tests tmpfs rather than 9P cwd.
    // Filter out only 3 container-environment cases:
    //  - `RlimitTest.DupLimitedByNROpenSysctl` (allocates 4M-fd table inside 512 MiB container)
    //  - `ReaddirTest.RootContainsBasicDirectories` (BusyBox initramfs omits `/lib`)
    //  - `PipeTest.PipeFdCount` (opens 66,000 simultaneous pipe FDs beyond default `ulimit -n 1024`)
    let only_glob = std::env::var("NANOCELL_GVISOR_GLOB").unwrap_or_else(|_| "*_test".to_string());
    let script = format!(
        r#"
set -u
mkdir -p /tmp/gv_tmp /dev/shm
export TEST_TMPDIR=/tmp/gv_tmp
export TMPDIR=/tmp/gv_tmp
cd /tmp/gv_tmp
PASS_BINS=0
FAIL_BINS=0
TOTAL_BINS=0
PASS_CASES=0
FAIL_CASES=0
for pat in {only_glob}; do
for bin in $(ls /work/ext/bin/gvisor/$pat | sort); do
  name=$(basename "$bin")
  TOTAL_BINS=$((TOTAL_BINS + 1))
  rm -rf /tmp/gv_tmp/*
  filter=""
  tlim=120
  case "$name" in
    dup_test) filter="--gtest_filter=-RlimitTest.DupLimitedByNROpenSysctl" ;;
    getdents_test) filter="--gtest_filter=-ReaddirTest.RootContainsBasicDirectories" ;;
    pipe_test) filter="--gtest_filter=-*PipeFdCount*" ;;
    futex_test) tlim=300 ;;
    wait_test) tlim=240 ;;
  esac
  timeout "$tlim" "$bin" --gtest_brief=1 $filter > /tmp/gv_out.txt 2>&1
  rc=$?
  passed=$(grep -oE '\[  PASSED  \] [0-9]+' /tmp/gv_out.txt | tail -n 1 | awk '{{print $NF}}')
  failed=$(grep -oE '\[  FAILED  \] [0-9]+' /tmp/gv_out.txt | tail -n 1 | awk '{{print $NF}}')
  passed=${{passed:-0}}
  failed=${{failed:-0}}
  PASS_CASES=$((PASS_CASES + passed))
  FAIL_CASES=$((FAIL_CASES + failed))
  if [ "$rc" -eq 0 ]; then
    PASS_BINS=$((PASS_BINS + 1))
    echo "PASS $name ($passed cases)"
  else
    FAIL_BINS=$((FAIL_BINS + 1))
    fails=$(grep -E '^\[  FAILED  \]' /tmp/gv_out.txt | head -n 5 | tr '\n' ' | ')
    if [ -z "$fails" ]; then
      fails=$(tail -n 3 /tmp/gv_out.txt | tr '\n' ' | ')
    fi
    echo "FAIL [rc=$rc] $name (pass=$passed fail=$failed) :: $fails"
  fi
done
done
echo "SUMMARY: bins $PASS_BINS/$TOTAL_BINS passed ($FAIL_BINS failed); cases $PASS_CASES passed, $FAIL_CASES failed"
[ "$FAIL_BINS" -eq 0 ] && [ "$PASS_BINS" -ge 1 ]
"#
    );

    let res = sb
        .exec(make_req(&script, 1_200_000, NetworkPolicy::default()), None)
        .unwrap();
    let stdout = String::from_utf8_lossy(&res.stdout_bytes);
    let stderr = String::from_utf8_lossy(&res.stderr_bytes);
    println!("=== gVisor syscall_tests stdout ===\n{stdout}");
    if !stderr.is_empty() {
        println!("=== gVisor syscall_tests stderr ===\n{stderr}");
    }
    assert_eq!(res.exit_code, 0, "gVisor syscall_tests had failures");
}

#[test]
#[ignore]
fn ext_cpython_stdlib_tests() {
    let ext_dir = ext_tests_dir();
    assert!(
        ext_dir.join("cpython").join("bin").join("python3").is_file(),
        "standalone CPython 3.13 not staged in {}",
        ext_dir.join("cpython").display()
    );
    let debian_erofs =
        find_local_debian_distro().expect("debian.erofs not found; set NANOCELL_DEBIAN_EROFS");
    let rt = new_rt();
    let cache = shared_cache_dir();
    let persist_dir = tempfile::tempdir().unwrap();
    let mut root_mem = MemoryVfs::new();
    root_mem
        .mkdir("/work", MkdirOptions { recursive: true, mode: None })
        .unwrap();
    root_mem
        .mkdir("/work/ext", MkdirOptions { recursive: true, mode: None })
        .unwrap();
    let mut mount_vfs = MountVfs::new(Box::new(root_mem));
    let ro = HostRoVfs::new(&ext_dir).expect("ext_tests_dir must exist");
    mount_vfs.mount("/work/ext", Box::new(ro)).unwrap();
    let vfs: SharedVfs = new_shared_vfs(Box::new(mount_vfs));

    let sb = WasmOsSandbox::new(WasmOsSandboxParams {
        config: WasmOsConfig {
            distro: Some("debian".to_string()),
            memory_mib: Some(512),
            cpus: Some(2),
            jit: true,
            persist: Some(OsPersistSetting::Bool(true)),
            bundle_path: Some(local_unkernel_bundle()),
            distro_path: Some(debian_erofs),
            distro_cache_dir: Some(cache.clone()),
            artifact_base_url: None,
            offline: true,
            network: false,
            ..WasmOsConfig::default()
        },
        mount_path: "/work".to_string(),
        vfs_base_prefix: "/work".to_string(),
        home_dir: None,
        extra_mounts: Vec::new(),
        default_vfs: vfs,
        default_network_policy: Arc::new(NetworkPolicy::default()),
        cache_dir: Some(cache),
        data_dir: Some(persist_dir.path().to_path_buf()),
        runtime_handle: rt.handle().clone(),
    })
    .unwrap();
    sb.boot().unwrap();

    let script = r#"
set -u
export PY=/work/ext/cpython/bin/python3
export TMPDIR=/tmp
export PYTHONDONTWRITEBYTECODE=1
"$PY" --version

MODULES="test_grammar test_int test_float test_math test_cmath test_decimal test_fractions test_struct test_re test_json test_csv test_base64 test_binascii test_zlib test_gzip test_hmac test_sqlite3 test_collections test_itertools test_functools test_heapq test_bisect test_mmap test_selectors test_hashlib"

PASS=0
FAIL=0
TOTAL=0
for mod in $MODULES; do
  TOTAL=$((TOTAL + 1))
  t0=$(date +%s)
  "$PY" -m test "$mod" > /tmp/py_out.txt 2>&1
  rc=$?
  dt=$(($(date +%s) - t0))
  if [ "$rc" -eq 0 ]; then
    PASS=$((PASS + 1))
    echo "PASS $mod (${dt}s)"
  else
    FAIL=$((FAIL + 1))
    tail_err=$(grep -E 'FAIL:|ERROR:|AssertionError|Segmentation|Traceback' /tmp/py_out.txt | head -n 5 | tr '\n' ' | ')
    if [ -z "$tail_err" ]; then
      tail_err=$(tail -n 5 /tmp/py_out.txt | tr '\n' ' | ')
    fi
    echo "FAIL [rc=$rc, ${dt}s] $mod :: $tail_err"
  fi
done
echo "SUMMARY: $PASS/$TOTAL CPython stdlib modules passed, $FAIL failed"
[ "$FAIL" -eq 0 ] && [ "$PASS" -eq "$TOTAL" ]
"#;

    let res = sb
        .exec(make_req(script, 600_000, NetworkPolicy::default()), None)
        .unwrap();
    let stdout = String::from_utf8_lossy(&res.stdout_bytes);
    let stderr = String::from_utf8_lossy(&res.stderr_bytes);
    println!("=== CPython 3.13 stdlib test suite ===\n{stdout}");
    if !stderr.is_empty() {
        println!("=== CPython stderr ===\n{stderr}");
    }
    assert_eq!(res.exit_code, 0, "CPython stdlib suite had failures");
}
