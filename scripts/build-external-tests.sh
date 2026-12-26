#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Build/stage the 4 external conformance suites for `external_conformance_suite.rs`:
#   1. musl libc-test (342 static aarch64-linux-musl binaries)
#   2. LLVM test-suite SingleSource/UnitTests + Regression/C (170+ static aarch64-linux-musl binaries)
#   3. Google gVisor Linux syscall_tests (60 static aarch64 C++ gtest binaries; requires arm64 g++ + libgtest-dev/libgmock-dev/libabsl-dev or Docker container `unkernel-kbuild`)
#   4. Standalone CPython 3.13 (aarch64-unknown-linux-gnu) + upstream CPython 3.13 `Lib/test/`
#
# Usage:
#   ./scripts/build-external-tests.sh [OUT_DIR]
#   NANOCELL_EXT_TESTS_DIR=/tmp/nanocell-ext-tests cargo test --release -p nanocell-os --test external_conformance_suite -- --ignored --nocapture

set -euo pipefail

OUT="${1:-${NANOCELL_EXT_TESTS_DIR:-/tmp/nanocell-ext-tests}}"
mkdir -p "$OUT/bin" "$OUT/obj"

find_zig() {
  if [ -n "${ZIG_BIN:-}" ] && [ -x "$ZIG_BIN" ]; then
    echo "$ZIG_BIN"; return
  fi
  local sibling="$(cd "$(dirname "$0")/../.." && pwd)/unkernel/vendor/toolchain/zig/zig"
  if [ -x "$sibling" ]; then
    echo "$sibling"; return
  fi
  command -v zig
}

ZIG="$(find_zig)"
echo "[ext-tests] Using zig: $ZIG ($("$ZIG" version))"
echo "[ext-tests] Staging directory: $OUT"

# 1. Clone upstream test repositories
if [ ! -d "$OUT/libc-test" ]; then
  git clone --depth 1 https://repo.or.cz/libc-test.git "$OUT/libc-test"
fi
if [ ! -d "$OUT/llvm-test-suite" ]; then
  git clone --depth 1 --filter=blob:none --sparse https://github.com/llvm/llvm-test-suite.git "$OUT/llvm-test-suite"
  git -C "$OUT/llvm-test-suite" sparse-checkout set SingleSource/UnitTests SingleSource/Regression/C
fi
if [ ! -d "$OUT/gvisor" ]; then
  git clone --depth 1 --filter=blob:none --sparse https://github.com/google/gvisor.git "$OUT/gvisor"
  git -C "$OUT/gvisor" sparse-checkout set test/syscalls/linux test/util
fi

# 2. Cross-compile musl libc-test (aarch64-linux-musl static)
echo "[ext-tests] Building musl libc-test..."
python3 - "$ZIG" "$OUT" <<'PY'
import os, sys, glob, subprocess, concurrent.futures

ZIG, OUT = sys.argv[1], sys.argv[2]
SRC = f"{OUT}/libc-test/src"
BIN = f"{OUT}/bin/libc-test"
OBJ = f"{OUT}/obj/libc-test"
os.makedirs(BIN, exist_ok=True)
os.makedirs(OBJ, exist_ok=True)

lib_objs = []
for s in sorted(glob.glob(f"{SRC}/common/*.c")):
    if os.path.basename(s) == "runtest.c":
        continue
    o = os.path.join(OBJ, os.path.basename(s) + ".o")
    r = subprocess.run([ZIG, "cc", "-target", "aarch64-linux-musl", "-O2", "-I", f"{SRC}/common", "-c", s, "-o", o], capture_output=True)
    if r.returncode == 0:
        lib_objs.append(o)

subprocess.run([ZIG, "cc", "-target", "aarch64-linux-musl", "-static", "-O2", "-I", f"{SRC}/common",
                f"{SRC}/common/runtest.c", *lib_objs, "-o", f"{BIN}/runtest.exe"], check=True)

tests = []
for suite in ("functional", "math", "regression"):
    os.makedirs(f"{BIN}/{suite}", exist_ok=True)
    for c in sorted(glob.glob(f"{SRC}/{suite}/*.c")):
        base = os.path.basename(c)
        if base.endswith("_dso.c") or base.endswith("-dso.c"):
            continue
        with open(c, "r", errors="ignore") as f:
            txt = f.read()
        if "main(" not in txt and "main (" not in txt:
            continue
        tests.append((c, f"{BIN}/{suite}/{base[:-2]}.exe", suite))

def build(item):
    c, out, suite = item
    r = subprocess.run([ZIG, "cc", "-target", "aarch64-linux-musl", "-static", "-O2", "-Wno-everything",
                        "-D_GNU_SOURCE", "-I", f"{SRC}/common", "-I", f"{SRC}/{suite}", c, *lib_objs,
                        "-lm", "-lpthread", "-o", out], capture_output=True)
    return r.returncode == 0

with concurrent.futures.ThreadPoolExecutor(max_workers=8) as ex:
    ok = sum(ex.map(build, tests))
print(f"[ext-tests] musl libc-test built: {ok}/{len(tests)}")
PY

# 3. Cross-compile LLVM test-suite SingleSource/Regression/C + UnitTests
echo "[ext-tests] Building LLVM test-suite..."
python3 - "$ZIG" "$OUT" <<'PY'
import os, sys, subprocess, concurrent.futures

ZIG, OUT = sys.argv[1], sys.argv[2]
ROOT = f"{OUT}/llvm-test-suite/SingleSource"
BIN = f"{OUT}/bin/llvm-test-suite"
os.makedirs(BIN, exist_ok=True)

skip_dirs = {"X86", "PPC", "MIPS", "Mips", "RISCV", "ObjC", "ObjC++", "Threads", "Integer",
             "AVX", "SSE", "Altivec", "LASX", "LSX"}
tests = []
for sub in ("Regression/C", "UnitTests"):
    for root, dirs, files in os.walk(os.path.join(ROOT, sub)):
        rel = os.path.relpath(root, ROOT)
        if any(p in skip_dirs for p in rel.split(os.sep)):
            continue
        for f in sorted(files):
            if not f.endswith(".c"):
                continue
            stem = f[:-2]
            if not os.path.isfile(os.path.join(root, stem + ".reference_output")):
                continue
            out_dir = os.path.join(BIN, rel)
            os.makedirs(out_dir, exist_ok=True)
            tests.append((os.path.join(root, f), os.path.join(out_dir, stem + ".exe")))

def build(item):
    c, out = item
    r = subprocess.run([ZIG, "cc", "-target", "aarch64-linux-musl", "-static", "-O2", "-Wno-everything",
                        c, "-lm", "-o", out], capture_output=True)
    return r.returncode == 0

with concurrent.futures.ThreadPoolExecutor(max_workers=8) as ex:
    ok = sum(ex.map(build, tests))
print(f"[ext-tests] LLVM test-suite built: {ok}/{len(tests)}")
PY

# 4. Stage standalone CPython 3.13 + upstream Lib/test/
if [ ! -x "$OUT/cpython/bin/python3" ]; then
  echo "[ext-tests] Downloading standalone aarch64 CPython 3.13..."
  mkdir -p "$OUT/cpython"
  PY_URL="$(curl -fsSL https://api.github.com/repos/astral-sh/python-build-standalone/releases/latest | python3 -c '
import sys, json
for a in json.load(sys.stdin)["assets"]:
    n = a["name"]
    if "cpython-3.13" in n and "aarch64-unknown-linux-gnu-install_only_stripped.tar.gz" in n and "freethreaded" not in n:
        print(a["browser_download_url"]); break
')"
  curl -fsSL "$PY_URL" | tar -xz -C "$OUT/cpython" --strip-components=1
fi
if [ ! -d "$OUT/cpython/lib/python3.13/test" ]; then
  echo "[ext-tests] Fetching CPython 3.13 Lib/test/..."
  rm -rf "$OUT/cpython-test-src"
  git clone --depth 1 --branch 3.13 --filter=blob:none --sparse https://github.com/python/cpython.git "$OUT/cpython-test-src"
  git -C "$OUT/cpython-test-src" sparse-checkout set Lib/test
  cp -R "$OUT/cpython-test-src/Lib/test" "$OUT/cpython/lib/python3.13/test"
  rm -rf "$OUT/cpython-test-src"
fi

# 5. Build Google gVisor Linux syscall_tests (60 static arm64 binaries) if arm64 container `unkernel-kbuild` is available
if [ ! -d "$OUT/bin/gvisor" ] && docker ps --format '{{.Names}}' 2>/dev/null | grep -qx unkernel-kbuild; then
  echo "[ext-tests] Building Google gVisor syscall_tests in unkernel-kbuild..."
  docker exec unkernel-kbuild rm -rf /work/gvisor /work/gvisor-build
  docker cp "$OUT/gvisor" unkernel-kbuild:/work/gvisor
  docker exec unkernel-kbuild bash -lc '
set -euo pipefail
mkdir -p /work/gvisor-build/util /work/gvisor-build/bin
cat > /work/gvisor-build/test_util_impl_nobench.cc << "EOF"
#include <signal.h>
#include "gtest/gtest.h"
#include "absl/flags/parse.h"
#include "test/util/logging.h"
namespace gvisor { namespace testing {
void SetupGvisorDeathTest() {}
void TestInit(int* argc, char*** argv) {
  ::testing::InitGoogleTest(argc, *argv);
  ::absl::ParseCommandLine(*argc, *argv);
  struct sigaction sa = {}; sa.sa_handler = SIG_IGN;
  TEST_CHECK(sigaction(SIGPIPE, &sa, nullptr) == 0);
}
int RunAllTests() { return RUN_ALL_TESTS(); }
}}
EOF
python3 - << "PY"
import os, glob, subprocess, concurrent.futures

skip = {"fuchsia_capability_util.cc", "save_util_other.cc", "test_util_runfiles.cc",
        "test_util_impl.cc", "io_uring_util.cc", "fuse_util.cc", "cgroup_util.cc",
        "mount_util.cc", "pty_util.cc"}
util_srcs = [s for s in sorted(glob.glob("/work/gvisor/test/util/*.cc"))
             if not s.endswith("_test.cc") and os.path.basename(s) not in skip]
util_srcs += ["/work/gvisor-build/test_util_impl_nobench.cc", "/work/gvisor/test/syscalls/linux/base_poll_test.cc"]

def cu(s):
    o = "/work/gvisor-build/util/" + os.path.basename(s) + ".o"
    r = subprocess.run(["g++", "-std=c++20", "-O2", "-I/work/gvisor", "-D_GNU_SOURCE", "-c", s, "-o", o], capture_output=True)
    return o if r.returncode == 0 else None

with concurrent.futures.ThreadPoolExecutor(max_workers=8) as ex:
    objs = [o for o in ex.map(cu, util_srcs) if o]
subprocess.run(["ar", "rcs", "/work/gvisor-build/libgvisor_util.a", *objs], check=True)

targets = [
    "pipe", "fork", "mmap", "futex", "epoll", "eventfd", "dup", "fcntl", "brk", "chdir",
    "chmod", "stat", "rename", "unlink", "open", "read", "write", "pread64", "pwrite64",
    "lseek", "truncate", "copy_file_range", "clock_gettime", "sigaction", "sigprocmask",
    "kill", "wait", "getdents", "mkdir", "symlink", "link", "poll", "select", "madvise",
    "mincore", "memfd", "timerfd", "signalfd", "rlimits", "utimes", "flock", "access",
    "creat", "uname", "sync", "alarm", "close_range", "getcpu", "getrandom", "munmap",
    "pause", "preadv", "sendfile", "statfs", "time", "tkill", "vfork", "fsync", "fchdir", "chown"
]
absl = sorted(glob.glob("/usr/lib/aarch64-linux-gnu/libabsl_*.a"))
tail = ["/work/gvisor-build/libgvisor_util.a", "-Wl,--start-group",
        "/usr/lib/aarch64-linux-gnu/libgmock.a", "/usr/lib/aarch64-linux-gnu/libgtest.a", *absl,
        "-Wl,--end-group", "-lpthread", "-ldl", "-lm"]

def bt(t):
    p = f"/work/gvisor/test/syscalls/linux/{t}.cc"
    if not os.path.isfile(p): return False
    r = subprocess.run(["g++", "-std=c++20", "-O2", "-I/work/gvisor", "-D_GNU_SOURCE",
                        "-static", p, *tail, "-o", f"/work/gvisor-build/bin/{t}_test"], capture_output=True)
    return r.returncode == 0

with concurrent.futures.ThreadPoolExecutor(max_workers=8) as ex:
    ok = sum(ex.map(bt, targets))
print(f"[ext-tests] gVisor syscall_tests built: {ok}/{len(targets)}")
PY
'
  docker cp unkernel-kbuild:/work/gvisor-build/bin "$OUT/bin/gvisor"
fi

echo "[ext-tests] Done! Run with:"
echo "  NANOCELL_EXT_TESTS_DIR=$OUT cargo test --release -p nanocell-os --test external_conformance_suite -- --ignored --nocapture"
