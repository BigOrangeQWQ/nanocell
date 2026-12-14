#!/usr/bin/env python3
"""Small, dependency-free benchmark for nanocell-curl.

Measures:
  * release binary / wasm artifact sizes
  * native `curl` process startup (`--version`)
  * sequential local HTTP GET throughput (end-to-end, one process per request)

Run from anywhere:

    python3 crates/nanocell-curl/scripts/bench.py

The script builds the release binary if it is missing.
"""

import http.server
import os
import pathlib
import statistics
import subprocess
import sys
import threading
import time

ROOT = pathlib.Path(__file__).resolve().parents[3]
BIN = ROOT / "target" / "release" / "curl"
WASM = ROOT / "target" / "wasm32-wasip3" / "release" / "curl-wasi.wasm"
REQUESTS = 100
WARMUP = 5


class Handler(http.server.BaseHTTPRequestHandler):
    body = b"hello from nanocell-curl\n"

    def do_GET(self):
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(self.body)))
        self.end_headers()
        self.wfile.write(self.body)

    def log_message(self, *_args):
        pass


def build() -> None:
    if BIN.exists():
        return
    print("building release curl binary ...", file=sys.stderr)
    subprocess.run(
        ["cargo", "build", "-p", "nanocell-curl", "--bin", "curl", "--release"],
        cwd=ROOT,
        check=True,
    )


def run_once(args):
    started = time.perf_counter()
    result = subprocess.run(args, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    elapsed = time.perf_counter() - started
    if result.returncode != 0:
        raise RuntimeError(f"{args[0]} exited {result.returncode}")
    return elapsed


def bench(args, n):
    for _ in range(WARMUP):
        run_once(args)
    samples = [run_once(args) for _ in range(n)]
    return {
        "total_ms": sum(samples) * 1000.0,
        "mean_ms": statistics.mean(samples) * 1000.0,
        "p50_ms": statistics.median(samples) * 1000.0,
        "p95_ms": sorted(samples)[max(0, int(n * 0.95) - 1)] * 1000.0,
        "min_ms": min(samples) * 1000.0,
        "max_ms": max(samples) * 1000.0,
        "rps": n / sum(samples),
    }


def human_bytes(n: int) -> str:
    if n >= 1024 * 1024:
        return f"{n / (1024 * 1024):.2f} MiB"
    if n >= 1024:
        return f"{n / 1024:.0f} KiB"
    return f"{n} B"


def main() -> int:
    build()
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    url = f"http://127.0.0.1:{port}/hello"

    startup = bench([str(BIN), "--version"], REQUESTS)
    get = bench([str(BIN), "-sS", "-o", os.devnull, url], REQUESTS)
    server.shutdown()
    server.server_close()

    print("## Environment\n")
    print(f"- Requests per case: {REQUESTS} (warmup {WARMUP})")
    print(f"- Binary: `{BIN.relative_to(ROOT)}`")

    print("\n## Artifact size\n")
    print("| Artifact | Size |")
    print("| --- | ---: |")
    native_size = BIN.stat().st_size
    print(f"| native `curl` release | {human_bytes(native_size)} ({native_size} B) |")
    if WASM.exists():
        wasm_size = WASM.stat().st_size
        print(f"| `curl-wasi` wasm | {human_bytes(wasm_size)} ({wasm_size} B) |")
        import gzip

        compressed = len(gzip.compress(WASM.read_bytes(), compresslevel=9))
        print(f"| `curl-wasi` wasm + gzip -9 | {human_bytes(compressed)} ({compressed} B) |")

    print("\n## Process startup (`curl --version`)\n")
    print("| mean | p50 | p95 | min | max | runs/s |")
    print("| ---: | ---: | ---: | ---: | ---: | ---: |")
    print(
        f"| {startup['mean_ms']:.2f} ms | {startup['p50_ms']:.2f} ms | "
        f"{startup['p95_ms']:.2f} ms | {startup['min_ms']:.2f} ms | "
        f"{startup['max_ms']:.2f} ms | {startup['rps']:.1f} |"
    )

    print("\n## Sequential local HTTP GET (end-to-end)\n")
    print("| mean | p50 | p95 | min | max | runs/s |")
    print("| ---: | ---: | ---: | ---: | ---: | ---: |")
    print(
        f"| {get['mean_ms']:.2f} ms | {get['p50_ms']:.2f} ms | "
        f"{get['p95_ms']:.2f} ms | {get['min_ms']:.2f} ms | "
        f"{get['max_ms']:.2f} ms | {get['rps']:.1f} |"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
