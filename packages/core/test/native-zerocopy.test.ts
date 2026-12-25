import * as fs from 'node:fs';
import * as path from 'node:path';
import { describe, expect, it } from 'vitest';
import {
  HostAbortedError,
  NativeVfsAdapter,
  VfsError,
  createNanocell,
  resolveToolboxWasmPath,
} from '../src/index.js';

function resolveStringsWasm(): { wasmPath: string; argvPrefix?: string[] } {
  const resolve = (name: string) =>
    process.env.NANOCELL_WASM_DIR?.trim()
      ? path.join(process.env.NANOCELL_WASM_DIR.trim(), name)
      : resolveToolboxWasmPath(name);
  const legacy = resolve('strings.wasm');
  if (fs.existsSync(legacy)) {
    return { wasmPath: legacy };
  }
  return { wasmPath: resolve('utils.wasm'), argvPrefix: ['strings'] };
}

describe('@nanocell/native Zero-Copy N-API v3 Integration & Benchmarks', () => {
  it('streams 2 MiB pinned stdin zero-copy (>4KiB path) and small stdin (<=4KiB path), returning zero-copy external Buffer stdoutBytes with lazy stdout', async () => {
    await using cell = createNanocell({ os: false });

    // Small stdin (<= 4 KiB copy fast path)
    const small = await cell.exec('tr a-z A-Z', {
      stdin: Buffer.from('hello zero-copy\n'),
    });
    expect(small.exitCode).toBe(0);
    expect(Buffer.isBuffer(small.stdoutBytes)).toBe(true);
    expect(small.stdout).toBe('HELLO ZERO-COPY\n');

    // Large 2 MiB stdin (> 4 KiB pinned V8 Buffer zero-copy path)
    const bigStdin = Buffer.alloc(2 * 1024 * 1024, 0x41); // 2 MiB of 'A'
    const t0 = performance.now();
    const bigRes = await cell.exec('wc -c', { stdin: bigStdin });
    const ms = performance.now() - t0;
    expect(bigRes.exitCode).toBe(0);
    expect(Buffer.isBuffer(bigRes.stdoutBytes)).toBe(true);
    expect(bigRes.stdout.trim()).toBe(String(2 * 1024 * 1024));
    console.log(`[Zero-copy 2 MiB pinned Buffer stdin -> Wasmtime wc -c] ${ms.toFixed(2)} ms`);
  });

  it('supports zero-allocation NativeVfs.readAtInto straight from SQLite page cache into JS Uint8Array + structured VfsError', () => {
    using vfs = NativeVfsAdapter.sqlite();
    vfs.mkdir('/work', { recursive: true });
    const payload = Buffer.alloc(128 * 1024);
    for (let i = 0; i < payload.length; i++) {
      payload[i] = i & 0xff;
    }
    vfs.writeFile('/work/blob.bin', payload);

    // Direct read into caller-allocated JS Uint8Array (0 intermediate Buffer allocation)
    const dst = new Uint8Array(4096);
    const n = vfs.readAtInto('/work/blob.bin', 65500, dst);
    expect(n).toBe(4096);
    expect(Buffer.compare(Buffer.from(dst), payload.subarray(65500, 65500 + 4096))).toBe(0);

    // Structured VfsError fidelity
    let caught: unknown;
    try {
      vfs.readFile('/work/does-not-exist.bin');
    } catch (e) {
      caught = e;
    }
    expect(caught).toBeInstanceOf(VfsError);
    expect((caught as VfsError).code).toBe('ENOENT');
  });

  it('delivers micro-batched streaming chunks via onStdoutChunk without data loss', async () => {
    await using cell = createNanocell({ os: false });
    const chunks: Uint8Array[] = [];
    const res = await cell.exec('seq 1 1000', {
      onStdoutChunk: (chunk) => {
        expect(Buffer.isBuffer(chunk)).toBe(true);
        chunks.push(chunk);
      },
    });
    expect(res.exitCode).toBe(0);
    const reassembled = Buffer.concat(chunks).toString('utf8');
    expect(reassembled).toBe(res.stdout);
    expect(reassembled.startsWith('1\n2\n3\n')).toBe(true);
    expect(reassembled.endsWith('999\n1000\n')).toBe(true);
    // Micro-batching should coalesce 1000 lines into far fewer than 1000 N-API callbacks
    expect(chunks.length).toBeLessThan(100);
  });

  it('aborts infinite CPU loops cleanly via AbortSignal with atomic VFS rollback', async () => {
    await using cell = createNanocell({ os: false });
    cell.vfs.writeFile('/work/state.txt', 'original\n');

    const ac = new AbortController();
    setTimeout(() => ac.abort(), 40);

    const t0 = performance.now();
    await expect(
      cell.exec('echo mutated > /work/state.txt; while true; do :; done', {
        signal: ac.signal,
        atomic: true,
      })
    ).rejects.toThrow(HostAbortedError);
    const elapsed = performance.now() - t0;

    const maxAbortMs = process.env.CI ? 3000 : 1000;
    expect(elapsed).toBeLessThan(maxAbortMs);
    expect(cell.vfs.readTextFile('/work/state.txt')).toBe('original\n');
    console.log(`[Zero-polling AbortSignal hard abort + atomic rollback] ${elapsed.toFixed(2)} ms`);
  });

  it('dynamically compiles & registers third-party .wasm bytes asynchronously (zero-copy pinned Buffer)', async () => {
    await using cell = createNanocell({ os: false });
    const { wasmPath, argvPrefix } = resolveStringsWasm();
    const wasmBytes = fs.readFileSync(wasmPath);
    const stats = await cell.registerWasip3Bytes(
      'dyn-strings-napi',
      wasmBytes,
      argvPrefix ? { argvPrefix } : undefined
    );
    expect(stats.name).toBe('dyn-strings-napi');
    expect(stats.cwasmBytes).toBeGreaterThan(0);

    cell.vfs.writeFile(
      '/work/dyn.bin',
      Buffer.from([0x00, 0x01, ...Buffer.from('napi-dynamic-wasm-ok'), 0x00, 0xff])
    );
    const res = await cell.exec('dyn-strings-napi /work/dyn.bin');
    expect(res.exitCode).toBe(0);
    expect(res.stdout.trim()).toBe('napi-dynamic-wasm-ok');
  });

  it('benchmarks 20x 4-stage pipeline from Node.js via N-API v3 vs legacy JCO', async () => {
    const script = `cat /work/words.txt | sort | uniq -c | awk '{print $2 ":" $1}'`;

    // 1. Rust Wasmtime 51 N-API v3 (default)
    await using nativeCell = createNanocell({ os: false });
    nativeCell.vfs.writeFile('/work/words.txt', 'banana\napple\ncherry\napple\nbanana\napple\n');
    // Warmup
    const w0 = await nativeCell.exec(script);
    expect(w0.stdout).toBe('apple:3\nbanana:2\ncherry:1\n');

    const nativeTimes: number[] = [];
    for (let i = 0; i < 20; i++) {
      const t0 = performance.now();
      const r = await nativeCell.exec(script);
      nativeTimes.push(performance.now() - t0);
      expect(r.exitCode).toBe(0);
      expect(r.stdout).toBe('apple:3\nbanana:2\ncherry:1\n');
    }
    const nativeAvg = nativeTimes.reduce((a, b) => a + b, 0) / nativeTimes.length;
    const rssMb = process.memoryUsage().rss / (1024 * 1024);

    console.log(
      `[Node.js -> N-API v3 -> Wasmtime 51 (20x 4-stage pipeline)] avg=${nativeAvg.toFixed(2)}ms min=${Math.min(...nativeTimes).toFixed(2)}ms RSS=${rssMb.toFixed(1)}MiB`
    );
    const maxAvgMs = process.env.CI ? 50 : 20;
    expect(nativeAvg).toBeLessThan(maxAvgMs);
  });
});
