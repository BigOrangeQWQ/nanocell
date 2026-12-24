#!/usr/bin/env node
/**
 * Nanocell end-to-end speed, memory footprint, and memory growth benchmark suite.
 *
 * Usage:
 *   pnpm bench
 *   node scripts/bench.mjs [options]
 *
 * Options:
 *   --speed-only         Run execution speed benchmarks only
 *   --memory-only        Run memory footprint + memory growth benchmarks only
 *   --no-growth          Skip memory growth soak/churn/scaling probes
 *   --quick              Shorter iteration counts for faster local checks
 *   --scenario=<csv>     Filter memory growth scenarios
 *   --with-rust, --rust  Also run pure-Rust `nanocell-core` memory benchmark for comparison
 *   --check              Fail with non-zero exit code if memory growth thresholds are exceeded
 *   --no-os              Disable optional OS Sandbox (unkernel) benchmarks
 *   --json               Emit structured JSON output
 *   -h, --help           Show usage help
 */
import { execSync, spawnSync } from 'node:child_process';
import * as fs from 'node:fs';
import * as os from 'node:os';
import { performance } from 'node:perf_hooks';
import { fileURLToPath } from 'node:url';

const SELF = fileURLToPath(import.meta.url);
const args = process.argv.slice(2);

const ALL_GROWTH_SCENARIOS = [
  'bash-soak',
  'quickjs-soak',
  'monty-soak',
  'io-churn',
  'vfs-churn',
  'multi-sandbox',
  'lifecycle-churn',
  'toolbox-ramp',
  'os-soak',
];

if (args.includes('-h') || args.includes('--help')) {
  console.log(`Nanocell end-to-end speed & memory usage/growth benchmark suite

Usage:
  pnpm bench [-- [options]]
  pnpm bench:memory [-- [options]]
  pnpm bench:memory:rust [-- [options]]

Options:
  --speed-only         Run execution speed benchmarks only
  --memory-only        Run memory footprint snapshots + memory growth suite only
  --no-growth          Skip memory growth probes
  --quick              Use shorter iteration counts for fast local checks
  --scenario=<csv>     Filter memory growth scenarios (${ALL_GROWTH_SCENARIOS.join(',')})
  --with-rust, --rust  Also run pure-Rust nanocell-core mem_bench for side-by-side comparison
  --check              Assert memory growth / scaling thresholds (exit 1 on regression)
  --no-os              Skip optional OS Sandbox (unkernel) benchmarks
  --json               Emit structured JSON report`);
  process.exit(0);
}

const memProbeArg = args.find((a) => a.startsWith('--mem-probe='));
const growthProbeArg = args.find((a) => a.startsWith('--growth-probe='));
const scenarioArg = args.find((a) => a.startsWith('--scenario='));
const speedOnly = args.includes('--speed-only');
const memoryOnly = args.includes('--memory-only');
const noGrowth = args.includes('--no-growth');
const quick = args.includes('--quick');
const withRust = args.includes('--with-rust') || args.includes('--rust');
const checkThresholdsFlag = args.includes('--check');
const disableOs = args.includes('--no-os') || process.env.NANOCELL_NO_OS === '1';
const jsonOut = args.includes('--json');

function round1(n) {
  return Number(n.toFixed(1));
}

function round2(n) {
  return Number(n.toFixed(2));
}

function mb(bytes) {
  return round2(bytes / (1024 * 1024));
}

function stats(samples) {
  const sorted = [...samples].sort((a, b) => a - b);
  const sum = sorted.reduce((a, b) => a + b, 0);
  const pct = (p) => sorted[Math.min(sorted.length - 1, Math.floor(sorted.length * p))];
  return {
    avg: round2(sum / sorted.length),
    p50: round2(pct(0.5)),
    p95: round2(pct(0.95)),
    min: round2(sorted[0]),
  };
}

function getPhysicalFootprintMiB() {
  try {
    if (process.platform === 'darwin') {
      const out = execSync(`vmmap -summary ${process.pid}`, {
        encoding: 'utf8',
        stdio: ['ignore', 'pipe', 'ignore'],
      });
      const m = out.match(/Physical footprint:\s+([0-9.]+)([KMG])/);
      if (m) {
        const val = Number(m[1]);
        if (m[2] === 'K') return round2(val / 1024);
        if (m[2] === 'M') return round2(val);
        if (m[2] === 'G') return round2(val * 1024);
      }
    } else if (process.platform === 'linux' && fs.existsSync('/proc/self/smaps_rollup')) {
      const text = fs.readFileSync('/proc/self/smaps_rollup', 'utf8');
      const m = text.match(/^Pss:\s+(\d+)\s+kB/m);
      if (m) return round2(Number(m[1]) / 1024);
    }
  } catch {
    // ignore if vmmap/procfs unavailable
  }
  return null;
}

function forceGc() {
  if (typeof globalThis.gc === 'function') {
    globalThis.gc();
    globalThis.gc();
  }
}

function captureMem({ gc = false } = {}) {
  if (gc) forceGc();
  const m = process.memoryUsage();
  const rssMiB = mb(m.rss);
  const heapMiB = mb(m.heapUsed);
  const externalMiB = mb(m.external);
  const arrayBuffersMiB = mb(m.arrayBuffers);
  const physicalMiB = getPhysicalFootprintMiB();
  const nativeApproxMiB =
    physicalMiB !== null ? round2(Math.max(0, physicalMiB - heapMiB - externalMiB)) : null;
  return {
    rssMiB,
    heapMiB,
    externalMiB,
    arrayBuffersMiB,
    ...(physicalMiB !== null ? { physicalMiB, nativeApproxMiB } : {}),
  };
}

/** Ordinary least squares linear slope in KiB per unit `step` across `(step, valMiB)` pairs. */
function linearSlopeKiB(points) {
  if (points.length < 2) return 0;
  const n = points.length;
  let sumX = 0;
  let sumY = 0;
  for (const [x, y] of points) {
    sumX += x;
    sumY += y;
  }
  const meanX = sumX / n;
  const meanY = sumY / n;
  let num = 0;
  let den = 0;
  for (const [x, y] of points) {
    const dx = x - meanX;
    num += dx * (y - meanY);
    den += dx * dx;
  }
  if (Math.abs(den) < 1e-9) return 0;
  return round2((num / den) * 1024);
}

function captureSample(step, label, startedMs) {
  const mem = captureMem({ gc: true });
  return {
    step,
    label,
    elapsedMs: round1(performance.now() - startedMs),
    ...mem,
  };
}

function summarizeGrowth({ ops, unit, series, afterClose = null, perUnitDivisor = null }) {
  const first = series[0];
  const last = series[series.length - 1];
  const hasPhys = series.every((s) => typeof s.physicalMiB === 'number');

  const peakRssMiB = round2(Math.max(...series.map((s) => s.rssMiB)));
  const peakHeapMiB = round2(Math.max(...series.map((s) => s.heapMiB)));
  const peakExternalMiB = round2(Math.max(...series.map((s) => s.externalMiB)));
  const peakPhysicalMiB = hasPhys
    ? round2(Math.max(...series.map((s) => s.physicalMiB)))
    : null;

  const slopeRssKiBPerOp = linearSlopeKiB(series.map((s) => [s.step, s.rssMiB]));
  const slopeHeapKiBPerOp = linearSlopeKiB(series.map((s) => [s.step, s.heapMiB]));
  const slopeExternalKiBPerOp = linearSlopeKiB(series.map((s) => [s.step, s.externalMiB]));
  const slopePhysicalKiBPerOp = hasPhys
    ? linearSlopeKiB(series.map((s) => [s.step, s.physicalMiB]))
    : null;

  const deltaRssMiB = round2(last.rssMiB - first.rssMiB);
  const deltaHeapMiB = round2(last.heapMiB - first.heapMiB);
  const deltaExternalMiB = round2(last.externalMiB - first.externalMiB);
  const deltaPhysicalMiB = hasPhys ? round2(last.physicalMiB - first.physicalMiB) : null;

  const retainedPhysicalMiB =
    hasPhys && afterClose && typeof afterClose.physicalMiB === 'number'
      ? round2(afterClose.physicalMiB - first.physicalMiB)
      : null;
  const retainedHeapMiB = afterClose ? round2(afterClose.heapMiB - first.heapMiB) : null;

  const perUnitPhysicalMiB =
    perUnitDivisor && deltaPhysicalMiB !== null
      ? round2(deltaPhysicalMiB / perUnitDivisor)
      : null;
  const perUnitHeapMiB = perUnitDivisor ? round2(deltaHeapMiB / perUnitDivisor) : null;

  return {
    ops,
    unit,
    baselineRssMiB: first.rssMiB,
    endRssMiB: last.rssMiB,
    peakRssMiB,
    deltaRssMiB,
    slopeRssKiBPerOp,
    baselineHeapMiB: first.heapMiB,
    endHeapMiB: last.heapMiB,
    peakHeapMiB,
    deltaHeapMiB,
    slopeHeapKiBPerOp,
    baselineExternalMiB: first.externalMiB,
    endExternalMiB: last.externalMiB,
    peakExternalMiB,
    deltaExternalMiB,
    slopeExternalKiBPerOp,
    ...(hasPhys
      ? {
          baselinePhysicalMiB: first.physicalMiB,
          endPhysicalMiB: last.physicalMiB,
          peakPhysicalMiB,
          deltaPhysicalMiB,
          slopePhysicalKiBPerOp,
          baselineNativeApproxMiB: first.nativeApproxMiB,
          endNativeApproxMiB: last.nativeApproxMiB,
        }
      : {}),
    ...(afterClose
      ? {
          afterCloseRssMiB: afterClose.rssMiB,
          afterCloseHeapMiB: afterClose.heapMiB,
          ...(typeof afterClose.physicalMiB === 'number'
            ? { afterClosePhysicalMiB: afterClose.physicalMiB }
            : {}),
          ...(retainedPhysicalMiB !== null ? { retainedPhysicalMiB } : {}),
          retainedHeapMiB,
        }
      : {}),
    ...(perUnitPhysicalMiB !== null ? { perUnitPhysicalMiB } : {}),
    ...(perUnitHeapMiB !== null ? { perUnitHeapMiB } : {}),
  };
}

function seedBenchFiles(cell) {
  cell.vfs.writeFile('/work/words.txt', 'banana\napple\ncherry\napple\nbanana\napple\n');
  cell.vfs.writeFile(
    '/work/data.json',
    JSON.stringify({
      items: Array.from({ length: 50 }, (_, i) => ({
        id: i,
        name: `item-${i}`,
        active: i % 2 === 0,
      })),
    })
  );
}

function attachBenchPtc(cell) {
  cell.ptc.register({
    name: 'sign_tag',
    description: 'Sign a tag payload',
    parameters: {
      type: 'object',
      properties: { tag: { type: 'string' } },
      required: ['tag'],
    },
    execute: ({ tag }) => ({ sig: `SIG[${tag}]` }),
  });
}

async function runMemProbe(mode) {
  if (mode === 'baseline') {
    console.log(JSON.stringify(captureMem({ gc: true })));
    return;
  }

  const { createNanocell } = await import('../packages/core/dist/index.js');

  if (mode === 'core-bash') {
    const cell = createNanocell({ os: false });
    cell.vfs.writeFile('/work/words.txt', 'banana\napple\ncherry\napple\nbanana\napple\n');
    for (let i = 0; i < 50; i++) {
      await cell.exec(`cat /work/words.txt | sort | uniq -c | awk '{print $2 ":" $1}'`);
    }
    const mem = captureMem({ gc: true });
    await cell.close();
    console.log(JSON.stringify(mem));
    return;
  }

  if (mode === 'core-full') {
    const cell = createNanocell({ os: false });
    cell.vfs.writeFile('/work/words.txt', 'banana\napple\ncherry\napple\nbanana\napple\n');
    await cell.execJs(`const x: number = 21 * 2; fs.writeFile('/work/js.txt', String(x)); return x;`);
    await cell.execPy(`sum(x * x for x in range(10))`);
    for (let i = 0; i < 50; i++) {
      await cell.exec(`cat /work/words.txt | sort | uniq -c | awk '{print $2 ":" $1}'`);
    }
    const mem = captureMem({ gc: true });
    await cell.close();
    console.log(JSON.stringify(mem));
    return;
  }

  if (mode === 'core-and-os') {
    const cell = createNanocell();
    if (!cell.os.available) {
      await cell.close();
      console.log('null');
      return;
    }
    await cell.os.exec('uname -s');
    const mem = captureMem({ gc: true });
    await cell.close();
    console.log(JSON.stringify(mem));
    return;
  }
}

async function runGrowthProbe(name) {
  const startedMs = performance.now();
  const { createNanocell } = await import('../packages/core/dist/index.js');

  if (name === 'bash-soak') {
    const total = quick ? 60 : 200;
    const stride = quick ? 15 : 25;
    const cell = createNanocell({ os: false });
    seedBenchFiles(cell);

    for (let i = 0; i < 8; i++) {
      const r1 = await cell.exec(`cat /work/words.txt | sort | uniq -c | awk '{print $2 ":" $1}'`);
      if (r1.exitCode !== 0) throw new Error(r1.stderr);
      const r2 = await cell.exec(
        `jq -r '.items[] | select(.active) | .name' /work/data.json | rg 'item-2'`
      );
      if (r2.exitCode !== 0) throw new Error(r2.stderr);
    }

    const series = [captureSample(0, 'post-warmup', startedMs)];
    for (let i = 1; i <= total; i++) {
      const cmd =
        i % 2 === 0
          ? `cat /work/words.txt | sort | uniq -c | awk '{print $2 ":" $1}'`
          : `jq -r '.items[] | select(.active) | .name' /work/data.json | rg 'item-2'`;
      const r = await cell.exec(cmd);
      if (r.exitCode !== 0) throw new Error(r.stderr);
      if (i % stride === 0 || i === total) {
        series.push(captureSample(i, `op-${i}`, startedMs));
      }
    }

    await cell.close();
    const afterClose = captureSample(total, 'after-close', startedMs);
    const metrics = summarizeGrowth({ ops: total, unit: 'op', series, afterClose });
    console.log(
      JSON.stringify({
        name,
        durationMs: round1(performance.now() - startedMs),
        metrics,
        samples: [...series, afterClose],
        note: 'Alternating 4-stage Unix pipeline & jq|rg WASI pipelines',
      })
    );
    return;
  }

  if (name === 'quickjs-soak') {
    const total = quick ? 100 : 300;
    const stride = quick ? 25 : 50;
    const cell = createNanocell({ os: false });
    attachBenchPtc(cell);

    const script = `
      const r = await ptc.sign_tag({ tag: 'ts' });
      const payload: string = JSON.stringify({
        sig: (r.data as { sig: string }).sig,
        vals: Array.from({ length: 64 }, (_, i) => i * 2),
      });
      fs.writeFile('/work/qjs.json', payload);
      return fs.readFile('/work/qjs.json').length;
    `;
    for (let i = 0; i < 10; i++) {
      const r = await cell.execJs(script);
      if (r.exitCode !== 0) throw new Error(r.error ?? 'QuickJS warmup failed');
    }

    const series = [captureSample(0, 'post-warmup', startedMs)];
    for (let i = 1; i <= total; i++) {
      const r = await cell.execJs(script);
      if (r.exitCode !== 0) throw new Error(r.error ?? 'QuickJS soak failed');
      if (i % stride === 0 || i === total) {
        series.push(captureSample(i, `op-${i}`, startedMs));
      }
    }

    await cell.close();
    const afterClose = captureSample(total, 'after-close', startedMs);
    const metrics = summarizeGrowth({ ops: total, unit: 'op', series, afterClose });
    console.log(
      JSON.stringify({
        name,
        durationMs: round1(performance.now() - startedMs),
        metrics,
        samples: [...series, afterClose],
        note: 'QuickJS TS transpile + PTC callback + VFS read/write',
      })
    );
    return;
  }

  if (name === 'monty-soak') {
    const total = quick ? 100 : 300;
    const stride = quick ? 25 : 50;
    const cell = createNanocell({ os: false });
    attachBenchPtc(cell);

    const script = `
import json
from pathlib import Path

r = await ptc.sign_tag(tag='py')
payload = json.dumps({'sig': r['data']['sig'], 'vals': [x * x for x in range(64)]})
Path('/work/py.json').write_text(payload)
len(Path('/work/py.json').read_text())
`;
    for (let i = 0; i < 10; i++) {
      const r = await cell.execPy(script);
      if (r.exitCode !== 0) throw new Error(r.error ?? 'Monty warmup failed');
    }

    const series = [captureSample(0, 'post-warmup', startedMs)];
    for (let i = 1; i <= total; i++) {
      const r = await cell.execPy(script);
      if (r.exitCode !== 0) throw new Error(r.error ?? 'Monty soak failed');
      if (i % stride === 0 || i === total) {
        series.push(captureSample(i, `op-${i}`, startedMs));
      }
    }

    await cell.close();
    const afterClose = captureSample(total, 'after-close', startedMs);
    const metrics = summarizeGrowth({ ops: total, unit: 'op', series, afterClose });
    console.log(
      JSON.stringify({
        name,
        durationMs: round1(performance.now() - startedMs),
        metrics,
        samples: [...series, afterClose],
        note: 'Monty Python 3 + PTC callback + pathlib VFS read/write',
      })
    );
    return;
  }

  if (name === 'io-churn') {
    const total = quick ? 16 : 40;
    const stride = quick ? 4 : 8;
    const cell = createNanocell({ os: false });
    const payload = Buffer.alloc(2 * 1024 * 1024, 0x61);

    for (let i = 0; i < 4; i++) {
      const r = await cell.exec('wc -c', { stdin: payload });
      if (r.exitCode !== 0) throw new Error(r.stderr);
    }

    const series = [captureSample(0, 'post-warmup', startedMs)];
    for (let i = 1; i <= total; i++) {
      const r = await cell.exec('wc -c', { stdin: payload });
      if (r.exitCode !== 0) throw new Error(r.stderr);
      if (i % stride === 0 || i === total) {
        series.push(captureSample(i, `op-${i}`, startedMs));
      }
    }

    await cell.close();
    const afterClose = captureSample(total, 'after-close', startedMs);
    const metrics = summarizeGrowth({ ops: total, unit: 'op', series, afterClose });
    console.log(
      JSON.stringify({
        name,
        durationMs: round1(performance.now() - startedMs),
        metrics,
        samples: [...series, afterClose],
        note: 'Repeated 2 MiB zero-copy stdin -> wc -c buffer/pipe churn',
      })
    );
    return;
  }

  if (name === 'vfs-churn') {
    const total = quick ? 60 : 200;
    const stride = quick ? 15 : 40;
    const cell = createNanocell({ os: false });
    const baseText = 'export const v: number = 42;\n'.repeat(35); // ~1 KiB

    for (let f = 0; f < 50; f++) {
      cell.vfs.writeFile(`/work/f-${f}.ts`, baseText);
    }
    const warmSnap = cell.snapshot('warm');
    cell.rollback(warmSnap.id);
    cell.deleteSnapshot(warmSnap.id);
    cell.vfs.gc();

    const series = [captureSample(0, 'post-warmup', startedMs)];
    for (let i = 1; i <= total; i++) {
      const snap = cell.snapshot(`cycle-${i}`);
      const mutated = `// cycle ${i}\n${baseText}`;
      for (let f = 0; f < 20; f++) {
        cell.vfs.writeFile(`/work/f-${f}.ts`, mutated);
      }
      cell.rollback(snap.id);
      cell.deleteSnapshot(snap.id);
      if (i % 10 === 0) {
        cell.vfs.gc();
      }
      if (i % stride === 0 || i === total) {
        cell.vfs.gc();
        series.push(captureSample(i, `cycle-${i}`, startedMs));
      }
    }

    await cell.close();
    const afterClose = captureSample(total, 'after-close', startedMs);
    const metrics = summarizeGrowth({ ops: total, unit: 'cycle', series, afterClose });
    console.log(
      JSON.stringify({
        name,
        durationMs: round1(performance.now() - startedMs),
        metrics,
        samples: [...series, afterClose],
        note: 'SQLite VFS write(20x1KiB) + snapshot + rollback + deleteSnapshot + gc',
      })
    );
    return;
  }

  if (name === 'multi-sandbox') {
    const stages = quick ? [1, 5, 10, 20] : [1, 5, 10, 25, 50];
    // Warm shared native Wasmtime engine with one throwaway sandbox
    {
      const warm = createNanocell({ os: false });
      seedBenchFiles(warm);
      await warm.exec('echo warm');
      await warm.execJs('return 1 + 1;');
      await warm.execPy('1 + 1');
      await warm.close();
    }

    const cells = [];
    const series = [captureSample(0, '0-sandboxes', startedMs)];
    for (const target of stages) {
      while (cells.length < target) {
        const idx = cells.length;
        const c = createNanocell({ os: false });
        c.vfs.writeFile('/work/id.txt', `sandbox-${idx}\n`);
        const r1 = await c.exec('cat /work/id.txt');
        if (r1.exitCode !== 0) throw new Error(r1.stderr);
        const r2 = await c.execJs(`return fs.readFile('/work/id.txt').length;`);
        if (r2.exitCode !== 0) throw new Error(r2.error ?? 'execJs failed');
        const r3 = await c.execPy('sum(range(16))');
        if (r3.exitCode !== 0) throw new Error(r3.error ?? 'execPy failed');
        cells.push(c);
      }
      series.push(captureSample(target, `${target}-sandboxes`, startedMs));
    }

    const maxCount = stages[stages.length - 1];
    while (cells.length > 0) {
      const c = cells.pop();
      await c.close();
    }
    const afterClose = captureSample(maxCount, 'after-close-all', startedMs);
    const metrics = summarizeGrowth({
      ops: maxCount,
      unit: 'sandbox',
      series,
      afterClose,
      perUnitDivisor: maxCount,
    });
    console.log(
      JSON.stringify({
        name,
        durationMs: round1(performance.now() - startedMs),
        metrics,
        samples: [...series, afterClose],
        note: `Concurrent live Nanocell instances sharing 1 native engine (0 -> ${maxCount})`,
      })
    );
    return;
  }

  if (name === 'lifecycle-churn') {
    const total = quick ? 20 : 50;
    const stride = quick ? 5 : 10;

    for (let i = 0; i < 3; i++) {
      const warm = createNanocell({ os: false });
      seedBenchFiles(warm);
      await warm.exec('cat /work/words.txt | sort');
      await warm.execJs('return 6 * 7;');
      await warm.execPy('sum(range(10))');
      await warm.close();
    }

    const series = [captureSample(0, 'post-warmup', startedMs)];
    for (let i = 1; i <= total; i++) {
      const c = createNanocell({ os: false });
      seedBenchFiles(c);
      const r1 = await c.exec('cat /work/words.txt | sort | uniq -c');
      if (r1.exitCode !== 0) throw new Error(r1.stderr);
      const r2 = await c.execJs(`fs.writeFile('/work/out.txt', 'ok'); return fs.readFile('/work/out.txt');`);
      if (r2.exitCode !== 0) throw new Error(r2.error ?? 'execJs failed');
      const r3 = await c.execPy('sum(x * x for x in range(20))');
      if (r3.exitCode !== 0) throw new Error(r3.error ?? 'execPy failed');
      await c.close();

      if (i % stride === 0 || i === total) {
        series.push(captureSample(i, `cycle-${i}`, startedMs));
      }
    }

    const metrics = summarizeGrowth({ ops: total, unit: 'cycle', series });
    console.log(
      JSON.stringify({
        name,
        durationMs: round1(performance.now() - startedMs),
        metrics,
        samples: series,
        note: 'Repeated createNanocell -> Bash+TS+Py+VFS -> close() lifecycle cycles',
      })
    );
    return;
  }

  if (name === 'toolbox-ramp') {
    const cell = createNanocell({ os: false });
    seedBenchFiles(cell);

    const steps = [
      ['brush', 'echo hello'],
      ['coreutils', 'cat /work/words.txt | sort | uniq -c'],
      ['rg', 'rg apple /work/words.txt'],
      ['jaq', `jq -r '.items[0].name' /work/data.json`],
      ['awk+sed', `sed 's/apple/pear/g' /work/words.txt | awk '{print NR ":" $1}'`],
      [
        'find+tar+git',
        'find /work -maxdepth 2 >/dev/null && tar -cf /tmp/w.tar /work/words.txt && git --version >/dev/null',
      ],
    ];

    const series = [captureSample(0, 'sandbox-only', startedMs)];
    for (let idx = 0; idx < steps.length; idx++) {
      const [label, cmd] = steps[idx];
      const r = await cell.exec(cmd);
      if (r.exitCode !== 0) throw new Error(`${label} failed: ${r.stderr}`);
      series.push(captureSample(idx + 1, label, startedMs));
    }

    await cell.close();
    const afterClose = captureSample(steps.length, 'after-close', startedMs);
    const metrics = summarizeGrowth({ ops: steps.length, unit: 'step', series, afterClose });
    console.log(
      JSON.stringify({
        name,
        durationMs: round1(performance.now() - startedMs),
        metrics,
        samples: [...series, afterClose],
        note: 'Progressive WASI component activation (RSS mmap vs Physical dirty RAM)',
      })
    );
    return;
  }

  if (name === 'os-soak') {
    const total = quick ? 10 : 30;
    const stride = quick ? 5 : 10;
    const cell = createNanocell();
    if (!cell.os.available) {
      await cell.close();
      console.log('null');
      return;
    }
    const r0 = await cell.os.exec('uname -s');
    if (r0.exitCode !== 0) throw new Error(r0.stderr);

    const series = [captureSample(0, 'post-boot', startedMs)];
    for (let i = 1; i <= total; i++) {
      const r = await cell.os.exec(`echo os-iter-${i}`);
      if (r.exitCode !== 0) throw new Error(r.stderr);
      if (i % stride === 0 || i === total) {
        series.push(captureSample(i, `op-${i}`, startedMs));
      }
    }

    await cell.close();
    const afterClose = captureSample(total, 'after-close', startedMs);
    const metrics = summarizeGrowth({ ops: total, unit: 'op', series, afterClose });
    console.log(
      JSON.stringify({
        name,
        durationMs: round1(performance.now() - startedMs),
        metrics,
        samples: [...series, afterClose],
        note: 'OS Sandbox (unkernel) repeated exec + close() reclamation',
      })
    );
    return;
  }

  throw new Error(`Unknown growth scenario: ${name}`);
}

function spawnMemProbe(mode, extraNodeArgs = []) {
  const res = spawnSync(
    process.execPath,
    ['--expose-gc', ...extraNodeArgs, SELF, `--mem-probe=${mode}`],
    {
      encoding: 'utf8',
      timeout: 60_000,
    }
  );
  if (res.status !== 0) {
    return null;
  }
  const lastLine = res.stdout.trim().split('\n').pop();
  return lastLine && lastLine !== 'null' ? JSON.parse(lastLine) : null;
}

function spawnGrowthProbe(name, extraNodeArgs = []) {
  const probeArgs = ['--expose-gc', ...extraNodeArgs, SELF, `--growth-probe=${name}`];
  if (quick) probeArgs.push('--quick');
  const res = spawnSync(process.execPath, probeArgs, {
    encoding: 'utf8',
    timeout: 180_000,
  });
  if (res.status !== 0) {
    throw new Error(
      `Growth probe '${name}' failed (exit ${res.status}):\n${res.stderr || res.stdout}`
    );
  }
  const lastLine = res.stdout.trim().split('\n').pop();
  return lastLine && lastLine !== 'null' ? JSON.parse(lastLine) : null;
}

function runRustMemoryBench(selectedScenarios) {
  const rustArgs = ['run', '--release', '-p', 'nanocell-core', '--example', 'mem_bench', '--', '--json'];
  if (quick) rustArgs.push('--quick');
  if (checkThresholdsFlag) rustArgs.push('--check');
  if (selectedScenarios && selectedScenarios.length > 0) {
    const rustMap = {
      'bash-soak': 'bash-soak',
      'quickjs-soak': 'quickjs-soak',
      'monty-soak': 'monty-soak',
      'io-churn': 'io-churn',
      'vfs-churn': 'vfs-churn',
      'multi-sandbox': 'multi-session',
      'lifecycle-churn': 'lifecycle-churn',
      'toolbox-ramp': 'toolbox-ramp',
    };
    const mapped = selectedScenarios.map((s) => rustMap[s]).filter(Boolean);
    if (mapped.length > 0) {
      rustArgs.push(`--scenario=${mapped.join(',')}`);
    }
  }
  const res = spawnSync('cargo', rustArgs, {
    encoding: 'utf8',
    timeout: 300_000,
  });
  const out = res.stdout.trim();
  if (!out) {
    throw new Error(`Rust mem_bench failed (exit ${res.status}):\n${res.stderr}`);
  }
  const parsed = JSON.parse(out);
  return { report: parsed, exitCode: res.status ?? 0 };
}

function checkNodeThresholds(scenarios) {
  const failures = [];
  const checkMax = (scenario, metric, actual, limit, unit) => {
    if (typeof actual === 'number' && actual > limit) {
      failures.push({ scenario, metric, actual, limit, unit });
    }
  };

  for (const sc of scenarios) {
    const m = sc.metrics;
    switch (sc.name) {
      case 'bash-soak':
        checkMax(sc.name, 'slopePhysical', m.slopePhysicalKiBPerOp, 128, 'KiB/op');
        checkMax(sc.name, 'deltaPhysical', m.deltaPhysicalMiB, 32, 'MiB');
        checkMax(sc.name, 'slopeHeap', m.slopeHeapKiBPerOp, 64, 'KiB/op');
        break;
      case 'quickjs-soak':
        checkMax(sc.name, 'slopePhysical', m.slopePhysicalKiBPerOp, 64, 'KiB/op');
        checkMax(sc.name, 'deltaPhysical', m.deltaPhysicalMiB, 24, 'MiB');
        checkMax(sc.name, 'slopeHeap', m.slopeHeapKiBPerOp, 64, 'KiB/op');
        break;
      case 'monty-soak':
        checkMax(sc.name, 'slopePhysical', m.slopePhysicalKiBPerOp, 64, 'KiB/op');
        checkMax(sc.name, 'deltaPhysical', m.deltaPhysicalMiB, 24, 'MiB');
        checkMax(sc.name, 'slopeHeap', m.slopeHeapKiBPerOp, 64, 'KiB/op');
        break;
      case 'io-churn':
        checkMax(sc.name, 'slopePhysical', m.slopePhysicalKiBPerOp, 512, 'KiB/op');
        checkMax(sc.name, 'deltaPhysical', m.deltaPhysicalMiB, 32, 'MiB');
        checkMax(sc.name, 'deltaExternal', m.deltaExternalMiB, 16, 'MiB');
        break;
      case 'vfs-churn':
        checkMax(sc.name, 'slopePhysical', m.slopePhysicalKiBPerOp, 128, 'KiB/cycle');
        checkMax(sc.name, 'deltaPhysical', m.deltaPhysicalMiB, 24, 'MiB');
        break;
      case 'multi-sandbox':
        checkMax(sc.name, 'perSandboxPhysical', m.perUnitPhysicalMiB, 6, 'MiB/sandbox');
        checkMax(sc.name, 'perSandboxHeap', m.perUnitHeapMiB, 4, 'MiB/sandbox');
        break;
      case 'lifecycle-churn':
        checkMax(sc.name, 'slopePhysical', m.slopePhysicalKiBPerOp, 512, 'KiB/cycle');
        checkMax(sc.name, 'deltaPhysical', m.deltaPhysicalMiB, 32, 'MiB');
        checkMax(sc.name, 'slopeHeap', m.slopeHeapKiBPerOp, 256, 'KiB/cycle');
        break;
      default:
        break;
    }
  }
  return failures;
}

async function runSpeedBenchmarks() {
  const { createNanocell, NativeVfsAdapter } = await import('../packages/core/dist/index.js');

  const cell = createNanocell({ os: false });
  seedBenchFiles(cell);

  // Warmup Core Sandbox (QuickJS, Monty, Brush + WASI)
  await cell.execJs(`const n: number = 6 * 7; return n;`);
  await cell.execPy(`sum(range(10))`);
  await cell.exec('echo warmup');
  await cell.exec(`cat /work/words.txt | sort | uniq -c | awk '{print $2 ":" $1}'`);
  await cell.exec(`jq -r '.items[] | select(.active) | .name' /work/data.json | rg 'item-2'`);

  // 1. Core Sandbox QuickJS (TS)
  const jsSamples = [];
  for (let i = 0; i < 50; i++) {
    const t0 = performance.now();
    const r = await cell.execJs(`const x: number = ${i} * 2; return x;`);
    if (r.exitCode !== 0) throw new Error(r.error ?? 'QuickJS failed');
    jsSamples.push(performance.now() - t0);
  }

  // 2. Core Sandbox Monty (Python 3)
  const pySamples = [];
  for (let i = 0; i < 50; i++) {
    const t0 = performance.now();
    const r = await cell.execPy(`sum(x * x for x in range(20))`);
    if (r.exitCode !== 0) throw new Error(r.error ?? 'Monty failed');
    pySamples.push(performance.now() - t0);
  }

  // 3. Core Sandbox Brush simple echo
  const echoSamples = [];
  for (let i = 0; i < 100; i++) {
    const t0 = performance.now();
    const r = await cell.exec('echo hello');
    if (r.exitCode !== 0) throw new Error(r.stderr);
    echoSamples.push(performance.now() - t0);
  }

  // 4. Core Sandbox Brush 4-stage Unix pipeline
  const pipeSamples = [];
  for (let i = 0; i < 50; i++) {
    const t0 = performance.now();
    const r = await cell.exec(`cat /work/words.txt | sort | uniq -c | awk '{print $2 ":" $1}'`);
    if (r.exitCode !== 0) throw new Error(r.stderr);
    pipeSamples.push(performance.now() - t0);
  }

  // 5. Core Sandbox Brush jq + rg pipeline
  const jqRgSamples = [];
  for (let i = 0; i < 50; i++) {
    const t0 = performance.now();
    const r = await cell.exec(
      `jq -r '.items[] | select(.active) | .name' /work/data.json | rg 'item-2'`
    );
    if (r.exitCode !== 0) throw new Error(r.stderr);
    jqRgSamples.push(performance.now() - t0);
  }

  // 6. Core Sandbox 2 MiB zero-copy stdin -> wc -c
  const payload = Buffer.alloc(2 * 1024 * 1024, 0x61);
  await cell.exec('wc -c', { stdin: payload }); // warmup
  const zeroCopySamples = [];
  for (let i = 0; i < 20; i++) {
    const t0 = performance.now();
    const r = await cell.exec('wc -c', { stdin: payload });
    if (r.exitCode !== 0) throw new Error(r.stderr);
    zeroCopySamples.push(performance.now() - t0);
  }
  const zeroCopyStats = stats(zeroCopySamples);
  const zeroCopyMiBPerSec = Number(((2 * 1000) / zeroCopyStats.avg).toFixed(0));

  // 7. Native Rust SQLite VFS operations
  const vfs = NativeVfsAdapter.sqlite();
  vfs.mkdir('/work', { recursive: true });
  const smallFile = Buffer.from('export const x: number = 42;\n'.repeat(35)); // ~1 KiB

  const tWrite = performance.now();
  vfs.transaction(() => {
    for (let i = 0; i < 500; i++) {
      vfs.writeFile(`/work/f-${i}.ts`, smallFile);
    }
  });
  const vfsWriteMs = round2(performance.now() - tWrite);

  const tRead = performance.now();
  for (let i = 0; i < 500; i++) {
    vfs.readFile(`/work/f-${i}.ts`);
  }
  const vfsReadMs = round2(performance.now() - tRead);

  const tSnap = performance.now();
  const snap = vfs.snapshot('bench');
  const vfsSnapMs = round2(performance.now() - tSnap);

  // Mutate 50 files then measure full rollback
  for (let i = 0; i < 50; i++) {
    vfs.writeFile(`/work/f-${i}.ts`, 'mutated');
  }
  const tRoll = performance.now();
  vfs.rollback(snap.id);
  const vfsRollbackMs = round2(performance.now() - tRoll);

  vfs.close();
  await cell.close();

  // 8. Optional OS Sandbox (unkernel) benchmark (if Node 24+ and not disabled)
  let osBench = null;
  const nodeMajor = Number.parseInt(process.versions.node.split('.')[0] ?? '0', 10);
  if (!disableOs && nodeMajor >= 24) {
    const jspiFlag = 'Suspending' in WebAssembly ? [] : ['--experimental-wasm-jspi'];
    const osProbe = spawnSync(
      process.execPath,
      [
        ...jspiFlag,
        '-e',
        `
        import { performance } from 'node:perf_hooks';
        import { createNanocell } from './packages/core/dist/index.js';
        const cell = createNanocell();
        if (!cell.os.available) { console.log('null'); process.exit(0); }
        const tBoot = performance.now();
        await cell.os.exec('uname -s');
        const coldBootMs = Number((performance.now() - tBoot).toFixed(1));
        const warm = [];
        for (let i = 0; i < 10; i++) {
          const t0 = performance.now();
          await cell.os.exec('uname -s');
          warm.push(performance.now() - t0);
        }
        await cell.close();
        warm.sort((a, b) => a - b);
        const avg = Number((warm.reduce((a, b) => a + b, 0) / warm.length).toFixed(2));
        const p50 = Number(warm[Math.floor(warm.length * 0.5)].toFixed(2));
        console.log(JSON.stringify({ coldBootMs, warmAvgMs: avg, warmP50Ms: p50 }));
      `,
      ],
      { encoding: 'utf8', timeout: 60_000 }
    );
    if (osProbe.status === 0) {
      const last = osProbe.stdout.trim().split('\n').pop();
      if (last && last !== 'null') {
        osBench = JSON.parse(last);
      }
    }
  }

  return {
    quickJsTs: stats(jsSamples),
    montyPy: stats(pySamples),
    bashEcho: stats(echoSamples),
    bashPipeline4Stage: stats(pipeSamples),
    bashJqRg: stats(jqRgSamples),
    bashZeroCopy2MiB: { ...zeroCopyStats, mibPerSec: zeroCopyMiBPerSec },
    vfsNativeSqlite: {
      write500x1KiBMs: vfsWriteMs,
      read500x1KiBMs: vfsReadMs,
      snapshot500Ms: vfsSnapMs,
      rollback500Ms: vfsRollbackMs,
    },
    osUnkernel: osBench,
  };
}

if (memProbeArg) {
  await runMemProbe(memProbeArg.slice('--mem-probe='.length));
  process.exit(0);
}

if (growthProbeArg) {
  await runGrowthProbe(growthProbeArg.slice('--growth-probe='.length));
  process.exit(0);
}

const nodeMajor = Number.parseInt(process.versions.node.split('.')[0] ?? '0', 10);
const jspiFlag = 'Suspending' in WebAssembly ? [] : ['--experimental-wasm-jspi'];

let selectedGrowthScenarios = ALL_GROWTH_SCENARIOS.filter((s) =>
  s === 'os-soak' ? !disableOs && nodeMajor >= 24 : true
);
if (scenarioArg) {
  const requested = scenarioArg
    .slice('--scenario='.length)
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean);
  for (const r of requested) {
    if (!ALL_GROWTH_SCENARIOS.includes(r)) {
      console.error(
        `error: unknown scenario '${r}' (valid: ${ALL_GROWTH_SCENARIOS.join(', ')})`
      );
      process.exit(2);
    }
  }
  selectedGrowthScenarios = requested;
}

const speed = memoryOnly ? null : await runSpeedBenchmarks();
const memory = speedOnly
  ? null
  : {
      baselineNode: spawnMemProbe('baseline'),
      coreBashOnly: spawnMemProbe('core-bash'),
      coreFull: spawnMemProbe('core-full'),
      coreAndOs: !disableOs && nodeMajor >= 24 ? spawnMemProbe('core-and-os', jspiFlag) : null,
    };

let memoryGrowth = null;
let growthFailures = [];
if (!speedOnly && !noGrowth) {
  const scenarios = [];
  for (const name of selectedGrowthScenarios) {
    const extraArgs = name === 'os-soak' ? jspiFlag : [];
    const result = spawnGrowthProbe(name, extraArgs);
    if (result) scenarios.push(result);
  }
  if (checkThresholdsFlag) {
    growthFailures = checkNodeThresholds(scenarios);
  }
  memoryGrowth = {
    quick,
    scenarios,
    ...(growthFailures.length > 0 ? { failures: growthFailures } : {}),
  };
}

let rustMemory = null;
let rustFailed = false;
if (withRust && !speedOnly) {
  const { report, exitCode } = runRustMemoryBench(scenarioArg ? selectedGrowthScenarios : null);
  rustMemory = report;
  if (exitCode !== 0) rustFailed = true;
}

const env = {
  platform: `${os.platform()}-${os.arch()}`,
  cpu: os.cpus()[0]?.model?.trim() ?? 'unknown',
  node: process.version,
};

if (jsonOut) {
  console.log(
    JSON.stringify(
      {
        env,
        ...(speed ? { speed } : {}),
        ...(memory ? { memory } : {}),
        ...(memoryGrowth ? { memoryGrowth } : {}),
        ...(rustMemory ? { rustMemory } : {}),
      },
      null,
      2
    )
  );
  if (growthFailures.length > 0 || rustFailed) process.exit(1);
  process.exit(0);
}

console.log(`\n=== Nanocell Benchmarks (${env.cpu} · ${env.platform} · Node ${env.node}) ===\n`);

if (speed) {
  console.log('Execution Speed:');
  console.log(
    `  Core QuickJS (TS compute)            avg=${speed.quickJsTs.avg}ms  p50=${speed.quickJsTs.p50}ms  p95=${speed.quickJsTs.p95}ms`
  );
  console.log(
    `  Core Monty (Python 3)                avg=${speed.montyPy.avg}ms  p50=${speed.montyPy.p50}ms  p95=${speed.montyPy.p95}ms`
  );
  console.log(
    `  Core Brush (echo hello)              avg=${speed.bashEcho.avg}ms  p50=${speed.bashEcho.p50}ms  p95=${speed.bashEcho.p95}ms`
  );
  console.log(
    `  Core Brush (4-stage Unix pipeline)   avg=${speed.bashPipeline4Stage.avg}ms  p50=${speed.bashPipeline4Stage.p50}ms  p95=${speed.bashPipeline4Stage.p95}ms`
  );
  console.log(
    `  Core Brush (jq + rg pipeline)        avg=${speed.bashJqRg.avg}ms  p50=${speed.bashJqRg.p50}ms  p95=${speed.bashJqRg.p95}ms`
  );
  console.log(
    `  Core Zero-copy 2 MiB stdin -> wc -c  avg=${speed.bashZeroCopy2MiB.avg}ms  (~${speed.bashZeroCopy2MiB.mibPerSec} MiB/s)`
  );
  console.log(
    `  Native SQLite VFS (500 x 1 KiB)      write=${speed.vfsNativeSqlite.write500x1KiBMs}ms  read=${speed.vfsNativeSqlite.read500x1KiBMs}ms  snapshot=${speed.vfsNativeSqlite.snapshot500Ms}ms  rollback=${speed.vfsNativeSqlite.rollback500Ms}ms`
  );
  if (speed.osUnkernel) {
    console.log(
      `  OS Sandbox (unkernel Wasm-Linux)     coldBoot=${speed.osUnkernel.coldBootMs}ms  warmExec=${speed.osUnkernel.warmAvgMs}ms (p50=${speed.osUnkernel.warmP50Ms}ms)`
    );
  }
  console.log('');
}

const fmtMem = (m) => {
  const phys = m.physicalMiB !== undefined ? `  physical=${m.physicalMiB} MiB` : '';
  const ext = m.externalMiB !== undefined ? `  ext=${m.externalMiB} MiB` : '';
  return `RSS=${m.rssMiB} MiB${phys}  heap=${m.heapMiB} MiB${ext}`;
};

if (memory) {
  console.log('Memory Footprint (isolated processes):');
  if (memory.baselineNode) {
    console.log(`  Node.js baseline                     ${fmtMem(memory.baselineNode)}`);
  }
  if (memory.coreBashOnly) {
    console.log(`  Core Wasmtime 51 (after 50 pipes)    ${fmtMem(memory.coreBashOnly)}`);
  }
  if (memory.coreFull) {
    console.log(`  Core Sandbox (QuickJS+Monty+Brush)   ${fmtMem(memory.coreFull)}`);
  }
  if (memory.coreAndOs) {
    console.log(`  Core + OS Sandbox (unkernel Debian)  ${fmtMem(memory.coreAndOs)}`);
  }
  console.log('');
}

const fmtSign = (n) => `${n >= 0 ? '+' : ''}${n.toFixed(2)}`;

if (memoryGrowth) {
  console.log(
    `Memory Usage & Growth (isolated --expose-gc processes · ${quick ? 'quick' : 'full'}):`
  );
  for (const sc of memoryGrowth.scenarios) {
    const m = sc.metrics;
    const phys =
      m.baselinePhysicalMiB !== undefined
        ? `phys ${m.baselinePhysicalMiB.toFixed(2)}->${m.endPhysicalMiB.toFixed(2)} MiB (${fmtSign(m.deltaPhysicalMiB)}, peak ${m.peakPhysicalMiB.toFixed(2)})`
        : `RSS ${m.baselineRssMiB.toFixed(1)}->${m.endRssMiB.toFixed(1)} MiB (${fmtSign(m.deltaRssMiB)})`;
    const slope =
      m.slopePhysicalKiBPerOp !== undefined
        ? `slope ${fmtSign(m.slopePhysicalKiBPerOp)} KiB/${m.unit}`
        : `rss-slope ${fmtSign(m.slopeRssKiBPerOp)} KiB/${m.unit}`;
    const heap = `heap ${m.baselineHeapMiB.toFixed(1)}->${m.endHeapMiB.toFixed(1)} MiB (${fmtSign(m.deltaHeapMiB)})`;
    let extra = '';
    if (m.perUnitPhysicalMiB !== undefined) {
      extra += `  (${m.perUnitPhysicalMiB.toFixed(2)} MiB/${m.unit})`;
    }
    if (m.retainedPhysicalMiB !== undefined) {
      extra += `  after-close ${fmtSign(m.retainedPhysicalMiB)} MiB`;
    }
    console.log(
      `  ${sc.name.padEnd(16)} ${String(m.ops).padStart(4)} ${m.unit.padEnd(7)}  ${phys}  ${heap}  ${slope}${extra}`
    );
  }
  if (growthFailures.length > 0) {
    console.log('\nNode Memory Threshold Check FAILURES:');
    for (const f of growthFailures) {
      console.log(`  [FAIL] ${f.scenario} ${f.metric}: ${f.actual} ${f.unit} > limit ${f.limit} ${f.unit}`);
    }
  } else if (checkThresholdsFlag) {
    console.log('\nNode Memory Threshold Checks: ALL PASSED');
  }
  console.log('');
}

if (rustMemory) {
  console.log(
    `Pure-Rust Memory Usage & Growth (nanocell-core · ${rustMemory.platform} · ${rustMemory.quick ? 'quick' : 'full'}):`
  );
  for (const sc of rustMemory.scenarios) {
    const m = sc.metrics;
    const phys =
      m.baselinePhysicalMib !== undefined
        ? `phys ${m.baselinePhysicalMib.toFixed(2)}->${m.endPhysicalMib.toFixed(2)} MiB (${fmtSign(m.deltaPhysicalMib)}, peak ${m.peakPhysicalMib.toFixed(2)})`
        : 'phys N/A';
    const slope =
      m.slopePhysicalKibPerOp !== undefined
        ? `slope ${fmtSign(m.slopePhysicalKibPerOp)} KiB/${m.unit}`
        : `rss-slope ${fmtSign(m.slopeRssKibPerOp)} KiB/${m.unit}`;
    let extra = '';
    if (m.perUnitPhysicalMib !== undefined) {
      extra += `  (${m.perUnitPhysicalMib.toFixed(2)} MiB/${m.unit})`;
    }
    if (m.retainedPhysicalMib !== undefined) {
      extra += `  after-drop ${fmtSign(m.retainedPhysicalMib)} MiB`;
    }
    console.log(
      `  ${sc.name.padEnd(16)} ${String(m.ops).padStart(4)} ${m.unit.padEnd(7)}  ${phys}  RSS ${m.baselineRssMib.toFixed(1)}->${m.endRssMib.toFixed(1)} MiB  ${slope}${extra}`
    );
  }
  if (memoryGrowth) {
    const rustByName = new Map(rustMemory.scenarios.map((s) => [s.name, s]));
    const pairs = [
      ['bash-soak', 'bash-soak'],
      ['quickjs-soak', 'quickjs-soak'],
      ['monty-soak', 'monty-soak'],
      ['io-churn', 'io-churn'],
      ['vfs-churn', 'vfs-churn'],
      ['multi-sandbox', 'multi-session'],
      ['lifecycle-churn', 'lifecycle-churn'],
    ];
    const rows = [];
    for (const [nodeName, rustName] of pairs) {
      const nSc = memoryGrowth.scenarios.find((s) => s.name === nodeName);
      const rSc = rustByName.get(rustName);
      if (
        nSc &&
        rSc &&
        typeof nSc.metrics.deltaPhysicalMiB === 'number' &&
        typeof rSc.metrics.deltaPhysicalMib === 'number'
      ) {
        const diffDelta = round2(nSc.metrics.deltaPhysicalMiB - rSc.metrics.deltaPhysicalMib);
        const diffSlope =
          typeof nSc.metrics.slopePhysicalKiBPerOp === 'number' &&
          typeof rSc.metrics.slopePhysicalKibPerOp === 'number'
            ? round2(nSc.metrics.slopePhysicalKiBPerOp - rSc.metrics.slopePhysicalKibPerOp)
            : null;
        rows.push({ nodeName, nSc, rSc, diffDelta, diffSlope });
      }
    }
    if (rows.length > 0) {
      console.log('\nNode/N-API vs Pure-Rust Physical Memory Delta:');
      for (const { nodeName, nSc, rSc, diffDelta, diffSlope } of rows) {
        const slopePart =
          diffSlope !== null
            ? `  slope diff ${fmtSign(diffSlope)} KiB/${nSc.metrics.unit}`
            : '';
        console.log(
          `  ${nodeName.padEnd(16)} Node ${fmtSign(nSc.metrics.deltaPhysicalMiB)} MiB  vs  Rust ${fmtSign(rSc.metrics.deltaPhysicalMib)} MiB  (N-API/JS overhead ${fmtSign(diffDelta)} MiB${slopePart})`
        );
      }
    }
  }
  if (rustMemory.failures && rustMemory.failures.length > 0) {
    console.log('\nRust Memory Threshold Check FAILURES:');
    for (const f of rustMemory.failures) {
      console.log(`  [FAIL] ${f.scenario} ${f.metric}: ${f.actual} ${f.unit} > limit ${f.limit} ${f.unit}`);
    }
  } else if (checkThresholdsFlag) {
    console.log('\nRust Memory Threshold Checks: ALL PASSED');
  }
  console.log('');
}

if (growthFailures.length > 0 || rustFailed) {
  process.exit(1);
}
