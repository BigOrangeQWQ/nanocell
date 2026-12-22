#!/usr/bin/env node
/**
 * Nanocell end-to-end speed & memory benchmark suite.
 *
 * Usage:
 *   pnpm bench
 *   node scripts/bench.mjs [--no-os] [--json]
 */
import { execSync, spawnSync } from 'node:child_process';
import * as fs from 'node:fs';
import * as os from 'node:os';
import { performance } from 'node:perf_hooks';
import { fileURLToPath } from 'node:url';

const SELF = fileURLToPath(import.meta.url);
const args = process.argv.slice(2);
const memProbeArg = args.find((a) => a.startsWith('--mem-probe='));
const disableOs = args.includes('--no-os') || process.env.NANOCELL_NO_OS === '1';
const jsonOut = args.includes('--json');

function mb(bytes) {
  return Number((bytes / (1024 * 1024)).toFixed(1));
}

function stats(samples) {
  const sorted = [...samples].sort((a, b) => a - b);
  const sum = sorted.reduce((a, b) => a + b, 0);
  const pct = (p) => sorted[Math.min(sorted.length - 1, Math.floor(sorted.length * p))];
  return {
    avg: Number((sum / sorted.length).toFixed(2)),
    p50: Number(pct(0.5).toFixed(2)),
    p95: Number(pct(0.95).toFixed(2)),
    min: Number(sorted[0].toFixed(2)),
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
        if (m[2] === 'K') return Number((val / 1024).toFixed(1));
        if (m[2] === 'M') return Number(val.toFixed(1));
        if (m[2] === 'G') return Number((val * 1024).toFixed(1));
      }
    } else if (process.platform === 'linux' && fs.existsSync('/proc/self/smaps_rollup')) {
      const text = fs.readFileSync('/proc/self/smaps_rollup', 'utf8');
      const m = text.match(/^Pss:\s+(\d+)\s+kB/m);
      if (m) return Number((Number(m[1]) / 1024).toFixed(1));
    }
  } catch {
    // ignore if vmmap/procfs unavailable
  }
  return null;
}

function captureMem() {
  const m = process.memoryUsage();
  const physicalMiB = getPhysicalFootprintMiB();
  return {
    rssMiB: mb(m.rss),
    heapMiB: mb(m.heapUsed),
    ...(physicalMiB !== null ? { physicalMiB } : {}),
  };
}

async function runMemProbe(mode) {
  if (mode === 'baseline') {
    console.log(JSON.stringify(captureMem()));
    return;
  }

  const { createNanocell } = await import('../packages/core/dist/index.js');

  if (mode === 'core-bash') {
    const cell = createNanocell({ os: false });
    cell.vfs.writeFile('/work/words.txt', 'banana\napple\ncherry\napple\nbanana\napple\n');
    for (let i = 0; i < 50; i++) {
      await cell.exec(`cat /work/words.txt | sort | uniq -c | awk '{print $2 ":" $1}'`);
    }
    const mem = captureMem();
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
    const mem = captureMem();
    await cell.close();
    console.log(JSON.stringify(mem));
    return;
  }

  if (mode === 'core-and-os') {
    const cell = createNanocell();
    await cell.execLinux('uname -s');
    const mem = captureMem();
    await cell.close();
    console.log(JSON.stringify(mem));
    return;
  }
}

function spawnMemProbe(mode, extraNodeArgs = []) {
  const res = spawnSync(process.execPath, [...extraNodeArgs, SELF, `--mem-probe=${mode}`], {
    encoding: 'utf8',
    timeout: 60_000,
  });
  if (res.status !== 0) {
    return null;
  }
  const lastLine = res.stdout.trim().split('\n').pop();
  return lastLine ? JSON.parse(lastLine) : null;
}

async function runSpeedBenchmarks() {
  const { createNanocell, NativeVfsAdapter } = await import('../packages/core/dist/index.js');

  const cell = createNanocell({ os: false });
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
  const vfsWriteMs = Number((performance.now() - tWrite).toFixed(2));

  const tRead = performance.now();
  for (let i = 0; i < 500; i++) {
    vfs.readFile(`/work/f-${i}.ts`);
  }
  const vfsReadMs = Number((performance.now() - tRead).toFixed(2));

  const tSnap = performance.now();
  const snap = vfs.snapshot('bench');
  const vfsSnapMs = Number((performance.now() - tSnap).toFixed(2));

  // Mutate 50 files then measure full rollback
  for (let i = 0; i < 50; i++) {
    vfs.writeFile(`/work/f-${i}.ts`, 'mutated');
  }
  const tRoll = performance.now();
  vfs.rollback(snap.id);
  const vfsRollbackMs = Number((performance.now() - tRoll).toFixed(2));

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
        if (!cell.osAvailable) { console.log('null'); process.exit(0); }
        const tBoot = performance.now();
        await cell.execLinux('uname -s');
        const coldBootMs = Number((performance.now() - tBoot).toFixed(1));
        const warm = [];
        for (let i = 0; i < 10; i++) {
          const t0 = performance.now();
          await cell.execLinux('uname -s');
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

const nodeMajor = Number.parseInt(process.versions.node.split('.')[0] ?? '0', 10);
const jspiFlag = 'Suspending' in WebAssembly ? [] : ['--experimental-wasm-jspi'];

const speed = await runSpeedBenchmarks();
const memory = {
  baselineNode: spawnMemProbe('baseline'),
  coreBashOnly: spawnMemProbe('core-bash'),
  coreFull: spawnMemProbe('core-full'),
  coreAndOs: !disableOs && nodeMajor >= 24 ? spawnMemProbe('core-and-os', jspiFlag) : null,
};

const env = {
  platform: `${os.platform()}-${os.arch()}`,
  cpu: os.cpus()[0]?.model?.trim() ?? 'unknown',
  node: process.version,
};

if (jsonOut) {
  console.log(JSON.stringify({ env, speed, memory }, null, 2));
  process.exit(0);
}

console.log(`\n=== Nanocell Benchmarks (${env.cpu} · ${env.platform} · Node ${env.node}) ===\n`);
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

const fmtMem = (m) => {
  const phys = m.physicalMiB !== undefined ? `  physical=${m.physicalMiB} MiB` : '';
  return `RSS=${m.rssMiB} MiB${phys}  heap=${m.heapMiB} MiB`;
};

console.log('\nMemory Footprint (isolated processes):');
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
