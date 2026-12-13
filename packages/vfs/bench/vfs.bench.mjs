import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { performance } from 'node:perf_hooks';
import { MemoryVfs, SqliteVfs } from '../dist/index.js';

function bench(name, iterations, fn) {
  const start = performance.now();
  fn();
  const elapsedMs = performance.now() - start;
  const opsPerSec = Math.round((iterations / elapsedMs) * 1000);
  console.log(
    `${name.padEnd(44)} | ${elapsedMs.toFixed(2).padStart(8)} ms | ${String(opsPerSec).padStart(9)} ops/s`
  );
}

const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'nanocell-bench-'));
const dbFile = path.join(tmpDir, 'bench.db');

const backends = [
  { label: 'MemoryVfs', create: () => new MemoryVfs() },
  { label: 'SqliteVfs (:memory:)', create: () => new SqliteVfs({ filename: ':memory:' }) },
  { label: 'SqliteVfs (disk WAL)', create: () => new SqliteVfs({ filename: dbFile }) },
];

const smallPayload = 'export function agentTool(x: number) { return x * 2; }\n'.repeat(20); // ~1.1 KB
const largePayload = new Uint8Array(512 * 1024); // 512 KB
largePayload.fill(0x5a);

console.log('\n=== @nanocell/vfs Benchmark ===\n');
console.log(`${'Benchmark'.padEnd(44)} | ${'Total'.padStart(11)} | ${'Throughput'.padStart(15)}`);
console.log('-'.repeat(78));

for (const b of backends) {
  if (fs.existsSync(dbFile)) fs.rmSync(dbFile, { force: true });
  const vfs = b.create();
  vfs.mkdir('/work', { recursive: true });

  bench(`${b.label} — write 500x 1KB (single tx)`, 500, () => {
    vfs.transaction(() => {
      for (let i = 0; i < 500; i++) {
        vfs.writeFile(`/work/file-${i}.ts`, smallPayload);
      }
    });
  });

  bench(`${b.label} — read 500x 1KB`, 500, () => {
    for (let i = 0; i < 500; i++) {
      vfs.readFile(`/work/file-${i}.ts`);
    }
  });

  let snapId = '';
  bench(`${b.label} — snapshot 500 files`, 1, () => {
    snapId = vfs.snapshot('bench-snap').id;
  });

  bench(`${b.label} — write 10x 512KB (CAS chunks)`, 10, () => {
    for (let i = 0; i < 10; i++) {
      vfs.writeFile(`/work/big-${i}.bin`, largePayload);
    }
  });

  bench(`${b.label} — random readAt 1000x 4KB`, 1000, () => {
    for (let i = 0; i < 1000; i++) {
      vfs.readAt('/work/big-0.bin', (i * 4096) % (500 * 1024), 4096);
    }
  });

  bench(`${b.label} — rollback 500 files`, 1, () => {
    vfs.rollback(snapId);
  });

  vfs.close();
  console.log('-'.repeat(78));
}

fs.rmSync(tmpDir, { recursive: true, force: true });
