import { describe, expect, it } from 'vitest';
import { SqliteVfs } from '@nanocell/vfs';
import { HostTimeoutError, MemoryAuditLog, createWasiHost } from '@nanocell/wasi-host';
import { QuickJsRuntime } from '../src/index.js';

describe('@nanocell/runtime-quickjs (L1 Sandbox)', () => {
  it('executes TypeScript code via Node.js native stripTypeScriptTypes with return value, console, env & cwd', async () => {
    using vfs = new SqliteVfs();
    const qjs = new QuickJsRuntime(vfs);

    const res = await qjs.exec(
      `
      interface Item { name: string; score: number }
      const items: Item[] = [
        { name: 'alpha', score: 42 },
        { name: 'beta', score: 95 },
      ];
      console.log('agent:', env.AGENT, 'cwd:', cwd);
      console.error('warn-line');
      return items.filter((x: Item) => x.score > 50).map((x) => x.name);
      `,
      { env: { AGENT: 'nanocell' }, cwd: '/work' }
    );

    expect(res.exitCode).toBe(0);
    expect(res.value).toEqual(['beta']);
    expect(res.stdout).toBe('agent: nanocell cwd: /work\n');
    expect(res.stderr).toBe('warn-line\n');
    expect(res.error).toBeUndefined();
  });

  it('reads and writes directly to shared SqliteVfs with relative path resolution', async () => {
    using vfs = new SqliteVfs();
    vfs.mkdir('/work', { recursive: true });
    vfs.writeFile('/work/input.json', JSON.stringify({ nums: [1, 2, 3, 4] }));
    const qjs = new QuickJsRuntime(vfs);

    const res = await qjs.exec(
      `
      const raw = JSON.parse(fs.readFile('input.json'));
      const sum: number = raw.nums.reduce((a: number, b: number) => a + b, 0);
      fs.mkdir('out', { recursive: true });
      fs.writeFile('out/summary.json', JSON.stringify({ sum }));
      return { sum, files: fs.readdir('/work') };
      `,
      { cwd: '/work' }
    );

    expect(res.exitCode).toBe(0);
    expect(res.value).toEqual({ sum: 10, files: ['input.json', 'out'] });
    expect(vfs.readTextFile('/work/out/summary.json')).toBe('{"sum":10}');
  });

  it('invokes async HostCommandBus tools via `await tools.call()`', async () => {
    using vfs = new SqliteVfs();
    const audit = new MemoryAuditLog();
    const host = createWasiHost({ vfs, onAudit: audit.sink });
    host.commandBus.register('double', async (req) => {
      await new Promise((r) => setTimeout(r, 10));
      const n = Number(req.args[0] ?? 0);
      return { exitCode: 0, stdout: String(n * 2) };
    });

    const qjs = new QuickJsRuntime(host, { onAudit: audit.sink });
    const res = await qjs.exec(`
      const a = await tools.call('double', ['21']);
      const b = await tools.call('double', [a.stdout]);
      return { available: tools.list(), first: a.stdout, second: b.stdout };
    `);

    expect(res.exitCode).toBe(0);
    expect(res.value).toEqual({ available: ['double'], first: '42', second: '84' });
    expect(audit.byKind('tool.call')).toHaveLength(2);
  });

  it('isolates host Node globals and enforces PolicyVfs (deny / ro / symlink jail)', async () => {
    using vfs = new SqliteVfs();
    vfs.mkdir('/secrets', { recursive: true });
    vfs.writeFile('/secrets/key.txt', 'TOP_SECRET');
    vfs.mkdir('/ro', { recursive: true });
    vfs.writeFile('/ro/spec.txt', 'immutable');
    vfs.mkdir('/pub', { recursive: true });

    const audit = new MemoryAuditLog();
    const host = createWasiHost({
      vfs,
      policy: {
        rules: [
          { prefix: '/secrets', access: 'deny' },
          { prefix: '/ro', access: 'ro' },
        ],
      },
      onAudit: audit.sink,
    });
    const qjs = new QuickJsRuntime(host, { onAudit: audit.sink });

    const res = await qjs.exec(`
      const hasProcess = typeof process !== 'undefined';
      const hasRequire = typeof require !== 'undefined';
      const hasFetch = typeof fetch !== 'undefined';

      let denyBlocked = false;
      try { fs.readFile('/secrets/key.txt'); } catch (e) { denyBlocked = true; }

      let roBlocked = false;
      try { fs.writeFile('/ro/spec.txt', 'hacked'); } catch (e) { roBlocked = true; }

      let symlinkBlocked = false;
      try {
        fs.symlink('/secrets/key.txt', '/pub/leak.txt');
        fs.readFile('/pub/leak.txt');
      } catch (e) {
        symlinkBlocked = true;
      }

      return { hasProcess, hasRequire, hasFetch, denyBlocked, roBlocked, symlinkBlocked };
    `);

    expect(res.exitCode).toBe(0);
    expect(res.value).toEqual({
      hasProcess: false,
      hasRequire: false,
      hasFetch: false,
      denyBlocked: true,
      roBlocked: true,
      symlinkBlocked: true,
    });
    expect(vfs.readTextFile('/ro/spec.txt')).toBe('immutable');
    expect(audit.byKind('fs.denied').length).toBeGreaterThanOrEqual(2);
  });

  it('hard-preempts synchronous `while (true) {}` on the main thread via setInterruptHandler + atomic rollback', async () => {
    using vfs = new SqliteVfs();
    vfs.writeFile('/state.txt', 'clean');
    const qjs = new QuickJsRuntime(vfs);

    const t0 = Date.now();
    await expect(
      qjs.exec(
        `
        fs.writeFile('/state.txt', 'dirty');
        while (true) {}
        `,
        { timeoutMs: 60, atomic: true }
      )
    ).rejects.toThrow(HostTimeoutError);

    expect(Date.now() - t0).toBeLessThan(1000);
    expect(vfs.readTextFile('/state.txt')).toBe('clean');
  });

  it('enforces hard memory limit (OOM safety) and truncates runaway stdout safely', async () => {
    using vfs = new SqliteVfs();
    vfs.writeFile('/ok.txt', 'pristine');
    const qjs = new QuickJsRuntime(vfs);

    // 1. OOM caught cleanly without crashing host Node process + atomic rollback
    const oom = await qjs.exec(
      `
      fs.writeFile('/ok.txt', 'partial');
      const arr: Array<{ x: number; y: number }> = [];
      for (let i = 0; i < 200000; i++) arr.push({ x: i, y: i });
      return arr.length;
      `,
      { memoryLimitBytes: 1024 * 1024, atomic: true }
    );
    expect(oom.exitCode).toBe(1);
    expect(oom.error).toBeTruthy();
    expect(vfs.readTextFile('/ok.txt')).toBe('pristine');

    // 2. Runaway stdout truncated at UTF-8 boundary
    const trunc = await qjs.exec(
      `
      for (let i = 0; i < 20; i++) console.log('你好世界nanocell');
      `,
      { maxOutputBytes: 30 }
    );
    expect(trunc.exitCode).toBe(0);
    expect(trunc.stdoutTruncated).toBe(true);
    expect(Buffer.byteLength(trunc.stdout)).toBeLessThanOrEqual(30);
    expect(trunc.stdout).not.toContain('\uFFFD');
  });
});
