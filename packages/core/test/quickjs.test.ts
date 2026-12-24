import { describe, expect, it } from 'vitest';
import { SqliteVfs } from '@nanocell/vfs';
import { HostTimeoutError, MemoryAuditLog, createWasiHost } from '@nanocell/wasi-host';
import { QuickJsRuntime } from '../src/index.js';

describe('QuickJsRuntime (Core Sandbox JS/TS)', () => {
  it('executes TypeScript code via native Oxc type stripping with return value, console, env & cwd', async () => {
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

  it('invokes structured & binary-safe PtcToolBus tools via `await ptc.<tool>()` without CLI `tools`', async () => {
    using vfs = new SqliteVfs();
    const audit = new MemoryAuditLog();
    const host = createWasiHost({ vfs, onAudit: audit.sink });
    host.commandBus.register('cli-only', () => ({ exitCode: 0, stdout: 'cli' }));
    host.ptcBus.register({
      name: 'double',
      parameters: {
        type: 'object',
        properties: { n: { type: 'number' } },
        required: ['n'],
      },
      execute: async ({ n }: { n: number }) => {
        await new Promise((r) => setTimeout(r, 10));
        return { result: n * 2 };
      },
    });
    host.ptcBus.register({
      name: 'xor_bytes',
      returnsBinary: true,
      execute: (_args, req) => {
        const src = req.binaryInput ?? new Uint8Array();
        return Uint8Array.from(src, (b) => b ^ 0xff);
      },
    });

    const qjs = new QuickJsRuntime(host, { onAudit: audit.sink });
    const res = await qjs.exec(`
      import { all, list } from 'ptc';
      const a = await ptc.default.double({ n: 21 });
      const b = await ptc.double({ n: (a.data as { result: number }).result });
      const bin = await ptc.xor_bytes({}, new Uint8Array([0x00, 0x80, 0xff]));
      return {
        allText: all(),
        defaultList: list('default'),
        legacyToolsUndefined: typeof (globalThis as any).tools === 'undefined',
        first: (a.data as { result: number }).result,
        second: (b.data as { result: number }).result,
        xored: Array.from(bin.binary!),
      };
    `);

    expect(res.exitCode).toBe(0);
    const val = res.value as Record<string, unknown>;
    expect(val.allText).toContain('declare namespace ptc.default');
    expect(val.allText).toContain('function double(args: { n: number }');
    expect(val.defaultList).toContain('path: ~/nanocell/tools/default.d.ts');
    expect(val.defaultList).toContain('function xor_bytes(');
    expect(val).toMatchObject({
      legacyToolsUndefined: true,
      first: 42,
      second: 84,
      xored: [0xff, 0x7f, 0x00],
    });
    expect(audit.byKind('ptc.call')).toHaveLength(3);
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
      const hasProcess = typeof process === 'object' && process !== null;
      const hasRequire = typeof require === 'function';
      const hasBuffer = typeof Buffer === 'function';
      const hasFetch = typeof fetch === 'function';
      const isolatedProcess = process.pid === 1 && process.env.PATH === undefined;

      let denyBlocked = false;
      try { fs.readFile('/secrets/key.txt'); } catch (e) { denyBlocked = true; }

      let requireDenyBlocked = false;
      try { require('/secrets/key.txt'); } catch (e) { requireDenyBlocked = true; }

      let roBlocked = false;
      try { fs.writeFile('/ro/spec.txt', 'hacked'); } catch (e) { roBlocked = true; }

      let symlinkBlocked = false;
      try {
        fs.symlink('/secrets/key.txt', '/pub/leak.txt');
        fs.readFile('/pub/leak.txt');
      } catch (e) {
        symlinkBlocked = true;
      }

      return {
        hasProcess,
        hasRequire,
        hasBuffer,
        hasFetch,
        isolatedProcess,
        denyBlocked,
        requireDenyBlocked,
        roBlocked,
        symlinkBlocked,
      };
    `);

    expect(res.exitCode).toBe(0);
    expect(res.value).toEqual({
      hasProcess: true,
      hasRequire: true,
      hasBuffer: true,
      hasFetch: true,
      isolatedProcess: true,
      denyBlocked: true,
      requireDenyBlocked: true,
      roBlocked: true,
      symlinkBlocked: true,
    });
    expect(vfs.readTextFile('/ro/spec.txt')).toBe('immutable');
    expect(audit.byKind('fs.denied').length).toBeGreaterThanOrEqual(3);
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

    const maxPreemptMs = process.env.CI ? 5000 : 2000;
    expect(Date.now() - t0).toBeLessThan(maxPreemptMs);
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

  it('provides built-in fetch, URL, Headers, and axios honoring allowNetwork & networkPolicy', async () => {
    const http = await import('node:http');
    const server = http.createServer((req, res) => {
      if (req.url?.startsWith('/echo')) {
        let body = '';
        req.on('data', (c) => (body += c));
        req.on('end', () => {
          res.writeHead(200, { 'Content-Type': 'application/json' });
          res.end(
            JSON.stringify({
              method: req.method,
              url: req.url,
              body,
              header: req.headers['x-test'] ?? '',
            })
          );
        });
        return;
      }
      res.writeHead(404).end('missing');
    });
    await new Promise<void>((r) => server.listen(0, '127.0.0.1', () => r()));
    const port = (server.address() as { port: number }).port;
    const base = `http://127.0.0.1:${port}`;

    try {
      using vfs = new SqliteVfs();
      const qjs = new QuickJsRuntime(vfs);

      const okRes = await qjs.exec(
        `
        import axios from 'axios';
        const u = new URL('/echo', '${base}');
        u.searchParams.set('from', 'fetch');
        const f = await fetch(u, { headers: { 'X-Test': 'f1' } });
        const fData = await f.json();
        const a = await axios.post('${base}/echo', { msg: 'hi' }, { params: { from: 'axios' }, headers: { 'X-Test': 'a1' } });
        return { fData, aStatus: a.status, aData: a.data };
        `,
        { allowNetwork: true, networkPolicy: { blockPrivateNetworks: false } }
      );
      expect(okRes.exitCode).toBe(0);
      expect(okRes.value).toEqual({
        fData: { method: 'GET', url: '/echo?from=fetch', body: '', header: 'f1' },
        aStatus: 200,
        aData: { method: 'POST', url: '/echo?from=axios', body: '{"msg":"hi"}', header: 'a1' },
      });

      const blocked = await qjs.exec(
        `
        let fetchDenied = false;
        let axiosDenied = false;
        try { await fetch('${base}/echo'); } catch { fetchDenied = true; }
        try { await axios.get('${base}/echo'); } catch (e) { axiosDenied = axios.isAxiosError(e); }
        return { fetchDenied, axiosDenied };
        `,
        { allowNetwork: false }
      );
      expect(blocked.exitCode).toBe(0);
      expect(blocked.value).toEqual({ fetchDenied: true, axiosDenied: true });
    } finally {
      server.close();
    }
  });

  it('supports VFS ESM/CJS module resolution, Node/Web globals (process, Buffer, URL, TextEncoder/Decoder), and timers', async () => {
    using vfs = new SqliteVfs();
    vfs.mkdir('/work/lib', { recursive: true });
    vfs.writeFile(
      '/work/lib/math.ts',
      'export function sum(a: number, b: number): number { return a + b; }\n'
    );
    vfs.writeFile(
      '/work/lib/cjs-mod.cjs',
      'module.exports = { triple: (n) => n * 3 };\n'
    );
    vfs.mkdir('/work/node_modules/greet', { recursive: true });
    vfs.writeFile(
      '/work/node_modules/greet/package.json',
      JSON.stringify({ name: 'greet', main: './index.js' })
    );
    vfs.writeFile(
      '/work/node_modules/greet/index.js',
      'export default function greet(who) { return "hi " + who; }\n'
    );

    const qjs = new QuickJsRuntime(vfs);
    const res = await qjs.exec(
      `
      import { sum } from './lib/math.ts';
      import greet from 'greet';
      import path from 'node:path';
      import nodeFs from 'node:fs';
      import { EventEmitter } from 'node:events';

      const { triple } = require('./lib/cjs-mod.cjs');
      const buf = Buffer.from('nanocell 🚀', 'utf8');
      const enc = new TextEncoder().encode('abc');
      const dec = new TextDecoder().decode(enc);

      process.stdout.write('tick:');
      const order: string[] = [];
      await new Promise<void>((resolve) => {
        setTimeout(() => {
          order.push('t1');
          resolve();
        }, 5);
      });

      const ee = new EventEmitter();
      ee.on('ok', (v: string) => order.push(v));
      ee.emit('ok', 'ev');

      nodeFs.writeFileSync('/work/out.txt', Buffer.from('written-via-node-fs'));
      const readBack = nodeFs.readFileSync('/work/out.txt', 'utf8');

      return {
        sum: sum(7, 8),
        triple: triple(6),
        greeted: greet('world'),
        joined: path.join('/work', 'lib', '..', 'out.txt'),
        bufRoundtrip: Buffer.from(buf.toString('base64'), 'base64').toString('utf8'),
        dec,
        order,
        readBack,
        cwd: process.cwd(),
        envMode: process.env.MODE,
      };
      `,
      { cwd: '/work', env: { MODE: 'sandbox' } }
    );

    expect(res.exitCode).toBe(0);
    expect(res.stdout).toBe('tick:');
    expect(res.value).toEqual({
      sum: 15,
      triple: 18,
      greeted: 'hi world',
      joined: '/work/out.txt',
      bufRoundtrip: 'nanocell 🚀',
      dec: 'abc',
      order: ['t1', 'ev'],
      readBack: 'written-via-node-fs',
      cwd: '/work',
      envMode: 'sandbox',
    });
  });
});
