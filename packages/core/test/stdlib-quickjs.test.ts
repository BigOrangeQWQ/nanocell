import * as http from 'node:http';
import { describe, expect, it } from 'vitest';
import { createNanocell } from '../src/index.js';

describe('QuickJS-NG (JS/TS) built-in Node, Web, vendor stdlib & module edge cases', () => {
  it(
    'tests node:path, node:url, node:querystring, node:buffer, node:events, node:util, and node:assert',
    { timeout: 60_000 },
    async () => {
      await using cell = createNanocell({ os: false });

      const res = await cell.execJs(`
import path from 'node:path';
import { URL, URLSearchParams, fileURLToPath, pathToFileURL } from 'node:url';
import qs from 'node:querystring';
import { Buffer } from 'node:buffer';
import { EventEmitter } from 'node:events';
import util from 'node:util';
import assert from 'node:assert/strict';

// 1. node:path
assert.equal(path.join('/a', 'b/', '../c', 'd.txt'), '/a/c/d.txt');
assert.equal(path.resolve('/a/b', '../c', 'd'), '/a/c/d');
assert.equal(path.relative('/a/b/c', '/a/d/e'), '../../d/e');
assert.equal(path.dirname('/a/b/c.tar.gz'), '/a/b');
assert.equal(path.basename('/a/b/c.tar.gz', '.gz'), 'c.tar');
assert.equal(path.extname('/a/b/c.tar.gz'), '.gz');
assert.deepEqual(path.parse('/a/b/file.ts'), {
  root: '/',
  dir: '/a/b',
  base: 'file.ts',
  ext: '.ts',
  name: 'file',
});
assert.equal(path.format({ dir: '/a/b', base: 'file.ts' }), '/a/b/file.ts');
assert.equal(path.isAbsolute('/work'), true);
assert.equal(path.isAbsolute('rel/path'), false);

// 2. node:url & node:querystring
const u = new URL('https://example.com:8080/p/q?a=1&a=2#top');
assert.equal(u.hostname, 'example.com');
assert.equal(u.port, '8080');
assert.deepEqual(u.searchParams.getAll('a'), ['1', '2']);
const fileUrl = pathToFileURL('/work/hello world.txt');
assert.equal(fileURLToPath(fileUrl), '/work/hello world.txt');
const parsedQs = qs.parse('x=1&x=2&msg=hello%20world');
assert.equal(Object.getPrototypeOf(parsedQs), null);
assert.deepEqual({ ...parsedQs }, { x: ['1', '2'], msg: 'hello world' });
assert.equal(qs.stringify({ a: '1', b: ['x', 'y'] }), 'a=1&b=x&b=y');

// 3. node:buffer (utf8, hex, base64, base64url, integer reads/writes, concat/compare/indexOf)
const bUtf8 = Buffer.from('你好🚀', 'utf8');
assert.equal(Buffer.byteLength('你好🚀', 'utf8'), 10);
assert.equal(Buffer.from(bUtf8.toString('hex'), 'hex').toString('utf8'), '你好🚀');
assert.equal(Buffer.from(bUtf8.toString('base64'), 'base64').toString('utf8'), '你好🚀');
assert.equal(Buffer.from(bUtf8.toString('base64url'), 'base64url').toString('utf8'), '你好🚀');
const bNum = Buffer.alloc(8);
bNum.writeUInt32BE(0x12345678, 0);
bNum.writeInt32LE(-42, 4);
assert.equal(bNum.readUInt32BE(0), 0x12345678);
assert.equal(bNum.readInt32LE(4), -42);
const bCat = Buffer.concat([Buffer.from('ab'), Buffer.from('cd')]);
assert.equal(bCat.toString('utf8'), 'abcd');
assert.equal(bCat.includes('bc'), true);
assert.equal(Buffer.compare(Buffer.from('abc'), Buffer.from('abd')), -1);

// 4. node:events
const ee = new EventEmitter();
const seen: string[] = [];
const onData = (v: string) => seen.push('on:' + v);
ee.on('ev', onData);
ee.once('ev', (v: string) => seen.push('once:' + v));
ee.prependListener('ev', (v: string) => seen.push('pre:' + v));
ee.emit('ev', '1');
ee.emit('ev', '2');
assert.deepEqual(seen, ['pre:1', 'on:1', 'once:1', 'pre:2', 'on:2']);
assert.equal(ee.listenerCount('ev'), 2);
ee.off('ev', onData);
assert.equal(ee.listenerCount('ev'), 1);

// 5. node:util & node:assert/strict
assert.equal(util.format('%s=%d %j', 'n', 42, { ok: true }), 'n=42 {"ok":true}');
assert.equal(util.isDeepStrictEqual({ a: [1, 2] }, { a: [1, 2] }), true);
assert.equal(util.isDeepStrictEqual({ a: 1 }, { a: '1' }), false);
assert.throws(() => {
  throw new TypeError('bad-type');
}, /bad-type/);
await assert.rejects(async () => {
  throw new Error('async-boom');
}, /async-boom/);

return 'ok';
`);
      expect(res.exitCode, res.error ?? res.stderr).toBe(0);
      expect(res.value).toBe('ok');
    }
  );

  it(
    'tests node:fs, node:fs/promises, node:process, node:timers, timers/promises, and Web APIs',
    { timeout: 60_000 },
    async () => {
      await using cell = createNanocell({ os: false });

      const res = await cell.execJs(
        `
import fsSync from 'node:fs';
import fsp from 'node:fs/promises';
import proc from 'node:process';
import { setTimeout as delay } from 'node:timers/promises';
import assert from 'node:assert/strict';

// 1. node:fs & node:fs/promises CRUD + symlinks + withFileTypes
fsSync.mkdirSync('/work/sub/nested', { recursive: true });
fsSync.writeFileSync('/work/sub/a.txt', 'hello');
fsSync.appendFileSync('/work/sub/a.txt', '-world');
assert.equal(fsSync.readFileSync('/work/sub/a.txt', 'utf8'), 'hello-world');
fsSync.symlinkSync('/work/sub/a.txt', '/work/sub/link.txt');
assert.equal(fsSync.readlinkSync('/work/sub/link.txt'), '/work/sub/a.txt');
assert.equal(fsSync.lstatSync('/work/sub/link.txt').isSymbolicLink(), true);
assert.equal(fsSync.statSync('/work/sub/link.txt').isFile(), true);

await fsp.writeFile('/work/sub/async.txt', 'async-ok');
assert.equal(await fsp.readFile('/work/sub/async.txt', 'utf8'), 'async-ok');
const dirents = await fsp.readdir('/work/sub', { withFileTypes: true });
const names = dirents.map((d) => d.name).sort();
assert.deepEqual(names, ['a.txt', 'async.txt', 'link.txt', 'nested']);
await fsp.rm('/work/sub/nested', { recursive: true, force: true });
assert.equal(fsSync.existsSync('/work/sub/nested'), false);

// 2. node:process & timers / timers/promises
assert.equal(proc.env.TEST_KEY, 'val-1');
assert.equal(proc.cwd(), '/work');
proc.chdir('/work/sub');
assert.equal(proc.cwd(), '/work/sub');
assert.equal(fsSync.readFileSync('a.txt', 'utf8'), 'hello-world');

const order: string[] = [];
queueMicrotask(() => order.push('micro'));
proc.nextTick(() => order.push('tick'));
const cancelled = setTimeout(() => order.push('never'), 10);
clearTimeout(cancelled);
const val = await delay(15, 'delayed-val');
order.push(val);
assert.equal(order.includes('micro'), true);
assert.equal(order.includes('tick'), true);
assert.equal(order.includes('never'), false);
assert.equal(order.at(-1), 'delayed-val');

// 3. Web APIs: Headers, TextEncoder/TextDecoder, btoa/atob, crypto, AbortController
const h = new Headers({ 'Content-Type': 'application/json' });
h.append('X-Custom', 'a');
h.append('X-Custom', 'b');
assert.equal(h.get('content-type'), 'application/json');
assert.equal(h.get('x-custom'), 'a, b');
const encoded = new TextEncoder().encode('你好');
assert.equal(new TextDecoder().decode(encoded), '你好');
assert.equal(atob(btoa('nanocell-123')), 'nanocell-123');
const ac = new AbortController();
let aborted = false;
ac.signal.addEventListener('abort', () => { aborted = true; });
ac.abort('stop');
assert.equal(ac.signal.aborted, true);
assert.equal(aborted, true);
const rand = new Uint8Array(16);
crypto.getRandomValues(rand);
assert.equal(rand.some((b) => b !== 0), true);
assert.match(crypto.randomUUID(), /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i);

return 'ok';
`,
        { env: { TEST_KEY: 'val-1' } }
      );
      expect(res.exitCode, res.error ?? res.stderr).toBe(0);
      expect(res.value).toBe('ok');
    }
  );

  it(
    'tests vendored/bundled libraries: zod, dayjs, yaml, toml, papaparse, csv-parse/stringify, dotenv, uuid, nanoid',
    { timeout: 60_000 },
    async () => {
      await using cell = createNanocell({ os: false });

      const res = await cell.execJs(`
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { z } from 'zod';
import dayjs from 'dayjs';
import yaml from 'yaml';
import * as toml from 'toml';
import Papa from 'papaparse';
import { parse as csvParse } from 'csv-parse/sync';
import { stringify as csvStringify } from 'csv-stringify/sync';
import dotenv from 'dotenv';
import { v4 as uuidv4, v5 as uuidv5, validate as uuidValidate, version as uuidVersion, NIL } from 'uuid';
import { nanoid, customAlphabet } from 'nanoid';

// 1. zod: schemas, coerce, transform, discriminatedUnion, safeParse error path
const EventSchema = z.discriminatedUnion('type', [
  z.object({ type: z.literal('add'), value: z.coerce.number().int().positive() }),
  z.object({ type: z.literal('tag'), name: z.string().trim().min(1) }),
]);
const okEv = EventSchema.parse({ type: 'add', value: '42' });
assert.deepEqual(okEv, { type: 'add', value: 42 });
const badEv = EventSchema.safeParse({ type: 'add', value: -5 });
assert.equal(badEv.success, false);
if (!badEv.success) {
  assert.deepEqual(badEv.error.issues[0].path, ['value']);
}

// 2. dayjs
const d = dayjs('2026-06-15T10:30:00Z');
assert.equal(d.add(5, 'day').format('YYYY-MM-DD'), '2026-06-20');
assert.equal(d.add(1, 'day').isAfter(d), true);
assert.equal(d.add(2, 'hour').diff(d, 'minute'), 120);

// 3. yaml & toml round-trips + error handling
const yDoc = yaml.parse('service:\\n  name: api\\n  ports: [80, 443]\\n  enabled: true\\n');
assert.deepEqual(yDoc, { service: { name: 'api', ports: [80, 443], enabled: true } });
assert.deepEqual(yaml.parse(yaml.stringify(yDoc)), yDoc);

const tDoc = toml.parse('title = "demo"\\n[[servers]]\\nip = "10.0.0.1"\\n[[servers]]\\nip = "10.0.0.2"\\n');
assert.deepEqual(tDoc, { title: 'demo', servers: [{ ip: '10.0.0.1' }, { ip: '10.0.0.2' }] });
assert.throws(() => toml.parse('broken = [1, 2'));

// 4. papaparse & csv-parse/sync + csv-stringify/sync (BOM, quoted commas, escaped "", embedded newlines)
const trickyCsv = '\\uFEFFname,note,count\\r\\n"Smith, ""Jr.""",\\"line1\\nline2\\",7\\r\\n\\r\\nAlice,plain,0\\r\\n';
const parsedRows = csvParse(trickyCsv, { columns: true, cast: true, skip_empty_lines: true });
assert.equal(parsedRows.length, 2);
assert.equal(parsedRows[0].name, 'Smith, "Jr."');
assert.equal(parsedRows[0].note, 'line1\\nline2');
assert.equal(parsedRows[0].count, 7);
assert.equal(parsedRows[1].count, 0);
const outCsv = csvStringify(parsedRows, { header: true });
const roundTripped = csvParse(outCsv, { columns: true, cast: true });
assert.deepEqual(roundTripped, parsedRows);

const papaRes = Papa.parse('a,b\\n"x,y",12\\n', { header: true, skipEmptyLines: true });
assert.deepEqual(papaRes.data, [{ a: 'x,y', b: '12' }]);

// 5. dotenv parse & config from VFS
fs.writeFileSync('/work/app.env', 'A=1\\nB="hello world"\\n# ignored\\n');
assert.deepEqual(dotenv.parse('K1=v1\\nK2="v 2"\\n'), { K1: 'v1', K2: 'v 2' });
dotenv.config({ path: '/work/app.env' });
assert.equal(process.env.A, '1');
assert.equal(process.env.B, 'hello world');

// 6. uuid & nanoid
const id4 = uuidv4();
assert.equal(uuidValidate(id4), true);
assert.equal(uuidVersion(id4), 4);
const id5 = uuidv5('nanocell.dev', uuidv5.DNS);
assert.equal(uuidVersion(id5), 5);
assert.equal(uuidv5('nanocell.dev', uuidv5.DNS), id5);
assert.equal(NIL, '00000000-0000-0000-0000-000000000000');
assert.equal(nanoid().length, 21);
assert.equal(nanoid(12).length, 12);
const hexId = customAlphabet('0123456789abcdef', 16)();
assert.match(hexId, /^[0-9a-f]{16}$/);

return 'ok';
`);
      expect(res.exitCode, res.error ?? res.stderr).toBe(0);
      expect(res.value).toBe('ok');
    }
  );

  it(
    'tests ESM/CJS module resolution, circular require, package.json exports, dynamic import(), and fetch/axios HTTP',
    { timeout: 60_000 },
    async () => {
      const server = http.createServer((req, res) => {
        if (req.url?.startsWith('/fail')) {
          res.writeHead(403, { 'Content-Type': 'application/json' }).end(JSON.stringify({ err: 'forbidden' }));
          return;
        }
        let body = '';
        req.on('data', (c) => (body += c));
        req.on('end', () => {
          res.writeHead(200, { 'Content-Type': 'application/json' }).end(
            JSON.stringify({
              method: req.method,
              url: req.url,
              hdr: req.headers['x-intercept'] ?? '',
              auth: req.headers.authorization ?? '',
              body: body ? JSON.parse(body) : null,
            })
          );
        });
      });

      await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', () => resolve()));
      const port = (server.address() as { port: number }).port;
      const base = `http://127.0.0.1:${port}`;

      try {
        await using cell = createNanocell({ os: false }).seedFiles({
          // Circular CJS modules
          'circ-a.cjs': `exports.done = false; const b = require('./circ-b.cjs'); exports.bDone = b.done; exports.done = true;`,
          'circ-b.cjs': `exports.done = false; const a = require('./circ-a.cjs'); exports.aDoneAtLoad = a.done; exports.done = true;`,
          // TypeScript ESM helper + JSON module
          'math.ts': `export function mul(a: number, b: number): number { return a * b; }\n`,
          'data.json': `{"version": 3, "tags": ["a", "b"]}\n`,
          // node_modules package with package.json exports
          'node_modules/my-pkg/package.json': JSON.stringify({
            name: 'my-pkg',
            exports: { '.': './lib/entry.mjs', './sub': './lib/sub.js' },
          }),
          'node_modules/my-pkg/lib/entry.mjs': `export const rootVal = 'pkg-root';\n`,
          'node_modules/my-pkg/lib/sub.js': `export const subVal = 'pkg-sub';\n`,
        });

        const res = await cell.execJs(`
import assert from 'node:assert/strict';
import axios, { isAxiosError } from 'axios';
import { mul } from './math.ts';
import data from './data.json';
import { rootVal } from 'my-pkg';
import { subVal } from 'my-pkg/sub';

// 1. ESM + TypeScript + JSON + node_modules package.json exports + dynamic import + circular CJS require
assert.equal(mul(6, 7), 42);
assert.deepEqual(data, { version: 3, tags: ['a', 'b'] });
assert.equal(rootVal, 'pkg-root');
assert.equal(subVal, 'pkg-sub');
const dyn = await import('./math.ts');
assert.equal(dyn.mul(3, 4), 12);

const circA = require('./circ-a.cjs');
const circB = require('./circ-b.cjs');
assert.equal(circA.done, true);
assert.equal(circA.bDone, true);
assert.equal(circB.aDoneAtLoad, false);
assert.equal(require('./circ-a.cjs'), circA); // require.cache hit

// 2. fetch + axios (axios.create, interceptors, params, auth, isAxiosError)
const base = ${JSON.stringify(base)};
const fRes = await fetch(base + '/fetch-test?k=1', {
  method: 'POST',
  headers: { 'Content-Type': 'application/json', 'X-Intercept': 'direct' },
  body: JSON.stringify({ via: 'fetch' }),
});
assert.equal(fRes.status, 200);
const fJson = await fRes.json();
assert.deepEqual(fJson.body, { via: 'fetch' });
assert.equal(fJson.hdr, 'direct');

const client = axios.create({ baseURL: base });
client.interceptors.request.use((cfg) => {
  cfg.headers = { ...(cfg.headers ?? {}), 'X-Intercept': 'from-interceptor' };
  return cfg;
});
client.interceptors.response.use((r) => {
  r.data.wrapped = true;
  return r;
});
const aRes = await client.post('/axios-test', { via: 'axios' }, {
  params: { p: '9' },
  auth: { username: 'u', password: 'p' },
});
assert.equal(aRes.status, 200);
assert.equal(aRes.data.hdr, 'from-interceptor');
assert.equal(aRes.data.wrapped, true);
assert.equal(aRes.data.auth.startsWith('Basic '), true);
assert.equal(aRes.data.url.includes('p=9'), true);

let caughtAxiosErr = false;
try {
  await client.get('/fail');
} catch (err) {
  caughtAxiosErr = isAxiosError(err) && err.response?.status === 403;
}
assert.equal(caughtAxiosErr, true);

return 'ok';
`,
          { networkPolicy: { blockPrivateNetworks: false } }
        );
        expect(res.exitCode, res.error ?? res.stderr).toBe(0);
        expect(res.value).toBe('ok');

        // 3. allowNetwork: false blocks fetch & axios cleanly
        const blocked = await cell.execJs(`return await fetch(${JSON.stringify(base + '/no')});`, {
          allowNetwork: false,
        });
        expect(blocked.exitCode).toBe(1);
      } finally {
        server.close();
      }
    }
  );
});
