import { describe, expect, it } from 'vitest';
import { SqliteVfs } from '@nanocell/vfs';
import { HostTimeoutError, MemoryAuditLog, createWasiHost } from '@nanocell/wasi-host';
import { MontyRuntime } from '../src/index.js';

describe('MontyRuntime (Core Sandbox Python)', () => {
  it('executes Python with stdlib (json/re), print capture, env, cwd, and trailing return value', async () => {
    using vfs = new SqliteVfs();
    await using py = new MontyRuntime(vfs);

    const res = await py.exec(
      `
import json, os, re

name = os.getenv('AGENT', 'unknown')
nums = [int(m) for m in re.findall(r'\\d+', 'a10 b20 c12')]
print(f'hello {name}: sum={sum(nums)}')
json.dumps({'agent': name, 'total': sum(nums)})
`,
      { env: { AGENT: 'nanocell' }, cwd: '/work' }
    );

    expect(res.exitCode).toBe(0);
    expect(res.stdout).toBe('hello nanocell: sum=42\n');
    expect(res.value).toBe('{"agent": "nanocell", "total": 42}');
  });

  it('reads and writes directly through shared SqliteVfs via Path and open()', async () => {
    using vfs = new SqliteVfs();
    vfs.mkdir('/work', { recursive: true });
    vfs.writeFile('/work/data.json', '{"scores":[10, 95, 82]}\n');
    await using py = new MontyRuntime(vfs);

    const res = await py.exec(
      `
import json
from pathlib import Path

with open('/work/data.json', 'r') as f:
    doc = json.loads(f.read())

high = [x for x in doc['scores'] if x >= 80]
Path('/work/out').mkdir(parents=True, exist_ok=True)
with open('/work/out/high.txt', 'w') as f:
    f.write(','.join(str(x) for x in high))

Path('/work/out/count.txt').write_text(str(len(high)))
len(high)
`,
      { cwd: '/work' }
    );

    expect(res.exitCode).toBe(0);
    expect(res.value).toBe(2);
    expect(vfs.readTextFile('/work/out/high.txt')).toBe('95,82');
    expect(vfs.readTextFile('/work/out/count.txt')).toBe('2');
  });

  it('invokes structured & binary-safe PtcToolBus tools via `await ptc.<tool>()`', async () => {
    using vfs = new SqliteVfs();
    const audit = new MemoryAuditLog();
    const host = createWasiHost({ vfs, onAudit: audit.sink });
    host.commandBus.register('cli-only', () => ({ exitCode: 0, stdout: 'cli' }));
    host.ptcBus.register({
      name: 'triple',
      parameters: {
        type: 'object',
        properties: { n: { type: 'integer' } },
        required: ['n'],
      },
      execute: async ({ n }: { n: number }) => {
        await new Promise((r) => setTimeout(r, 10));
        return { value: n * 3 };
      },
    });
    host.ptcBus.register({
      name: 'raw_bytes',
      returnsBinary: true,
      execute: () => new Uint8Array([0x89, 0x50, 0x4e, 0x47]),
    });

    await using py = new MontyRuntime(host, { onAudit: audit.sink });
    const res = await py.exec(`
import ptc
a = await ptc.default.triple(7)
b = await triple(n=a['data']['value'])
raw = await ptc.raw_bytes()
{'all': ptc.all(), 'ns': ptc.list('default'), 'a': a['data']['value'], 'b': b['data']['value'], 'magic': list(raw['binary'])}
`);

    expect(res.exitCode).toBe(0);
    const val = res.value as Record<string, unknown>;
    expect(val.all).toContain('class default:');
    expect(val.all).toContain('async def triple(n: int)');
    expect(val.ns).toContain('path: ~/nanocell/tools/default.pyi');
    expect(val.ns).toContain('async def raw_bytes() -> PtcResult[bytes]:');
    expect(val).toMatchObject({
      a: 21,
      b: 63,
      magic: [0x89, 0x50, 0x4e, 0x47],
    });
    expect(audit.byKind('ptc.call')).toHaveLength(3);
  });

  it('enforces PolicyVfs (deny / ro / symlink jail) and audits denials', async () => {
    using vfs = new SqliteVfs();
    vfs.mkdir('/secrets', { recursive: true });
    vfs.writeFile('/secrets/key.txt', 'TOP_SECRET');
    vfs.mkdir('/ro', { recursive: true });
    vfs.writeFile('/ro/spec.txt', 'immutable');
    vfs.mkdir('/pub', { recursive: true });
    vfs.symlink('/secrets/key.txt', '/pub/leak.txt');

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
    await using py = new MontyRuntime(host, { onAudit: audit.sink });

    const res = await py.exec(`
from pathlib import Path

deny_blocked = False
try:
    Path('/secrets/key.txt').read_text()
except Exception:
    deny_blocked = True

ro_blocked = False
try:
    Path('/ro/spec.txt').write_text('hacked')
except Exception:
    ro_blocked = True

symlink_blocked = False
try:
    Path('/pub/leak.txt').read_text()
except Exception:
    symlink_blocked = True

{'deny': deny_blocked, 'ro': ro_blocked, 'symlink': symlink_blocked}
`);

    expect(res.exitCode).toBe(0);
    expect(res.value).toEqual({ deny: true, ro: true, symlink: true });
    expect(vfs.readTextFile('/ro/spec.txt')).toBe('immutable');
    expect(audit.byKind('fs.denied').length).toBeGreaterThanOrEqual(2);
  });

  it('kills infinite `while True: pass` on timeoutMs and atomically rolls back dirty VFS writes', async () => {
    using vfs = new SqliteVfs();
    vfs.writeFile('/state.txt', 'clean');
    await using py = new MontyRuntime(vfs);

    const t0 = Date.now();
    await expect(
      py.exec(
        `
from pathlib import Path
Path('/state.txt').write_text('dirty')
while True:
    pass
`,
        { timeoutMs: 80, atomic: true }
      )
    ).rejects.toThrow(HostTimeoutError);

    const maxPreemptMs = process.env.CI ? 5000 : 2000;
    expect(Date.now() - t0).toBeLessThan(maxPreemptMs);
    expect(vfs.readTextFile('/state.txt')).toBe('clean');
  });

  it('enforces hard memoryLimitBytes and UTF-8 safe maxOutputBytes truncation', async () => {
    using vfs = new SqliteVfs();
    vfs.writeFile('/ok.txt', 'pristine');
    await using py = new MontyRuntime(vfs);

    const oom = await py.exec(
      `
from pathlib import Path
Path('/ok.txt').write_text('dirty')
data = ['x' * 1024 for _ in range(50000)]
len(data)
`,
      { memoryLimitBytes: 2 * 1024 * 1024, atomic: true }
    );
    expect(oom.exitCode).toBe(1);
    expect(oom.error).toBeTruthy();
    expect(vfs.readTextFile('/ok.txt')).toBe('pristine');

    const trunc = await py.exec(
      `
for _ in range(20):
    print('你好世界nanocell')
`,
      { maxOutputBytes: 30 }
    );
    expect(trunc.exitCode).toBe(0);
    expect(trunc.stdoutTruncated).toBe(true);
    expect(Buffer.byteLength(trunc.stdout)).toBeLessThanOrEqual(30);
    expect(trunc.stdout).not.toContain('\uFFFD');
  });

  it('provides built-in requests, urllib3, and urllib.request honoring allowNetwork & networkPolicy', async () => {
    const http = await import('node:http');
    const server = http.createServer((req, res) => {
      let body = '';
      req.on('data', (c) => (body += c));
      req.on('end', () => {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(
          JSON.stringify({
            method: req.method,
            url: req.url,
            body,
            header: req.headers['x-py'] ?? '',
          })
        );
      });
    });
    await new Promise<void>((r) => server.listen(0, '127.0.0.1', () => r()));
    const port = (server.address() as { port: number }).port;
    const base = `http://127.0.0.1:${port}`;

    try {
      using vfs = new SqliteVfs();
      await using py = new MontyRuntime(vfs);

      const okRes = await py.exec(
        `
import json
import urllib.request
import urllib3
import requests

r1 = requests.post('${base}/req', params={'k': '1'}, json={'hello': 'py'}, headers={'X-Py': 'requests'})
r2 = urllib3.request('GET', '${base}/u3', headers={'X-Py': 'urllib3'})
with urllib.request.urlopen('${base}/std') as r3:
    d3 = json.loads(r3.read().decode('utf-8'))

{
    'r1': r1.json(),
    'r2': r2.json(),
    'r3': d3,
}
`,
        { allowNetwork: true, networkPolicy: { blockPrivateNetworks: false } }
      );
      expect(okRes.exitCode).toBe(0);
      expect(okRes.value).toEqual({
        r1: { method: 'POST', url: '/req?k=1', body: '{"hello": "py"}', header: 'requests' },
        r2: { method: 'GET', url: '/u3', body: '', header: 'urllib3' },
        r3: { method: 'GET', url: '/std', body: '', header: '' },
      });

      const blocked = await py.exec(
        `
import requests
import urllib3
import urllib.request
import urllib.error

b1 = False
b2 = False
b3 = False
try:
    requests.get('${base}/req')
except requests.ConnectionError:
    b1 = True
try:
    urllib3.request('GET', '${base}/u3')
except urllib3.exceptions.MaxRetryError:
    b2 = True
try:
    urllib.request.urlopen('${base}/std')
except urllib.error.URLError:
    b3 = True
{'b1': b1, 'b2': b2, 'b3': b3}
`,
        { allowNetwork: false }
      );
      expect(blocked.exitCode).toBe(0);
      expect(blocked.value).toEqual({ b1: true, b2: true, b3: true });
    } finally {
      server.close();
    }
  });
});
