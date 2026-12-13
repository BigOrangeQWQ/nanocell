import { describe, expect, it } from 'vitest';
import { SqliteVfs } from '@nanocell/vfs';
import { HostTimeoutError, MemoryAuditLog, createWasiHost } from '@nanocell/wasi-host';
import { MontyRuntime } from '../src/index.js';

describe('@nanocell/runtime-monty (L1 Python Sandbox)', () => {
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

  it('invokes async HostCommandBus tools via `await call_tool()`', async () => {
    using vfs = new SqliteVfs();
    const audit = new MemoryAuditLog();
    const host = createWasiHost({ vfs, onAudit: audit.sink });
    host.commandBus.register('triple', async (req) => {
      await new Promise((r) => setTimeout(r, 10));
      return { exitCode: 0, stdout: String(Number(req.args[0] ?? 0) * 3) };
    });

    await using py = new MontyRuntime(host, { onAudit: audit.sink });
    const res = await py.exec(`
a = await call_tool('triple', ['7'])
b = await call_tool('triple', [a['stdout']])
{'tools': list_tools(), 'a': a['stdout'], 'b': b['stdout']}
`);

    expect(res.exitCode).toBe(0);
    expect(res.value).toEqual({ tools: ['triple'], a: '21', b: '63' });
    expect(audit.byKind('tool.call')).toHaveLength(2);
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

    expect(Date.now() - t0).toBeLessThan(2000);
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
});
