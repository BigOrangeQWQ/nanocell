import { describe, expect, it } from 'vitest';
import { SqliteVfs } from '@nanocell/vfs';
import {
  HostCommandBus,
  MemoryAuditLog,
  PolicyVfs,
  PtcReply,
  PtcToolBus,
  createWasiHost,
} from '../src/index.js';

describe('@nanocell/wasi-host PolicyVfs, CommandBus, PtcToolBus, and WasiHost', () => {
  it('enforces longest-prefix rw / ro / deny rules in PolicyVfs and filters readdir', () => {
    const vfs = new SqliteVfs();
    const audit = new MemoryAuditLog();
    try {
      vfs.mkdir('/work/ro', { recursive: true });
      vfs.mkdir('/work/secret', { recursive: true });
      vfs.writeFile('/work/ok.txt', 'ok');
      vfs.writeFile('/work/ro/readme.txt', 'readonly');
      vfs.writeFile('/work/secret/token.txt', 'hidden');

      const policy = new PolicyVfs(vfs, {
        rules: [
          { prefix: '/work', access: 'rw' },
          { prefix: '/work/ro', access: 'ro' },
          { prefix: '/work/secret', access: 'deny' },
        ],
        defaultAccess: 'deny',
        onAudit: audit.sink,
      });

      expect(policy.readTextFile('/work/ok.txt')).toBe('ok');
      expect(policy.readTextFile('/work/ro/readme.txt')).toBe('readonly');
      expect(() => policy.writeFile('/work/ro/readme.txt', 'mutated')).toThrow(/EROFS/);
      expect(() => policy.readTextFile('/work/secret/token.txt')).toThrow(/EACCES/);
      expect(policy.exists('/work/secret/token.txt')).toBe(false);
      expect(policy.readdir('/work').map((e) => e.name).sort()).toEqual(['ok.txt', 'ro']);
      expect(audit.byKind('fs.denied').length).toBeGreaterThanOrEqual(2);
    } finally {
      vfs.close();
    }
  });

  it('dispatches commands on HostCommandBus and records tool.call audit events', async () => {
    const audit = new MemoryAuditLog();
    const bus = new HostCommandBus({ onAudit: audit.sink });
    bus.register('echo-tool', (req) => ({
      exitCode: 0,
      stdout: `args:${req.args.join(',')}\n`,
    }));

    expect(bus.has('echo-tool')).toBe(true);
    expect(bus.list()).toEqual(['echo-tool']);

    const res = await bus.dispatch({
      command: 'echo-tool',
      args: ['a', 'b'],
      env: {},
      cwd: '/work',
      stdin: new Uint8Array(0),
    });
    expect(res).toEqual({ exitCode: 0, stdout: 'args:a,b\n' });
    expect(audit.byKind('tool.call')).toHaveLength(1);
  });

  it('dispatches structured and binary responses on PtcToolBus with usage tracking', async () => {
    const audit = new MemoryAuditLog();
    const ptc = new PtcToolBus({ onAudit: audit.sink });
    ptc.register({
      name: 'sum',
      namespace: 'math',
      execute: ({ a, b }: { a: number; b: number }) => ({ total: a + b }),
    });
    ptc.register({
      name: 'bin',
      returnsBinary: true,
      execute: () => PtcReply.binary(new Uint8Array([1, 2, 3]), 'application/octet-stream'),
    });

    const r1 = await ptc.dispatch({
      tool: 'math.sum',
      args: { a: 2, b: 5 },
      cwd: '/work',
    });
    expect(r1).toMatchObject({ ok: true, kind: 'json', data: { total: 7 } });

    const r2 = await ptc.dispatch({
      tool: 'bin',
      args: {},
      cwd: '/work',
    });
    expect(r2).toMatchObject({ ok: true, kind: 'binary', mediaType: 'application/octet-stream' });
    expect(ptc.getUsageSnapshot().seq).toBe(2);
    expect(audit.byKind('ptc.call')).toHaveLength(2);
  });

  it('constructs WasiHost with shared PolicyVfs, buses, devices, and audit sink', () => {
    const vfs = new SqliteVfs();
    const audit = new MemoryAuditLog();
    try {
      vfs.writeFile('/work/data.txt', 'hello', { recursive: true });
      const host = createWasiHost({
        vfs,
        policy: { rules: [{ prefix: '/work', access: 'ro' }], defaultAccess: 'deny' },
        onAudit: audit.sink,
      });

      expect(host.rawVfs).toBe(vfs);
      expect(host.vfs).toBeInstanceOf(PolicyVfs);
      expect(host.vfs.readTextFile('/work/data.txt')).toBe('hello');
      expect(() => host.vfs.writeFile('/work/data.txt', 'x')).toThrow(/EROFS/);
      expect(host.devices.entries()).toEqual([]);
    } finally {
      vfs.close();
    }
  });
});
