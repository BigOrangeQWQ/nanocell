import { describe, expect, it } from 'vitest';
import { SqliteVfs } from '@nanocell/vfs';
import {
  HandleTable,
  ManagedDescriptor,
  PolicyVfs,
  VirtualDeviceRegistry,
  createDefaultDeviceRegistry,
} from '../src/index.js';

describe('@nanocell/wasi-host VirtualDeviceRegistry (devfs)', () => {
  it('registers standard POSIX devices and exposes /dev & /dev/fd virtual directories', () => {
    const devfs = createDefaultDeviceRegistry({ randomSeed: 12345 });
    expect(devfs.isDirectory('/dev')).toBe(true);
    expect(devfs.isDirectory('/dev/fd')).toBe(true);
    expect(devfs.topLevelDirs()).toEqual(['/dev']);

    const names = devfs.listDirectory('/dev').map((e) => e.name);
    expect(names).toEqual(
      expect.arrayContaining([
        'fd',
        'full',
        'null',
        'random',
        'stderr',
        'stdin',
        'stdout',
        'tty',
        'urandom',
        'zero',
      ])
    );

    const fdNames = devfs.listDirectory('/dev/fd').map((e) => e.name);
    expect(fdNames).toEqual(['0', '1', '2']);
  });

  it('produces deterministic bytes from /dev/urandom when randomSeed is configured', async () => {
    const read16 = async (seed: number) => {
      const vfs = new SqliteVfs();
      try {
        const devfs = createDefaultDeviceRegistry({ randomSeed: seed });
        const table = new HandleTable({ devices: devfs });
        const root = new ManagedDescriptor(vfs, '/', table);
        const desc = await root.openAt({}, 'dev/urandom', {}, { read: true });
        const [stream] = desc.readViaStream(0n);
        const first = await (stream as unknown as AsyncIterable<Uint8Array>)[
          Symbol.asyncIterator
        ]().next();
        const bytes = (first.value as Uint8Array).slice(0, 16);
        await table.disposeAll(true);
        return bytes;
      } finally {
        vfs.close();
      }
    };

    const a = await read16(999);
    const b = await read16(999);
    const c = await read16(1000);
    expect(a).toEqual(b);
    expect(a).not.toEqual(c);
  });

  it('enforces explicit PolicyVfs rules on /dev/* while keeping /dev/null working under defaultAccess: deny', async () => {
    const raw = new SqliteVfs();
    try {
      const policyVfs = new PolicyVfs(raw, {
        defaultAccess: 'deny',
        rules: [
          { prefix: '/work', access: 'rw' },
          { prefix: '/dev/urandom', access: 'deny' },
        ],
      });
      const devfs = createDefaultDeviceRegistry();
      const table = new HandleTable({ devices: devfs });
      const root = new ManagedDescriptor(policyVfs, '/', table);

      // /dev/null has no explicit rule -> allowed even under defaultAccess: 'deny'
      const nullDesc = await root.openAt({}, 'dev/null', {}, { read: true, write: true });
      expect(nullDesc.path).toBe('/dev/null');

      // /dev/urandom has an explicit deny rule -> blocked
      await expect(root.openAt({}, 'dev/urandom', {}, { read: true })).rejects.toThrow(/denied/i);

      // /dev/tty throws no-such-device (ENXIO)
      await expect(root.openAt({}, 'dev/tty', {}, { read: true })).rejects.toThrow(/terminal/i);

      await table.disposeAll();
    } finally {
      raw.close();
    }
  });

  it('isolates child overlays so per-child /dev/fd/<n> devices never leak to parent registry', () => {
    const parent = createDefaultDeviceRegistry();
    const child = parent.createChildOverlay();
    child.register('/dev/fd/63', {
      type: 'fifo',
      open: () => ({ type: 'fifo', read: () => new Uint8Array(0) }),
    });

    expect(child.has('/dev/fd/63')).toBe(true);
    expect(parent.has('/dev/fd/63')).toBe(false);
    expect(child.listDirectory('/dev/fd').map((e) => e.name)).toContain('63');
    expect(parent.listDirectory('/dev/fd').map((e) => e.name)).not.toContain('63');

    // Custom virtual registry with arbitrary device
    const custom = new VirtualDeviceRegistry();
    custom.register('/dev/custom', {
      open: () => ({ type: 'character-device', read: () => new TextEncoder().encode('ok') }),
    });
    expect(custom.listDirectory('/dev').map((e) => e.name)).toEqual(['custom']);
  });
});
